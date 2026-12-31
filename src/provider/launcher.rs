//! 启动器 SDK 通道实现（当前承载国际服）：邮箱密码登录、`auto_token` 导入、双检锁无感续期与实时角色查询。

use std::sync::Arc;

use nuono_plugin::{PluginServiceError, PluginServiceResult};
use uuid::Uuid;

use crate::database::KuroAccountRow;
use crate::overseas::{
    self, OverseasGeetestPayload, OverseasLoginStep, format_overseas_account_id,
};
use crate::protocol::{KuroGame, KuroRegion, KuroRoleSummary, OverseasRoleInfo};

use super::{KuroheadService, LoginCompletion, OverseasWebLoginOutcome};

impl KuroheadService {
    /// 拉取启动器账号下全部鸣潮大区角色（令牌过期自动续期）。
    pub(super) async fn list_launcher_roles(
        &self,
        current: &KuroAccountRow,
        game: KuroGame,
    ) -> PluginServiceResult<(String, Vec<KuroRoleSummary>)> {
        if game != KuroGame::WutheringWaves {
            return Ok((current.kuro_user_id.clone(), Vec::new()));
        }
        let roles = self.fetch_launcher_roles_with_refresh(current).await?;
        let _ = self
            .repo
            .touch_verified(current.user_id, &current.kuro_user_id)
            .await;
        Ok((current.kuro_user_id.clone(), roles))
    }

    /// 查询国际服单个大区角色的实时状态（体力、活跃度、周本、电台、基础资料）；
    /// 令牌过期时自动持账号级锁用 `auto_token` 续期，确认失效时回收全部私钥并返回 `Unauthorized`。
    pub async fn overseas_role_info(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
        role_id: &str,
        server_id: &str,
    ) -> PluginServiceResult<(String, OverseasRoleInfo)> {
        let current = self.resolve_active_row(user_id, kuro_user_id).await?;
        if current.region != KuroRegion::Overseas {
            return Err(PluginServiceError::invalid_argument(
                "当前账号为国服库街区账号，请使用库街区接口查询",
            ));
        }
        let info = self
            .fetch_launcher_role_info_with_refresh(&current, role_id, server_id)
            .await?;
        let _ = self
            .repo
            .touch_verified(current.user_id, &current.kuro_user_id)
            .await;
        Ok((current.kuro_user_id, info))
    }

    /// 通过国际服邮箱密码完成启动器登录（触发 41000 时返回 `NeedGeetest` 让前端拉起极验）。
    ///
    /// 密码仅在本次请求内存中加密发往库洛官方接口，绝不落库或写入日志。
    pub async fn complete_overseas_login(
        &self,
        ticket: &str,
        email: &str,
        password: &str,
        geetest: Option<&OverseasGeetestPayload>,
    ) -> PluginServiceResult<OverseasWebLoginOutcome> {
        let email = email.trim();
        if email.is_empty() || !email.contains('@') || email.len() > 256 {
            return Err(PluginServiceError::invalid_argument("邮箱格式无效"));
        }
        if password.is_empty() || password.len() > 256 {
            return Err(PluginServiceError::invalid_argument("请输入账号密码"));
        }
        let payload = self
            .repo
            .load_login_ticket(ticket)
            .await
            .map_err(|e| PluginServiceError::invalid_argument(e.to_string()))?;

        let device_id = Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase();
        let login = match overseas::game_login(
            self.overseas_transport.as_ref(),
            email,
            password,
            &device_id,
            geetest,
        )
        .await
        {
            Ok(OverseasLoginStep::NeedGeetest(message)) => {
                // 拉起极验属于正常二次校验步骤，不应把票据标为失败。
                return Ok(OverseasWebLoginOutcome::NeedGeetest { message });
            }
            Ok(OverseasLoginStep::Authenticated(login)) => login,
            Err(err) => {
                self.repo.mark_ticket_failed(ticket).await;
                return Err(err);
            }
        };

        let completion = match self
            .finish_launcher_binding(
                payload.user_id,
                login,
                device_id,
                payload.preferred_game,
                payload.notification_target_json,
            )
            .await
        {
            Ok(completion) => completion,
            Err(err) => {
                self.repo.mark_ticket_failed(ticket).await;
                return Err(err);
            }
        };
        let _ = self.repo.consume_login_ticket(ticket).await;
        self.emit_login_completed(&completion);
        Ok(OverseasWebLoginOutcome::Completed(completion))
    }

    /// 通过跨设备导出的 `auto_token` + `did` 免密码导入启动器国际服账号。
    pub async fn import_overseas_token_for_ticket(
        &self,
        ticket: &str,
        auto_token: &str,
        did: Option<&str>,
    ) -> PluginServiceResult<LoginCompletion> {
        let auto_token = auto_token.trim();
        if auto_token.is_empty() || auto_token.len() > 4096 {
            return Err(PluginServiceError::invalid_argument(
                "国际服 auto_token 格式无效",
            ));
        }
        let payload = self
            .repo
            .load_login_ticket(ticket)
            .await
            .map_err(|e| PluginServiceError::invalid_argument(e.to_string()))?;
        let device_id = did
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase());

        let login = match overseas::game_auto_login(
            self.overseas_transport.as_ref(),
            auto_token,
            &device_id,
        )
        .await
        {
            Ok(login) => login,
            Err(err) => {
                self.repo.mark_ticket_failed(ticket).await;
                return Err(err);
            }
        };
        let completion = match self
            .finish_launcher_binding(
                payload.user_id,
                login,
                device_id,
                payload.preferred_game,
                payload.notification_target_json,
            )
            .await
        {
            Ok(completion) => completion,
            Err(err) => {
                self.repo.mark_ticket_failed(ticket).await;
                return Err(err);
            }
        };
        let _ = self.repo.consume_login_ticket(ticket).await;
        self.emit_login_completed(&completion);
        Ok(completion)
    }

    pub(super) async fn load_launcher_secrets(
        &self,
        account: &KuroAccountRow,
    ) -> PluginServiceResult<(String, String, String)> {
        let (access_token, did) = self.load_secret_pair(account).await?;
        let auto_key = account.auto_token_secret_key.as_deref().ok_or_else(|| {
            PluginServiceError::unauthorized("启动器续期令牌缺失，请重新登录", None)
        })?;
        let auto_token =
            self.secrets.get_private(auto_key).await.map_err(|e| {
                PluginServiceError::internal(format!("读取启动器续期令牌失败: {e}"))
            })?;
        match auto_token {
            Some(auto_token) if !auto_token.trim().is_empty() => {
                Ok((access_token, auto_token, did))
            }
            _ => {
                self.revoke_account_credentials(account).await;
                Err(PluginServiceError::unauthorized(
                    "启动器账号凭据已回收或缺失，请重新登录",
                    None,
                ))
            }
        }
    }

    async fn finish_launcher_binding(
        &self,
        user_id: i64,
        login: overseas::OverseasGameLogin,
        device_id: String,
        preferred_game: Option<crate::protocol::KuroGame>,
        notification_target_json: Option<String>,
    ) -> PluginServiceResult<LoginCompletion> {
        if user_id <= 0 {
            return Err(PluginServiceError::invalid_argument(
                "无效的 Nuono 内部用户 ID",
            ));
        }
        let token_res =
            overseas::get_game_token(self.overseas_transport.as_ref(), &login.code, &device_id)
                .await?;
        let oauth_code = overseas::generate_oauth_code(
            self.overseas_transport.as_ref(),
            &token_res.access_token,
            &device_id,
        )
        .await?;
        let kuro_user_id = format_overseas_account_id(&login.sdk_user_id);
        let ww_roles = overseas::query_player_info(
            self.overseas_transport.as_ref(),
            &oauth_code,
            &kuro_user_id,
        )
        .await?;
        if ww_roles.is_empty() {
            return Err(PluginServiceError::not_found(
                "该国际服库洛账号下未查到鸣潮角色",
            ));
        }

        let secret_suffix = Uuid::new_v4().simple().to_string();
        let token_key = format!("acct_{secret_suffix}_os_token");
        let did_key = format!("acct_{secret_suffix}_os_did");
        let auto_key = format!("acct_{secret_suffix}_os_auto");

        self.secrets
            .set_private(&token_key, &token_res.access_token)
            .await
            .map_err(|e| PluginServiceError::internal(format!("写入启动器访问令牌失败: {e}")))?;
        if let Err(err) = self.secrets.set_private(&did_key, &device_id).await {
            self.delete_secret_keys(&[token_key]).await;
            return Err(PluginServiceError::internal(format!(
                "写入启动器设备标识失败: {err}"
            )));
        }
        if let Err(err) = self.secrets.set_private(&auto_key, &login.auto_token).await {
            self.delete_secret_keys(&[token_key, did_key]).await;
            return Err(PluginServiceError::internal(format!(
                "写入启动器续期令牌失败: {err}"
            )));
        }

        let (_, old_keys) = match self
            .repo
            .upsert_account(
                user_id,
                KuroRegion::Overseas,
                &kuro_user_id,
                login.display_name.as_deref(),
                &token_key,
                &did_key,
                Some(&auto_key),
            )
            .await
        {
            Ok(saved) => saved,
            Err(err) => {
                self.delete_secret_keys(&[token_key, did_key, auto_key])
                    .await;
                return Err(PluginServiceError::internal(format!(
                    "保存国际服账号记录失败: {err}"
                )));
            }
        };
        self.delete_secret_keys(&old_keys).await;

        Ok(LoginCompletion {
            user_id,
            region: KuroRegion::Overseas,
            kuro_user_id,
            preferred_game,
            ww_roles,
            pgr_roles: Vec::new(),
            notification_target_json,
        })
    }

    async fn launcher_refresh_lock(
        &self,
        user_id: i64,
        kuro_user_id: &str,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.launcher_refresh_locks.lock().await;
        guard
            .entry((user_id, kuro_user_id.to_owned()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// 持账号级刷新锁做双重检查续期：若其他并发请求刚续期成功，直接复用新令牌；否则调用 `game_auto_login` 轮换密钥。
    async fn refresh_launcher_access_token(
        &self,
        account: &KuroAccountRow,
        stale_access_token: &str,
    ) -> PluginServiceResult<(String, String)> {
        let lock = self
            .launcher_refresh_lock(account.user_id, &account.kuro_user_id)
            .await;
        let _guard = lock.lock().await;

        let latest = self
            .resolve_active_row(account.user_id, Some(&account.kuro_user_id))
            .await?;
        let (current_access, auto_token, did) = self.load_launcher_secrets(&latest).await?;
        if current_access != stale_access_token {
            return Ok((current_access, did));
        }

        let login =
            match overseas::game_auto_login(self.overseas_transport.as_ref(), &auto_token, &did)
                .await
            {
                Ok(login) => login,
                Err(err) if err.is_unauthorized() => {
                    self.revoke_account_credentials(&latest).await;
                    return Err(err);
                }
                Err(other) => return Err(other),
            };
        let token_res =
            overseas::get_game_token(self.overseas_transport.as_ref(), &login.code, &did).await?;

        let suffix = Uuid::new_v4().simple().to_string();
        let new_token_key = format!("acct_{suffix}_os_token");
        let new_auto_key = format!("acct_{suffix}_os_auto");
        self.secrets
            .set_private(&new_token_key, &token_res.access_token)
            .await
            .map_err(|e| PluginServiceError::internal(format!("写入续期访问令牌失败: {e}")))?;
        if let Err(err) = self
            .secrets
            .set_private(&new_auto_key, &login.auto_token)
            .await
        {
            self.delete_secret_keys(&[new_token_key]).await;
            return Err(PluginServiceError::internal(format!(
                "写入续期 auto_token 失败: {err}"
            )));
        }

        let (_, old_keys) = match self
            .repo
            .upsert_account(
                latest.user_id,
                KuroRegion::Overseas,
                &latest.kuro_user_id,
                login.display_name.as_deref(),
                &new_token_key,
                &latest.did_secret_key,
                Some(&new_auto_key),
            )
            .await
        {
            Ok(saved) => saved,
            Err(err) => {
                self.delete_secret_keys(&[new_token_key, new_auto_key])
                    .await;
                return Err(PluginServiceError::internal(format!(
                    "更新国际服续期账号记录失败: {err}"
                )));
            }
        };
        self.delete_secret_keys(&old_keys).await;
        Ok((token_res.access_token, did))
    }

    async fn fetch_launcher_roles_with_refresh(
        &self,
        account: &KuroAccountRow,
    ) -> PluginServiceResult<Vec<KuroRoleSummary>> {
        let (access_token, _, did) = self.load_launcher_secrets(account).await?;
        let first_try = async {
            let oauth_code = overseas::generate_oauth_code(
                self.overseas_transport.as_ref(),
                &access_token,
                &did,
            )
            .await?;
            overseas::query_player_info(
                self.overseas_transport.as_ref(),
                &oauth_code,
                &account.kuro_user_id,
            )
            .await
        }
        .await;

        match first_try {
            Ok(roles) => Ok(roles),
            Err(err) if err.is_unauthorized() => {
                let (new_access, new_did) = self
                    .refresh_launcher_access_token(account, &access_token)
                    .await?;
                let oauth_code = overseas::generate_oauth_code(
                    self.overseas_transport.as_ref(),
                    &new_access,
                    &new_did,
                )
                .await?;
                overseas::query_player_info(
                    self.overseas_transport.as_ref(),
                    &oauth_code,
                    &account.kuro_user_id,
                )
                .await
            }
            Err(other) => Err(other),
        }
    }

    async fn fetch_launcher_role_info_with_refresh(
        &self,
        account: &KuroAccountRow,
        role_id: &str,
        server_id: &str,
    ) -> PluginServiceResult<OverseasRoleInfo> {
        let (access_token, _, did) = self.load_launcher_secrets(account).await?;
        let first_try = async {
            let oauth_code = overseas::generate_oauth_code(
                self.overseas_transport.as_ref(),
                &access_token,
                &did,
            )
            .await?;
            overseas::query_role(
                self.overseas_transport.as_ref(),
                &oauth_code,
                role_id,
                server_id,
            )
            .await
        }
        .await;

        match first_try {
            Ok(info) => Ok(info),
            Err(err) if err.is_unauthorized() => {
                let (new_access, new_did) = self
                    .refresh_launcher_access_token(account, &access_token)
                    .await?;
                let oauth_code = overseas::generate_oauth_code(
                    self.overseas_transport.as_ref(),
                    &new_access,
                    &new_did,
                )
                .await?;
                overseas::query_role(
                    self.overseas_transport.as_ref(),
                    &oauth_code,
                    role_id,
                    server_id,
                )
                .await
            }
            Err(other) => Err(other),
        }
    }
}

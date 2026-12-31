//! 国服库街区通道实现：短信登录、Token 导入、受权代理请求、`b-at` 角色令牌申请与 220 权威复核回收。

use std::time::{Duration, Instant};

use nuono_plugin::{PluginServiceError, PluginServiceResult};
use serde_json::Value;
use uuid::Uuid;

use crate::database::KuroAccountRow;
use crate::http_pool::{decode_kuro_data, kuro_code, kuro_message};
use crate::protocol::{AuthorizedGetRequest, KuroAuthMode, KuroGame, KuroRegion, KuroRoleSummary};

use super::{KuroheadService, LoginCompletion, SmsCodeOutcome};

/// 角色临时令牌 `b-at` 内存缓存有效期（命中 10903 时会自动失效并重新申请）。
const BAT_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const BAT_CACHE_MAX_ENTRIES: usize = 4_096;
/// 鸣潮国服默认 `serverId` 兜底值。
const DEFAULT_WW_CN_SERVER_ID: &str = "76402e5b20be2c39f095a152090afddc";
/// 库街区 `b-at` 数据令牌失效业务码。
const KURO_CODE_BAT_INVALID: i64 = 10903;

fn resolve_kurobbs_server_id(role_id: &str, server_id: Option<&str>) -> String {
    if let Some(id) = server_id.map(str::trim).filter(|v| !v.is_empty()) {
        return id.to_owned();
    }
    if role_id
        .trim()
        .parse::<u64>()
        .is_ok_and(|uid| uid < 200_000_000)
    {
        return DEFAULT_WW_CN_SERVER_ID.to_owned();
    }
    String::new()
}

impl KuroheadService {
    /// 拉取库街区账号名下指定游戏的角色列表（命中 220 自动回收私钥）。
    pub(super) async fn list_kurobbs_roles(
        &self,
        current: &KuroAccountRow,
        game: KuroGame,
    ) -> PluginServiceResult<(String, Vec<KuroRoleSummary>)> {
        let (token, did) = self.load_secret_pair(current).await?;
        match self.fetch_roles_raw(&token, &did, game).await {
            Ok(roles) => {
                let _ = self
                    .repo
                    .touch_verified(current.user_id, &current.kuro_user_id)
                    .await;
                Ok((current.kuro_user_id.clone(), roles))
            }
            Err(err) if err.is_unauthorized() => {
                self.revoke_account_credentials(current).await;
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// 代发国服库街区授权 POST 表单请求（内部注入凭据头、独立限流与 220 权威复核回收）。
    #[allow(clippy::too_many_arguments)]
    pub async fn authorized_post_form(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
        path: &str,
        auth: KuroAuthMode,
        role_id: Option<&str>,
        server_id: Option<&str>,
        extra_headers: &[(String, String)],
        body: &[(String, String)],
    ) -> PluginServiceResult<(String, Value)> {
        let current = self.resolve_active_row(user_id, kuro_user_id).await?;
        if current.region != KuroRegion::Cn {
            return Err(PluginServiceError::invalid_argument(
                "当前账号为启动器国际服账号，不支持调用国服库街区接口",
            ));
        }
        let (headers, token, did) = self
            .build_auth_headers(&current, auth, role_id, server_id, extra_headers)
            .await?;
        let mut value = self
            .transport
            .post_form(path, headers, body.to_vec())
            .await?;
        if matches!(
            auth,
            KuroAuthMode::RoleAccessToken | KuroAuthMode::AccountAndRoleToken
        ) && kuro_code(&value) == Some(KURO_CODE_BAT_INVALID)
        {
            self.invalidate_role_bat(&current.kuro_user_id, role_id, server_id);
            let (retry_headers, _, _) = self
                .build_auth_headers(&current, auth, role_id, server_id, extra_headers)
                .await?;
            value = self
                .transport
                .post_form(path, retry_headers, body.to_vec())
                .await?;
        }
        if kuro_code(&value) == Some(220) {
            self.confirm_and_revoke_if_220(&current, &token, &did)
                .await?;
            return Err(PluginServiceError::unauthorized(
                format!("接口 {path} 返回 220，凭据已失效"),
                Some(220),
            ));
        }
        Ok((current.kuro_user_id, value))
    }

    /// 代发国服库街区授权 GET 请求（内部注入凭据头、独立限流与 220 权威复核回收）。
    pub async fn authorized_get(
        &self,
        req: &AuthorizedGetRequest,
    ) -> PluginServiceResult<(String, Value)> {
        let current = self
            .resolve_active_row(req.user_id, req.kuro_user_id.as_deref())
            .await?;
        if current.region != KuroRegion::Cn {
            return Err(PluginServiceError::invalid_argument(
                "当前账号为启动器国际服账号，不支持调用国服库街区接口",
            ));
        }
        let (headers, token, did) = self
            .build_auth_headers(
                &current,
                req.auth,
                req.role_id.as_deref(),
                req.server_id.as_deref(),
                &req.extra_headers,
            )
            .await?;
        let mut value = self.transport.get(&req.path, headers).await?;
        if matches!(
            req.auth,
            KuroAuthMode::RoleAccessToken | KuroAuthMode::AccountAndRoleToken
        ) && kuro_code(&value) == Some(KURO_CODE_BAT_INVALID)
        {
            self.invalidate_role_bat(
                &current.kuro_user_id,
                req.role_id.as_deref(),
                req.server_id.as_deref(),
            );
            let (retry_headers, _, _) = self
                .build_auth_headers(
                    &current,
                    req.auth,
                    req.role_id.as_deref(),
                    req.server_id.as_deref(),
                    &req.extra_headers,
                )
                .await?;
            value = self.transport.get(&req.path, retry_headers).await?;
        }
        if kuro_code(&value) == Some(220) {
            self.confirm_and_revoke_if_220(&current, &token, &did)
                .await?;
            return Err(PluginServiceError::unauthorized(
                format!("接口 {} 返回 220，凭据已失效", req.path),
                Some(220),
            ));
        }
        Ok((current.kuro_user_id, value))
    }

    /// 通过极验载荷发送库街区短信验证码。
    pub async fn send_sms_code(
        &self,
        ticket: &str,
        mobile: &str,
        geetest_data: &str,
    ) -> PluginServiceResult<SmsCodeOutcome> {
        validate_mobile(mobile)?;
        if geetest_data.trim().is_empty() || geetest_data.len() > 8192 {
            return Err(PluginServiceError::invalid_argument("人机验证参数无效"));
        }
        self.repo
            .bump_ticket_sms_count(ticket)
            .await
            .map_err(|e| PluginServiceError::invalid_argument(e.to_string()))?;

        let devcode = Uuid::new_v4().simple().to_string().to_ascii_uppercase();
        let value = match self
            .transport
            .post_form(
                "/user/getSmsCodeForH5",
                vec![("source".into(), "h5".into()), ("devcode".into(), devcode)],
                vec![
                    ("mobile".into(), mobile.trim().into()),
                    ("geeTestData".into(), geetest_data.into()),
                ],
            )
            .await
        {
            Ok(value) => value,
            Err(err) => {
                self.repo.mark_ticket_failed(ticket).await;
                return Err(err);
            }
        };
        let code = kuro_code(&value).unwrap_or(-1);
        let msg = kuro_message(&value);
        if !matches!(code, 0 | 200) {
            self.repo.mark_ticket_failed(ticket).await;
            return Err(PluginServiceError::upstream(
                if msg.is_empty() {
                    format!("验证码发送失败（code={code}）")
                } else {
                    msg
                },
                Some(code),
            ));
        }
        Ok(SmsCodeOutcome {
            sent: true,
            message: if msg.is_empty() {
                "验证码已发送".into()
            } else {
                msg
            },
        })
    }

    /// 使用短信验证码完成库街区登录，并将凭据写入 `kurohead` 私有密钥库与 `kuro_accounts`。
    pub async fn complete_sms_login(
        &self,
        ticket: &str,
        mobile: &str,
        code: &str,
    ) -> PluginServiceResult<LoginCompletion> {
        validate_mobile(mobile)?;
        validate_sms_code(code)?;
        let payload = self
            .repo
            .load_login_ticket(ticket)
            .await
            .map_err(|e| PluginServiceError::invalid_argument(e.to_string()))?;

        let did = Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase();
        let value = match self
            .transport
            .post_form(
                "/user/sdkLogin",
                vec![
                    ("source".into(), "ios".into()),
                    ("devCode".into(), did.clone()),
                ],
                vec![
                    ("mobile".into(), mobile.trim().into()),
                    ("code".into(), code.trim().into()),
                    ("devCode".into(), did.clone()),
                ],
            )
            .await
        {
            Ok(value) => value,
            Err(err) => {
                self.repo.mark_ticket_failed(ticket).await;
                return Err(err);
            }
        };
        let resp_code = kuro_code(&value).unwrap_or(-1);
        if !matches!(resp_code, 0 | 200) {
            self.repo.mark_ticket_failed(ticket).await;
            let msg = kuro_message(&value);
            return Err(PluginServiceError::upstream(
                if msg.is_empty() {
                    format!("库街区登录失败（code={resp_code}）")
                } else {
                    msg
                },
                Some(resp_code),
            ));
        }
        let Some(data) = decode_kuro_data(&value) else {
            self.repo.mark_ticket_failed(ticket).await;
            return Err(PluginServiceError::upstream(
                "库街区登录响应缺少数据体",
                None,
            ));
        };
        let Some(token) = data
            .get("token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(ToOwned::to_owned)
        else {
            self.repo.mark_ticket_failed(ticket).await;
            return Err(PluginServiceError::upstream(
                "库街区登录响应缺少 token",
                None,
            ));
        };
        let hint_kuro_user_id = json_id_field(&data, "userId");
        let display_name = data
            .get("userName")
            .or_else(|| data.get("nickname"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let completion = match self
            .bind_kurobbs_credentials_for_user(
                payload.user_id,
                token,
                did,
                hint_kuro_user_id,
                display_name,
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

    /// 通过直接导入明文 Token（及可选 `did`）完成库街区账号绑定。
    pub async fn import_token_for_ticket(
        &self,
        ticket: &str,
        token: &str,
        did: Option<&str>,
    ) -> PluginServiceResult<LoginCompletion> {
        let payload = self
            .repo
            .load_login_ticket(ticket)
            .await
            .map_err(|e| PluginServiceError::invalid_argument(e.to_string()))?;
        let completion = match self
            .import_token_with_game(
                payload.user_id,
                token,
                did,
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

    /// 直接为指定 Nuono 内部账号验证并导入库街区 Token。
    pub async fn import_token_for_user(
        &self,
        user_id: i64,
        token: &str,
        did: Option<&str>,
        notification_target_json: Option<String>,
    ) -> PluginServiceResult<LoginCompletion> {
        self.import_token_with_game(user_id, token, did, None, notification_target_json)
            .await
    }

    async fn import_token_with_game(
        &self,
        user_id: i64,
        token: &str,
        did: Option<&str>,
        preferred_game: Option<KuroGame>,
        notification_target_json: Option<String>,
    ) -> PluginServiceResult<LoginCompletion> {
        let token = token.trim();
        if token.is_empty() || token.len() > 4096 {
            return Err(PluginServiceError::invalid_argument(
                "库街区 token 格式无效",
            ));
        }
        let did = did
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().hyphenated().to_string().to_ascii_uppercase());
        self.bind_kurobbs_credentials_for_user(
            user_id,
            token.to_owned(),
            did,
            None,
            None,
            preferred_game,
            notification_target_json,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn bind_kurobbs_credentials_for_user(
        &self,
        user_id: i64,
        token: String,
        did: String,
        hint_kuro_user_id: Option<String>,
        display_name: Option<String>,
        preferred_game: Option<KuroGame>,
        notification_target_json: Option<String>,
    ) -> PluginServiceResult<LoginCompletion> {
        if user_id <= 0 {
            return Err(PluginServiceError::invalid_argument(
                "无效的 Nuono 内部用户 ID",
            ));
        }
        let ww_roles = self
            .fetch_roles_raw(&token, &did, KuroGame::WutheringWaves)
            .await?;
        let pgr_roles = match self.fetch_roles_raw(&token, &did, KuroGame::Pgr).await {
            Ok(roles) => roles,
            Err(err) if err.is_unauthorized() => return Err(err),
            Err(_) => Vec::new(),
        };
        let kuro_user_id = hint_kuro_user_id
            .or_else(|| {
                ww_roles
                    .iter()
                    .chain(&pgr_roles)
                    .find_map(|role| role.kuro_user_id.clone())
            })
            .or_else(|| {
                ww_roles
                    .first()
                    .map(|role| format!("role_{}", role.role_id))
            })
            .or_else(|| {
                pgr_roles
                    .first()
                    .map(|role| format!("role_{}", role.role_id))
            })
            .ok_or_else(|| PluginServiceError::not_found("该库街区账号下未查到鸣潮或战双角色"))?;

        let secret_suffix = Uuid::new_v4().simple().to_string();
        let token_key = format!("acct_{secret_suffix}_token");
        let did_key = format!("acct_{secret_suffix}_did");

        self.secrets
            .set_private(&token_key, &token)
            .await
            .map_err(|e| PluginServiceError::internal(format!("写入库街区私有 token 失败: {e}")))?;
        if let Err(err) = self.secrets.set_private(&did_key, &did).await {
            let _ = self.secrets.delete_private(&token_key).await;
            return Err(PluginServiceError::internal(format!(
                "写入库街区私有 did 失败: {err}"
            )));
        }

        let (_, old_keys) = match self
            .repo
            .upsert_account(
                user_id,
                KuroRegion::Cn,
                &kuro_user_id,
                display_name.as_deref(),
                &token_key,
                &did_key,
                None,
            )
            .await
        {
            Ok(saved) => saved,
            Err(err) => {
                self.delete_secret_keys(&[token_key, did_key]).await;
                return Err(PluginServiceError::internal(format!(
                    "保存库街区账号记录失败: {err}"
                )));
            }
        };

        self.delete_secret_keys(&old_keys).await;
        self.invalidate_role_bat(&kuro_user_id, None, None);

        Ok(LoginCompletion {
            user_id,
            region: KuroRegion::Cn,
            kuro_user_id,
            preferred_game,
            ww_roles,
            pgr_roles,
            notification_target_json,
        })
    }

    async fn fetch_roles_raw(
        &self,
        token: &str,
        did: &str,
        game: KuroGame,
    ) -> PluginServiceResult<Vec<KuroRoleSummary>> {
        let value = self
            .transport
            .post_form(
                "/gamer/role/list",
                vec![
                    ("source".into(), "ios".into()),
                    ("token".into(), token.to_owned()),
                    ("devCode".into(), did.to_owned()),
                    ("did".into(), did.to_owned()),
                ],
                vec![("gameId".into(), game.game_id().to_string())],
            )
            .await?;
        let code = kuro_code(&value).unwrap_or(-1);
        if code == 220 {
            return Err(PluginServiceError::unauthorized(
                "库街区角色列表接口返回 220，凭据已失效",
                Some(220),
            ));
        }
        if !matches!(code, 0 | 200) {
            let msg = kuro_message(&value);
            return Err(PluginServiceError::upstream(
                if msg.is_empty() {
                    format!("查询角色列表失败（code={code}）")
                } else {
                    msg
                },
                Some(code),
            ));
        }
        let items = decode_kuro_data(&value)
            .and_then(|data| data.as_array().cloned())
            .unwrap_or_default();
        let mut roles = Vec::with_capacity(items.len());
        for item in items {
            let Some(role_id) = json_id_field(&item, "roleId") else {
                continue;
            };
            let role_name = item
                .get("roleName")
                .and_then(Value::as_str)
                .unwrap_or("库街区角色")
                .to_owned();
            let server_id = json_id_field(&item, "serverId");
            let server_name = item
                .get("serverName")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let level = item
                .get("level")
                .and_then(Value::as_u64)
                .unwrap_or_default() as u32;
            let world_level = item
                .get("worldLevel")
                .and_then(Value::as_u64)
                .unwrap_or_default() as u32;
            let kuro_user_id = json_id_field(&item, "userId");
            roles.push(KuroRoleSummary {
                game,
                role_id,
                role_name,
                server_id,
                server_name,
                level,
                world_level,
                kuro_user_id,
            });
        }
        Ok(roles)
    }

    async fn confirm_and_revoke_if_220(
        &self,
        account: &KuroAccountRow,
        token: &str,
        did: &str,
    ) -> PluginServiceResult<()> {
        match self
            .fetch_roles_raw(token, did, KuroGame::WutheringWaves)
            .await
        {
            Err(err) if err.is_unauthorized() => {
                self.revoke_account_credentials(account).await;
                Err(err)
            }
            Ok(_) => Ok(()),
            Err(other) => Err(other),
        }
    }

    /// 清理指定账号（或指定角色）的 `b-at` 内存缓存。
    pub(super) fn invalidate_role_bat(
        &self,
        kuro_user_id: &str,
        role_id: Option<&str>,
        server_id: Option<&str>,
    ) {
        let mut cache = self.bat_cache.lock().unwrap_or_else(|p| p.into_inner());
        match role_id.map(str::trim).filter(|v| !v.is_empty()) {
            Some(rid) => {
                let resolved_server = resolve_kurobbs_server_id(rid, server_id);
                cache.remove(&(kuro_user_id.to_owned(), rid.to_owned(), resolved_server));
                // 同时清理可能存在的空 serverId 旧键，避免缓存残留。
                cache.retain(|(uid, r, _), _| !(uid == kuro_user_id && r == rid));
            }
            None => {
                cache.retain(|(uid, _, _), _| uid != kuro_user_id);
            }
        }
    }

    async fn get_or_request_role_access_token(
        &self,
        account: &KuroAccountRow,
        token: &str,
        did: &str,
        role_id: &str,
        server_id: Option<&str>,
    ) -> PluginServiceResult<String> {
        let resolved_server = resolve_kurobbs_server_id(role_id, server_id);
        let cache_key = (
            account.kuro_user_id.clone(),
            role_id.to_owned(),
            resolved_server.clone(),
        );
        {
            let cache = self.bat_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((bat, saved_at)) = cache.get(&cache_key)
                && saved_at.elapsed() < BAT_CACHE_TTL
            {
                return Ok(bat.clone());
            }
        }
        let bat = self
            .request_role_access_token(account, token, did, role_id, &resolved_server)
            .await?;
        let mut cache = self.bat_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= BAT_CACHE_MAX_ENTRIES {
            cache.retain(|_, (_, saved_at)| saved_at.elapsed() < BAT_CACHE_TTL);
            if cache.len() >= BAT_CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(cache_key, (bat.clone(), Instant::now()));
        Ok(bat)
    }

    async fn request_role_access_token(
        &self,
        account: &KuroAccountRow,
        token: &str,
        did: &str,
        role_id: &str,
        server_id: &str,
    ) -> PluginServiceResult<String> {
        let value = self
            .transport
            .post_form(
                "/aki/roleBox/requestToken",
                vec![
                    ("source".into(), "ios".into()),
                    ("token".into(), token.to_owned()),
                    ("devCode".into(), did.to_owned()),
                    ("did".into(), did.to_owned()),
                    ("b-at".into(), String::new()),
                ],
                vec![
                    ("roleId".into(), role_id.to_owned()),
                    ("serverId".into(), server_id.to_owned()),
                ],
            )
            .await?;
        let code = kuro_code(&value).unwrap_or(-1);
        if code == 220 {
            self.confirm_and_revoke_if_220(account, token, did).await?;
            return Err(PluginServiceError::unauthorized(
                "库街区角色令牌请求返回 220",
                Some(220),
            ));
        }
        if !matches!(code, 0 | 200) {
            let msg = kuro_message(&value);
            return Err(PluginServiceError::upstream(
                if msg.is_empty() {
                    format!("申请角色访问令牌失败（code={code}）")
                } else {
                    msg
                },
                Some(code),
            ));
        }
        let bat = decode_kuro_data(&value).and_then(|data| match data {
            Value::Object(obj) => obj
                .get("accessToken")
                .or_else(|| obj.get("access_token"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            Value::String(raw) => Some(raw),
            _ => None,
        });
        bat.filter(|v| !v.trim().is_empty())
            .ok_or_else(|| PluginServiceError::upstream("库街区角色访问令牌响应为空", None))
    }

    async fn build_auth_headers(
        &self,
        account: &KuroAccountRow,
        auth: KuroAuthMode,
        role_id: Option<&str>,
        server_id: Option<&str>,
        extra_headers: &[(String, String)],
    ) -> PluginServiceResult<(Vec<(String, String)>, String, String)> {
        let (token, did) = self.load_secret_pair(account).await?;
        let mut headers = Vec::with_capacity(extra_headers.len() + 5);
        // 过滤调用方误传的敏感头，确保全部凭据头仅由 kurohead 注入。
        for (k, v) in extra_headers {
            if matches!(
                k.to_ascii_lowercase().as_str(),
                "token" | "did" | "devcode" | "b-at"
            ) {
                continue;
            }
            headers.push((k.clone(), v.clone()));
        }
        if !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("source"))
        {
            headers.push(("source".into(), "ios".into()));
        }

        match auth {
            KuroAuthMode::AccountToken => {
                headers.push(("token".into(), token.clone()));
                headers.push(("devCode".into(), did.clone()));
                headers.push(("did".into(), did.clone()));
            }
            KuroAuthMode::RoleAccessToken => {
                let role_id = role_id.filter(|v| !v.trim().is_empty()).ok_or_else(|| {
                    PluginServiceError::invalid_argument("角色令牌鉴权缺少 role_id")
                })?;
                let bat = self
                    .get_or_request_role_access_token(account, &token, &did, role_id, server_id)
                    .await?;
                headers.push(("devCode".into(), did.clone()));
                headers.push(("did".into(), did.clone()));
                headers.push(("b-at".into(), bat));
            }
            KuroAuthMode::AccountAndRoleToken => {
                let role_id = role_id.filter(|v| !v.trim().is_empty()).ok_or_else(|| {
                    PluginServiceError::invalid_argument("角色令牌鉴权缺少 role_id")
                })?;
                let bat = self
                    .get_or_request_role_access_token(account, &token, &did, role_id, server_id)
                    .await?;
                headers.push(("token".into(), token.clone()));
                headers.push(("devCode".into(), did.clone()));
                headers.push(("did".into(), did.clone()));
                headers.push(("b-at".into(), bat));
            }
        }
        Ok((headers, token, did))
    }
}

fn validate_mobile(mobile: &str) -> PluginServiceResult<()> {
    let trimmed = mobile.trim();
    let valid = trimmed.len() == 11
        && trimmed.starts_with('1')
        && trimmed.bytes().all(|b| b.is_ascii_digit());
    if !valid {
        return Err(PluginServiceError::invalid_argument("手机号格式无效"));
    }
    Ok(())
}

fn validate_sms_code(code: &str) -> PluginServiceResult<()> {
    let trimmed = code.trim();
    let valid = trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit());
    if !valid {
        return Err(PluginServiceError::invalid_argument(
            "短信验证码必须为 6 位数字",
        ));
    }
    Ok(())
}

fn json_id_field(object: &Value, key: &str) -> Option<String> {
    let val = object.get(key)?;
    match val {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

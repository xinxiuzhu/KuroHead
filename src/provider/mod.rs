//! `kurohead` 统一账号托管与跨插件服务总线：按「库街区通道」「社区任务通道」与「启动器通道」分离职责。
//!
//! - [`kurobbs`]：国服库街区登录、Token 导入、鉴权头注入与 220 权威复核回收；
//! - [`bbs_tasks`]：国服库街区账号级社区每日任务（按库街区账号去重缓存与并发串行化，鸣潮/战双共用）；
//! - [`launcher`]：库洛启动器 SDK 登录（目前承载国际服）、并发双检锁无感续期与实时角色查询；
//! - 本文件仅负责统一账号表管理、密钥生命周期与 `PluginServiceHandler` 总线路由。

mod bbs_tasks;
mod kurobbs;
mod launcher;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Timelike, Utc};
use nuono_plugin::{
    BusEvent, EventBus, EventType, PluginSecretStore, PluginServiceError, PluginServiceHandler,
    PluginServiceResult, PluginTaskScope,
};
use serde_json::Value;

use crate::database::{KuroAccountRow, KuroheadRepository};
use crate::http_pool::{DEFAULT_KURO_API_BASE_URL, KuroTransport};
use crate::overseas::OverseasTransport;
use crate::protocol::{
    ACTION_API_BASE_URL, ACTION_CREATE_LOGIN_URL, ACTION_EXPORT_CREDENTIALS, ACTION_GET,
    ACTION_LIST_ACCOUNTS, ACTION_LIST_ROLES, ACTION_OVERSEAS_ROLE_INFO, ACTION_POST_FORM,
    ACTION_RESOLVE_ACCOUNT, ACTION_WEB_BASE_URL, ApiBaseUrlResponse, AuthorizedGetRequest,
    AuthorizedPostFormRequest, AuthorizedResponse, EVENT_LOGIN_COMPLETED, ExportCredentialsRequest,
    ExportCredentialsResponse, ExportedCredential, KUROHEAD_PLUGIN_ID, KuroAccountStatus,
    KuroAccountSummary, KuroGame, KuroLoginCompletedEvent, KuroLoginTicketRequest, KuroLoginUrl,
    KuroRegion, KuroRoleSummary, ListAccountsRequest, ListAccountsResponse, ListRolesRequest,
    ListRolesResponse, OverseasRoleInfoRequest, OverseasRoleInfoResponse, ResolveAccountRequest,
    ResolveAccountResponse, WebBaseUrlResponse,
};

/// 短信验证码发送结果。
#[derive(Debug, Clone)]
pub struct SmsCodeOutcome {
    pub sent: bool,
    pub message: String,
}

/// 凭据绑定完成后的摘要信息。
#[derive(Debug, Clone)]
pub struct LoginCompletion {
    pub user_id: i64,
    pub region: KuroRegion,
    pub kuro_user_id: String,
    pub preferred_game: Option<KuroGame>,
    pub ww_roles: Vec<KuroRoleSummary>,
    pub pgr_roles: Vec<KuroRoleSummary>,
    pub notification_target_json: Option<String>,
}

/// 国际服 Web 登录提交结果（区分绑定完成与需要前端极验验证）。
#[derive(Debug, Clone)]
pub enum OverseasWebLoginOutcome {
    Completed(LoginCompletion),
    NeedGeetest { message: String },
}

/// 宿主默认 HTTP 端口，用于留空配置时拼装局域网或本机登录地址。
pub const DEFAULT_HTTP_PORT: u16 = 9923;

fn normalize_override_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// 判断网卡名是否属于代理 TUN、VPN、容器网桥或系统虚拟接口。
fn is_virtual_interface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    const VIRTUAL_PREFIXES: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "ppp",
        "ipsec",
        "wg",
        "tailscale",
        "zt",
        "feth",
        "awdl",
        "llw",
        "anpi",
        "bridge",
        "docker",
        "veth",
        "br-",
        "virbr",
        "vmnet",
        "vboxnet",
        "cni",
        "flannel",
        "cilium",
        "podman",
        "lo",
    ];
    VIRTUAL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn is_fake_ip_benchmark_range(ip: std::net::Ipv4Addr) -> bool {
    // RFC 2544（198.18.0.0/15），常被 Clash / Mihomo / Surge 用作代理 Fake-IP 网段。
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

fn is_cgnat_range(ip: std::net::Ipv4Addr) -> bool {
    // RFC 6598（100.64.0.0/10），常用于运营商级 NAT 或 Tailscale 虚拟内网。
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn ipv4_lan_rank(iface_name: &str, ip: std::net::Ipv4Addr) -> (u8, u8, std::net::Ipv4Addr) {
    let virtual_tier = u8::from(is_virtual_interface(iface_name));
    let [a, b, _, _] = ip.octets();
    let range_tier = if a == 192 && b == 168 {
        0
    } else if a == 172 && (16..=31).contains(&b) {
        1
    } else if a == 10 {
        2
    } else if !is_cgnat_range(ip) {
        3
    } else {
        4
    };
    (virtual_tier, range_tier, ip)
}

/// 从活跃网卡地址中挑选最适合浏览器访问的 IPv4 基址：
/// 优先真实物理网卡上的局域网 IP（`192.168.*` > `172.16-31.*` > `10.*`），
/// 自动避开代理 TUN（如 `utun4: 10.222.222.1`）、Docker/容器虚拟网卡与 Fake-IP，找不到时回退 `127.0.0.1`。
pub(crate) fn select_lan_base_url<'a>(
    interfaces: impl IntoIterator<Item = (&'a str, IpAddr)>,
    port: u16,
) -> String {
    let mut candidates: Vec<((u8, u8, std::net::Ipv4Addr), std::net::Ipv4Addr)> = interfaces
        .into_iter()
        .filter_map(|(name, ip)| match ip {
            IpAddr::V4(v4)
                if !v4.is_loopback()
                    && !v4.is_unspecified()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && !v4.is_link_local()
                    && !is_fake_ip_benchmark_range(v4) =>
            {
                Some((ipv4_lan_rank(name, v4), v4))
            }
            _ => None,
        })
        .collect();
    candidates.sort_by_key(|(rank, _)| *rank);
    match candidates.first() {
        Some((_, ip)) => format!("http://{ip}:{port}"),
        None => format!("http://127.0.0.1:{port}"),
    }
}

fn detect_default_login_base_url() -> String {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    select_lan_base_url(
        interfaces
            .iter()
            .filter(|iface| iface.is_oper_up())
            .map(|iface| (iface.name.as_str(), iface.ip())),
        DEFAULT_HTTP_PORT,
    )
}

type LauncherRefreshLocks =
    Arc<tokio::sync::Mutex<HashMap<(i64, String), Arc<tokio::sync::Mutex<()>>>>>;
/// 角色临时访问令牌 `b-at` 缓存：键为 `(kuro_user_id, role_id, server_id)`，值为 `(b-at, 缓存写入时刻)`。
pub(super) type RoleBatCache =
    Arc<std::sync::Mutex<HashMap<(String, String, String), (String, std::time::Instant)>>>;

/// `kurohead` 底层核心服务（注册为宿主 `PluginServiceHandler`）。
#[derive(Clone)]
pub struct KuroheadService {
    pub(super) repo: KuroheadRepository,
    pub(super) secrets: PluginSecretStore,
    pub(super) transport: Arc<dyn KuroTransport>,
    pub(super) overseas_transport: Arc<dyn OverseasTransport>,
    /// 启动器按账号维度的无感续期互斥锁，避免并发请求互相顶掉 `auto_token`。
    pub(super) launcher_refresh_locks: LauncherRefreshLocks,
    /// 国服库街区角色访问令牌 `b-at` 短期缓存，避免全量刷面板时并发重复申请互相覆盖。
    pub(super) bat_cache: RoleBatCache,
    /// 库街区社区每日任务按 `kuro_user_id` 维度的并发锁，避免鸣潮/战双多插件并发重复执行。
    bbs_task_locks: bbs_tasks::BbsTaskLocks,
    /// 库街区社区任务共用帖子池缓存（1 小时 TTL）。
    bbs_forum_cache: bbs_tasks::BbsForumCache,
    /// 显式配置的外部登录基址；为 `None` 时实时探测本机局域网 IP:9923（失败回退 `127.0.0.1:9923`）。
    login_base_url: Arc<std::sync::RwLock<Option<String>>>,
    /// 当前生效的库街区上游 API 地址（含代理网关），供下游插件公开接口自动继承。
    api_base_url: Arc<std::sync::RwLock<String>>,
    /// 宿主事件总线与插件任务作用域：登录完成后异步广播脱敏通知，不阻塞浏览器成功页响应。
    event_bus: Option<Arc<EventBus>>,
    tasks: Option<Arc<PluginTaskScope>>,
}

impl std::fmt::Debug for KuroheadService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KuroheadService").finish_non_exhaustive()
    }
}

impl KuroheadService {
    pub fn new(
        repo: KuroheadRepository,
        secrets: PluginSecretStore,
        transport: Arc<dyn KuroTransport>,
        overseas_transport: Arc<dyn OverseasTransport>,
        login_base_url: impl Into<String>,
    ) -> Self {
        let initial = normalize_override_url(&login_base_url.into());
        Self {
            repo,
            secrets,
            transport,
            overseas_transport,
            launcher_refresh_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            bat_cache: Arc::new(std::sync::Mutex::new(HashMap::new())),
            bbs_task_locks: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            bbs_forum_cache: Arc::new(tokio::sync::Mutex::new(None)),
            login_base_url: Arc::new(std::sync::RwLock::new(initial)),
            api_base_url: Arc::new(std::sync::RwLock::new(DEFAULT_KURO_API_BASE_URL.to_owned())),
            event_bus: None,
            tasks: None,
        }
    }

    /// 初始化库街区上游 API 地址（支持代理网关）。
    pub fn with_api_base_url(self, base_url: &str) -> Self {
        self.set_api_base_url(base_url);
        self
    }

    /// 挂载宿主事件总线与任务作用域，使网页登录完成后可非阻塞广播 `kuro.login_completed`。
    pub fn with_event_bus(mut self, event_bus: Arc<EventBus>, tasks: Arc<PluginTaskScope>) -> Self {
        self.event_bus = Some(event_bus);
        self.tasks = Some(tasks);
        self
    }

    /// 登录成功落库后异步向事件总线广播脱敏摘要，供下游游戏插件（如鸣潮）自动绑定角色并刷新面板。
    pub(super) fn emit_login_completed(&self, done: &LoginCompletion) {
        let Some(bus) = self.event_bus.clone() else {
            return;
        };
        let payload = KuroLoginCompletedEvent {
            user_id: done.user_id,
            region: done.region,
            kuro_user_id: done.kuro_user_id.clone(),
            preferred_game: done.preferred_game,
            ww_roles: done.ww_roles.clone(),
            pgr_roles: done.pgr_roles.clone(),
            notification_target_json: done.notification_target_json.clone(),
        };
        let Ok(value) = serde_json::to_value(payload) else {
            return;
        };
        let event = BusEvent::new(
            EventType::PluginEvent(EVENT_LOGIN_COMPLETED.into()),
            0,
            value,
        );
        if let Some(tasks) = &self.tasks
            && !tasks.try_spawn("kuro-login-completed-event", async move {
                bus.publish(event).await;
            })
        {
            tracing::warn!("kurohead 插件作用域已关闭，跳过发布登录完成事件");
        }
    }

    pub fn repository(&self) -> &KuroheadRepository {
        &self.repo
    }

    /// 热更新外部登录基址；传入空字符串时恢复为自动探测局域网 IP:9923。
    pub fn set_login_base_url(&self, base_url: &str) {
        *self
            .login_base_url
            .write()
            .unwrap_or_else(|p| p.into_inner()) = normalize_override_url(base_url);
    }

    /// 热更新库街区上游 API 地址；传入空字符串时恢复官方默认域名。
    pub fn set_api_base_url(&self, base_url: &str) {
        let normalized = normalize_override_url(base_url)
            .unwrap_or_else(|| DEFAULT_KURO_API_BASE_URL.to_owned());
        *self.api_base_url.write().unwrap_or_else(|p| p.into_inner()) = normalized;
    }

    pub(crate) fn current_api_base_url(&self) -> String {
        self.api_base_url
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn current_login_base_url(&self) -> String {
        if let Some(configured) = self
            .login_base_url
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            configured
        } else {
            detect_default_login_base_url()
        }
    }

    /// 列出指定 Nuono 内部用户绑定的库洛脱敏账号摘要。
    pub async fn list_accounts(
        &self,
        user_id: i64,
    ) -> PluginServiceResult<Vec<KuroAccountSummary>> {
        let rows = self
            .repo
            .list_accounts(user_id)
            .await
            .map_err(|e| PluginServiceError::internal(e.to_string()))?;
        Ok(rows.iter().map(KuroAccountRow::to_summary).collect())
    }

    /// 校验并解析用户的活跃库洛账号与所属区服（不外泄明文密钥）。
    pub async fn resolve_active_account(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
    ) -> PluginServiceResult<(String, KuroRegion)> {
        let row = self.resolve_active_row(user_id, kuro_user_id).await?;
        let _ = self.load_secret_pair(&row).await?;
        Ok((row.kuro_user_id, row.region))
    }

    /// 拉取指定账号与游戏的角色列表（按通道自动分流至库街区或启动器，确认失效自动回收私钥）。
    pub async fn list_roles(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
        game: KuroGame,
    ) -> PluginServiceResult<(String, Vec<KuroRoleSummary>)> {
        let current = self.resolve_active_row(user_id, kuro_user_id).await?;
        match current.region {
            KuroRegion::Cn => self.list_kurobbs_roles(&current, game).await,
            KuroRegion::Overseas => self.list_launcher_roles(&current, game).await,
        }
    }

    /// 导出本人活跃账号的可迁移凭据（仅允许私聊指令调用；国服返回 `token + did`，国际服返回 `auto_token + did`）。
    pub async fn export_credentials(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
    ) -> PluginServiceResult<Vec<ExportedCredential>> {
        let rows = match kuro_user_id {
            Some(id) => self
                .repo
                .find_account(user_id, id)
                .await
                .map_err(|e| PluginServiceError::internal(e.to_string()))?
                .into_iter()
                .collect(),
            None => self
                .repo
                .list_accounts(user_id)
                .await
                .map_err(|e| PluginServiceError::internal(e.to_string()))?,
        };
        let mut exported = Vec::new();
        for row in rows
            .into_iter()
            .filter(|r| r.status == KuroAccountStatus::Active)
        {
            match row.region {
                KuroRegion::Cn => {
                    if let Ok((token, did)) = self.load_secret_pair(&row).await {
                        exported.push(ExportedCredential {
                            kuro_user_id: row.kuro_user_id,
                            region: row.region,
                            display_name: row.display_name,
                            credential: token,
                            did,
                        });
                    }
                }
                KuroRegion::Overseas => {
                    if let Ok((_, auto_token, did)) = self.load_launcher_secrets(&row).await {
                        exported.push(ExportedCredential {
                            kuro_user_id: row.kuro_user_id,
                            region: row.region,
                            display_name: row.display_name,
                            credential: auto_token,
                            did,
                        });
                    }
                }
            }
        }
        Ok(exported)
    }

    /// 为指定用户获取或签发 Web 登录短链接（10 分钟内未失败时复用原链接，失败后重发指令自动换新）。
    pub async fn create_login_url(
        &self,
        request: KuroLoginTicketRequest,
    ) -> PluginServiceResult<KuroLoginUrl> {
        if request.user_id <= 0 {
            return Err(PluginServiceError::invalid_argument(
                "无效的 Nuono 内部用户 ID",
            ));
        }
        let (ticket, expires_at_ms, reused) = self
            .repo
            .get_or_create_login_ticket(
                request.user_id,
                request.preferred_game,
                request.notification_target_json,
            )
            .await
            .map_err(|e| PluginServiceError::internal(e.to_string()))?;
        let base = self.current_login_base_url();
        let url = format!("{base}/i/{ticket}");
        Ok(KuroLoginUrl {
            url,
            expires_at_ms,
            reused,
        })
    }

    /// 主动退出并解绑指定库洛账号，同时清除全部私有密钥与内存 `b-at` 缓存。
    pub async fn logout_account(
        &self,
        user_id: i64,
        kuro_user_id: &str,
    ) -> PluginServiceResult<bool> {
        self.invalidate_role_bat(kuro_user_id, None, None);
        let removed = self
            .repo
            .delete_account(user_id, kuro_user_id)
            .await
            .map_err(|e| PluginServiceError::internal(e.to_string()))?;
        if let Some(row) = removed {
            self.delete_secret_keys(&row.all_secret_keys()).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) async fn resolve_active_row(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
    ) -> PluginServiceResult<KuroAccountRow> {
        let row = match kuro_user_id {
            Some(id) => self
                .repo
                .find_account(user_id, id)
                .await
                .map_err(|e| PluginServiceError::internal(e.to_string()))?,
            None => self
                .repo
                .latest_active_account(user_id)
                .await
                .map_err(|e| PluginServiceError::internal(e.to_string()))?,
        };
        let Some(row) = row else {
            return Err(PluginServiceError::unauthorized(
                "未绑定库洛账号或账号已退出登录",
                None,
            ));
        };
        if row.status != KuroAccountStatus::Active {
            return Err(PluginServiceError::unauthorized(
                "库洛账号凭据已失效，请重新登录",
                Some(220),
            ));
        }
        Ok(row)
    }

    pub(super) async fn delete_secret_keys(&self, keys: &[String]) {
        for key in keys {
            let _ = self.secrets.delete_private(key).await;
        }
    }

    pub(super) async fn revoke_account_credentials(&self, account: &KuroAccountRow) {
        self.invalidate_role_bat(&account.kuro_user_id, None, None);
        if let Ok(Some(old)) = self
            .repo
            .mark_account_invalid(account.user_id, &account.kuro_user_id)
            .await
        {
            self.delete_secret_keys(&old.all_secret_keys()).await;
        } else {
            self.delete_secret_keys(&account.all_secret_keys()).await;
        }
    }

    pub(super) async fn load_secret_pair(
        &self,
        account: &KuroAccountRow,
    ) -> PluginServiceResult<(String, String)> {
        let token = self
            .secrets
            .get_private(&account.token_secret_key)
            .await
            .map_err(|e| PluginServiceError::internal(format!("读取库洛私有 token 失败: {e}")))?;
        let did = self
            .secrets
            .get_private(&account.did_secret_key)
            .await
            .map_err(|e| PluginServiceError::internal(format!("读取库洛私有 did 失败: {e}")))?;
        match (token, did) {
            (Some(token), Some(did)) if !token.trim().is_empty() && !did.trim().is_empty() => {
                Ok((token, did))
            }
            _ => {
                self.revoke_account_credentials(account).await;
                Err(PluginServiceError::unauthorized(
                    "库洛账号凭据已回收或缺失，请重新登录",
                    Some(220),
                ))
            }
        }
    }
}

#[async_trait]
impl PluginServiceHandler for KuroheadService {
    async fn handle(&self, action: &str, payload: Value) -> PluginServiceResult<Value> {
        match action {
            ACTION_LIST_ACCOUNTS => {
                let req: ListAccountsRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let accounts = self.list_accounts(req.user_id).await?;
                serde_json::to_value(ListAccountsResponse { accounts })
                    .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_RESOLVE_ACCOUNT => {
                let req: ResolveAccountRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let (kuro_user_id, region) = self
                    .resolve_active_account(req.user_id, req.kuro_user_id.as_deref())
                    .await?;
                serde_json::to_value(ResolveAccountResponse {
                    kuro_user_id,
                    region,
                })
                .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_LIST_ROLES => {
                let req: ListRolesRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let (kuro_user_id, roles) = self
                    .list_roles(req.user_id, req.kuro_user_id.as_deref(), req.game)
                    .await?;
                serde_json::to_value(ListRolesResponse {
                    kuro_user_id,
                    roles,
                })
                .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_CREATE_LOGIN_URL => {
                let req: KuroLoginTicketRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let url = self.create_login_url(req).await?;
                serde_json::to_value(url).map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_POST_FORM => {
                let req: AuthorizedPostFormRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let (kuro_user_id, data) = self
                    .authorized_post_form(
                        req.user_id,
                        req.kuro_user_id.as_deref(),
                        &req.path,
                        req.auth,
                        req.role_id.as_deref(),
                        req.server_id.as_deref(),
                        &req.extra_headers,
                        &req.body,
                    )
                    .await?;
                serde_json::to_value(AuthorizedResponse { kuro_user_id, data })
                    .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_GET => {
                let req: AuthorizedGetRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let (kuro_user_id, data) = self.authorized_get(&req).await?;
                serde_json::to_value(AuthorizedResponse { kuro_user_id, data })
                    .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_OVERSEAS_ROLE_INFO => {
                let req: OverseasRoleInfoRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let (kuro_user_id, info) = self
                    .overseas_role_info(
                        req.user_id,
                        req.kuro_user_id.as_deref(),
                        &req.role_id,
                        &req.server_id,
                    )
                    .await?;
                serde_json::to_value(OverseasRoleInfoResponse { kuro_user_id, info })
                    .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_EXPORT_CREDENTIALS => {
                let req: ExportCredentialsRequest = serde_json::from_value(payload)
                    .map_err(|e| PluginServiceError::invalid_argument(format!("参数无效: {e}")))?;
                let credentials = self
                    .export_credentials(req.user_id, req.kuro_user_id.as_deref())
                    .await?;
                serde_json::to_value(ExportCredentialsResponse { credentials })
                    .map_err(|e| PluginServiceError::internal(e.to_string()))
            }
            ACTION_WEB_BASE_URL => serde_json::to_value(WebBaseUrlResponse {
                base_url: self.current_login_base_url(),
            })
            .map_err(|e| PluginServiceError::internal(e.to_string())),
            ACTION_API_BASE_URL => serde_json::to_value(ApiBaseUrlResponse {
                base_url: self.current_api_base_url(),
            })
            .map_err(|e| PluginServiceError::internal(e.to_string())),
            other => Err(PluginServiceError::action_not_found(
                KUROHEAD_PLUGIN_ID,
                other,
            )),
        }
    }
}

/// 返回上海时区的当日日期串（`YYYY-MM-DD`）与两位月份串（`MM`）。
pub fn shanghai_today_and_month() -> (String, String) {
    let now = Utc::now().with_timezone(&chrono_tz::Asia::Shanghai);
    (
        now.format("%Y-%m-%d").to_string(),
        now.format("%m").to_string(),
    )
}

/// 返回上海时区的当前小时数（0..=23）。
pub fn shanghai_hour() -> u32 {
    Utc::now().with_timezone(&chrono_tz::Asia::Shanghai).hour()
}

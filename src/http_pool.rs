//! 库洛共享 HTTP 传输层：为「库街区」与「启动器」两套上游分别维护独立的并发池与按账号隔离的限流退避器。
//!
//! 设计原则：
//! - 库街区（`api.kurobbs.com`）与启动器（`sdkapi.kurogame-service.com` / `pc-launcher-sdk-api.kurogame.net`）
//!   属于不同的上游故障域，各自持有独立的全局并发上限、按账号限速与风控冷却窗口，互不连坐；
//! - 同一库洛账号内独立节流（默认 `200ms` 间隔、最多 2 并发），不同用户之间完全并行，彻底避免单人全量刷新阻塞全服；
//! - 库街区业务码 `270` / 「操作频繁」仅触发该账号独立退避，不连坐其他用户；仅命中 HTTP 429 时触发短窗口全局退避；
//! - 同通道内相同只读请求在途时自动并发合并，降低上游压力；
//! - 禁止自动重试与自动重定向，避免验证码或登录请求被意外重放；
//! - 敏感请求头（`token`、`did`、`devCode`、`b-at`）统一标记为 sensitive，不落入调试日志。

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nuono_plugin::{PluginServiceError, PluginServiceResult};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore, watch};

use crate::overseas::{
    DEFAULT_OVERSEAS_LAUNCHER_BASE_URL, DEFAULT_OVERSEAS_SDK_BASE_URL, OverseasTransport,
};

pub const DEFAULT_KURO_API_BASE_URL: &str = "https://api.kurobbs.com";
/// 默认全局最大并发请求数（按通道独立统计）。
pub const DEFAULT_MAX_CONCURRENCY: usize = 12;
const KURO_APP_VERSION: &str = "4.0.0";
const KURO_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)  KuroGameBox/4.0.0";
const MAX_KURO_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const QUEUE_TIMEOUT: Duration = Duration::from_secs(30);
const PER_ACCOUNT_CONCURRENCY: usize = 2;
const ACCOUNT_CLEANUP_THRESHOLD: usize = 4_096;
const ACCOUNT_IDLE_TTL: Duration = Duration::from_secs(600);

/// 底层库街区 HTTP 传输抽象（支持生产 HTTP 池与测试桩无缝替换）。
#[async_trait]
pub trait KuroTransport: Send + Sync + 'static {
    async fn post_form(
        &self,
        path: &str,
        headers: Vec<(String, String)>,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value>;

    async fn get(&self, path: &str, headers: Vec<(String, String)>) -> PluginServiceResult<Value>;
}

type InFlightReceiver = watch::Receiver<Option<PluginServiceResult<Value>>>;
type InFlightSender = watch::Sender<Option<PluginServiceResult<Value>>>;

/// 进程内并发读请求合并器：相同请求在途时复用同一份上游结果。
#[derive(Default)]
struct InFlight {
    active: Mutex<HashMap<[u8; 32], InFlightReceiver>>,
}

impl InFlight {
    async fn run<F>(&self, key: [u8; 32], fut: F) -> PluginServiceResult<Value>
    where
        F: Future<Output = PluginServiceResult<Value>>,
    {
        enum Slot {
            Existing(InFlightReceiver),
            Leader(InFlightSender),
        }

        let slot = {
            let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(rx) = guard.get(&key).cloned() {
                Slot::Existing(rx)
            } else {
                let (tx, rx) = watch::channel(None);
                guard.insert(key, rx);
                Slot::Leader(tx)
            }
        };

        match slot {
            Slot::Existing(mut rx) => {
                while rx.borrow().is_none() {
                    if rx.changed().await.is_err() {
                        return Err(PluginServiceError::upstream("共享在途请求被取消", None));
                    }
                }
                rx.borrow().clone().unwrap_or_else(|| {
                    Err(PluginServiceError::upstream("共享在途请求结果缺失", None))
                })
            }
            Slot::Leader(tx) => {
                let outcome = fut.await;
                let _ = tx.send(Some(outcome.clone()));
                self.active
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&key);
                outcome
            }
        }
    }
}

struct ChannelLimits {
    global_blocked_until: Option<tokio::time::Instant>,
    account_interval: Duration,
    cooldown: Duration,
}

struct AccountBudget {
    next_request: tokio::time::Instant,
    blocked_until: Option<tokio::time::Instant>,
    last_used: tokio::time::Instant,
}

struct AccountLimiter {
    permits: Arc<Semaphore>,
    budget: tokio::sync::Mutex<AccountBudget>,
}

impl AccountLimiter {
    fn new(now: tokio::time::Instant) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(PER_ACCOUNT_CONCURRENCY)),
            budget: tokio::sync::Mutex::new(AccountBudget {
                next_request: now,
                blocked_until: None,
                last_used: now,
            }),
        }
    }
}

/// 持有本次请求的账号级与全局级并发许可，离开作用域自动归还。
struct RequestSlotPermit {
    _account: Option<OwnedSemaphorePermit>,
    _global: OwnedSemaphorePermit,
}

/// 单条上游通道的独立并发上限、按账号节流与风控退避器。
#[derive(Clone)]
struct ChannelRateLimiter {
    channel_name: &'static str,
    global_permits: Arc<RwLock<Arc<Semaphore>>>,
    in_flight: Arc<InFlight>,
    limits: Arc<tokio::sync::Mutex<ChannelLimits>>,
    accounts: Arc<Mutex<HashMap<[u8; 32], Arc<AccountLimiter>>>>,
}

impl ChannelRateLimiter {
    fn new(
        channel_name: &'static str,
        max_concurrency: usize,
        account_interval: Duration,
        cooldown: Duration,
    ) -> Self {
        Self {
            channel_name,
            global_permits: Arc::new(RwLock::new(Arc::new(Semaphore::new(
                max_concurrency.clamp(1, 64),
            )))),
            in_flight: Arc::new(InFlight::default()),
            limits: Arc::new(tokio::sync::Mutex::new(ChannelLimits {
                global_blocked_until: None,
                account_interval,
                cooldown,
            })),
            accounts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn update_limits(
        &self,
        max_concurrency: usize,
        account_interval: Duration,
        cooldown: Duration,
    ) {
        {
            let mut guard = self.global_permits.write().await;
            *guard = Arc::new(Semaphore::new(max_concurrency.clamp(1, 64)));
        }
        let mut limits = self.limits.lock().await;
        limits.account_interval = account_interval;
        limits.cooldown = cooldown;
    }

    fn account_limiter(&self, key: [u8; 32]) -> Arc<AccountLimiter> {
        let now = tokio::time::Instant::now();
        let mut guard = self.accounts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = guard.get(&key) {
            return existing.clone();
        }
        if guard.len() >= ACCOUNT_CLEANUP_THRESHOLD {
            guard.retain(|_, limiter| {
                limiter
                    .budget
                    .try_lock()
                    .map(|b| now.saturating_duration_since(b.last_used) < ACCOUNT_IDLE_TTL)
                    .unwrap_or(true)
            });
        }
        let created = Arc::new(AccountLimiter::new(now));
        guard.insert(key, created.clone());
        created
    }

    async fn acquire_slot(
        &self,
        account_key: Option<[u8; 32]>,
    ) -> PluginServiceResult<RequestSlotPermit> {
        let (account_interval, global_blocked) = {
            let limits = self.limits.lock().await;
            (limits.account_interval, limits.global_blocked_until)
        };
        let now = tokio::time::Instant::now();
        if let Some(until) = global_blocked
            && until > now
        {
            let retry_ms = until.saturating_duration_since(now).as_millis() as u64;
            tracing::warn!(
                channel = self.channel_name,
                remaining_secs = retry_ms / 1000,
                "共享通道仍处于 HTTP 429 全局退避冷却窗口"
            );
            return Err(PluginServiceError::rate_limited(
                format!("{}全局风控退避窗口尚未结束", self.channel_name),
                Some(retry_ms),
            ));
        }

        // 1. 先按账号独立节流与退避，互不阻塞其他用户。
        let account_permit = if let Some(key) = account_key {
            let limiter = self.account_limiter(key);
            let permit =
                tokio::time::timeout(QUEUE_TIMEOUT, limiter.permits.clone().acquire_owned())
                    .await
                    .map_err(|_| {
                        tracing::warn!(
                            channel = self.channel_name,
                            timeout_secs = QUEUE_TIMEOUT.as_secs(),
                            "单账号并发排队超时"
                        );
                        PluginServiceError::upstream("当前账号查询请求较多，请稍后重试", Some(503))
                    })?
                    .map_err(|_| {
                        PluginServiceError::internal(format!(
                            "{}账号限流器已关闭",
                            self.channel_name
                        ))
                    })?;

            let starts_at = {
                let mut budget = limiter.budget.lock().await;
                let now = tokio::time::Instant::now();
                budget.last_used = now;
                if let Some(until) = budget.blocked_until
                    && until > now
                {
                    let retry_ms = until.saturating_duration_since(now).as_millis() as u64;
                    tracing::warn!(
                        channel = self.channel_name,
                        remaining_secs = retry_ms / 1000,
                        "当前账号仍处于单账号风控冷却窗口"
                    );
                    return Err(PluginServiceError::rate_limited(
                        format!("{}当前账号风控退避窗口尚未结束", self.channel_name),
                        Some(retry_ms),
                    ));
                }
                let start = budget.next_request.max(now);
                budget.next_request = start + account_interval;
                start
            };
            if starts_at > tokio::time::Instant::now() {
                tokio::time::sleep_until(starts_at).await;
            }
            Some(permit)
        } else {
            None
        };

        // 2. 再获取全局并发许可（默认允许 12 路并行，不再单车道串行阻塞）。
        let semaphore = self.global_permits.read().await.clone();
        let global_permit = tokio::time::timeout(QUEUE_TIMEOUT, semaphore.acquire_owned())
            .await
            .map_err(|_| {
                tracing::warn!(
                    channel = self.channel_name,
                    timeout_secs = QUEUE_TIMEOUT.as_secs(),
                    "全局并发池排队超时"
                );
                PluginServiceError::upstream("当前查询人数较多，请稍后重试", Some(503))
            })?
            .map_err(|_| {
                PluginServiceError::internal(format!("{}请求池已关闭", self.channel_name))
            })?;

        Ok(RequestSlotPermit {
            _account: account_permit,
            _global: global_permit,
        })
    }

    async fn trigger_global_cooldown(&self) -> u64 {
        let mut limits = self.limits.lock().await;
        let cooldown = limits.cooldown;
        limits.global_blocked_until = Some(tokio::time::Instant::now() + cooldown);
        cooldown.as_millis() as u64
    }

    async fn trigger_account_cooldown(&self, account_key: Option<[u8; 32]>) -> u64 {
        let cooldown = self.limits.lock().await.cooldown;
        if let Some(key) = account_key {
            let limiter = self.account_limiter(key);
            let mut budget = limiter.budget.lock().await;
            let now = tokio::time::Instant::now();
            budget.last_used = now;
            budget.blocked_until = Some(now + cooldown);
            cooldown.as_millis() as u64
        } else {
            self.trigger_global_cooldown().await
        }
    }
}

/// 从请求头中的身份凭据提取不可逆 SHA-256 账号分桶键，避免明文凭据进入限流器内存。
fn account_bucket_from_headers(headers: &[(String, String)]) -> Option<[u8; 32]> {
    for target in ["token", "did", "devcode"] {
        if let Some((_, val)) = headers
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(target) && !v.trim().is_empty())
        {
            let mut hasher = Sha256::new();
            hasher.update(target.as_bytes());
            hasher.update(b":");
            hasher.update(val.as_bytes());
            return Some(hasher.finalize().into());
        }
    }
    None
}

/// 跨插件共享的库洛 HTTP 连接池（底层复用宿主客户端，按「库街区」与「启动器」两套独立故障域并发限流）。
#[derive(Clone)]
pub struct KuroHttpPool {
    client: reqwest::Client,
    kurobbs_base_url: Arc<std::sync::RwLock<String>>,
    launcher_sdk_base_url: String,
    launcher_api_base_url: String,
    kurobbs_limiter: ChannelRateLimiter,
    launcher_limiter: ChannelRateLimiter,
}

impl std::fmt::Debug for KuroHttpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KuroHttpPool")
            .field("kurobbs_base_url", &self.current_kurobbs_base_url())
            .field("launcher_sdk_base_url", &self.launcher_sdk_base_url)
            .field("launcher_api_base_url", &self.launcher_api_base_url)
            .finish_non_exhaustive()
    }
}

impl KuroHttpPool {
    /// 复用宿主代理与超时策略构造库洛连接池（显式禁用自动重定向与自动重试）。
    pub fn from_host(
        http: &nuono_plugin::PluginHttpClient,
        base_url: impl Into<String>,
        max_concurrency: usize,
        min_interval_ms: u64,
        cooldown_secs: u64,
    ) -> anyhow::Result<Self> {
        let raw = http.without_redirects_and_retries()?.raw().clone();
        Ok(Self::with_client(
            raw,
            base_url,
            max_concurrency.clamp(1, 64),
            Duration::from_millis(min_interval_ms.clamp(50, 5_000)),
            Duration::from_secs(cooldown_secs.clamp(10, 600)),
        ))
    }

    pub fn with_client(
        client: reqwest::Client,
        base_url: impl Into<String>,
        max_concurrency: usize,
        min_interval: Duration,
        cooldown: Duration,
    ) -> Self {
        let initial = normalize_kurobbs_base_url(&base_url.into());
        Self {
            client,
            kurobbs_base_url: Arc::new(std::sync::RwLock::new(initial)),
            launcher_sdk_base_url: DEFAULT_OVERSEAS_SDK_BASE_URL.to_owned(),
            launcher_api_base_url: DEFAULT_OVERSEAS_LAUNCHER_BASE_URL.to_owned(),
            kurobbs_limiter: ChannelRateLimiter::new(
                "库街区",
                max_concurrency,
                min_interval,
                cooldown,
            ),
            launcher_limiter: ChannelRateLimiter::new(
                "启动器",
                max_concurrency,
                min_interval,
                cooldown,
            ),
        }
    }

    /// 读取当前生效的库街区上游或代理基础地址。
    pub fn current_kurobbs_base_url(&self) -> String {
        self.kurobbs_base_url
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 热更新库街区上游地址（留空时自动回退官方域名）。
    pub fn set_kurobbs_base_url(&self, base_url: &str) {
        let normalized = normalize_kurobbs_base_url(base_url);
        *self
            .kurobbs_base_url
            .write()
            .unwrap_or_else(|p| p.into_inner()) = normalized;
    }

    /// 供站长热更新两套通道的最大并发数、单账号最小请求间隔与风控退避时长。
    pub async fn update_limits(
        &self,
        max_concurrency: usize,
        min_interval_ms: u64,
        cooldown_secs: u64,
    ) {
        let concurrency = max_concurrency.clamp(1, 64);
        let min_interval = Duration::from_millis(min_interval_ms.clamp(50, 5_000));
        let cooldown = Duration::from_secs(cooldown_secs.clamp(10, 600));
        self.kurobbs_limiter
            .update_limits(concurrency, min_interval, cooldown)
            .await;
        self.launcher_limiter
            .update_limits(concurrency, min_interval, cooldown)
            .await;
    }

    async fn handle_kurobbs_response(
        &self,
        response: reqwest::Response,
        account_key: Option<[u8; 32]>,
    ) -> PluginServiceResult<Value> {
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_ms = self.kurobbs_limiter.trigger_global_cooldown().await;
            tracing::warn!(
                cooldown_secs = retry_ms / 1000,
                "库街区上游返回 HTTP 429，已进入全局退避窗口"
            );
            return Err(PluginServiceError::rate_limited(
                "库街区返回 HTTP 429",
                Some(retry_ms),
            ));
        }
        let value = read_json_response(response).await?;
        let code = kuro_code(&value);
        let msg = kuro_message(&value);
        let is_code_270 = code == Some(270);
        let is_freq_limit = msg.contains("操作频繁");
        if is_code_270 || is_freq_limit {
            let retry_ms = self
                .kurobbs_limiter
                .trigger_account_cooldown(account_key)
                .await;
            tracing::warn!(
                ?code,
                msg = %msg,
                scoped_to_account = account_key.is_some(),
                cooldown_secs = retry_ms / 1000,
                "库街区上游触发风控限流，已对该账号开启独立退避窗口"
            );
            return Err(PluginServiceError::rate_limited(
                "库街区触发风控限流",
                Some(retry_ms),
            ));
        }
        Ok(value)
    }

    async fn handle_launcher_response(
        &self,
        response: reqwest::Response,
    ) -> PluginServiceResult<Value> {
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_ms = self.launcher_limiter.trigger_global_cooldown().await;
            tracing::warn!(
                cooldown_secs = retry_ms / 1000,
                "启动器接口返回 HTTP 429，已进入全局退避窗口"
            );
            return Err(PluginServiceError::rate_limited(
                "启动器接口返回 HTTP 429",
                Some(retry_ms),
            ));
        }
        read_json_response(response).await
    }

    async fn send_post_form(
        &self,
        path: &str,
        headers: Vec<(String, String)>,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        let account_key = account_bucket_from_headers(&headers);
        let _permit = self.kurobbs_limiter.acquire_slot(account_key).await?;
        let encoded = serde_urlencoded::to_string(&body)
            .map_err(|_| PluginServiceError::invalid_argument("库街区表单参数编码失败"))?;
        let base_url = self.current_kurobbs_base_url();
        let url = format!("{base_url}{path}");
        let req = self.client.post(url).body(encoded);
        let req = apply_default_headers(req, &headers);
        let req = apply_sensitive_headers(req, headers)?;
        let resp = req.send().await.map_err(map_reqwest_error)?;
        self.handle_kurobbs_response(resp, account_key).await
    }

    async fn send_get(
        &self,
        path: &str,
        headers: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        let account_key = account_bucket_from_headers(&headers);
        let _permit = self.kurobbs_limiter.acquire_slot(account_key).await?;
        let base_url = self.current_kurobbs_base_url();
        let url = format!("{base_url}{path}");
        let req = self.client.get(url);
        let req = apply_default_headers(req, &headers);
        let req = apply_sensitive_headers(req, headers)?;
        let resp = req.send().await.map_err(map_reqwest_error)?;
        self.handle_kurobbs_response(resp, account_key).await
    }

    async fn send_launcher_sdk_form(
        &self,
        path: &str,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        let _permit = self.launcher_limiter.acquire_slot(None).await?;
        let encoded = serde_urlencoded::to_string(&body)
            .map_err(|_| PluginServiceError::invalid_argument("启动器 SDK 表单编码失败"))?;
        let url = format!("{}{}", self.launcher_sdk_base_url, path);
        let resp = self
            .client
            .post(url)
            .header(
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .body(encoded)
            .send()
            .await
            .map_err(map_reqwest_error)?;
        self.handle_launcher_response(resp).await
    }

    async fn send_launcher_json(&self, path: &str, body: Value) -> PluginServiceResult<Value> {
        let _permit = self.launcher_limiter.acquire_slot(None).await?;
        let url = format!("{}{}", self.launcher_api_base_url, path);
        let resp = self
            .client
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(map_reqwest_error)?;
        self.handle_launcher_response(resp).await
    }
}

#[async_trait]
impl KuroTransport for KuroHttpPool {
    async fn post_form(
        &self,
        path: &str,
        headers: Vec<(String, String)>,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        if is_deduplicable_read_post(path) {
            let base_url = self.current_kurobbs_base_url();
            let identity =
                serde_json::to_vec(&(&base_url, "POST", path, &headers, &body))
                    .map_err(|_| PluginServiceError::invalid_argument("库街区请求哈希计算失败"))?;
            let key: [u8; 32] = Sha256::digest(identity).into();
            return self
                .kurobbs_limiter
                .in_flight
                .run(key, self.send_post_form(path, headers, body))
                .await;
        }
        self.send_post_form(path, headers, body).await
    }

    async fn get(&self, path: &str, headers: Vec<(String, String)>) -> PluginServiceResult<Value> {
        if path == "/aki/resource/period/list" {
            let base_url = self.current_kurobbs_base_url();
            let identity = serde_json::to_vec(&(&base_url, "GET", path, &headers))
                .map_err(|_| PluginServiceError::invalid_argument("库街区请求哈希计算失败"))?;
            let key: [u8; 32] = Sha256::digest(identity).into();
            return self
                .kurobbs_limiter
                .in_flight
                .run(key, self.send_get(path, headers))
                .await;
        }
        self.send_get(path, headers).await
    }
}

#[async_trait]
impl OverseasTransport for KuroHttpPool {
    async fn post_sdk_form(
        &self,
        path: &str,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        self.send_launcher_sdk_form(path, body).await
    }

    async fn post_launcher_json(&self, path: &str, body: Value) -> PluginServiceResult<Value> {
        if matches!(path, "/game/queryPlayerInfo" | "/game/queryRole") {
            let identity = serde_json::to_vec(&(&self.launcher_api_base_url, path, &body))
                .map_err(|_| PluginServiceError::invalid_argument("启动器请求哈希计算失败"))?;
            let key: [u8; 32] = Sha256::digest(identity).into();
            return self
                .launcher_limiter
                .in_flight
                .run(key, self.send_launcher_json(path, body))
                .await;
        }
        self.send_launcher_json(path, body).await
    }
}

fn normalize_kurobbs_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        DEFAULT_KURO_API_BASE_URL.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn is_deduplicable_read_post(path: &str) -> bool {
    matches!(
        path,
        "/gamer/role/list"
            | "/aki/roleBox/requestToken"
            | "/aki/roleBox/akiBox/baseData"
            | "/aki/roleBox/akiBox/calabashData"
            | "/aki/roleBox/akiBox/roleData"
            | "/aki/roleBox/akiBox/getRoleDetail"
            | "/aki/roleBox/akiBox/exploreIndex"
            | "/aki/roleBox/akiBox/skinData"
            | "/aki/roleBox/akiBox/moreActivity"
            | "/aki/roleBox/akiBox/towerDataDetail"
            | "/aki/roleBox/akiBox/towerIndex"
            | "/aki/roleBox/akiBox/challengeDetails"
            | "/aki/roleBox/akiBox/slashDetail"
            | "/aki/roleBox/akiBox/slashIndex"
            | "/aki/roleBox/akiBox/newTowerDetail"
            | "/aki/roleBox/akiBox/newTowerIndex"
            | "/aki/calculator/listRole"
            | "/aki/calculator/listWeapon"
            | "/aki/calculator/listPhantom"
            | "/aki/calculator/queryOwnedRole"
            | "/aki/calculator/roleCultivateStatus"
            | "/aki/calculator/batchRoleCost"
            | "/aki/resource/month"
            | "/aki/resource/week"
            | "/aki/resource/version"
            | "/gamer/widget/game3/refresh"
            | "/encourage/signIn/initSignInV2"
            | "/encourage/level/getTaskProcess"
            | "/forum/list"
    )
}

fn apply_default_headers(
    mut req: reqwest::RequestBuilder,
    supplied: &[(String, String)],
) -> reqwest::RequestBuilder {
    for (key, value) in [
        ("user-agent", KURO_USER_AGENT),
        ("version", KURO_APP_VERSION),
        (
            "content-type",
            "application/x-www-form-urlencoded; charset=utf-8",
        ),
    ] {
        if !supplied
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(key))
        {
            req = req.header(key, value);
        }
    }
    req
}

fn apply_sensitive_headers(
    mut req: reqwest::RequestBuilder,
    headers: Vec<(String, String)>,
) -> PluginServiceResult<reqwest::RequestBuilder> {
    for (key, value) in headers {
        let name = reqwest::header::HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| PluginServiceError::invalid_argument("库街区请求头名称无效"))?;
        let mut header_val = reqwest::header::HeaderValue::from_str(&value)
            .map_err(|_| PluginServiceError::invalid_argument("库街区请求头取值无效"))?;
        header_val.set_sensitive(true);
        req = req.header(name, header_val);
    }
    Ok(req)
}

async fn read_json_response(response: reqwest::Response) -> PluginServiceResult<Value> {
    let mut response = response.error_for_status().map_err(map_reqwest_error)?;
    if response
        .content_length()
        .is_some_and(|size| size > MAX_KURO_RESPONSE_BYTES as u64)
    {
        return Err(PluginServiceError::upstream("库洛响应体积超过限制", None));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
        if chunk.len() > MAX_KURO_RESPONSE_BYTES.saturating_sub(bytes.len()) {
            return Err(PluginServiceError::upstream("库洛响应体积超过限制", None));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| PluginServiceError::upstream("库洛响应 JSON 解析失败", None))
}

fn map_reqwest_error(error: reqwest::Error) -> PluginServiceError {
    if error.is_timeout() {
        PluginServiceError::upstream("库洛接口请求超时", None)
    } else if let Some(status) = error.status() {
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            PluginServiceError::rate_limited("库洛接口返回 HTTP 429", None)
        } else {
            PluginServiceError::upstream(
                format!("库洛接口返回 HTTP {}", status.as_u16()),
                Some(i64::from(status.as_u16())),
            )
        }
    } else if error.is_connect() {
        PluginServiceError::upstream("无法连接到库洛上游服务", None)
    } else {
        PluginServiceError::upstream("库洛网络请求失败", None)
    }
}

/// 判断库街区 JSON 响应业务码（兼容数字与字符串形式）。
pub fn kuro_code(value: &Value) -> Option<i64> {
    value.get("code").and_then(|code| {
        code.as_i64().or_else(|| {
            code.as_str()
                .filter(|text| text.len() <= 20)
                .and_then(|text| text.trim().parse::<i64>().ok())
        })
    })
}

/// 读取库街区响应中的消息文本。
pub fn kuro_message(value: &Value) -> String {
    value
        .get("msg")
        .or_else(|| value.get("message"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// 解包库街区响应里的 `data` 字段（上游有时会把 JSON 对象编码成字符串返回）。
pub fn decode_kuro_data(value: &Value) -> Option<Value> {
    let data = value.get("data")?;
    match data {
        Value::Null => None,
        Value::String(raw) => serde_json::from_str(raw)
            .ok()
            .or_else(|| Some(data.clone())),
        other => Some(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn kurobbs_and_launcher_cooldowns_are_strictly_isolated() {
        let pool = KuroHttpPool::with_client(
            reqwest::Client::new(),
            DEFAULT_KURO_API_BASE_URL,
            DEFAULT_MAX_CONCURRENCY,
            Duration::from_millis(10),
            Duration::from_secs(60),
        );

        // 触发库街区全局 429 冷却后，库街区立即拒绝，但启动器通道仍可正常拿到请求槽位。
        let retry_ms = pool.kurobbs_limiter.trigger_global_cooldown().await;
        assert_eq!(retry_ms, 60_000);
        let bbs_err = pool
            .kurobbs_limiter
            .acquire_slot(None)
            .await
            .err()
            .expect("库街区全局冷却期间应拒绝请求");
        assert!(bbs_err.is_rate_limited());
        assert!(pool.launcher_limiter.acquire_slot(None).await.is_ok());

        // 反向验证：启动器冷却不会影响独立新建的库街区通道。
        let pool2 = KuroHttpPool::with_client(
            reqwest::Client::new(),
            DEFAULT_KURO_API_BASE_URL,
            DEFAULT_MAX_CONCURRENCY,
            Duration::from_millis(10),
            Duration::from_secs(60),
        );
        let _ = pool2.launcher_limiter.trigger_global_cooldown().await;
        let launcher_err = pool2
            .launcher_limiter
            .acquire_slot(None)
            .await
            .err()
            .expect("启动器全局冷却期间应拒绝请求");
        assert!(launcher_err.is_rate_limited());
        assert!(pool2.kurobbs_limiter.acquire_slot(None).await.is_ok());
    }

    #[tokio::test]
    async fn per_account_cooldown_does_not_block_other_users() {
        let pool = KuroHttpPool::with_client(
            reqwest::Client::new(),
            DEFAULT_KURO_API_BASE_URL,
            DEFAULT_MAX_CONCURRENCY,
            Duration::from_millis(10),
            Duration::from_secs(60),
        );
        let acc_a = account_bucket_from_headers(&[("token".into(), "tok-user-a".into())]);
        let acc_b = account_bucket_from_headers(&[("token".into(), "tok-user-b".into())]);
        assert_ne!(acc_a, acc_b);

        // 账号 A 触发 270 / 操作频繁退避后，只拦截账号 A，账号 B 不受任何影响。
        let _ = pool.kurobbs_limiter.trigger_account_cooldown(acc_a).await;
        let err_a = pool
            .kurobbs_limiter
            .acquire_slot(acc_a)
            .await
            .err()
            .expect("账号 A 应处于独立退避窗口");
        assert!(err_a.is_rate_limited());
        assert!(
            pool.kurobbs_limiter.acquire_slot(acc_b).await.is_ok(),
            "账号 B 绝不能被账号 A 的单账号退避连坐"
        );
    }
}

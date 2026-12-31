//! `kurohead` 库洛账号托管、共享限流与统一多游戏每日签到服务插件入口。
//!
//! 定位为 `PluginRole::Service`：
//! - 负责库洛凭据托管（Token/DID 与国际服启动器）、共享限流池、风控退避与跨插件授权总线；
//! - 统一承接名下全部库洛游戏（鸣潮、战双及后续新游）与社区每日任务的签到、补签与定时调度；
//! - 挂载时向宿主通用服务总线注册 `PluginServiceHandler`，停用或卸载时由宿主自动摘除。

use std::sync::{Arc, Mutex};

use nuono_host_ext::{PluginDescriptorHostExt, PluginRole};
use nuono_plugin::{PluginConfigField, Schedule, SubscriptionTopicSpec, prelude::*};

use crate::commands;
use crate::database::{self, KuroheadRepository};
use crate::http_pool::{DEFAULT_KURO_API_BASE_URL, DEFAULT_MAX_CONCURRENCY, KuroHttpPool};
use crate::protocol::KUROHEAD_PLUGIN_ID;
use crate::provider::KuroheadService;
use crate::signin::{KuroSigninService, TOPIC_SIGNIN};
use crate::web;

const DEFAULT_REQUEST_INTERVAL_MS: i64 = 200;
const DEFAULT_COOLDOWN_SECS: u64 = 60;

/// 库洛底层账号与统一签到插件静态声明入口。
#[derive(Debug, Default)]
pub struct KuroheadPlugin;

impl KuroheadPlugin {
    pub fn new() -> Self {
        Self
    }

    fn read_str(config: &Value, key: &str, default: &str) -> String {
        config
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(default)
            .to_owned()
    }

    fn read_u64(config: &Value, key: &str, default: u64, min: u64, max: u64) -> u64 {
        config
            .get(key)
            .and_then(Value::as_u64)
            .unwrap_or(default)
            .clamp(min, max)
    }
}

fn config_fields() -> Vec<PluginConfigField> {
    let api_base = PluginConfigField::text(
        "api_base_url",
        "库街区 API 地址",
        "",
        DEFAULT_KURO_API_BASE_URL,
    )
    .full_width()
    .with_section("连接与风控")
    .with_order(10);

    let login_base = PluginConfigField::text(
        "login_base_url",
        "Web 登录外部地址",
        "",
        "",
    )
    .full_width()
    .with_section("连接与风控")
    .with_order(20);

    let concurrency = PluginConfigField::number(
        "max_concurrency",
        "全局最大并发数",
        "库街区与启动器各自允许的最大并行请求数；多用户同时查询可并行处理，不再互相堵车。",
        DEFAULT_MAX_CONCURRENCY as i64,
    )
    .with_min(1)
    .with_max(64)
    .with_section("连接与风控")
    .with_order(25);

    let interval = PluginConfigField::number(
        "request_interval_ms",
        "单账号最小请求间隔（毫秒）",
        "同一库洛账号连续发包的最小间隔，各账号彼此独立，互不阻塞其他用户。",
        DEFAULT_REQUEST_INTERVAL_MS,
    )
    .with_min(50)
    .with_max(5_000)
    .with_section("连接与风控")
    .with_order(30);

    let cooldown = PluginConfigField::number(
        "cooldown_secs",
        "风控退避时长（秒）",
        "命中业务码 270/操作频繁时仅退避该账号，命中 HTTP 429 时触发全局退避。",
        DEFAULT_COOLDOWN_SECS as i64,
    )
    .with_min(10)
    .with_max(600)
    .with_section("连接与风控")
    .with_order(40);

    let auto_signin_enabled = PluginConfigField::boolean(
        "auto_signin_enabled",
        "每日自动签到",
        "开启后按设定北京时间整点自动执行名下全部库洛游戏签到与社区任务；关闭不影响手动执行 kuro签到。",
        true,
    )
    .with_hint("关闭后暂停定时调度，不影响手动执行 kuro签到")
    .with_section("每日签到")
    .with_order(50);

    let auto_signin_hour = PluginConfigField::number(
        "auto_signin_hour",
        "每日签到时间（北京时间）",
        "每天触发库洛全员自动签到的北京时间整点（0-23）。",
        8,
    )
    .with_min(0)
    .with_max(23)
    .with_unit("点")
    .with_visible_when("auto_signin_enabled", true)
    .with_hint("每天自动执行签到的整点时刻（0-23）")
    .with_section("每日签到")
    .with_order(55);

    let auto_signin_notify = PluginConfigField::boolean(
        "auto_signin_notify",
        "推送自动签到汇总",
        "默认关闭（按时静默签到，不往群里刷屏）；开启后每日自动签到完成会往对应会话发送签到汇总。",
        false,
    )
    .with_visible_when("auto_signin_enabled", true)
    .with_hint("默认关闭以免群聊刷屏；不影响手动执行签到")
    .with_section("每日签到")
    .with_order(60);

    vec![
        api_base,
        login_base,
        concurrency,
        interval,
        cooldown,
        auto_signin_enabled,
        auto_signin_hour,
        auto_signin_notify,
    ]
}

/// 防止同一小时内定时任务并发重入，并在异常或取消时自动归位。
struct ScheduleInFlightGuard {
    state: Arc<Mutex<(String, bool)>>,
}

impl Drop for ScheduleInFlightGuard {
    fn drop(&mut self) {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).1 = false;
    }
}

struct MountedKurohead {
    context: PluginContext,
    pool: KuroHttpPool,
    service: KuroheadService,
    signin: KuroSigninService,
}

#[async_trait]
impl Plugin for KuroheadPlugin {
    fn describe(&self) -> PluginDescriptor {
        let storage = database::storage_declaration().expect("kurohead 静态存储清单必然合法");
        PluginDescriptor::new(
            KUROHEAD_PLUGIN_ID,
            env!("CARGO_PKG_VERSION"),
            "库洛统一账号托管、共享限流与多游戏每日签到服务（支持鸣潮、战双及后续库洛游戏）",
        )
        .display_name("KuroHead 库洛服务")
        .prefix(["kuro"])
        .hide_from_help()
        .config_fields(config_fields())
        .migrations(database::migrations())
        .database_tables(database::database_tables())
        .subscription_topic(
            SubscriptionTopicSpec::personal_subject(
                TOPIC_SIGNIN,
                "库洛每日自动签到",
                "每日定时执行名下全部库洛游戏签到与社区每日任务并推送结果",
            )
            .schedule_hint("按插件配置的北京时间整点每日自动执行"),
        )
        .host_extensions(|ext| {
            ext.plugin_role(PluginRole::Service)
                .storage_declaration(storage)
                .account_merge(database::merge::participant())
        })
    }

    async fn mount(&self, ctx: PluginContext) -> NuonoResult<MountedPlugin> {
        let cfg = ctx.current_config();
        let api_base_url = Self::read_str(&cfg, "api_base_url", DEFAULT_KURO_API_BASE_URL);
        let login_base_url = Self::read_str(&cfg, "login_base_url", "");
        let max_concurrency = Self::read_u64(
            &cfg,
            "max_concurrency",
            DEFAULT_MAX_CONCURRENCY as u64,
            1,
            64,
        ) as usize;
        let interval_ms = Self::read_u64(
            &cfg,
            "request_interval_ms",
            DEFAULT_REQUEST_INTERVAL_MS as u64,
            50,
            5_000,
        );
        let cooldown_secs = Self::read_u64(&cfg, "cooldown_secs", DEFAULT_COOLDOWN_SECS, 10, 600);

        let pool = KuroHttpPool::from_host(
            ctx.http(),
            api_base_url.clone(),
            max_concurrency,
            interval_ms,
            cooldown_secs,
        )?;
        let repo = KuroheadRepository::new(ctx.db().clone());
        let service = KuroheadService::new(
            repo,
            ctx.secrets().clone(),
            Arc::new(pool.clone()),
            Arc::new(pool.clone()),
            login_base_url,
        )
        .with_api_base_url(&api_base_url)
        .with_event_bus(ctx.event_bus().clone(), ctx.tasks().clone());
        let signin = KuroSigninService::new(
            service.clone(),
            ctx.subscriptions().clone(),
            Some(ctx.config_handle().clone()),
        );

        // 向宿主通用服务总线注册跨插件动作处理器；停用或卸载本插件时宿主会自动摘除。
        ctx.register_service(Arc::new(service.clone()));

        Ok(MountedPlugin::new()
            .with_group(commands::command_group(service.clone(), signin.clone()))
            .with_web(web::router(service.clone()))
            .with_lifecycle(MountedKurohead {
                context: ctx,
                pool,
                service,
                signin,
            }))
    }
}

#[async_trait]
impl MountedLifecycle for MountedKurohead {
    async fn on_enable(&mut self) -> NuonoResult<()> {
        if let Some(bot) = self.context.bot().cloned() {
            let signin = self.signin.clone();
            let schedule_state = Arc::new(Mutex::new((String::new(), false)));
            self.context.schedule(
                "kuro-auto-signin",
                Schedule::every(std::time::Duration::from_secs(60))?,
                move || {
                    let signin = signin.clone();
                    let bot = bot.clone();
                    let schedule_state = schedule_state.clone();
                    async move {
                        let (enabled, target_hour) = signin.schedule_config();
                        if !enabled || KuroSigninService::current_shanghai_hour() != target_hour {
                            return Ok(());
                        }
                        let today = KuroSigninService::current_shanghai_date();
                        {
                            let mut guard =
                                schedule_state.lock().unwrap_or_else(|p| p.into_inner());
                            if guard.0 == today || guard.1 {
                                return Ok(());
                            }
                            guard.1 = true;
                        }
                        let _in_flight = ScheduleInFlightGuard {
                            state: schedule_state.clone(),
                        };
                        match signin.run_scheduled_batch(Some(&bot)).await {
                            Ok(summary) if summary.is_complete_for_day() => {
                                schedule_state.lock().unwrap_or_else(|p| p.into_inner()).0 = today;
                                tracing::info!(
                                    total = summary.total,
                                    succeeded = summary.succeeded,
                                    already_signed = summary.already_signed,
                                    failed = summary.failed,
                                    unauthorized = summary.unauthorized,
                                    "库洛每日自动签到调度执行完成"
                                );
                            }
                            Ok(summary) => {
                                tracing::warn!(
                                    total = summary.total,
                                    succeeded = summary.succeeded,
                                    already_signed = summary.already_signed,
                                    failed = summary.failed,
                                    unauthorized = summary.unauthorized,
                                    rate_limited = summary.rate_limited,
                                    "库洛每日自动签到本轮未全部完成，将在下个周期仅对剩余订阅重试"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    error = %err,
                                    "库洛每日自动签到调度失败，将在下个周期重试"
                                );
                            }
                        }
                        Ok(())
                    }
                },
            )?;
        }
        Ok(())
    }

    async fn on_config_changed(&mut self, config: &Value) -> NuonoResult<()> {
        let api_base_url = KuroheadPlugin::read_str(config, "api_base_url", DEFAULT_KURO_API_BASE_URL);
        let login_base_url = KuroheadPlugin::read_str(config, "login_base_url", "");
        let max_concurrency = KuroheadPlugin::read_u64(
            config,
            "max_concurrency",
            DEFAULT_MAX_CONCURRENCY as u64,
            1,
            64,
        ) as usize;
        let interval_ms = KuroheadPlugin::read_u64(
            config,
            "request_interval_ms",
            DEFAULT_REQUEST_INTERVAL_MS as u64,
            50,
            5_000,
        );
        let cooldown_secs =
            KuroheadPlugin::read_u64(config, "cooldown_secs", DEFAULT_COOLDOWN_SECS, 10, 600);

        self.pool.set_kurobbs_base_url(&api_base_url);
        self.pool
            .update_limits(max_concurrency, interval_ms, cooldown_secs)
            .await;
        self.service.set_api_base_url(&api_base_url);
        self.service.set_login_base_url(&login_base_url);
        Ok(())
    }
}

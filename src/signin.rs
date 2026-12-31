//! 库洛统一每日签到、漏签补签、社区任务与自动签到调度引擎。
//!
//! 覆盖当前账号名下全部国服库洛游戏（鸣潮、战双及后续追加新游）与库街区社区每日任务：
//! - 单次签到默认一次性处理全部已绑定游戏角色 + 社区每日任务，纯文字汇总；
//! - 防重与当日奖励缓存存入宿主 KV（48 小时 TTL 自动过期）；
//! - 自动签到订阅托管在宿主统一订阅表（`topic = "signin"`），仅 220 确认凭据失效才自动暂停，
//!   遇到风控限流立即中止本轮批次保护账号安全，绝不误暂停订阅。

use anyhow::{Result, bail};
use nuono_plugin::{
    Bot, CursorMatch, DeliveryFailurePolicy, Event, PluginServiceError, Subscription,
    SubscriptionRequest, SubscriptionTarget, Subscriptions, config::PluginConfigHandle,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::http_pool::{decode_kuro_data, kuro_code, kuro_message};
use crate::protocol::{BbsTaskStatus, KuroAccountStatus, KuroAuthMode, KuroGame, KuroRegion};
use crate::provider::{KuroheadService, shanghai_hour, shanghai_today_and_month};

/// 库洛每日自动签到订阅主题（个人订阅，单条订阅覆盖名下全部游戏与社区任务）。
pub const TOPIC_SIGNIN: &str = "signin";
const SUBJECT_ALL: &str = "all";
const SUBJECT_ALL_LABEL: &str = "全部库洛游戏与社区任务";

/// 单个签到子项的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigninItemStatus {
    Success,
    AlreadySigned,
    Unauthorized,
    RateLimited,
    Failed,
}

/// 单个签到子项的执行结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigninItemResult {
    pub kuro_user_id: String,
    pub label: String,
    pub role_id: String,
    pub status: SigninItemStatus,
    pub reward_text: Option<String>,
    pub detail: String,
}

/// 单次手动或自动签到的汇总报告。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SigninReport {
    pub sign_date: String,
    pub is_replenish: bool,
    pub items: Vec<SigninItemResult>,
    pub unauthorized_accounts: Vec<String>,
}

impl SigninReport {
    pub fn format_summary(&self) -> String {
        if self.items.is_empty() && self.unauthorized_accounts.is_empty() {
            return "尚未绑定有效的国服库洛账号，请先发送 kuro登录 完成绑定。".into();
        }
        let title = if self.is_replenish {
            format!("库洛漏签补签汇总（{}）", self.sign_date)
        } else {
            format!("库洛每日签到汇总（{}）", self.sign_date)
        };
        let mut lines = vec![title];
        for item in &self.items {
            let status_text = match item.status {
                SigninItemStatus::Success => "已完成",
                SigninItemStatus::AlreadySigned if self.is_replenish => "本月无漏签",
                SigninItemStatus::AlreadySigned => "今日已签",
                SigninItemStatus::Unauthorized => "登录已过期",
                SigninItemStatus::RateLimited => "触发限流",
                SigninItemStatus::Failed => "失败",
            };
            let role_part = if item.role_id.is_empty() {
                String::new()
            } else {
                format!("（{}）", item.role_id)
            };
            let reward_part = item
                .reward_text
                .as_deref()
                .map(|r| format!(" · {r}"))
                .unwrap_or_default();
            lines.push(format!(
                "- {}{}：{}{}",
                item.label, role_part, status_text, reward_part
            ));
            if item.status == SigninItemStatus::Failed && !item.detail.is_empty() {
                lines.push(format!("  原因：{}", item.detail));
            }
        }
        if !self.unauthorized_accounts.is_empty() {
            lines.push(format!(
                "以下账号登录已过期，请重新发送 kuro登录：{}",
                self.unauthorized_accounts.join("、")
            ));
        }
        lines.join("\n")
    }
}

/// 批量自动签到或管理员 `kuro全部签到` 的汇总统计。
#[derive(Debug, Clone, Default)]
pub struct BatchSigninSummary {
    pub total: usize,
    pub succeeded: usize,
    pub already_signed: usize,
    pub failed: usize,
    pub unauthorized: usize,
    pub rate_limited: bool,
}

impl BatchSigninSummary {
    /// 判断本轮批量执行是否已完整收尾（未命中限流且无单条失败），用于决定调度是否标记当日完成。
    pub fn is_complete_for_day(&self) -> bool {
        !self.rate_limited && self.failed == 0
    }

    pub fn format_admin_summary(&self) -> String {
        let mut text = format!(
            "库洛全员签到完成：共处理 {} 条订阅，新完成 {}，今日已签 {}，失败 {}，登录过期暂停 {}。",
            self.total, self.succeeded, self.already_signed, self.failed, self.unauthorized
        );
        if self.rate_limited {
            text.push_str("\n库街区触发限流，已暂停剩余账号签到以保护账号安全。");
        }
        text
    }
}

/// 库洛统一签到与自动调度服务。
#[derive(Clone)]
pub struct KuroSigninService {
    service: KuroheadService,
    subscriptions: Subscriptions,
    config: Option<PluginConfigHandle>,
}

impl KuroSigninService {
    pub fn new(
        service: KuroheadService,
        subscriptions: Subscriptions,
        config: Option<PluginConfigHandle>,
    ) -> Self {
        Self {
            service,
            subscriptions,
            config,
        }
    }

    /// 读取实时插件配置中的自动签到总开关与执行小时（北京时间 0-23）。
    pub fn schedule_config(&self) -> (bool, u32) {
        let Some(handle) = &self.config else {
            return (true, 8);
        };
        let snap = handle.snapshot();
        let enabled = snap
            .get("auto_signin_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let hour = snap
            .get("auto_signin_hour")
            .and_then(Value::as_u64)
            .unwrap_or(8)
            .min(23) as u32;
        (enabled, hour)
    }

    /// 读取实时插件配置中的自动签到汇总推送开关（默认关闭，静默签到避免群聊刷屏）。
    pub fn auto_signin_notify_enabled(&self) -> bool {
        let Some(handle) = &self.config else {
            return false;
        };
        handle
            .snapshot()
            .get("auto_signin_notify")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    /// 返回当前北京时间小时数（0..=23）。
    pub fn current_shanghai_hour() -> u32 {
        shanghai_hour()
    }

    /// 返回当前北京时间日期串（`YYYY-MM-DD`）。
    pub fn current_shanghai_date() -> String {
        shanghai_today_and_month().0
    }

    /// 开启或关闭当前会话的库洛每日自动签到推送（覆盖本人全部库洛游戏与社区任务）。
    pub async fn set_auto_signin(
        &self,
        user_id: i64,
        event: &Event<'_>,
        enabled: bool,
    ) -> Result<String> {
        if enabled {
            let active_cn = self.active_cn_accounts(user_id).await?;
            if active_cn.is_empty() {
                bail!("尚未绑定有效的国服库洛账号，请先发送 kuro登录 完成绑定。");
            }
            let mut request = SubscriptionRequest::personal(TOPIC_SIGNIN, event)?
                .subject(SUBJECT_ALL, SUBJECT_ALL_LABEL);
            request.owner_user_id = Some(user_id);
            self.subscriptions.subscribe(request).await?;
            let (_, hour) = self.schedule_config();
            if self.auto_signin_notify_enabled() {
                Ok(format!(
                    "已开启每日自动签到（覆盖名下全部库洛游戏与社区任务），每天北京时间 {hour:02}:00 自动执行并推送到当前会话。"
                ))
            } else {
                Ok(format!(
                    "已开启每日自动签到（覆盖名下全部库洛游戏与社区任务），每天北京时间 {hour:02}:00 自动静默执行。"
                ))
            }
        } else {
            let target = SubscriptionTarget::from_event(event)?;
            self.subscriptions
                .unsubscribe_user(TOPIC_SIGNIN, SUBJECT_ALL, user_id, &target)
                .await?;
            Ok("已关闭当前会话的库洛每日自动签到。".into())
        }
    }

    /// 为指定用户执行一次全游戏签到（默认含社区每日任务）。
    pub async fn run_for_user(&self, user_id: i64, include_bbs: bool) -> Result<SigninReport> {
        self.execute_for_user(user_id, false, include_bbs).await
    }

    /// 为指定用户执行本月全游戏漏签补签（消耗补签卡）。
    pub async fn replenish_for_user(&self, user_id: i64) -> Result<SigninReport> {
        self.execute_for_user(user_id, true, false).await
    }

    async fn active_cn_accounts(&self, user_id: i64) -> Result<Vec<String>> {
        let accounts = self
            .service
            .list_accounts(user_id)
            .await
            .map_err(anyhow::Error::from)?;
        Ok(accounts
            .into_iter()
            .filter(|a| a.region == KuroRegion::Cn && a.status == KuroAccountStatus::Active)
            .map(|a| a.kuro_user_id)
            .collect())
    }

    async fn execute_for_user(
        &self,
        user_id: i64,
        is_replenish: bool,
        include_bbs: bool,
    ) -> Result<SigninReport> {
        let (sign_date, req_month) = shanghai_today_and_month();
        let accounts = self.active_cn_accounts(user_id).await?;
        let mut report = SigninReport {
            sign_date: sign_date.clone(),
            is_replenish,
            items: Vec::new(),
            unauthorized_accounts: Vec::new(),
        };

        for kuro_user_id in accounts {
            let mut account_unauthorized = false;

            for &game in KuroGame::ALL {
                let roles = match self
                    .service
                    .list_roles(user_id, Some(&kuro_user_id), game)
                    .await
                {
                    Ok((_, roles)) => roles,
                    Err(err) if err.is_unauthorized() => {
                        account_unauthorized = true;
                        break;
                    }
                    Err(err) if err.is_rate_limited() => {
                        bail!("库街区当前触发限流，请稍后再试。");
                    }
                    Err(err) => {
                        report.items.push(SigninItemResult {
                            kuro_user_id: kuro_user_id.clone(),
                            label: game_action_label(game, is_replenish),
                            role_id: String::new(),
                            status: SigninItemStatus::Failed,
                            reward_text: None,
                            detail: err.to_string(),
                        });
                        continue;
                    }
                };

                for role in roles {
                    let Some(server_id) = role
                        .server_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .or_else(|| default_server_id(game, &role.role_id).map(str::to_owned))
                    else {
                        continue;
                    };
                    let item = self
                        .run_game_role_signin(
                            user_id,
                            &kuro_user_id,
                            game,
                            &role.role_id,
                            &server_id,
                            &sign_date,
                            &req_month,
                            is_replenish,
                        )
                        .await;
                    if item.status == SigninItemStatus::RateLimited {
                        bail!("库街区当前触发限流，请稍后再试。");
                    }
                    if item.status == SigninItemStatus::Unauthorized {
                        account_unauthorized = true;
                        break;
                    }
                    report.items.push(item);
                }

                if account_unauthorized {
                    break;
                }
            }

            if account_unauthorized {
                report.unauthorized_accounts.push(kuro_user_id);
                continue;
            }

            if include_bbs {
                let bbs_item = self.run_bbs_item(user_id, &kuro_user_id).await;
                if bbs_item.status == SigninItemStatus::RateLimited {
                    bail!("库街区当前触发限流，请稍后再试。");
                }
                if bbs_item.status == SigninItemStatus::Unauthorized {
                    report.unauthorized_accounts.push(kuro_user_id);
                    continue;
                }
                report.items.push(bbs_item);
            }
        }

        Ok(report)
    }

    /// 执行一轮全员自动签到调度（定时任务与管理员 `kuro全部签到` 共用）。
    pub async fn run_scheduled_batch(&self, bot: Option<&Bot>) -> Result<BatchSigninSummary> {
        if !self.subscriptions.is_configured() {
            return Ok(BatchSigninSummary::default());
        }
        let subs = self.subscriptions.deliverable(TOPIC_SIGNIN).await?;
        let (sign_date, _) = shanghai_today_and_month();
        let mut summary = BatchSigninSummary {
            total: subs.len(),
            ..Default::default()
        };

        for sub in subs {
            if sub.delivery_cursor.as_deref() == Some(sign_date.as_str()) {
                summary.already_signed += 1;
                continue;
            }
            match self.run_subscription_once(&sub, &sign_date, bot).await {
                Ok(SubRunOutcome::Succeeded) => summary.succeeded += 1,
                Ok(SubRunOutcome::AlreadySigned) => summary.already_signed += 1,
                Ok(SubRunOutcome::Unauthorized) => summary.unauthorized += 1,
                Ok(SubRunOutcome::Failed) => summary.failed += 1,
                Err(err) if err.is_rate_limited() => {
                    tracing::warn!(reason = %err, "库洛自动签到命中风控限流，中止本轮批次");
                    summary.rate_limited = true;
                    break;
                }
                Err(err) => {
                    tracing::warn!(
                        subscription_id = sub.id,
                        error = %err,
                        "库洛自动签到单条订阅执行异常"
                    );
                    summary.failed += 1;
                }
            }
        }

        Ok(summary)
    }

    async fn run_subscription_once(
        &self,
        sub: &Subscription,
        sign_date: &str,
        bot: Option<&Bot>,
    ) -> Result<SubRunOutcome, PluginServiceError> {
        let Some(owner_user_id) = sub.owner_user_id else {
            return Ok(SubRunOutcome::Failed);
        };
        let active_cn = self
            .active_cn_accounts(owner_user_id)
            .await
            .map_err(|e| PluginServiceError::internal(e.to_string()))?;
        let notify = self.auto_signin_notify_enabled();
        if active_cn.is_empty() {
            let _ = self
                .subscriptions
                .pause(sub.id, Some("已无有效国服库洛账号，请重新发送 kuro登录"))
                .await;
            if notify && let Some(bot) = bot {
                let _ = notify_subscription(
                    bot,
                    sub,
                    "你的库洛账号登录已过期，已自动暂停每日签到，重新发送 kuro登录 即可恢复。".into(),
                )
                .await;
            }
            return Ok(SubRunOutcome::Unauthorized);
        }

        let report = match self.execute_for_user(owner_user_id, false, true).await {
            Ok(report) => report,
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("限流") {
                    return Err(PluginServiceError::rate_limited(msg, None));
                }
                return Err(PluginServiceError::internal(msg));
            }
        };

        let all_accounts_invalid =
            report.items.is_empty() && !report.unauthorized_accounts.is_empty();
        if all_accounts_invalid {
            let _ = self
                .subscriptions
                .pause(sub.id, Some("库洛账号登录已过期，请重新发送 kuro登录"))
                .await;
            if notify && let Some(bot) = bot {
                let _ = notify_subscription(bot, sub, report.format_summary()).await;
            }
            return Ok(SubRunOutcome::Unauthorized);
        }

        let has_failure = report
            .items
            .iter()
            .any(|item| item.status == SigninItemStatus::Failed);
        let has_fresh = report
            .items
            .iter()
            .any(|item| item.status == SigninItemStatus::Success);

        if !has_failure && report.unauthorized_accounts.is_empty() {
            let _ = self
                .subscriptions
                .mark_delivered(sub.id, sub.revision, CursorMatch::Any, Some(sign_date))
                .await;
        }

        if notify
            && (has_fresh || !report.unauthorized_accounts.is_empty())
            && let Some(bot) = bot
            && let Err(err) = notify_subscription(bot, sub, report.format_summary()).await
        {
            let _ = self
                .subscriptions
                .mark_failed(
                    sub.id,
                    sub.revision,
                    &err.to_string(),
                    DeliveryFailurePolicy::record_only(),
                )
                .await;
        }

        if has_failure {
            Ok(SubRunOutcome::Failed)
        } else if has_fresh {
            Ok(SubRunOutcome::Succeeded)
        } else {
            Ok(SubRunOutcome::AlreadySigned)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_game_role_signin(
        &self,
        user_id: i64,
        kuro_user_id: &str,
        game: KuroGame,
        role_id: &str,
        server_id: &str,
        sign_date: &str,
        req_month: &str,
        is_replenish: bool,
    ) -> SigninItemResult {
        let label = game_action_label(game, is_replenish);
        let game_id = game.game_id().to_string();
        let cache_key = format!("{}:{sign_date}:{kuro_user_id}:{role_id}", game.as_str());

        if !is_replenish
            && let Some(reward_text) = self
                .service
                .repository()
                .read_signin_daily_cache(&cache_key)
                .await
        {
            return SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label,
                role_id: role_id.to_owned(),
                status: SigninItemStatus::AlreadySigned,
                reward_text,
                detail: "今日已签到".into(),
            };
        }

        let init_resp = self
            .service
            .authorized_post_form(
                user_id,
                Some(kuro_user_id),
                "/encourage/signIn/initSignInV2",
                KuroAuthMode::AccountToken,
                None,
                None,
                &[],
                &[
                    ("gameId".into(), game_id.clone()),
                    ("serverId".into(), server_id.to_owned()),
                    ("roleId".into(), role_id.to_owned()),
                ],
            )
            .await;

        let init_data = match init_resp {
            Ok((_, resp)) => decode_kuro_data(&resp),
            Err(err) if err.is_unauthorized() => {
                return SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::Unauthorized,
                    reward_text: None,
                    detail: err.to_string(),
                };
            }
            Err(err) if err.is_rate_limited() => {
                return SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::RateLimited,
                    reward_text: None,
                    detail: err.to_string(),
                };
            }
            Err(err) => {
                return SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::Failed,
                    reward_text: None,
                    detail: err.to_string(),
                };
            }
        };

        if is_replenish {
            let missed = init_data
                .as_ref()
                .and_then(|d| d.get("omissionNnm").and_then(Value::as_i64))
                .unwrap_or(0);
            if missed <= 0 {
                return SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::AlreadySigned,
                    reward_text: None,
                    detail: "本月暂无漏签记录".into(),
                };
            }
            return match self
                .service
                .authorized_post_form(
                    user_id,
                    Some(kuro_user_id),
                    "/encourage/signIn/reSignInV2",
                    KuroAuthMode::AccountToken,
                    None,
                    None,
                    &[],
                    &[
                        ("gameId".into(), game_id),
                        ("serverId".into(), server_id.to_owned()),
                        ("roleId".into(), role_id.to_owned()),
                        ("reqMonth".into(), req_month.to_owned()),
                    ],
                )
                .await
            {
                Ok((_, resp)) if matches!(kuro_code(&resp), Some(0 | 200)) => SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::Success,
                    reward_text: Some(format!(
                        "补签成功（剩余漏签 {} 天）",
                        missed.saturating_sub(1)
                    )),
                    detail: "补签成功".into(),
                },
                Ok((_, resp)) => {
                    let msg = kuro_message(&resp);
                    SigninItemResult {
                        kuro_user_id: kuro_user_id.to_owned(),
                        label,
                        role_id: role_id.to_owned(),
                        status: SigninItemStatus::Failed,
                        reward_text: None,
                        detail: if msg.is_empty() {
                            "补签失败，可能缺少补签卡".into()
                        } else {
                            msg
                        },
                    }
                }
                Err(err) if err.is_unauthorized() => SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::Unauthorized,
                    reward_text: None,
                    detail: err.to_string(),
                },
                Err(err) if err.is_rate_limited() => SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::RateLimited,
                    reward_text: None,
                    detail: err.to_string(),
                },
                Err(err) => SigninItemResult {
                    kuro_user_id: kuro_user_id.to_owned(),
                    label,
                    role_id: role_id.to_owned(),
                    status: SigninItemStatus::Failed,
                    reward_text: None,
                    detail: err.to_string(),
                },
            };
        }

        let already_signed = init_data
            .as_ref()
            .and_then(|d| d.get("isSigIn").and_then(Value::as_bool))
            .unwrap_or(false);
        let mut reward_text = init_data.as_ref().and_then(extract_today_reward);

        if already_signed {
            self.service
                .repository()
                .write_signin_daily_cache(&cache_key, reward_text.clone())
                .await;
            return SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label,
                role_id: role_id.to_owned(),
                status: SigninItemStatus::AlreadySigned,
                reward_text,
                detail: "今日已签到".into(),
            };
        }

        match self
            .service
            .authorized_post_form(
                user_id,
                Some(kuro_user_id),
                "/encourage/signIn/v2",
                KuroAuthMode::AccountToken,
                None,
                None,
                &[],
                &[
                    ("gameId".into(), game_id.clone()),
                    ("serverId".into(), server_id.to_owned()),
                    ("roleId".into(), role_id.to_owned()),
                    ("reqMonth".into(), req_month.to_owned()),
                ],
            )
            .await
        {
            Ok((_, resp)) => {
                let code = kuro_code(&resp).unwrap_or(-1);
                if matches!(code, 0 | 200 | 1511) {
                    if reward_text.is_none()
                        && let Ok((_, after_resp)) = self
                            .service
                            .authorized_post_form(
                                user_id,
                                Some(kuro_user_id),
                                "/encourage/signIn/initSignInV2",
                                KuroAuthMode::AccountToken,
                                None,
                                None,
                                &[],
                                &[
                                    ("gameId".into(), game_id),
                                    ("serverId".into(), server_id.to_owned()),
                                    ("roleId".into(), role_id.to_owned()),
                                ],
                            )
                            .await
                        && let Some(data) = decode_kuro_data(&after_resp)
                    {
                        reward_text = extract_today_reward(&data);
                    }
                    self.service
                        .repository()
                        .write_signin_daily_cache(&cache_key, reward_text.clone())
                        .await;
                    let status = if code == 1511 {
                        SigninItemStatus::AlreadySigned
                    } else {
                        SigninItemStatus::Success
                    };
                    SigninItemResult {
                        kuro_user_id: kuro_user_id.to_owned(),
                        label,
                        role_id: role_id.to_owned(),
                        status,
                        reward_text,
                        detail: "签到成功".into(),
                    }
                } else {
                    let msg = kuro_message(&resp);
                    SigninItemResult {
                        kuro_user_id: kuro_user_id.to_owned(),
                        label,
                        role_id: role_id.to_owned(),
                        status: SigninItemStatus::Failed,
                        reward_text: None,
                        detail: if msg.is_empty() {
                            format!("签到失败（code={code}）")
                        } else {
                            msg
                        },
                    }
                }
            }
            Err(err) if err.is_unauthorized() => SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label,
                role_id: role_id.to_owned(),
                status: SigninItemStatus::Unauthorized,
                reward_text: None,
                detail: err.to_string(),
            },
            Err(err) if err.is_rate_limited() => SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label,
                role_id: role_id.to_owned(),
                status: SigninItemStatus::RateLimited,
                reward_text: None,
                detail: err.to_string(),
            },
            Err(err) => SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label,
                role_id: role_id.to_owned(),
                status: SigninItemStatus::Failed,
                reward_text: None,
                detail: err.to_string(),
            },
        }
    }

    async fn run_bbs_item(&self, user_id: i64, kuro_user_id: &str) -> SigninItemResult {
        match self
            .service
            .run_bbs_tasks(user_id, Some(kuro_user_id))
            .await
        {
            Ok(resp) => SigninItemResult {
                kuro_user_id: if resp.kuro_user_id.is_empty() {
                    kuro_user_id.to_owned()
                } else {
                    resp.kuro_user_id
                },
                label: "社区每日任务".into(),
                role_id: String::new(),
                status: match resp.status {
                    BbsTaskStatus::Success => SigninItemStatus::Success,
                    BbsTaskStatus::AlreadySigned => SigninItemStatus::AlreadySigned,
                    BbsTaskStatus::Unauthorized => SigninItemStatus::Unauthorized,
                    BbsTaskStatus::RateLimited => SigninItemStatus::RateLimited,
                    BbsTaskStatus::Failed => SigninItemStatus::Failed,
                },
                reward_text: resp.reward_text,
                detail: resp.detail,
            },
            Err(err) if err.is_unauthorized() => SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label: "社区每日任务".into(),
                role_id: String::new(),
                status: SigninItemStatus::Unauthorized,
                reward_text: None,
                detail: err.to_string(),
            },
            Err(err) if err.is_rate_limited() => SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label: "社区每日任务".into(),
                role_id: String::new(),
                status: SigninItemStatus::RateLimited,
                reward_text: None,
                detail: err.to_string(),
            },
            Err(err) => SigninItemResult {
                kuro_user_id: kuro_user_id.to_owned(),
                label: "社区每日任务".into(),
                role_id: String::new(),
                status: SigninItemStatus::Failed,
                reward_text: None,
                detail: err.to_string(),
            },
        }
    }
}

enum SubRunOutcome {
    Succeeded,
    AlreadySigned,
    Unauthorized,
    Failed,
}

async fn notify_subscription(bot: &Bot, sub: &Subscription, text: String) -> Result<()> {
    let Some(target) = sub.resolved_target.as_ref() else {
        bail!("订阅目标当前无可用在线机器人路由");
    };
    bot.send_routed_notify(target, text)
        .await
        .map_err(anyhow::Error::from)
}

fn game_action_label(game: KuroGame, is_replenish: bool) -> String {
    let verb = if is_replenish { "补签" } else { "签到" };
    format!("{}{verb}", game.display_name())
}

fn default_server_id(game: KuroGame, role_id: &str) -> Option<&'static str> {
    match game {
        KuroGame::WutheringWaves => {
            if role_id.parse::<u64>().is_ok_and(|n| n >= 200_000_000) {
                Some("919752ae5ea09c1ced910dd668a63ffb")
            } else {
                Some("76402e5b20be2c39f095a152090afddc")
            }
        }
        KuroGame::Pgr => None,
    }
}

fn extract_today_reward(data: &Value) -> Option<String> {
    let day = data.get("sigInNum").and_then(Value::as_u64)? as usize;
    if day == 0 {
        return None;
    }
    let configs = data.get("signInGoodsConfigs").and_then(Value::as_array)?;
    let reward = configs.get(day.saturating_sub(1))?;
    let name = reward.get("goodsName").and_then(Value::as_str)?;
    let num = reward.get("goodsNum").and_then(Value::as_i64).unwrap_or(1);
    Some(format!("第 {day} 天 {name} x{num}"))
}

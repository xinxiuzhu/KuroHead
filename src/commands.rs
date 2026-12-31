//! `kurohead` 统一 `kuro` 前缀指令：账号管理（登录/退出/账号）与全游戏统一签到（签到/补签/自动签到）。

use anyhow::Result;
use nuono_plugin::prelude::*;

use crate::protocol::{KuroAccountStatus, KuroLoginTicketRequest};
use crate::provider::KuroheadService;
use crate::signin::KuroSigninService;

/// `kurohead` 指令组共享运行态。
#[derive(Clone)]
pub struct KuroheadCommandState {
    pub service: KuroheadService,
    pub signin: KuroSigninService,
}

/// 构建 `kurohead` 暴露的统一 `kuro` 前缀指令组。
pub fn command_group(
    service: KuroheadService,
    signin: KuroSigninService,
) -> CommandGroup<KuroheadCommandState> {
    CommandGroup::with_state(KuroheadCommandState { service, signin })
        .command_with("登录", cmd_login, |cmd| {
            cmd.aliases(["登陆", "登入"])
                .description("生成一次性库洛账号 Web 登录链接")
                .usage("kuro登录")
        })
        .command_with("退出", cmd_logout, |cmd| {
            cmd.aliases(["解绑"])
                .description("退出并解绑当前库洛账号")
                .usage("kuro退出 [账号ID]")
        })
        .command_with("账号", cmd_accounts, |cmd| {
            cmd.description("查看当前已绑定的库洛账号状态")
                .usage("kuro账号")
        })
        .command_with("签到", cmd_signin, |cmd| {
            cmd.description("一键执行名下全部库洛游戏签到与社区每日任务")
                .usage("kuro签到")
                .match_type(TriggerType::FullMatch)
        })
        .command_with("补签", cmd_replenish, |cmd| {
            cmd.description("消耗补签卡补签名下库洛游戏本月漏签")
                .usage("kuro补签")
                .match_type(TriggerType::FullMatch)
        })
        .command_with("开启自动签到", cmd_auto_signin_on, |cmd| {
            cmd.description("开启名下全部库洛游戏与社区任务的每日自动签到")
                .usage("kuro开启自动签到")
                .match_type(TriggerType::FullMatch)
        })
        .command_with("关闭自动签到", cmd_auto_signin_off, |cmd| {
            cmd.description("关闭当前会话的库洛每日自动签到")
                .usage("kuro关闭自动签到")
                .match_type(TriggerType::FullMatch)
        })
        .command_with("全部签到", cmd_signin_all_admin, |cmd| {
            cmd.description("管理员手动触发全员库洛自动签到补跑")
                .usage("kuro全部签到")
                .permission(PermissionLevel::BotAdmin)
                .match_type(TriggerType::FullMatch)
        })
}

async fn resolve_user_id(service: &KuroheadService, event: &Event<'_>) -> Result<i64> {
    let domain = event
        .native_domain_event()?
        .ok_or_else(|| anyhow::anyhow!("缺少规范化平台事件上下文"))?;
    let actor = domain
        .actor
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("无法识别当前消息发送者身份"))?;
    let access = service.repository().db().resolve_identity(actor).await?;
    Ok(access.active_user_id()?)
}

async fn cmd_login(
    bot: Bot,
    snapshot: EventSnapshot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = match resolve_user_id(&state.service, &event).await {
        Ok(id) => id,
        Err(err) => {
            bot.send(format!("无法识别你的账号身份：{err}")).await?;
            return Ok(());
        }
    };
    let info = match state
        .service
        .create_login_url(KuroLoginTicketRequest {
            user_id,
            preferred_game: None,
            notification_target_json: None,
        })
        .await
    {
        Ok(info) => info,
        Err(err) => {
            bot.send(format!("生成登录链接失败：{err}")).await?;
            return Ok(());
        }
    };
    let validity = if info.reused {
        let mins = ((info.expires_at_ms - chrono::Utc::now().timestamp_millis()).max(60_000)
            + 59_999)
            / 60_000;
        format!("链接约 {mins} 分钟内有效（复用当前有效链接）")
    } else {
        "链接 10 分钟内有效".to_owned()
    };
    bot.send(format!(
        "请复制地址到浏览器打开登录库洛账号：\n{}\n{validity}",
        info.url
    ))
    .await?;
    Ok(())
}

async fn cmd_logout(
    bot: Bot,
    snapshot: EventSnapshot,
    RawArgs(args): RawArgs,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = resolve_user_id(&state.service, &event).await?;
    let target_id = args.trim();
    let accounts = state
        .service
        .list_accounts(user_id)
        .await
        .map_err(anyhow::Error::from)?;
    if accounts.is_empty() {
        bot.send("你当前没有绑定任何库洛账号。").await?;
        return Ok(());
    }
    let chosen = if target_id.is_empty() {
        accounts[0].kuro_user_id.clone()
    } else {
        target_id.to_owned()
    };
    let removed = state
        .service
        .logout_account(user_id, &chosen)
        .await
        .map_err(anyhow::Error::from)?;
    if removed {
        bot.send(format!("已退出并解绑库洛账号 {chosen}。"))
            .await?;
    } else {
        bot.send(format!("未找到库洛账号 {chosen}。")).await?;
    }
    Ok(())
}

async fn cmd_accounts(
    bot: Bot,
    snapshot: EventSnapshot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = resolve_user_id(&state.service, &event).await?;
    let accounts = state
        .service
        .list_accounts(user_id)
        .await
        .map_err(anyhow::Error::from)?;
    if accounts.is_empty() {
        bot.send("尚未绑定库洛账号，请发送 kuro登录 完成绑定。")
            .await?;
        return Ok(());
    }
    let mut lines = vec!["已绑定的库洛账号：".to_owned()];
    for acc in accounts {
        let status = match acc.status {
            KuroAccountStatus::Active => "有效",
            KuroAccountStatus::Invalid => "已失效（需重新登录）",
        };
        let name = acc
            .display_name
            .as_deref()
            .map(|n| format!("（{n}）"))
            .unwrap_or_default();
        lines.push(format!(
            "- [{}] {}{}：{}",
            acc.region.display_name(),
            acc.kuro_user_id,
            name,
            status
        ));
    }
    bot.send(lines.join("\n")).await?;
    Ok(())
}

async fn cmd_signin(
    bot: Bot,
    snapshot: EventSnapshot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = resolve_user_id(&state.service, &event).await?;
    match state.signin.run_for_user(user_id, true).await {
        Ok(report) => bot.send(report.format_summary()).await?,
        Err(err) => bot.send(format!("签到暂时无法完成：{err}")).await?,
    }
    Ok(())
}

async fn cmd_replenish(
    bot: Bot,
    snapshot: EventSnapshot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = resolve_user_id(&state.service, &event).await?;
    match state.signin.replenish_for_user(user_id).await {
        Ok(report) => bot.send(report.format_summary()).await?,
        Err(err) => bot.send(format!("补签暂时无法完成：{err}")).await?,
    }
    Ok(())
}

async fn cmd_auto_signin_on(
    bot: Bot,
    snapshot: EventSnapshot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = resolve_user_id(&state.service, &event).await?;
    match state.signin.set_auto_signin(user_id, &event, true).await {
        Ok(msg) => bot.send(msg).await?,
        Err(err) => bot.send(format!("开启自动签到失败：{err}")).await?,
    }
    Ok(())
}

async fn cmd_auto_signin_off(
    bot: Bot,
    snapshot: EventSnapshot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    let event = snapshot.as_event();
    let user_id = resolve_user_id(&state.service, &event).await?;
    match state.signin.set_auto_signin(user_id, &event, false).await {
        Ok(msg) => bot.send(msg).await?,
        Err(err) => bot.send(format!("关闭自动签到失败：{err}")).await?,
    }
    Ok(())
}

async fn cmd_signin_all_admin(
    bot: Bot,
    CmdState(state): CmdState<KuroheadCommandState>,
) -> CommandResult {
    match state.signin.run_scheduled_batch(Some(&bot)).await {
        Ok(summary) => bot.send(summary.format_admin_summary()).await?,
        Err(err) => bot.send(format!("全员签到执行失败：{err}")).await?,
    }
    Ok(())
}

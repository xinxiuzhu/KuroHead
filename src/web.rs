//! `kurohead` Web 登录页（验证码登录 + 单框 Token 导入）与个人已绑定账号管理路由。

use std::sync::OnceLock;

use http::HeaderMap;
use nuono_plugin::help::NUONO_BRAND_WORDMARK_SVG;
use nuono_plugin::web::{
    Path, PluginWebAccessPolicy, PluginWebResponse, PluginWebRouter, State, WebBody, WebHeaders,
    WebUser, delete, get, post,
};
use serde::Deserialize;

use crate::database::is_valid_ticket_format;
use crate::overseas::OverseasGeetestPayload;
use crate::protocol::KuroRegion;
use crate::provider::{KuroheadService, LoginCompletion, OverseasWebLoginOutcome};

const LOGIN_CSS: &str = include_str!("../assets/login.css");
const LOGIN_HTML: &str = include_str!("../assets/login.html");
const SUCCESS_HTML: &str = include_str!("../assets/success.html");
const EXPIRED_HTML: &str = include_str!("../assets/expired.html");
const LOGIN_BG_JPG: &[u8] = include_bytes!("../assets/login_bg.jpg");

/// `kurohead` Web 路由共享状态。
#[derive(Debug, Clone)]
pub struct KuroheadWebState {
    pub service: KuroheadService,
}

/// 构造 `kurohead` 插件声明与分发合一的 Web 路由器（公开登录页挂载于顶层 `/i/*`，账号管理走认证接口）。
pub fn router(service: KuroheadService) -> PluginWebRouter<KuroheadWebState> {
    PluginWebRouter::with_state(KuroheadWebState { service })
        .route(
            "/i/login/bg.jpg",
            get(handle_login_background).access(PluginWebAccessPolicy::Public),
        )
        .route(
            "/i/:ticket",
            get(handle_login_page).access(PluginWebAccessPolicy::Public),
        )
        .route(
            "/i/login",
            post(handle_sms_login)
                .access(PluginWebAccessPolicy::Public)
                .max_body_bytes(16 * 1024),
        )
        .route(
            "/i/login/sms",
            post(handle_send_sms)
                .access(PluginWebAccessPolicy::Public)
                .max_body_bytes(16 * 1024),
        )
        .route(
            "/i/login/token",
            post(handle_token_login)
                .access(PluginWebAccessPolicy::Public)
                .max_body_bytes(16 * 1024),
        )
        .route(
            "/i/login/overseas",
            post(handle_overseas_login)
                .access(PluginWebAccessPolicy::Public)
                .max_body_bytes(16 * 1024),
        )
        .route(
            "/i/login/overseas/token",
            post(handle_overseas_token_login)
                .access(PluginWebAccessPolicy::Public)
                .max_body_bytes(16 * 1024),
        )
        .route(
            "/me/accounts",
            get(handle_list_accounts).access(PluginWebAccessPolicy::Authenticated),
        )
        .route(
            "/me/accounts/:kuro_user_id",
            delete(handle_delete_account).access(PluginWebAccessPolicy::Authenticated),
        )
}

#[derive(Debug, Deserialize)]
struct SmsForm {
    ticket: String,
    mobile: String,
    gee_test_data: String,
}

#[derive(Debug, Deserialize)]
struct SmsLoginForm {
    ticket: String,
    mobile: String,
    code: String,
}

#[derive(Debug, Deserialize)]
struct TokenLoginForm {
    ticket: String,
    token: String,
    #[serde(default)]
    did: String,
}

#[derive(Debug, Deserialize)]
struct OverseasLoginForm {
    ticket: String,
    email: String,
    password: String,
    #[serde(default)]
    gee_test_data: String,
}

async fn handle_login_page(
    State(state): State<KuroheadWebState>,
    Path(ticket): Path<String>,
) -> PluginWebResponse {
    if !is_valid_ticket_format(&ticket)
        || state
            .service
            .repository()
            .load_login_ticket(&ticket)
            .await
            .is_err()
    {
        return html_response(400, render_expired_page());
    }
    html_response(200, render_login_page(&ticket))
}

async fn handle_login_background() -> PluginWebResponse {
    PluginWebResponse::Http {
        status: 200,
        headers: vec![
            ("content-type".into(), "image/jpeg".into()),
            (
                "cache-control".into(),
                "public, max-age=604800, immutable".into(),
            ),
        ],
        body: LOGIN_BG_JPG.to_vec(),
    }
}

async fn handle_send_sms(
    State(state): State<KuroheadWebState>,
    WebHeaders(headers): WebHeaders,
    WebBody(body): WebBody,
) -> PluginWebResponse {
    let form = match parse_form::<SmsForm>(&headers, &body) {
        Ok(form) => form,
        Err(msg) => return PluginWebResponse::Status(400, msg),
    };
    match state
        .service
        .send_sms_code(&form.ticket, &form.mobile, &form.gee_test_data)
        .await
    {
        Ok(result) => PluginWebResponse::Json(serde_json::json!({
            "success": result.sent,
            "message": result.message,
        })),
        Err(err) => PluginWebResponse::Status(400, err.to_string()),
    }
}

async fn handle_sms_login(
    State(state): State<KuroheadWebState>,
    WebHeaders(headers): WebHeaders,
    WebBody(body): WebBody,
) -> PluginWebResponse {
    let form = match parse_form::<SmsLoginForm>(&headers, &body) {
        Ok(form) => form,
        Err(msg) => return PluginWebResponse::Status(400, msg),
    };
    match state
        .service
        .complete_sms_login(&form.ticket, &form.mobile, &form.code)
        .await
    {
        Ok(done) => html_response(200, render_success_page(&done)),
        Err(err) => PluginWebResponse::Status(400, err.to_string()),
    }
}

async fn handle_token_login(
    State(state): State<KuroheadWebState>,
    WebHeaders(headers): WebHeaders,
    WebBody(body): WebBody,
) -> PluginWebResponse {
    let form = match parse_form::<TokenLoginForm>(&headers, &body) {
        Ok(form) => form,
        Err(msg) => return PluginWebResponse::Status(400, msg),
    };
    let explicit_did = (!form.did.trim().is_empty()).then_some(form.did.as_str());
    let (token, did) = match parse_token_input(&form.token, explicit_did) {
        Ok(parsed) => parsed,
        Err(msg) => return PluginWebResponse::Status(400, msg),
    };
    match state
        .service
        .import_token_for_ticket(&form.ticket, &token, did.as_deref())
        .await
    {
        Ok(done) => html_response(200, render_success_page(&done)),
        Err(err) => PluginWebResponse::Status(400, err.to_string()),
    }
}

async fn handle_overseas_login(
    State(state): State<KuroheadWebState>,
    WebHeaders(headers): WebHeaders,
    WebBody(body): WebBody,
) -> PluginWebResponse {
    let form = match parse_form::<OverseasLoginForm>(&headers, &body) {
        Ok(form) => form,
        Err(msg) => {
            return PluginWebResponse::Json(serde_json::json!({
                "success": false,
                "message": msg,
            }));
        }
    };
    let geetest = if form.gee_test_data.trim().is_empty() {
        None
    } else {
        match serde_json::from_str::<OverseasGeetestPayload>(&form.gee_test_data) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return PluginWebResponse::Json(serde_json::json!({
                    "success": false,
                    "message": "人机验证参数格式无效，请重新验证",
                    "need_verification": true,
                }));
            }
        }
    };
    match state
        .service
        .complete_overseas_login(&form.ticket, &form.email, &form.password, geetest.as_ref())
        .await
    {
        Ok(OverseasWebLoginOutcome::Completed(done)) => {
            html_response(200, render_success_page(&done))
        }
        Ok(OverseasWebLoginOutcome::NeedGeetest { message }) => {
            PluginWebResponse::Json(serde_json::json!({
                "success": false,
                "need_verification": true,
                "message": message,
            }))
        }
        Err(err) => PluginWebResponse::Json(serde_json::json!({
            "success": false,
            "message": err.to_string(),
        })),
    }
}

async fn handle_overseas_token_login(
    State(state): State<KuroheadWebState>,
    WebHeaders(headers): WebHeaders,
    WebBody(body): WebBody,
) -> PluginWebResponse {
    let form = match parse_form::<TokenLoginForm>(&headers, &body) {
        Ok(form) => form,
        Err(msg) => return PluginWebResponse::Status(400, msg),
    };
    let explicit_did = (!form.did.trim().is_empty()).then_some(form.did.as_str());
    let (auto_token, did) = match parse_token_input(&form.token, explicit_did) {
        Ok(parsed) => parsed,
        Err(msg) => return PluginWebResponse::Status(400, msg),
    };
    match state
        .service
        .import_overseas_token_for_ticket(&form.ticket, &auto_token, did.as_deref())
        .await
    {
        Ok(done) => html_response(200, render_success_page(&done)),
        Err(err) => PluginWebResponse::Status(400, err.to_string()),
    }
}

async fn handle_list_accounts(
    State(state): State<KuroheadWebState>,
    WebUser(user): WebUser,
) -> PluginWebResponse {
    match state.service.list_accounts(user.user_id).await {
        Ok(accounts) => PluginWebResponse::Json(serde_json::json!({
            "success": true,
            "data": accounts,
        })),
        Err(err) => PluginWebResponse::Status(500, err.to_string()),
    }
}

async fn handle_delete_account(
    State(state): State<KuroheadWebState>,
    WebUser(user): WebUser,
    Path(kuro_user_id): Path<String>,
) -> PluginWebResponse {
    if kuro_user_id.is_empty() || kuro_user_id.contains('/') {
        return PluginWebResponse::Status(400, "库街区账号 ID 无效".into());
    }
    match state
        .service
        .logout_account(user.user_id, &kuro_user_id)
        .await
    {
        Ok(removed) => PluginWebResponse::Json(serde_json::json!({
            "success": true,
            "removed": removed,
        })),
        Err(err) => PluginWebResponse::Status(500, err.to_string()),
    }
}

fn parse_form<T: serde::de::DeserializeOwned>(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<T, String> {
    if body.len() > 16 * 1024 {
        return Err("登录表单体积超过限制".into());
    }
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if content_type.starts_with("application/json") {
        serde_json::from_slice(body).map_err(|_| "JSON 表单格式无效".into())
    } else if content_type.starts_with("application/x-www-form-urlencoded") {
        serde_urlencoded::from_bytes(body).map_err(|_| "表单字段格式无效".into())
    } else {
        Err("不支持的表单 Content-Type".into())
    }
}

/// 智能解析单框 Token 输入：支持纯 `token`、`token, did`（中英文逗号/空格/换行）
/// 以及直接粘贴机器人导出的整段消息（自动剔除 UID 提示行与分隔线）。
fn parse_token_input(
    raw: &str,
    explicit_did: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let explicit_did = explicit_did
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);

    if let Some(did) = explicit_did {
        let token: String = raw.split_whitespace().collect();
        if token.is_empty() {
            return Err("请输入库街区 Token".into());
        }
        return Ok((token, Some(did)));
    }

    let cleaned_lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !is_export_metadata_line(line))
        .collect();

    if cleaned_lines.is_empty() {
        return Err("请输入库街区 Token".into());
    }

    let body = cleaned_lines.join("\n");
    if let Some((left, right)) = split_once_comma(&body) {
        let token: String = left.split_whitespace().collect();
        let did = right
            .split_whitespace()
            .next()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
        if token.is_empty() {
            return Err("未能识别有效的 Token，请检查粘贴内容".into());
        }
        return Ok((token, did));
    }

    let parts: Vec<&str> = body.split_whitespace().collect();
    match parts.as_slice() {
        [] => Err("请输入库街区 Token".into()),
        [token] => Ok(((*token).to_owned(), None)),
        [token, did] => Ok(((*token).to_owned(), Some((*did).to_owned()))),
        many => {
            // 移动端换行复制可能导致 JWT 被折断为多段，尝试合并除末尾疑似 did 外的片段。
            if let Some((last, prefix)) = many.split_last() {
                let merged_prefix = prefix.concat();
                if merged_prefix.starts_with("eyJ") && merged_prefix.matches('.').count() == 2 {
                    return Ok((merged_prefix, Some((*last).to_owned())));
                }
            }
            let merged_all = many.concat();
            if merged_all.starts_with("eyJ") && merged_all.matches('.').count() == 2 {
                return Ok((merged_all, None));
            }
            Err("格式无法识别，请粘贴 token 或「token, did」".into())
        }
    }
}

fn is_export_metadata_line(line: &str) -> bool {
    if line
        .chars()
        .all(|c| matches!(c, '-' | '_' | '=' | '—' | '─'))
    {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("鸣潮uid")
        || lower.starts_with("鸣潮国际服")
        || lower.starts_with("国服")
        || lower.starts_with("国际服")
        || lower.starts_with("uid:")
        || lower.starts_with("uid：")
        || lower.starts_with("库街区")
        || lower.starts_with("库洛")
    {
        return true;
    }
    if (lower.starts_with("token") || lower.starts_with("auto_token") || lower.starts_with("did"))
        && (line.ends_with(':') || line.ends_with('：'))
    {
        return true;
    }
    false
}

fn split_once_comma(value: &str) -> Option<(&str, &str)> {
    value
        .split_once(',')
        .or_else(|| value.split_once('，'))
        .map(|(left, right)| (left.trim(), right.trim()))
}

fn wordmark_svg() -> &'static str {
    static SVG: OnceLock<String> = OnceLock::new();
    SVG.get_or_init(|| {
        let raw = std::str::from_utf8(NUONO_BRAND_WORDMARK_SVG).unwrap_or_default();
        raw.replace("fill=\"#000\"", "fill=\"currentColor\"")
    })
}

fn html_response(status: u16, html: String) -> PluginWebResponse {
    PluginWebResponse::Http {
        status,
        headers: vec![
            ("content-type".into(), "text/html; charset=utf-8".into()),
            ("cache-control".into(), "no-store".into()),
        ],
        body: html.into_bytes(),
    }
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn render_login_page(ticket: &str) -> String {
    LOGIN_HTML
        .replace("{{STYLE}}", LOGIN_CSS)
        .replace("{{WORDMARK}}", wordmark_svg())
        .replace("{{TICKET}}", ticket)
}

fn render_success_page(done: &LoginCompletion) -> String {
    let (account_label, secondary_label, secondary_count, cmd_chips) = match done.region {
        KuroRegion::Cn => (
            "库街区 ID",
            "战双账号",
            format!("{} <span>个</span>", done.pgr_roles.len()),
            "<span class=\"cmd-chip\">ww体力</span>\
             <span class=\"cmd-chip\">ww面板</span>\
             <span class=\"cmd-chip\">ww深塔</span>\
             <span class=\"cmd-chip\">ww抽卡记录</span>",
        ),
        KuroRegion::Overseas => {
            let regions: Vec<&str> = done
                .ww_roles
                .iter()
                .filter_map(|role| role.server_name.as_deref().or(role.server_id.as_deref()))
                .collect();
            let region_text = if regions.is_empty() {
                "国际服".to_owned()
            } else {
                regions.join(" / ")
            };
            (
                "国际服 ID",
                "已同步大区",
                format!(
                    "<span style=\"font-size:16px;font-weight:700;color:var(--ink)\">{}</span>",
                    escape_html(&region_text)
                ),
                "<span class=\"cmd-chip\">ww体力</span>\
                 <span class=\"cmd-chip\">ww查看</span>\
                 <span class=\"cmd-chip\">ww卡片</span>\
                 <span class=\"cmd-chip\">ww查询</span>",
            )
        }
    };
    SUCCESS_HTML
        .replace("{{STYLE}}", LOGIN_CSS)
        .replace("{{WORDMARK}}", wordmark_svg())
        .replace("{{ACCOUNT_LABEL}}", account_label)
        .replace("{{KURO_USER_ID}}", &escape_html(&done.kuro_user_id))
        .replace("{{WW_COUNT}}", &done.ww_roles.len().to_string())
        .replace("{{SECONDARY_LABEL}}", secondary_label)
        .replace("{{SECONDARY_VALUE}}", &secondary_count)
        .replace("{{CMD_CHIPS}}", cmd_chips)
}

fn render_expired_page() -> String {
    EXPIRED_HTML
        .replace("{{STYLE}}", LOGIN_CSS)
        .replace("{{WORDMARK}}", wordmark_svg())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_token_input_supports_plain_pair_and_full_export_message() {
        let sample_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VySWQiOjEyMzQ1fQ.signature_part_demo";
        let sample_did = "11112222-3333-4444-5555-666677778888";

        assert_eq!(
            parse_token_input(sample_jwt, None).unwrap(),
            (sample_jwt.to_owned(), None)
        );
        assert_eq!(
            parse_token_input(&format!("{sample_jwt}, {sample_did}"), None).unwrap(),
            (sample_jwt.to_owned(), Some(sample_did.to_owned()))
        );
        assert_eq!(
            parse_token_input(&format!("{sample_jwt}，{sample_did}"), None).unwrap(),
            (sample_jwt.to_owned(), Some(sample_did.to_owned()))
        );
        assert_eq!(
            parse_token_input(&format!("{sample_jwt}\n{sample_did}"), None).unwrap(),
            (sample_jwt.to_owned(), Some(sample_did.to_owned()))
        );

        let pasted_message = format!(
            "鸣潮uid: 100000001\ntoken, did:\n{part1}\n{part2}, {sample_did}\n-------------------------",
            part1 = &sample_jwt[..24],
            part2 = &sample_jwt[24..],
        );
        assert_eq!(
            parse_token_input(&pasted_message, None).unwrap(),
            (sample_jwt.to_owned(), Some(sample_did.to_owned()))
        );
        assert_eq!(
            parse_token_input(sample_jwt, Some(sample_did)).unwrap(),
            (sample_jwt.to_owned(), Some(sample_did.to_owned()))
        );
        assert!(parse_token_input("   \n---", None).is_err());
    }

    #[test]
    fn html_escaping_protects_rendered_success_page() {
        let rendered = render_success_page(&LoginCompletion {
            user_id: 1,
            region: KuroRegion::Cn,
            kuro_user_id: "<script>alert(1)</script>".into(),
            preferred_game: Some(crate::protocol::KuroGame::WutheringWaves),
            ww_roles: Vec::new(),
            pgr_roles: Vec::new(),
            notification_target_json: None,
        });
        assert!(!rendered.contains("<script>alert(1)</script>"));
        assert!(rendered.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(rendered.contains("登录成功"));
        assert!(rendered.contains("viewBox=\"0 0 826.3 160\""));
    }
}

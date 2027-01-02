//! 库洛国际服 PC 启动器 SDK 协议实现（原生 Rust，零外部脚本依赖）。
//!
//! 覆盖完整的国际服鉴权与角色实时状态链路：
//! - 邮箱密码登录（支持按需携带极验 v4 参数处理 41000 行为验证）
//! - `auto_token` 无感自动续期登录
//! - 授权码换取短期 `access_token`
//! - `access_token` 换取启动器 `oauthCode`
//! - 跨区角色列表查询（`queryPlayerInfo`）与单角色实时数据查询（`queryRole`）

use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::Engine;
use md5::{Digest as _, Md5};
use nuono_plugin::{PluginServiceError, PluginServiceResult};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::protocol::{KuroGame, KuroRoleSummary, OverseasRoleInfo};

/// 国际服 SDK 接口基址。
pub const DEFAULT_OVERSEAS_SDK_BASE_URL: &str = "https://sdkapi.kurogame-service.com";
/// 国际服启动器角色查询接口基址。
pub const DEFAULT_OVERSEAS_LAUNCHER_BASE_URL: &str = "https://pc-launcher-sdk-api.kurogame.net";
/// 国际服登录行为验证专用极验 v4 `captcha_id`。
pub const OVERSEAS_GEETEST_CAPTCHA_ID: &str = "1f4565ff7acc97b1a2fc97b921743aa4";

const OVERSEAS_CLIENT_ID: &str = "7rxmydkibzzsf12om5asjnoo";
const OVERSEAS_APP_KEY: &str = "32gh5r0p35ullmxrzzwk40ly";
const OVERSEAS_PRODUCT_KEY: &str = "5c063821193f41e09f1c4fdd7567dda3";
const OVERSEAS_PROJECT_ID: &str = "G153";
const OVERSEAS_SDK_VERSION: &str = "2.6.0h";
const OVERSEAS_PRODUCT_ID_LOGIN: &str = "A1730";
const OVERSEAS_PRODUCT_ID_TOKEN: &str = "A1725";
const OVERSEAS_CHANNEL_ID_LOGIN: &str = "240";
const OVERSEAS_CHANNEL_ID_AUTO: &str = "171";
const LAUNCHER_MAX_RETRIES: usize = 3;

/// 国际服登录提交的极验 v4 校验载荷。
#[derive(Debug, Clone, Deserialize)]
pub struct OverseasGeetestPayload {
    pub lot_number: String,
    pub pass_token: String,
    pub gen_time: String,
    pub captcha_output: String,
}

/// 国际服邮箱密码登录结果（区分登录成功与触发 41000 行为验证）。
#[derive(Debug, Clone)]
pub enum OverseasLoginStep {
    /// 登录成功，获得授权码、自动续期令牌与库洛 SDK 用户标识。
    Authenticated(OverseasGameLogin),
    /// 上游要求完成极验 v4 行为验证。
    NeedGeetest(String),
}

/// 库洛国际服 SDK 登录响应关键字段。
#[derive(Debug, Clone)]
pub struct OverseasGameLogin {
    pub sdk_user_id: String,
    pub code: String,
    pub auto_token: String,
    pub display_name: Option<String>,
}

/// 库洛国际服短期访问令牌响应。
#[derive(Debug, Clone)]
pub struct OverseasGameToken {
    pub access_token: String,
    pub expires_in: i64,
}

/// 国际服 HTTP 传输抽象（便于单测与生产共享限流池无缝替换）。
#[async_trait]
pub trait OverseasTransport: Send + Sync + 'static {
    /// 向国际服 SDK 网关提交 `application/x-www-form-urlencoded` 表单请求。
    async fn post_sdk_form(
        &self,
        path: &str,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value>;

    /// 向国际服启动器网关提交 `application/json` 请求。
    async fn post_launcher_json(&self, path: &str, body: Value) -> PluginServiceResult<Value>;
}

/// 将国际服外部用户 ID 包装为带命名空间的稳定标识，避免与国服库街区纯数字 ID 碰撞。
#[must_use]
pub fn format_overseas_account_id(sdk_user_id: &str) -> String {
    let trimmed = sdk_user_id.trim();
    if trimmed.starts_with("os:") {
        trimmed.to_owned()
    } else {
        format!("os:{trimmed}")
    }
}

/// 将国际服大区标识规范为系统内部统一的小写格式（`asia` / `america` / `europe` / `hmt` / `sea`）。
#[must_use]
pub fn normalize_overseas_server_id(region: &str) -> String {
    match region.trim().to_ascii_lowercase().as_str() {
        "asia" => "asia".into(),
        "america" => "america".into(),
        "europe" => "europe".into(),
        "hmt" => "hmt".into(),
        "sea" => "sea".into(),
        other => other.to_owned(),
    }
}

/// 将内部小写区服标识还原为库洛启动器接口要求的大小写大区名（`Asia` / `America` / `Europe` / `HMT` / `SEA`）。
#[must_use]
pub fn launcher_region_from_server_id(server_id: &str) -> String {
    match server_id.trim().to_ascii_lowercase().as_str() {
        "asia" => "Asia".into(),
        "america" => "America".into(),
        "europe" => "Europe".into(),
        "hmt" => "HMT".into(),
        "sea" => "SEA".into(),
        _ => server_id.trim().to_owned(),
    }
}

/// 将国际服大区短名映射为中文展示名。
#[must_use]
pub fn overseas_region_display_name(region: &str) -> &'static str {
    match region.to_ascii_lowercase().as_str() {
        "asia" => "亚服",
        "america" => "美服",
        "europe" => "欧服",
        "hmt" => "港澳台服",
        "sea" => "东南亚服",
        _ => "国际服",
    }
}

/// 按库洛国际服 SDK 规则对密码进行 Base64 + 步长 4 混洗编码。
///
/// 密码仅在本次请求内存中编码使用，绝不落库或写入日志。
#[must_use]
pub fn encode_password(password: &str) -> String {
    if password.is_empty() {
        return String::new();
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(password.as_bytes());
    let mut chars: Vec<char> = encoded.chars().collect();
    shuffle_chars(&mut chars, 0);
    shuffle_chars(&mut chars, 1);
    chars.into_iter().collect()
}

fn shuffle_chars(data: &mut [char], start: usize) {
    let mut i = start;
    while i < data.len() {
        if i + 2 < data.len() {
            data.swap(i, i + 2);
        }
        if i + 6 >= data.len() {
            break;
        }
        i += 4;
    }
}

/// 按库洛国际服 SDK 规则计算参数签名：键按字典序拼接 `k=v&` 后附 `app_key`，MD5 小写十六进制再交换 3 组字符位。
#[must_use]
pub fn sign_sdk_params(params: &[(String, String)], app_key: &str) -> String {
    let mut sorted: Vec<(&str, &str)> = params
        .iter()
        .filter(|(k, _)| k != "sign" && k != "market")
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted.sort_by_key(|(k, _)| *k);

    let mut payload = String::new();
    for (k, v) in sorted {
        payload.push_str(k);
        payload.push('=');
        payload.push_str(v);
        payload.push('&');
    }
    payload.push_str(app_key);

    let digest = Md5::digest(payload.as_bytes());
    let mut hex = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    let mut bytes = hex.into_bytes();
    if bytes.len() >= 24 {
        bytes.swap(1, 13);
        bytes.swap(5, 17);
        bytes.swap(7, 23);
    }
    String::from_utf8(bytes).expect("十六进制摘要必然是合法 ASCII")
}

/// 邮箱密码登录国际服 SDK。
pub async fn game_login(
    transport: &dyn OverseasTransport,
    email: &str,
    password: &str,
    device_id: &str,
    geetest: Option<&OverseasGeetestPayload>,
) -> PluginServiceResult<OverseasLoginStep> {
    let mut body = vec![
        ("__e__".into(), "1".into()),
        ("email".into(), email.trim().into()),
        ("client_id".into(), OVERSEAS_CLIENT_ID.into()),
        ("deviceNum".into(), device_id.into()),
        ("password".into(), encode_password(password)),
        ("platform".into(), "PC".into()),
        ("productId".into(), OVERSEAS_PRODUCT_ID_LOGIN.into()),
        ("productKey".into(), OVERSEAS_PRODUCT_KEY.into()),
        ("projectId".into(), OVERSEAS_PROJECT_ID.into()),
        ("redirect_uri".into(), "1".into()),
        ("response_type".into(), "code".into()),
        ("sdkVersion".into(), OVERSEAS_SDK_VERSION.into()),
        ("channelId".into(), OVERSEAS_CHANNEL_ID_LOGIN.into()),
    ];
    let sign = sign_sdk_params(&body, OVERSEAS_APP_KEY);
    body.push(("sign".into(), sign));

    if let Some(gt) = geetest {
        body.push(("geetestCaptchaOutput".into(), gt.captcha_output.clone()));
        body.push(("geetestGenTime".into(), gt.gen_time.clone()));
        body.push(("geetestLotNumber".into(), gt.lot_number.clone()));
        body.push(("geetestPassToken".into(), gt.pass_token.clone()));
    }

    let rsp = transport
        .post_sdk_form("/sdkcom/v2/login/emailPwd.lg", body)
        .await?;
    let code = sdk_code(&rsp);
    if matches!(code, None | Some(0)) {
        return Ok(OverseasLoginStep::Authenticated(parse_game_login(&rsp)?));
    }

    let desc = sdk_error_description(&rsp);
    if is_geetest_trigger(code, &desc) {
        return Ok(OverseasLoginStep::NeedGeetest(if desc.is_empty() {
            "请先完成安全验证后再登录".into()
        } else {
            desc
        }));
    }
    if code == Some(10001) || desc.to_ascii_lowercase().contains("account or password") {
        return Err(PluginServiceError::invalid_argument(
            "邮箱或密码错误，请核对后重试",
        ));
    }
    Err(PluginServiceError::upstream(
        if desc.is_empty() {
            format!("国际服登录失败（code={}）", code.unwrap_or(-1))
        } else {
            desc
        },
        code,
    ))
}

/// 使用落库的 `auto_token` + `device_id` 无感续期国际服会话。
pub async fn game_auto_login(
    transport: &dyn OverseasTransport,
    auto_token: &str,
    device_id: &str,
) -> PluginServiceResult<OverseasGameLogin> {
    let mut body = vec![
        ("token".into(), auto_token.trim().into()),
        ("client_id".into(), OVERSEAS_CLIENT_ID.into()),
        ("deviceNum".into(), device_id.into()),
        ("sdkVersion".into(), OVERSEAS_SDK_VERSION.into()),
        ("productId".into(), OVERSEAS_PRODUCT_ID_LOGIN.into()),
        ("projectId".into(), OVERSEAS_PROJECT_ID.into()),
        ("redirect_uri".into(), "1".into()),
        ("response_type".into(), "code".into()),
        ("channelId".into(), OVERSEAS_CHANNEL_ID_AUTO.into()),
    ];
    let sign = sign_sdk_params(&body, OVERSEAS_APP_KEY);
    body.push(("sign".into(), sign));

    let rsp = transport
        .post_sdk_form("/sdkcom/v2/login/auto.lg", body)
        .await?;
    let code = sdk_code(&rsp);
    if !matches!(code, None | Some(0)) {
        let desc = sdk_error_description(&rsp);
        return Err(PluginServiceError::unauthorized(
            if desc.is_empty() {
                format!(
                    "国际服自动续期失败，请重新登录（code={}）",
                    code.unwrap_or(-1)
                )
            } else {
                format!("国际服登录凭据已失效：{desc}")
            },
            code,
        ));
    }
    parse_game_login(&rsp)
}

/// 用登录授权 `code` 换取短期 `access_token`。
pub async fn get_game_token(
    transport: &dyn OverseasTransport,
    code: &str,
    device_id: &str,
) -> PluginServiceResult<OverseasGameToken> {
    let mut body = vec![
        ("client_id".into(), OVERSEAS_CLIENT_ID.into()),
        ("deviceNum".into(), device_id.into()),
        ("client_secret".into(), OVERSEAS_APP_KEY.into()),
        ("code".into(), code.into()),
        ("productId".into(), OVERSEAS_PRODUCT_ID_TOKEN.into()),
        ("projectId".into(), OVERSEAS_PROJECT_ID.into()),
        ("redirect_uri".into(), "1".into()),
        ("grant_type".into(), "authorization_code".into()),
    ];
    let sign = sign_sdk_params(&body, OVERSEAS_APP_KEY);
    body.push(("sign".into(), sign));

    let rsp = transport
        .post_sdk_form("/sdkcom/v2/auth/getToken.lg", body)
        .await?;
    let resp_code = sdk_code(&rsp);
    if !matches!(resp_code, None | Some(0)) {
        let desc = sdk_error_description(&rsp);
        return Err(PluginServiceError::upstream(
            if desc.is_empty() {
                format!("获取国际服游戏令牌失败（code={}）", resp_code.unwrap_or(-1))
            } else {
                desc
            },
            resp_code,
        ));
    }
    let access_token = rsp
        .get("access_token")
        .or_else(|| rsp.get("accessToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            log_missing_sdk_field("/sdkcom/v2/auth/getToken.lg", "access_token", &rsp);
            PluginServiceError::upstream("国际服令牌响应缺少 access_token", None)
        })?
        .to_owned();
    let expires_in = rsp
        .get("expires_in")
        .or_else(|| rsp.get("expiresIn"))
        .and_then(Value::as_i64)
        .unwrap_or_default();
    Ok(OverseasGameToken {
        access_token,
        expires_in,
    })
}

/// 用短期 `access_token` 换取启动器 `oauthCode`。
pub async fn generate_oauth_code(
    transport: &dyn OverseasTransport,
    access_token: &str,
    device_id: &str,
) -> PluginServiceResult<String> {
    let body = vec![
        ("client_id".into(), OVERSEAS_CLIENT_ID.into()),
        ("deviceNum".into(), device_id.into()),
        ("client_secret".into(), OVERSEAS_APP_KEY.into()),
        ("access_token".into(), access_token.into()),
        ("productId".into(), OVERSEAS_PRODUCT_ID_TOKEN.into()),
        ("projectId".into(), OVERSEAS_PROJECT_ID.into()),
        ("redirect_uri".into(), "1".into()),
        ("scope".into(), "launcher".into()),
    ];

    let rsp = transport
        .post_sdk_form("/sdkcom/v2/user/oauth/code/generate.lg", body)
        .await?;
    let resp_code = sdk_code(&rsp);
    if !matches!(resp_code, None | Some(0)) {
        let desc = sdk_error_description(&rsp);
        return Err(PluginServiceError::unauthorized(
            if desc.is_empty() {
                format!(
                    "国际服 access_token 已过期（code={}）",
                    resp_code.unwrap_or(-1)
                )
            } else {
                desc
            },
            resp_code,
        ));
    }
    rsp.get("oauthCode")
        .or_else(|| rsp.get("oauth_code"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            log_missing_sdk_field("/sdkcom/v2/user/oauth/code/generate.lg", "oauthCode", &rsp);
            PluginServiceError::upstream("国际服 OAuth 响应缺少 oauthCode", None)
        })
}

/// 拉取国际服账号在各大区下的全部鸣潮角色。
pub async fn query_player_info(
    transport: &dyn OverseasTransport,
    oauth_code: &str,
    kuro_user_id: &str,
) -> PluginServiceResult<Vec<KuroRoleSummary>> {
    for attempt in 0..LAUNCHER_MAX_RETRIES {
        let rsp = transport
            .post_launcher_json("/game/queryPlayerInfo", json!({ "oauthCode": oauth_code }))
            .await?;
        let code = launcher_code(&rsp).unwrap_or(-1);
        if code == 1005 && attempt + 1 < LAUNCHER_MAX_RETRIES {
            continue;
        }
        if code != 0 {
            let msg = launcher_message(&rsp);
            if matches!(code, 1001..=1004) {
                return Err(PluginServiceError::unauthorized(
                    if msg.is_empty() {
                        format!("国际服 OAuth 凭据无效（code={code}）")
                    } else {
                        msg
                    },
                    Some(code),
                ));
            }
            return Err(PluginServiceError::upstream(
                if msg.is_empty() {
                    format!("查询国际服角色列表失败（code={code}）")
                } else {
                    msg
                },
                Some(code),
            ));
        }

        let Some(map) = rsp.get("data").and_then(Value::as_object) else {
            return Ok(Vec::new());
        };
        let mut roles = Vec::new();
        for (region, raw_entry) in map {
            let parsed: Value = match raw_entry {
                Value::String(s) if !s.trim().is_empty() => match serde_json::from_str(s) {
                    Ok(v) => v,
                    Err(_) => continue,
                },
                Value::Object(_) => raw_entry.clone(),
                _ => continue,
            };
            let Some(role_id) = json_string_or_int(&parsed, "roleId") else {
                continue;
            };
            let role_name = parsed
                .get("roleName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("漂泊者")
                .to_owned();
            let level = parsed
                .get("level")
                .and_then(Value::as_u64)
                .unwrap_or_default() as u32;
            let canonical_server = normalize_overseas_server_id(region);
            roles.push(KuroRoleSummary {
                game: KuroGame::WutheringWaves,
                role_id,
                role_name,
                server_id: Some(canonical_server.clone()),
                server_name: Some(overseas_region_display_name(&canonical_server).to_owned()),
                level,
                world_level: 0,
                kuro_user_id: Some(kuro_user_id.to_owned()),
            });
        }
        roles.sort_by(|a, b| {
            a.server_id
                .cmp(&b.server_id)
                .then_with(|| a.role_id.cmp(&b.role_id))
        });
        return Ok(roles);
    }
    Err(PluginServiceError::upstream(
        "国际服角色列表服务繁忙，请稍后重试",
        Some(1005),
    ))
}

/// 查询国际服单个大区角色的实时体力、活跃度、电台与基础数据。
pub async fn query_role(
    transport: &dyn OverseasTransport,
    oauth_code: &str,
    role_id: &str,
    region: &str,
) -> PluginServiceResult<OverseasRoleInfo> {
    let player_id = role_id
        .trim()
        .parse::<u64>()
        .map_err(|_| PluginServiceError::invalid_argument("国际服鸣潮 UID 格式无效"))?;
    let wire_region = launcher_region_from_server_id(region);
    let canonical_server = normalize_overseas_server_id(&wire_region);

    for attempt in 0..LAUNCHER_MAX_RETRIES {
        let rsp = transport
            .post_launcher_json(
                "/game/queryRole",
                json!({
                    "oauthCode": oauth_code,
                    "playerId": player_id,
                    "region": wire_region,
                }),
            )
            .await?;
        let code = launcher_code(&rsp).unwrap_or(-1);
        if code == 1005 && attempt + 1 < LAUNCHER_MAX_RETRIES {
            continue;
        }
        if code != 0 {
            let msg = launcher_message(&rsp);
            if matches!(code, 1001..=1004) {
                return Err(PluginServiceError::unauthorized(
                    if msg.is_empty() {
                        format!("国际服 OAuth 凭据无效（code={code}）")
                    } else {
                        msg
                    },
                    Some(code),
                ));
            }
            return Err(PluginServiceError::upstream(
                if msg.is_empty() {
                    format!("查询国际服角色实时数据失败（code={code}）")
                } else {
                    msg
                },
                Some(code),
            ));
        }

        let raw_entry = rsp
            .get("data")
            .and_then(|d| d.get(&wire_region))
            .ok_or_else(|| PluginServiceError::upstream("国际服角色实时数据为空", None))?;
        let parsed: Value = match raw_entry {
            Value::String(s) => serde_json::from_str(s)
                .map_err(|_| PluginServiceError::upstream("国际服角色数据 JSON 解析失败", None))?,
            Value::Object(_) => raw_entry.clone(),
            _ => {
                return Err(PluginServiceError::upstream(
                    "国际服角色实时数据格式无效",
                    None,
                ));
            }
        };
        return parse_role_info(role_id, &canonical_server, &parsed);
    }
    Err(PluginServiceError::upstream(
        "国际服角色数据服务繁忙，请稍后重试",
        Some(1005),
    ))
}

fn parse_game_login(rsp: &Value) -> PluginServiceResult<OverseasGameLogin> {
    let sdk_user_id = json_string_or_int(rsp, "sdkuserid")
        .or_else(|| json_string_or_int(rsp, "sdkUserId"))
        .or_else(|| json_string_or_int(rsp, "cuid"))
        .or_else(|| json_string_or_int(rsp, "id"))
        .ok_or_else(|| {
            log_missing_sdk_field("/sdkcom/v2/login", "sdkuserid", rsp);
            PluginServiceError::upstream("国际服登录响应缺少账号标识", None)
        })?;
    let code = rsp
        .get("code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            log_missing_sdk_field("/sdkcom/v2/login", "code", rsp);
            PluginServiceError::upstream("国际服登录响应缺少授权码", None)
        })?
        .to_owned();
    // 库洛国际服 SDK 线上响应字段为驼峰 `autoToken`，同时兼容旧测试桩中的蛇形 `auto_token`。
    let auto_token = rsp
        .get("autoToken")
        .or_else(|| rsp.get("auto_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            log_missing_sdk_field("/sdkcom/v2/login", "autoToken", rsp);
            PluginServiceError::upstream("国际服登录响应缺少 auto_token", None)
        })?
        .to_owned();
    let display_name = rsp
        .get("email")
        .or_else(|| rsp.get("username"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(mask_email_or_name);

    Ok(OverseasGameLogin {
        sdk_user_id,
        code,
        auto_token,
        display_name,
    })
}

/// 仅记录缺失字段时上游响应的顶层键名（绝不记录字段值），便于快速定位接口变更。
fn log_missing_sdk_field(endpoint: &str, expected: &str, rsp: &Value) {
    let keys: Vec<&str> = rsp
        .as_object()
        .map(|map| map.keys().map(String::as_str).collect())
        .unwrap_or_default();
    tracing::warn!(endpoint, expected, ?keys, "国际服 SDK 响应缺少预期字段");
}

fn parse_role_info(
    role_id: &str,
    region: &str,
    value: &Value,
) -> PluginServiceResult<OverseasRoleInfo> {
    let base = value
        .get("Base")
        .and_then(Value::as_object)
        .ok_or_else(|| PluginServiceError::upstream("国际服角色数据缺少 Base 字段", None))?;
    let battle_pass = value.get("BattlePass").and_then(Value::as_object);

    let name = base
        .get("Name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("漂泊者")
        .to_owned();

    Ok(OverseasRoleInfo {
        role_id: json_string_or_int_map(base, "Id").unwrap_or_else(|| role_id.to_owned()),
        server_id: region.to_owned(),
        name,
        create_time_secs: parse_timestamp_secs(base.get("CreatTime")),
        active_days: json_u32(base.get("ActiveDays")),
        level: json_u32(base.get("Level")),
        world_level: json_u32(base.get("WorldLevel")),
        role_num: json_u32(base.get("RoleNum")),
        sound_box: json_u32(base.get("SoundBox")),
        energy: json_i64(base.get("Energy")).unwrap_or_default(),
        max_energy: json_i64(base.get("MaxEnergy")).unwrap_or(240),
        energy_recover_time_secs: parse_timestamp_secs(base.get("EnergyRecoverTime")),
        store_energy: json_i64(base.get("StoreEnergy")).unwrap_or_default(),
        max_store_energy: json_i64(base.get("MaxStoreEnergy")).unwrap_or(480),
        store_energy_recover_time_secs: parse_timestamp_secs(base.get("StoreEnergyRecoverTime")),
        liveness: json_i64(base.get("Liveness")).unwrap_or_default(),
        max_liveness: json_i64(base.get("LivenessMaxCount")).unwrap_or(100),
        weekly_inst_count: json_i64(base.get("WeeklyInstCount")).unwrap_or_default(),
        battle_pass_level: battle_pass
            .and_then(|bp| json_i64(bp.get("Level")))
            .unwrap_or_default(),
        basic_boxes: parse_u32_map(base.get("BasicBoxes")),
        phantom_boxes: parse_u32_map(base.get("PhantomBoxes")),
    })
}

fn mask_email_or_name(raw: &str) -> String {
    if let Some((local, domain)) = raw.split_once('@') {
        let visible: String = local.chars().take(2).collect();
        format!("{visible}***@{domain}")
    } else {
        raw.to_owned()
    }
}

fn sdk_code(value: &Value) -> Option<i64> {
    value.get("codes").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

fn sdk_error_description(value: &Value) -> String {
    value
        .get("error_description")
        .or_else(|| value.get("msg"))
        .or_else(|| value.get("message"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn is_geetest_trigger(code: Option<i64>, desc: &str) -> bool {
    if matches!(code, Some(41000) | Some(-4)) {
        return true;
    }
    let lower = desc.to_ascii_lowercase();
    desc.contains("校验码")
        || desc.contains("行為驗證")
        || desc.contains("行为验证")
        || lower.contains("captcha")
        || lower.contains("geetest")
}

fn launcher_code(value: &Value) -> Option<i64> {
    value.get("code").and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

fn launcher_message(value: &Value) -> String {
    value
        .get("msg")
        .or_else(|| value.get("message"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn json_string_or_int(obj: &Value, key: &str) -> Option<String> {
    let val = obj.get(key)?;
    match val {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_string_or_int_map(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let val = obj.get(key)?;
    match val {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn json_u32(val: Option<&Value>) -> u32 {
    val.and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    })
    .and_then(|n| u32::try_from(n).ok())
    .unwrap_or_default()
}

fn json_i64(val: Option<&Value>) -> Option<i64> {
    val.and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    })
}

fn parse_timestamp_secs(val: Option<&Value>) -> Option<i64> {
    let ts = json_i64(val)?;
    if ts <= 0 {
        return None;
    }
    // 兼容毫秒与秒级时间戳。
    if ts > 10_000_000_000 {
        Some(ts / 1000)
    } else {
        Some(ts)
    }
}

fn parse_u32_map(val: Option<&Value>) -> BTreeMap<String, u32> {
    let Some(obj) = val.and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    obj.iter()
        .map(|(k, v)| (k.clone(), json_u32(Some(v))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_encoding_matches_kuro_sdk_shuffle_algorithm() {
        // 与 Wuthery/kuro.py `encode_password` 逐字节对齐的黄金测试向量。
        assert_eq!(encode_password("hello123456"), "VsaG8xbGM0MjY=NT");
        assert_eq!(encode_password("a"), "==YQ");
        assert_eq!(encode_password("P@ssw0rd!2026"), "BzUEcwc3QhcmAyMj==Ng");
        assert_eq!(encode_password(""), "");
    }

    #[test]
    fn sdk_md5_sign_matches_kuro_sdk_swap_algorithm() {
        let params = vec![
            ("b".into(), "2".into()),
            ("a".into(), "1".into()),
            ("sign".into(), "ignored".into()),
            ("market".into(), "ignored".into()),
        ];
        let signed = sign_sdk_params(&params, "secret");
        // md5("a=1&b=2&secret") 交换 (1,13)、(5,17)、(7,23)
        let raw: String = Md5::digest(b"a=1&b=2&secret")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut expected = raw.into_bytes();
        expected.swap(1, 13);
        expected.swap(5, 17);
        expected.swap(7, 23);
        assert_eq!(signed, String::from_utf8(expected).unwrap());
    }

    #[test]
    fn email_masking_hides_local_part() {
        assert_eq!(mask_email_or_name("rover@example.com"), "ro***@example.com");
        assert_eq!(mask_email_or_name("a@b.co"), "a***@b.co");
    }

    #[test]
    fn parse_game_login_accepts_camel_case_auto_token() {
        let rsp = json!({
            "codes": 0,
            "sdkuserid": "88990011",
            "code": "auth_code_1",
            "autoToken": "camel_auto_token",
            "email": "rover@example.com"
        });
        let login = parse_game_login(&rsp).expect("驼峰 autoToken 应正常解析");
        assert_eq!(login.sdk_user_id, "88990011");
        assert_eq!(login.code, "auth_code_1");
        assert_eq!(login.auto_token, "camel_auto_token");
        assert_eq!(login.display_name.as_deref(), Some("ro***@example.com"));
    }

    #[test]
    fn overseas_server_id_normalizes_to_lowercase_and_restores_launcher_wire_case() {
        for (canonical, wire) in [
            ("asia", "Asia"),
            ("america", "America"),
            ("europe", "Europe"),
            ("hmt", "HMT"),
            ("sea", "SEA"),
        ] {
            assert_eq!(normalize_overseas_server_id(wire), canonical);
            assert_eq!(normalize_overseas_server_id(canonical), canonical);
            assert_eq!(launcher_region_from_server_id(canonical), wire);
            assert_eq!(launcher_region_from_server_id(wire), wire);
        }
    }
}

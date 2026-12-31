//! `kurohead` 对外服务动作协议与领域 DTO 定义。
//!
//! 全部跨插件调用均通过宿主通用 `PluginServiceRegistry::call` 完成，
//! 下游插件（如 `wuwann` 及后续战双插件）无需在 `Cargo.toml` 中引入任何库洛协议包依赖；
//! 除明确由本人私聊触发的导出动作外，明文凭据绝不出现在任何普通查询响应中。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `kurohead` 底层服务插件的稳定标识。
pub const KUROHEAD_PLUGIN_ID: &str = "kurohead";

/// 跨插件服务动作名称常量。
pub const ACTION_LIST_ACCOUNTS: &str = "kuro.list_accounts";
pub const ACTION_RESOLVE_ACCOUNT: &str = "kuro.resolve_account";
pub const ACTION_LIST_ROLES: &str = "kuro.list_roles";
pub const ACTION_CREATE_LOGIN_URL: &str = "kuro.create_login_url";
pub const ACTION_POST_FORM: &str = "kuro.post_form";
pub const ACTION_GET: &str = "kuro.get";
pub const ACTION_OVERSEAS_ROLE_INFO: &str = "kuro.overseas_role_info";
pub const ACTION_EXPORT_CREDENTIALS: &str = "kuro.export_credentials";
pub const ACTION_WEB_BASE_URL: &str = "kuro.web_base_url";
pub const ACTION_API_BASE_URL: &str = "kuro.api_base_url";

/// 跨插件事件总线主题：库洛网页登录/凭据导入完成后广播给下游业务插件（如鸣潮自动刷新角色面板）。
pub const EVENT_LOGIN_COMPLETED: &str = "kuro.login_completed";

/// 库洛账号所属生态区服。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KuroRegion {
    /// 国服（库街区账号）。
    #[default]
    Cn,
    /// 国际服（库洛海外启动器 SDK 账号）。
    Overseas,
}

impl KuroRegion {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Overseas => "overseas",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Cn => "国服",
            Self::Overseas => "国际服",
        }
    }
}

/// 库洛生态支持的游戏枚举（本期预留战双 `gameId = 2`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KuroGame {
    /// 鸣潮（库街区 `gameId = 3`）。
    WutheringWaves,
    /// 战双帕弥什（库街区 `gameId = 2`）。
    Pgr,
}

impl KuroGame {
    /// 支持统一每日签到的全部库洛游戏列表（后续新游直接在此追加）。
    pub const ALL: &'static [Self] = &[Self::WutheringWaves, Self::Pgr];

    /// 库街区上游接口使用的数字 `gameId`。
    #[must_use]
    pub const fn game_id(self) -> u32 {
        match self {
            Self::WutheringWaves => 3,
            Self::Pgr => 2,
        }
    }

    /// 紧凑英文短码（用于数据库与接口参数）。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WutheringWaves => "ww",
            Self::Pgr => "pgr",
        }
    }

    /// 中文展示名称。
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::WutheringWaves => "鸣潮",
            Self::Pgr => "战双帕弥什",
        }
    }
}

/// 库洛账号凭据托管状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KuroAccountStatus {
    /// 凭据有效，可用于授权查询。
    Active,
    /// 经上游确认失效并已回收私钥，需重新登录。
    Invalid,
}

/// 脱敏后的库洛账号摘要（不含任何明文凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KuroAccountSummary {
    pub kuro_user_id: String,
    #[serde(default)]
    pub region: KuroRegion,
    pub display_name: Option<String>,
    pub status: KuroAccountStatus,
    pub updated_at_ms: i64,
}

/// 库洛角色摘要（跨国服/国际服、鸣潮/战双共用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KuroRoleSummary {
    pub game: KuroGame,
    pub role_id: String,
    pub role_name: String,
    pub server_id: Option<String>,
    pub server_name: Option<String>,
    pub level: u32,
    pub world_level: u32,
    pub kuro_user_id: Option<String>,
}

/// 库街区授权请求所需的鉴权头注入模式（明文密钥严格由 `kurohead` 内部注入）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KuroAuthMode {
    /// 仅注入 `token` + `devCode` + `did`。
    AccountToken,
    /// 注入 `did` + 角色临时令牌 `b-at`（自动代申请 `/aki/roleBox/requestToken`）。
    RoleAccessToken,
    /// 同时注入 `token` + `devCode` + `did` + `b-at`。
    AccountAndRoleToken,
}

/// 请求生成一次性 Web 登录链接的参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KuroLoginTicketRequest {
    pub user_id: i64,
    #[serde(default)]
    pub preferred_game: Option<KuroGame>,
    #[serde(default)]
    pub notification_target_json: Option<String>,
}

/// 生成的 Web 登录链接。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KuroLoginUrl {
    pub url: String,
    pub expires_at_ms: i64,
    /// 本次是否复用了该用户 10 分钟内仍有效且未失败的链接。
    #[serde(default)]
    pub reused: bool,
}

/// 跨插件读取统一外部网页基址的响应（供鸣潮抽卡登录、抓包上传等页面共用 `kurohead` 反代域名）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebBaseUrlResponse {
    pub base_url: String,
}

/// 跨插件读取库街区上游 API 地址（含代理网关）的响应，供下游插件公开接口自动继承。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiBaseUrlResponse {
    pub base_url: String,
}

/// 网页登录或凭据导入完成后通过宿主事件总线发出的脱敏通知载荷（不含任何明文凭据）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KuroLoginCompletedEvent {
    pub user_id: i64,
    pub region: KuroRegion,
    pub kuro_user_id: String,
    #[serde(default)]
    pub preferred_game: Option<KuroGame>,
    #[serde(default)]
    pub ww_roles: Vec<KuroRoleSummary>,
    #[serde(default)]
    pub pgr_roles: Vec<KuroRoleSummary>,
    #[serde(default)]
    pub notification_target_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListAccountsRequest {
    pub user_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListAccountsResponse {
    pub accounts: Vec<KuroAccountSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveAccountRequest {
    pub user_id: i64,
    #[serde(default)]
    pub kuro_user_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveAccountResponse {
    pub kuro_user_id: String,
    #[serde(default)]
    pub region: KuroRegion,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListRolesRequest {
    pub user_id: i64,
    #[serde(default)]
    pub kuro_user_id: Option<String>,
    pub game: KuroGame,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListRolesResponse {
    pub kuro_user_id: String,
    pub roles: Vec<KuroRoleSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedPostFormRequest {
    pub user_id: i64,
    #[serde(default)]
    pub kuro_user_id: Option<String>,
    pub path: String,
    pub auth: KuroAuthMode,
    #[serde(default)]
    pub role_id: Option<String>,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub extra_headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedGetRequest {
    pub user_id: i64,
    #[serde(default)]
    pub kuro_user_id: Option<String>,
    pub path: String,
    pub auth: KuroAuthMode,
    #[serde(default)]
    pub role_id: Option<String>,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub extra_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedResponse {
    pub kuro_user_id: String,
    pub data: Value,
}

/// 查询国际服启动器角色实时数据的请求参数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverseasRoleInfoRequest {
    pub user_id: i64,
    #[serde(default)]
    pub kuro_user_id: Option<String>,
    pub role_id: String,
    pub server_id: String,
}

/// 国际服启动器 `queryRole` 返回的规范化角色实时快照（供体力、每日、基础信息共用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverseasRoleInfo {
    pub role_id: String,
    pub server_id: String,
    pub name: String,
    pub create_time_secs: Option<i64>,
    pub active_days: u32,
    pub level: u32,
    pub world_level: u32,
    pub role_num: u32,
    pub sound_box: u32,
    pub energy: i64,
    pub max_energy: i64,
    pub energy_recover_time_secs: Option<i64>,
    pub store_energy: i64,
    pub max_store_energy: i64,
    pub store_energy_recover_time_secs: Option<i64>,
    pub liveness: i64,
    pub max_liveness: i64,
    pub weekly_inst_count: i64,
    pub battle_pass_level: i64,
    pub basic_boxes: BTreeMap<String, u32>,
    pub phantom_boxes: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverseasRoleInfoResponse {
    pub kuro_user_id: String,
    pub info: OverseasRoleInfo,
}

/// 仅限私聊触发的本人跨设备迁移凭据导出请求。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportCredentialsRequest {
    pub user_id: i64,
    #[serde(default)]
    pub kuro_user_id: Option<String>,
}

/// 导出的单条可粘贴凭据（国服为 `token, did`，国际服为 `auto_token, did`，绝不含密码）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCredential {
    pub kuro_user_id: String,
    pub region: KuroRegion,
    pub display_name: Option<String>,
    /// 国服为库街区 `token`，国际服为启动器 `auto_token`。
    pub credential: String,
    pub did: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportCredentialsResponse {
    pub credentials: Vec<ExportedCredential>,
}

/// 社区每日任务的执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BbsTaskStatus {
    Success,
    AlreadySigned,
    Unauthorized,
    RateLimited,
    Failed,
}

/// 库街区社区每日任务执行结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunBbsTasksResponse {
    pub kuro_user_id: String,
    pub sign_date: String,
    pub status: BbsTaskStatus,
    pub reward_text: Option<String>,
    pub detail: String,
}

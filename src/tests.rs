use std::collections::HashMap;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU8, Ordering},
};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use nuono_host_ext::PluginRole;
use nuono_plugin::{
    Database, Plugin, PluginSecretStore, PluginServiceError, PluginServiceRegistry,
    PluginServiceResult,
    domain::{BotIdentity, IdentityKind, IdentityRef, IdentityScheme, Platform},
};
use nuono_plugin_orm::sea_orm::{ConnectionTrait, DbBackend, Statement};
use nuono_storage::portable;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::KuroheadPlugin;
use crate::database::KuroheadRepository;
use crate::http_pool::KuroTransport;
use crate::overseas::{OverseasGeetestPayload, OverseasTransport};
use crate::protocol::{
    ACTION_CREATE_LOGIN_URL, ACTION_EXPORT_CREDENTIALS, ACTION_LIST_ACCOUNTS, ACTION_LIST_ROLES,
    ACTION_OVERSEAS_ROLE_INFO, ACTION_POST_FORM, AuthorizedPostFormRequest, AuthorizedResponse,
    ExportCredentialsRequest, ExportCredentialsResponse, KUROHEAD_PLUGIN_ID, KuroAccountStatus,
    KuroAuthMode, KuroGame, KuroLoginTicketRequest, KuroLoginUrl, KuroRegion, ListAccountsRequest,
    ListAccountsResponse, ListRolesRequest, ListRolesResponse, OverseasRoleInfoRequest,
    OverseasRoleInfoResponse,
};
use crate::provider::{KuroheadService, OverseasWebLoginOutcome};

const TEST_PASSWORD: &str = "kurohead-test-password-123";

async fn register_kurohead_storage(host: &nuono_storage::Database) {
    let plugin = KuroheadPlugin;
    let desc = plugin.describe();
    host.sync_plugin(&desc.id, &desc.version, &json!({}))
        .await
        .expect("注册 kurohead 插件元数据");
    host.register_plugin_storage(
        &desc.id,
        &desc.version,
        &desc
            .effective_storage_declaration()
            .expect("校验 kurohead 存储清单"),
    )
    .await
    .expect("执行 kurohead 基线迁移");
    assert!(
        desc.account_merge.is_some(),
        "kurohead 必须声明账号合并参与者"
    );
    let _ = nuono_app::account_merge::register_account_merge_participant(
        &desc.id,
        crate::database::merge::participant(),
    );
}

fn plugin_db(host: &nuono_storage::Database) -> Database {
    Database::for_plugin(host.clone(), KUROHEAD_PLUGIN_ID)
}

fn plugin_secrets(host: &nuono_storage::Database) -> PluginSecretStore {
    PluginSecretStore::new(host.clone(), KUROHEAD_PLUGIN_ID, vec![])
}

/// 国际服 SDK & 启动器模拟传输桩：支持验证 41000 极验流程、令牌过期自动续期与彻底失效回收。
#[derive(Default)]
struct MockOverseasTransport {
    /// 0=正常, 1=首次 emailPwd 要求极验(无 geetest 参数时返回 41000), 2=auto_login 失效
    mode: AtomicU8,
    /// 当前有效的 access_token（用于模拟旧令牌过期、续期后换新令牌）。
    valid_access_token: Mutex<String>,
    /// 记录已调用的接口路径。
    calls: Mutex<Vec<String>>,
}

impl MockOverseasTransport {
    fn new(initial_access: &str) -> Self {
        Self {
            mode: AtomicU8::new(0),
            valid_access_token: Mutex::new(initial_access.to_owned()),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn set_valid_access_token(&self, token: &str) {
        *self.valid_access_token.lock().unwrap() = token.to_owned();
    }

    fn call_count(&self, path: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.as_str() == path)
            .count()
    }
}

#[async_trait]
impl OverseasTransport for MockOverseasTransport {
    async fn post_sdk_form(
        &self,
        path: &str,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        self.calls.lock().unwrap().push(path.to_owned());
        let map: HashMap<String, String> = body.into_iter().collect();
        match path {
            "/sdkcom/v2/login/emailPwd.lg" => {
                if self.mode.load(Ordering::SeqCst) == 1 && !map.contains_key("geetestLotNumber") {
                    return Ok(json!({
                        "codes": 41000,
                        "error_description": "需要进行行为验证"
                    }));
                }
                Ok(json!({
                    "codes": 0,
                    "sdkuserid": "88990011",
                    "code": "auth_code_initial",
                    "auto_token": "auto_tok_v1",
                    "email": "rover@example.com"
                }))
            }
            "/sdkcom/v2/login/auto.lg" => {
                if self.mode.load(Ordering::SeqCst) == 2 {
                    return Ok(json!({
                        "codes": 10002,
                        "error_description": "auto token expired"
                    }));
                }
                Ok(json!({
                    "codes": 0,
                    "sdkuserid": "88990011",
                    "code": "auth_code_refreshed",
                    "auto_token": "auto_tok_v2",
                    "email": "rover@example.com"
                }))
            }
            "/sdkcom/v2/auth/getToken.lg" => {
                let token = if map.get("code").map(String::as_str) == Some("auth_code_refreshed") {
                    let next = "os_access_v2".to_owned();
                    *self.valid_access_token.lock().unwrap() = next.clone();
                    next
                } else {
                    let first = "os_access_v1".to_owned();
                    *self.valid_access_token.lock().unwrap() = first.clone();
                    first
                };
                Ok(json!({
                    "codes": 0,
                    "access_token": token,
                    "expires_in": 3600
                }))
            }
            "/sdkcom/v2/user/oauth/code/generate.lg" => {
                let supplied = map.get("access_token").cloned().unwrap_or_default();
                let current = self.valid_access_token.lock().unwrap().clone();
                if supplied != current {
                    return Ok(json!({
                        "codes": 10009,
                        "error_description": "access token expired"
                    }));
                }
                Ok(json!({
                    "codes": 0,
                    "oauthCode": format!("oauth_for_{supplied}")
                }))
            }
            other => Err(PluginServiceError::upstream(
                format!("未模拟的国际服 SDK 接口: {other}"),
                None,
            )),
        }
    }

    async fn post_launcher_json(&self, path: &str, body: Value) -> PluginServiceResult<Value> {
        self.calls.lock().unwrap().push(path.to_owned());
        match path {
            "/game/queryPlayerInfo" => Ok(json!({
                "code": 0,
                "data": {
                    "Asia": serde_json::to_string(&json!({
                        "roleId": 900112233,
                        "roleName": "OverseasRover",
                        "level": 75,
                        "sex": 1,
                        "headPhoto": 1001
                    })).unwrap(),
                    "Europe": serde_json::to_string(&json!({
                        "roleId": 600445566,
                        "roleName": "EuroRover",
                        "level": 40,
                        "sex": 0,
                        "headPhoto": 1002
                    })).unwrap()
                }
            })),
            "/game/queryRole" => {
                let region = body.get("region").and_then(Value::as_str).unwrap_or("Asia");
                let role_json = serde_json::to_string(&json!({
                    "Base": {
                        "Name": "OverseasRover",
                        "Id": 900112233,
                        "CreatTime": 1716422400,
                        "ActiveDays": 128,
                        "Level": 75,
                        "WorldLevel": 8,
                        "RoleNum": 24,
                        "SoundBox": 110,
                        "Energy": 188,
                        "MaxEnergy": 240,
                        "StoreEnergy": 210,
                        "MaxStoreEnergy": 480,
                        "EnergyRecoverTime": 1800000000,
                        "StoreEnergyRecoverTime": 1800010000,
                        "Liveness": 80,
                        "LivenessMaxCount": 100,
                        "WeeklyInstCount": 1,
                        "BasicBoxes": { "1": 10, "2": 20, "3": 5, "4": 2 },
                        "PhantomBoxes": { "1": 3, "2": 4, "3": 1 }
                    },
                    "BattlePass": {
                        "Level": 52
                    }
                }))
                .unwrap();
                Ok(json!({
                    "code": 0,
                    "data": {
                        region: role_json
                    }
                }))
            }
            other => Err(PluginServiceError::upstream(
                format!("未模拟的国际服启动器接口: {other}"),
                None,
            )),
        }
    }
}

/// 模拟传输模式：0 正常，1 触发 220 失效，2 触发限流，3 触发上游网络错误。
#[derive(Default)]
struct MockKuroTransport {
    mode: AtomicU8,
    calls: Mutex<Vec<String>>,
    extra_responses: Mutex<HashMap<String, Value>>,
}

impl MockKuroTransport {
    fn set_mode(&self, mode: u8) {
        self.mode.store(mode, Ordering::SeqCst);
    }

    fn call_count(&self, path: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|p| p.as_str() == path)
            .count()
    }
}

#[async_trait]
impl KuroTransport for MockKuroTransport {
    async fn post_form(
        &self,
        path: &str,
        _headers: Vec<(String, String)>,
        body: Vec<(String, String)>,
    ) -> PluginServiceResult<Value> {
        self.calls.lock().unwrap().push(path.to_owned());
        if let Some(custom) = self.extra_responses.lock().unwrap().get(path).cloned() {
            return Ok(custom);
        }
        match self.mode.load(Ordering::SeqCst) {
            1 => return Ok(json!({ "code": 220, "msg": "登录已过期，请重新登录" })),
            2 => {
                return Err(PluginServiceError::rate_limited(
                    "库街区触发风控限流",
                    Some(5_000),
                ));
            }
            3 => {
                return Err(PluginServiceError::upstream("库街区请求超时", None));
            }
            _ => {}
        }
        let body_map: HashMap<String, String> = body.into_iter().collect();
        match path {
            "/gamer/role/list" => {
                let game_id = body_map.get("gameId").map(String::as_str).unwrap_or("3");
                if game_id == "3" {
                    Ok(json!({
                        "code": 200,
                        "msg": "ok",
                        "data": [{
                            "roleId": "100123456",
                            "roleName": "漂泊者",
                            "serverId": "76402e5b20be2c39f095a152090afddc",
                            "serverName": "鸣潮",
                            "level": 80,
                            "worldLevel": 8,
                            "userId": "kuro_u_9988"
                        }]
                    }))
                } else {
                    Ok(json!({
                        "code": 200,
                        "msg": "ok",
                        "data": [{
                            "roleId": "200654321",
                            "roleName": "指挥官",
                            "serverId": "1000",
                            "serverName": "星火服",
                            "level": 120,
                            "worldLevel": 0,
                            "userId": "kuro_u_9988"
                        }]
                    }))
                }
            }
            "/encourage/level/getTaskProcess" => Ok(json!({
                "code": 200,
                "data": {
                    "dailyTask": [
                        { "remark": "用户签到", "completeTimes": 0, "needActionTimes": 1 },
                        { "remark": "浏览3篇帖子", "completeTimes": 0, "needActionTimes": 3 },
                        { "remark": "点赞5次", "completeTimes": 0, "needActionTimes": 2 },
                        { "remark": "分享1次帖子", "completeTimes": 0, "needActionTimes": 1 }
                    ]
                }
            })),
            "/forum/list" => Ok(json!({
                "code": 200,
                "data": {
                    "postList": [
                        { "postId": "p1", "userId": "101" },
                        { "postId": "p2", "userId": "102" },
                        { "postId": "p3", "userId": "103" }
                    ]
                }
            })),
            "/user/signIn"
            | "/forum/getPostDetail"
            | "/forum/like"
            | "/encourage/level/shareTask" => Ok(json!({ "code": 200, "msg": "ok", "data": {} })),
            "/encourage/signIn/initSignInV2" => Ok(json!({
                "code": 200,
                "data": {
                    "isSigIn": false,
                    "sigInNum": 1,
                    "omissionNnm": 2,
                    "signInGoodsConfigs": [
                        { "goodsName": "星声", "goodsNum": 40 }
                    ]
                }
            })),
            "/encourage/signIn/v2" | "/encourage/signIn/reSignInV2" => {
                Ok(json!({ "code": 200, "msg": "ok", "data": {} }))
            }
            other => Err(PluginServiceError::upstream(
                format!("未模拟的测试路径: {other}"),
                None,
            )),
        }
    }

    async fn get(&self, path: &str, _headers: Vec<(String, String)>) -> PluginServiceResult<Value> {
        self.calls.lock().unwrap().push(path.to_owned());
        Ok(json!({ "code": 200, "data": {} }))
    }
}

#[tokio::test]
async fn dual_db_schema_constraints_and_portable_roundtrip() {
    let plugin = KuroheadPlugin;
    let desc = plugin.describe();
    assert_eq!(desc.id, KUROHEAD_PLUGIN_ID);
    assert_eq!(desc.plugin_role, PluginRole::Service);
    assert!(desc.required_dependencies.is_empty());
    assert!(desc.optional_dependencies.is_empty());
    nuono_plugin::config_validation::validate_config_fields(&desc.config_fields).unwrap();

    let pg_sql = include_str!("database/schema_postgres.sql");
    let sqlite_sql = include_str!("database/schema_sqlite.sql");
    for (name, sql) in [("postgres", pg_sql), ("sqlite", sqlite_sql)] {
        assert!(
            !sql.to_ascii_lowercase().contains("references nuono_"),
            "{name} schema 禁止声明指向 nuono_* 核心表的 SQL 硬外键"
        );
        assert!(
            !sql.contains("TIMESTAMP"),
            "{name} schema 禁止使用 TIMESTAMP，必须统一使用 BIGINT/INTEGER 毫秒时间戳"
        );
    }

    let host = nuono_storage::test_support::test_db(2).await;
    register_kurohead_storage(&host).await;
    let repo = KuroheadRepository::new(plugin_db(&host));

    let (acc, _) = repo
        .upsert_account(
            42,
            KuroRegion::Cn,
            "kuro_portable_1",
            Some("测试漂泊者"),
            "tk_1",
            "dk_1",
            None,
        )
        .await
        .unwrap();
    assert_eq!(acc.user_id, 42);
    assert_eq!(acc.status, KuroAccountStatus::Active);

    let schema = portable::registered_schema(host.orm()).await.unwrap();
    let image = portable::export(host.orm(), &schema).await.unwrap();
    assert!(
        image
            .tables
            .iter()
            .any(|t| t.definition.name == "kuro_accounts" && !t.rows.is_empty()),
        "导出镜像缺少 kuro_accounts 数据"
    );

    let mut options = nuono_plugin_orm::sea_orm::ConnectOptions::new("sqlite::memory:");
    options
        .min_connections(1)
        .max_connections(1)
        .map_sqlx_sqlite_opts(|opts| opts.foreign_keys(true));
    let target_sqlite = nuono_plugin_orm::sea_orm::Database::connect(options)
        .await
        .unwrap();
    portable::import(&target_sqlite, &schema, &image)
        .await
        .unwrap();
    portable::verify(&target_sqlite, &schema, &image)
        .await
        .unwrap();
    let returned = portable::export(&target_sqlite, &schema).await.unwrap();
    let mut expected_sqlite = image.clone();
    expected_sqlite.deployment.as_mut().unwrap().source_backend = "sqlite".into();
    assert_eq!(returned, expected_sqlite);

    if host.backend() == DbBackend::Postgres {
        let db_name: String = host
            .orm()
            .query_one_raw(Statement::from_string(
                DbBackend::Postgres,
                "SELECT current_database() AS name",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "name")
            .unwrap();
        assert!(db_name.starts_with("nuono_test_"));
        host.orm()
            .execute_unprepared("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            .await
            .unwrap();
        portable::import(host.orm(), &schema, &returned)
            .await
            .unwrap();
        portable::verify(host.orm(), &schema, &returned)
            .await
            .unwrap();
        let pg_roundtrip = portable::export(host.orm(), &schema).await.unwrap();
        assert_eq!(pg_roundtrip, image);
    }

    host.shutdown().await.unwrap();
}

#[tokio::test]
async fn branch_c_account_merge_deduplicates_external_kuro_user_id() {
    let host = nuono_storage::test_support::test_db(4).await;
    register_kurohead_storage(&host).await;
    let repo = KuroheadRepository::new(plugin_db(&host));

    let platform_identity = IdentityRef::new(
        Platform::OneBot,
        IdentityKind::User,
        IdentityScheme::Native,
        "shadow_qq_99001",
        None::<String>,
    )
    .unwrap();
    let shadow_access = host
        .resolve_plugin_identity(&platform_identity)
        .await
        .unwrap();
    let shadow_user_id = shadow_access.active_user_id().unwrap();

    let registered = host
        .create_user(nuono_storage::db::NewUser {
            username: "kurohead_merge_target".into(),
            email: None,
            password: TEST_PASSWORD.into(),
            role: "user".into(),
            status: "active".into(),
            email_verified: false,
        })
        .await
        .unwrap();
    let target_user_id = registered.id;
    assert_ne!(shadow_user_id, target_user_id);

    repo.upsert_account(
        target_user_id,
        KuroRegion::Cn,
        "kuro_dup_1",
        Some("旧失效"),
        "dst_old_tk",
        "dst_old_dk",
        None,
    )
    .await
    .unwrap();
    repo.mark_account_invalid(target_user_id, "kuro_dup_1")
        .await
        .unwrap();
    repo.upsert_account(
        shadow_user_id,
        KuroRegion::Cn,
        "kuro_dup_1",
        Some("占位有效"),
        "src_win_tk",
        "src_win_dk",
        None,
    )
    .await
    .unwrap();

    repo.upsert_account(
        shadow_user_id,
        KuroRegion::Cn,
        "kuro_dup_2",
        Some("占位较旧"),
        "src_old_tk",
        "src_old_dk",
        None,
    )
    .await
    .unwrap();
    host.orm()
        .execute_raw(Statement::from_sql_and_values(
            host.backend(),
            "UPDATE kuro_accounts SET updated_at_ms = 1000 WHERE user_id = $1 AND kuro_user_id = 'kuro_dup_2'",
            [shadow_user_id.into()],
        ))
        .await
        .unwrap();
    repo.upsert_account(
        target_user_id,
        KuroRegion::Cn,
        "kuro_dup_2",
        Some("目标较新"),
        "dst_win_tk",
        "dst_win_dk",
        None,
    )
    .await
    .unwrap();
    host.orm()
        .execute_raw(Statement::from_sql_and_values(
            host.backend(),
            "UPDATE kuro_accounts SET updated_at_ms = 9000 WHERE user_id = $1 AND kuro_user_id = 'kuro_dup_2'",
            [target_user_id.into()],
        ))
        .await
        .unwrap();

    repo.upsert_account(
        shadow_user_id,
        KuroRegion::Cn,
        "kuro_only_src",
        Some("仅占位账号"),
        "src_only_tk",
        "src_only_dk",
        None,
    )
    .await
    .unwrap();

    let session_token = "kurohead-branch-c-token";
    let session_hex: String = Sha256::digest(session_token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let session_key = format!("auth_session_{session_hex}");
    host.create_session_for_verified_user(
        &registered,
        &session_key,
        Utc::now() + Duration::hours(1),
    )
    .await
    .unwrap();
    let bot = BotIdentity::new(
        "kurohead-test",
        IdentityRef::new(
            Platform::OneBot,
            IdentityKind::Bot,
            IdentityScheme::Native,
            "bot_1",
            None::<String>,
        )
        .unwrap(),
        None,
    )
    .unwrap();
    let issued = host
        .begin_platform_binding(target_user_id, Some(bot.clone()), session_token, None)
        .await
        .unwrap();
    assert!(
        host.observe_platform_binding(
            issued.command.strip_prefix("nuono 绑定 ").unwrap(),
            &bot,
            &platform_identity
        )
        .await
        .unwrap()
    );
    let candidate = host
        .platform_binding(target_user_id, &issued.request.id, session_token)
        .await
        .unwrap();
    host.confirm_platform_binding_with_claim(
        target_user_id,
        &candidate.id,
        session_token,
        candidate.candidate.unwrap().revision.parse().unwrap(),
        candidate.data_claim_digest.as_deref(),
    )
    .await
    .unwrap();

    assert!(repo.list_accounts(shadow_user_id).await.unwrap().is_empty());
    let merged_accounts = repo.list_accounts(target_user_id).await.unwrap();
    assert_eq!(merged_accounts.len(), 3);

    let dup1 = merged_accounts
        .iter()
        .find(|a| a.kuro_user_id == "kuro_dup_1")
        .unwrap();
    assert_eq!(dup1.status, KuroAccountStatus::Active);
    assert_eq!(dup1.token_secret_key, "src_win_tk");

    let dup2 = merged_accounts
        .iter()
        .find(|a| a.kuro_user_id == "kuro_dup_2")
        .unwrap();
    assert_eq!(dup2.token_secret_key, "dst_win_tk");

    let only_src = merged_accounts
        .iter()
        .find(|a| a.kuro_user_id == "kuro_only_src")
        .unwrap();
    assert_eq!(only_src.token_secret_key, "src_only_tk");

    host.shutdown().await.unwrap();
}

#[tokio::test]
async fn service_bus_distinguishes_unauthorized_rate_limit_and_network_errors() {
    let host = nuono_storage::test_support::test_db(2).await;
    register_kurohead_storage(&host).await;
    let repo = KuroheadRepository::new(plugin_db(&host));
    let secrets = plugin_secrets(&host);
    let transport = Arc::new(MockKuroTransport::default());
    let service = Arc::new(KuroheadService::new(
        repo.clone(),
        secrets.clone(),
        transport.clone(),
        Arc::new(MockOverseasTransport::default()),
        "http://127.0.0.1:9923",
    ));
    let registry = PluginServiceRegistry::new();
    registry.register(KUROHEAD_PLUGIN_ID, service.clone());

    let user = host
        .create_user(nuono_storage::db::NewUser {
            username: "kurohead_220_user".into(),
            email: None,
            password: TEST_PASSWORD.into(),
            role: "user".into(),
            status: "active".into(),
            email_verified: false,
        })
        .await
        .unwrap();

    // 验证通过通用总线生成短路径登录链接指向 /i/<12位短码>，并在 10 分钟内复用。
    let login_url: KuroLoginUrl = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            ACTION_CREATE_LOGIN_URL,
            &KuroLoginTicketRequest {
                user_id: user.id,
                preferred_game: Some(KuroGame::WutheringWaves),
                notification_target_json: None,
            },
        )
        .await
        .unwrap();
    let ticket_prefix = "http://127.0.0.1:9923/i/";
    assert!(
        login_url.url.starts_with(ticket_prefix),
        "{}",
        login_url.url
    );
    assert!(!login_url.url.contains("?ticket="));
    assert!(!login_url.url.contains("&game="));
    assert!(!login_url.reused);
    let first_code = login_url.url.strip_prefix(ticket_prefix).unwrap();
    assert_eq!(first_code.len(), 12);

    // 未登录、未失败时再次请求必须复用同一链接。
    let reused_url: KuroLoginUrl = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            ACTION_CREATE_LOGIN_URL,
            &KuroLoginTicketRequest {
                user_id: user.id,
                preferred_game: Some(KuroGame::WutheringWaves),
                notification_target_json: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(reused_url.url, login_url.url);
    assert!(reused_url.reused);

    // 模拟一次登录失败：原票据网页端仍可继续重试，但回聊天重发登录指令必须销毁旧票据并换发新链接。
    repo.mark_ticket_failed(first_code).await;
    assert!(repo.load_login_ticket(first_code).await.is_ok());
    let rotated_url: KuroLoginUrl = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            ACTION_CREATE_LOGIN_URL,
            &KuroLoginTicketRequest {
                user_id: user.id,
                preferred_game: Some(KuroGame::WutheringWaves),
                notification_target_json: None,
            },
        )
        .await
        .unwrap();
    assert_ne!(rotated_url.url, login_url.url);
    assert!(!rotated_url.reused);
    assert!(repo.load_login_ticket(first_code).await.is_err());

    // 验证跨插件统一读取外部基址动作。
    let web_base: crate::protocol::WebBaseUrlResponse = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            crate::protocol::ACTION_WEB_BASE_URL,
            &serde_json::json!({}),
        )
        .await
        .unwrap();
    assert_eq!(web_base.base_url, "http://127.0.0.1:9923");

    service
        .import_token_for_user(user.id, "secret-token-xyz", Some("SECRET-DID-XYZ"), None)
        .await
        .unwrap();
    let before = repo
        .find_account(user.id, "kuro_u_9988")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before.status, KuroAccountStatus::Active);

    // 验证总线列账号响应中绝不泄露明文 token 或 did。
    let accounts_raw = registry
        .call(
            KUROHEAD_PLUGIN_ID,
            ACTION_LIST_ACCOUNTS,
            serde_json::to_value(ListAccountsRequest { user_id: user.id }).unwrap(),
        )
        .await
        .unwrap();
    let serialized = accounts_raw.to_string();
    assert!(!serialized.contains("secret-token-xyz"));
    assert!(!serialized.contains("SECRET-DID-XYZ"));
    let parsed_accounts: ListAccountsResponse = serde_json::from_value(accounts_raw).unwrap();
    assert_eq!(parsed_accounts.accounts.len(), 1);

    // 1. 限流返回 RateLimited（不回收凭据、不误判 Unauthorized）。
    transport.set_mode(2);
    let limited = registry
        .call_typed::<_, AuthorizedResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_POST_FORM,
            &AuthorizedPostFormRequest {
                user_id: user.id,
                kuro_user_id: Some("kuro_u_9988".into()),
                path: "/user/signIn".into(),
                auth: KuroAuthMode::AccountToken,
                role_id: None,
                server_id: None,
                extra_headers: vec![],
                body: vec![],
            },
        )
        .await
        .unwrap_err();
    assert!(limited.is_rate_limited());
    assert!(!limited.is_unauthorized());
    assert_eq!(
        repo.find_account(user.id, "kuro_u_9988")
            .await
            .unwrap()
            .unwrap()
            .status,
        KuroAccountStatus::Active
    );

    // 2. 普通上游网络错误返回 Upstream（不回收凭据、不误判 Unauthorized）。
    transport.set_mode(3);
    let net_err = registry
        .call_typed::<_, ListRolesResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_LIST_ROLES,
            &ListRolesRequest {
                user_id: user.id,
                kuro_user_id: Some("kuro_u_9988".into()),
                game: KuroGame::WutheringWaves,
            },
        )
        .await
        .unwrap_err();
    assert!(!net_err.is_unauthorized());
    assert!(!net_err.is_rate_limited());
    assert!(matches!(net_err, PluginServiceError::Upstream { .. }));
    assert_eq!(
        repo.find_account(user.id, "kuro_u_9988")
            .await
            .unwrap()
            .unwrap()
            .status,
        KuroAccountStatus::Active
    );

    // 3. 上游 `/gamer/role/list` 返回 220 -> 返回 Unauthorized、标记 invalid 并擦除私有密钥。
    transport.set_mode(1);
    let unauth = registry
        .call_typed::<_, ListRolesResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_LIST_ROLES,
            &ListRolesRequest {
                user_id: user.id,
                kuro_user_id: Some("kuro_u_9988".into()),
                game: KuroGame::WutheringWaves,
            },
        )
        .await
        .unwrap_err();
    assert!(unauth.is_unauthorized());
    assert_eq!(
        unauth,
        PluginServiceError::unauthorized("库街区角色列表接口返回 220，凭据已失效", Some(220))
    );

    let after = repo
        .find_account(user.id, "kuro_u_9988")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.status, KuroAccountStatus::Invalid);
    assert!(after.invalidated_at_ms.is_some());
    assert!(
        secrets
            .get_private(&before.token_secret_key)
            .await
            .unwrap()
            .is_none(),
        "确认 220 后必须删除 kurohead 私有 token"
    );
    assert!(
        secrets
            .get_private(&before.did_secret_key)
            .await
            .unwrap()
            .is_none(),
        "确认 220 后必须删除 kurohead 私有 did"
    );

    // 失效后再次调用应直接返回 Unauthorized，不再打上游接口。
    let before_calls = transport.call_count("/gamer/role/list");
    let retry_err = registry
        .call_typed::<_, ListRolesResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_LIST_ROLES,
            &ListRolesRequest {
                user_id: user.id,
                kuro_user_id: Some("kuro_u_9988".into()),
                game: KuroGame::WutheringWaves,
            },
        )
        .await
        .unwrap_err();
    assert!(retry_err.is_unauthorized());
    assert_eq!(transport.call_count("/gamer/role/list"), before_calls);

    // 退出解绑应删除账号记录。
    assert!(
        service
            .logout_account(user.id, "kuro_u_9988")
            .await
            .unwrap()
    );
    assert!(repo.list_accounts(user.id).await.unwrap().is_empty());

    host.shutdown().await.unwrap();
}

#[tokio::test]
async fn mount_exposes_commands_web_router_and_service_bus() {
    let host = nuono_plugin_test::TestHost::with_sqlite().await.unwrap();
    let mounted = host.mount(&KuroheadPlugin, json!({})).await.unwrap();

    assert!(mounted.context().has_service(KUROHEAD_PLUGIN_ID));
    assert_eq!(mounted.mounted().commands.len(), 3);
    let router = mounted
        .mounted()
        .web_router
        .as_ref()
        .expect("kurohead 必须挂载 Web 路由器");
    assert_eq!(router.routes().len(), 9);

    let bg_req = nuono_plugin::PluginWebRequest::new(http::Method::GET, "/i/login/bg.jpg");
    match router.handle(&bg_req).await {
        nuono_plugin::PluginWebResponse::Http {
            status,
            headers,
            body,
        } => {
            assert_eq!(status, 200);
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == "content-type" && v == "image/jpeg")
            );
            assert!(body.starts_with(&[0xFF, 0xD8, 0xFF]));
        }
        other => panic!("背景图路由应返回 200 JPEG，实际: {other:?}"),
    }

    let bad_req = nuono_plugin::PluginWebRequest::new(http::Method::GET, "/i/invalid");
    match router.handle(&bad_req).await {
        nuono_plugin::PluginWebResponse::Http {
            status,
            headers,
            body,
        } => {
            assert_eq!(status, 400);
            assert!(
                headers
                    .iter()
                    .any(|(k, v)| k == "content-type" && v.starts_with("text/html"))
            );
            let html = String::from_utf8(body).unwrap();
            assert!(html.contains("链接已失效"));
        }
        other => panic!("无效票据应返回 400 失效提示页，实际: {other:?}"),
    }

    mounted.shutdown().await.unwrap();
    host.shutdown().await.unwrap();
}

#[test]
fn login_base_url_prefers_physical_lan_ipv4_avoids_tun_and_falls_back_to_loopback() {
    use std::net::IpAddr;

    // 真实场景：代理虚拟隧道 utun4 (10.222.222.1) 与 Fake-IP (198.18.0.1) 同时存在时，必须选中物理局域网 en1 (192.168.1.230)。
    let mac_with_tun = crate::provider::select_lan_base_url(
        [
            ("lo0", "127.0.0.1".parse::<IpAddr>().unwrap()),
            ("utun4", "10.222.222.1".parse().unwrap()),
            ("utun9", "198.18.0.1".parse().unwrap()),
            ("docker0", "172.17.0.1".parse().unwrap()),
            ("en1", "192.168.1.230".parse().unwrap()),
        ],
        9923,
    );
    assert_eq!(mac_with_tun, "http://192.168.1.230:9923");

    // 多个真实物理网卡同时存在时，192.168/16 优先于 10/8 与公网地址。
    let selected = crate::provider::select_lan_base_url(
        [
            ("lo0", "127.0.0.1".parse::<IpAddr>().unwrap()),
            ("lo0", "::1".parse().unwrap()),
            ("en0", "169.254.10.20".parse().unwrap()),
            ("eth0", "203.0.113.10".parse().unwrap()),
            ("eth1", "10.0.0.8".parse().unwrap()),
            ("en1", "192.168.1.25".parse().unwrap()),
        ],
        9923,
    );
    assert_eq!(selected, "http://192.168.1.25:9923");

    let public_only = crate::provider::select_lan_base_url(
        [
            ("lo0", "127.0.0.1".parse::<IpAddr>().unwrap()),
            ("eth0", "203.0.113.10".parse().unwrap()),
        ],
        9923,
    );
    assert_eq!(public_only, "http://203.0.113.10:9923");

    let loopback_fallback = crate::provider::select_lan_base_url(
        [
            ("lo0", "127.0.0.1".parse::<IpAddr>().unwrap()),
            ("en0", "169.254.1.2".parse().unwrap()),
            ("utun0", "198.18.0.2".parse().unwrap()),
            ("lo0", "::1".parse().unwrap()),
        ],
        9923,
    );
    assert_eq!(loopback_fallback, "http://127.0.0.1:9923");
}

#[tokio::test]
async fn login_base_url_hot_reloads_override_and_reverts_when_cleared() {
    let host = nuono_storage::test_support::test_db(2).await;
    register_kurohead_storage(&host).await;
    let desc = KuroheadPlugin.describe();
    let field = desc
        .config_fields
        .iter()
        .find(|f| f.key == "login_base_url")
        .expect("kurohead 必须声明 login_base_url 配置项");
    assert_eq!(field.default, json!(""));

    let service = KuroheadService::new(
        KuroheadRepository::new(plugin_db(&host)),
        plugin_secrets(&host),
        Arc::new(MockKuroTransport::default()),
        Arc::new(MockOverseasTransport::default()),
        "",
    );
    let auto_url = service.current_login_base_url();
    assert!(auto_url.starts_with("http://") && auto_url.ends_with(":9923"));

    service.set_login_base_url("https://wuwa-login.example.com/");
    assert_eq!(
        service.current_login_base_url(),
        "https://wuwa-login.example.com"
    );

    // 清空外部域名后必须热回退到自动探测地址，不能残留旧域名。
    service.set_login_base_url("   ");
    assert_eq!(service.current_login_base_url(), auto_url);

    host.shutdown().await.unwrap();
}

#[tokio::test]
async fn overseas_login_auto_refresh_export_and_revocation_end_to_end() {
    let host = nuono_storage::test_support::test_db(2).await;
    register_kurohead_storage(&host).await;
    let repo = KuroheadRepository::new(plugin_db(&host));
    let secrets = plugin_secrets(&host);
    let cn_transport = Arc::new(MockKuroTransport::default());
    let os_transport = Arc::new(MockOverseasTransport::new("os_access_v1"));
    os_transport.set_mode(1);

    let service = Arc::new(KuroheadService::new(
        repo.clone(),
        secrets.clone(),
        cn_transport,
        os_transport.clone(),
        "http://127.0.0.1:9923",
    ));
    let registry = PluginServiceRegistry::new();
    registry.register(KUROHEAD_PLUGIN_ID, service.clone());

    let user = host
        .create_user(nuono_storage::db::NewUser {
            username: "kurohead_overseas_user".into(),
            email: None,
            password: TEST_PASSWORD.into(),
            role: "user".into(),
            status: "active".into(),
            email_verified: false,
        })
        .await
        .unwrap();

    let (ticket, _) = repo
        .create_login_ticket(user.id, Some(KuroGame::WutheringWaves), None)
        .await
        .unwrap();

    // 首次登录触发 41000 要求极验，此时票据不被消费。
    let first = service
        .complete_overseas_login(&ticket, "rover@example.com", "secret-pass", None)
        .await
        .unwrap();
    assert!(matches!(first, OverseasWebLoginOutcome::NeedGeetest { .. }));

    // 携带极验参数再次提交，登录成功并一次性返回 Asia 与 Europe 两个角色。
    let gt = OverseasGeetestPayload {
        lot_number: "lot_1".into(),
        pass_token: "pass_1".into(),
        gen_time: "1735000000".into(),
        captcha_output: "out_1".into(),
    };
    let done = match service
        .complete_overseas_login(&ticket, "rover@example.com", "secret-pass", Some(&gt))
        .await
        .unwrap()
    {
        OverseasWebLoginOutcome::Completed(done) => done,
        OverseasWebLoginOutcome::NeedGeetest { .. } => panic!("带极验参数应当登录成功"),
    };
    assert_eq!(done.region, KuroRegion::Overseas);
    assert_eq!(done.kuro_user_id, "os:88990011");
    assert_eq!(done.ww_roles.len(), 2);

    // 总线查询账号列表与角色列表。
    let accounts: ListAccountsResponse = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            ACTION_LIST_ACCOUNTS,
            &ListAccountsRequest { user_id: user.id },
        )
        .await
        .unwrap();
    assert_eq!(accounts.accounts.len(), 1);
    assert_eq!(accounts.accounts[0].region, KuroRegion::Overseas);

    let roles: ListRolesResponse = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            ACTION_LIST_ROLES,
            &ListRolesRequest {
                user_id: user.id,
                kuro_user_id: Some("os:88990011".into()),
                game: KuroGame::WutheringWaves,
            },
        )
        .await
        .unwrap();
    assert_eq!(roles.roles.len(), 2);

    // 模拟 access_token 过期，并发触发两次海外角色实时查询，验证只做一次 auto.lg 续期且两者均成功。
    os_transport.set_valid_access_token("expired_on_server");
    let req = OverseasRoleInfoRequest {
        user_id: user.id,
        kuro_user_id: Some("os:88990011".into()),
        role_id: "900112233".into(),
        server_id: "Asia".into(),
    };
    let (r1, r2) = tokio::join!(
        registry.call_typed::<_, OverseasRoleInfoResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_OVERSEAS_ROLE_INFO,
            &req,
        ),
        registry.call_typed::<_, OverseasRoleInfoResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_OVERSEAS_ROLE_INFO,
            &req,
        ),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_eq!(r1.info.energy, 188);
    assert_eq!(r2.info.battle_pass_level, 52);
    assert_eq!(
        os_transport.call_count("/sdkcom/v2/login/auto.lg"),
        1,
        "并发过期刷新必须由账号锁合并为单次 auto_login"
    );

    // 导出本人凭据应当返回最新轮换后的 auto_tok_v2（绝不含密码）。
    let exported: ExportCredentialsResponse = registry
        .call_typed(
            KUROHEAD_PLUGIN_ID,
            ACTION_EXPORT_CREDENTIALS,
            &ExportCredentialsRequest {
                user_id: user.id,
                kuro_user_id: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(exported.credentials.len(), 1);
    assert_eq!(exported.credentials[0].region, KuroRegion::Overseas);
    assert_eq!(exported.credentials[0].credential, "auto_tok_v2");

    // 模拟 access_token 和 auto_token 双双失效，确认自动标记 invalid 并回收全部 3 把私钥。
    os_transport.set_valid_access_token("server_revoked");
    os_transport.set_mode(2);
    let err = registry
        .call_typed::<_, OverseasRoleInfoResponse>(
            KUROHEAD_PLUGIN_ID,
            ACTION_OVERSEAS_ROLE_INFO,
            &req,
        )
        .await
        .unwrap_err();
    assert!(err.is_unauthorized());
    let row = repo
        .find_account(user.id, "os:88990011")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.status, KuroAccountStatus::Invalid);
    for key in row.all_secret_keys() {
        assert!(secrets.get_private(&key).await.unwrap().is_none());
    }

    host.shutdown().await.unwrap();
}

#[tokio::test]
async fn login_completion_publishes_event_bus_notification() {
    use crate::protocol::{EVENT_LOGIN_COMPLETED, KuroLoginCompletedEvent};
    use nuono_plugin::{
        BusEvent, EventBus, EventType, PluginTaskScope,
        core::event_bus::{EventHandler, EventResult},
    };
    use tokio::sync::Notify;

    struct CaptureHandler {
        received: Arc<Mutex<Vec<KuroLoginCompletedEvent>>>,
        notify: Arc<Notify>,
    }

    #[async_trait]
    impl EventHandler for CaptureHandler {
        async fn handle(&self, event: &BusEvent) -> anyhow::Result<EventResult> {
            let parsed: KuroLoginCompletedEvent = serde_json::from_value(event.data.clone())?;
            self.received.lock().unwrap().push(parsed);
            self.notify.notify_one();
            Ok(EventResult::Continue)
        }

        fn event_types(&self) -> Vec<EventType> {
            vec![EventType::PluginEvent(EVENT_LOGIN_COMPLETED.to_owned())]
        }
    }

    let host = nuono_storage::test_support::test_db(2).await;
    register_kurohead_storage(&host).await;
    let repo = KuroheadRepository::new(plugin_db(&host));
    let secrets = plugin_secrets(&host);
    let transport = Arc::new(MockKuroTransport::default());
    let tasks = Arc::new(PluginTaskScope::new("test-kurohead-login-event"));
    let bus = Arc::new(EventBus::new());
    let received = Arc::new(Mutex::new(Vec::new()));
    let notify = Arc::new(Notify::new());
    bus.subscribe(Arc::new(CaptureHandler {
        received: received.clone(),
        notify: notify.clone(),
    }));

    let service = KuroheadService::new(
        repo.clone(),
        secrets,
        transport,
        Arc::new(MockOverseasTransport::new("os_access_v1")),
        "https://example.com",
    )
    .with_event_bus(bus, tasks.clone());

    let user = host
        .create_user(nuono_storage::db::NewUser {
            username: "kurohead_event_user".into(),
            email: None,
            password: TEST_PASSWORD.into(),
            role: "user".into(),
            status: "active".into(),
            email_verified: false,
        })
        .await
        .unwrap();

    let (ticket, _, _) = repo
        .get_or_create_login_ticket(
            user.id,
            Some(KuroGame::WutheringWaves),
            Some(r#"{"kind":"group"}"#.into()),
        )
        .await
        .unwrap();
    let done = service
        .import_token_for_ticket(&ticket, "secret-event-token", Some("DID-EVT"))
        .await
        .unwrap();
    assert_eq!(done.preferred_game, Some(KuroGame::WutheringWaves));

    tokio::time::timeout(std::time::Duration::from_secs(5), notify.notified())
        .await
        .expect("登录完成后应异步广播 kuro.login_completed 事件");

    let events = received.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].user_id, user.id);
    assert_eq!(events[0].region, KuroRegion::Cn);
    assert_eq!(events[0].preferred_game, Some(KuroGame::WutheringWaves));
    assert_eq!(events[0].ww_roles.len(), 1);
    assert_eq!(
        events[0].notification_target_json.as_deref(),
        Some(r#"{"kind":"group"}"#)
    );

    tasks.shutdown().await;
    host.shutdown().await.unwrap();
}

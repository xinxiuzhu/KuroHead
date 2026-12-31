//! `kurohead` 持久化存储层：基线迁移声明、可移植清单与库街区账号仓储。

pub mod merge;

use anyhow::{Result, anyhow};
use chrono::Utc;
use nuono_host_ext::storage_manifest::{
    AccountMergePolicy, AccountReference, PersistentAsset, PluginStorageDeclaration,
    PluginStorageVersion, PortableManifest,
};
use nuono_plugin::{Database, PluginMigrationForBackend, db::PluginStateCollection};
use nuono_plugin_orm::{
    DatabaseOrmExt,
    sea_orm::{ConnectionTrait, DbBackend, QueryResult, Statement},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::protocol::{
    KUROHEAD_PLUGIN_ID, KuroAccountStatus, KuroAccountSummary, KuroGame, KuroRegion,
};

const POSTGRES_SCHEMA: &str = include_str!("schema_postgres.sql");
const SQLITE_SCHEMA: &str = include_str!("schema_sqlite.sql");

/// 返回 `kurohead` 的数据库基线迁移列表。
pub fn migrations() -> Vec<PluginMigrationForBackend> {
    vec![PluginMigrationForBackend {
        version: 1,
        description: "初始化库街区账号托管表".into(),
        pg_sql: POSTGRES_SCHEMA.into(),
        sqlite_sql: SQLITE_SCHEMA.into(),
    }]
}

/// 返回 `kurohead` 的完整可移植存储声明（含账号归属列与合并参与者版本）。
pub fn storage_declaration() -> nuono_plugin::NuonoResult<PluginStorageDeclaration> {
    let manifest = PortableManifest {
        format: 1,
        table_prefix: "kuro_".into(),
        postgres_schema: POSTGRES_SCHEMA.into(),
        sqlite_schema: SQLITE_SCHEMA.into(),
        assets: vec![PersistentAsset::DataDirectory {
            key: "data".into(),
            path: KUROHEAD_PLUGIN_ID.into(),
        }],
        account_references: vec![AccountReference {
            table: "kuro_accounts".into(),
            column: "user_id".into(),
            merge_policy: AccountMergePolicy::FollowAccount,
        }],
        merge_participant_version: Some(1),
    };
    let declaration = PluginStorageDeclaration {
        manifest,
        versions: vec![PluginStorageVersion {
            version: 1,
            description: "初始化库街区账号托管表".into(),
            postgres_sql: POSTGRES_SCHEMA.into(),
            sqlite_sql: SQLITE_SCHEMA.into(),
        }],
    };
    declaration.validate()?;
    Ok(declaration)
}

/// 声明本插件拥有的业务数据表名称。
pub fn database_tables() -> Vec<String> {
    vec!["kuro_accounts".into()]
}

/// 库洛账号持久化记录（不含任何明文密钥）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KuroAccountRow {
    pub id: i64,
    pub user_id: i64,
    pub region: KuroRegion,
    pub kuro_user_id: String,
    pub display_name: Option<String>,
    pub token_secret_key: String,
    pub did_secret_key: String,
    pub auto_token_secret_key: Option<String>,
    pub status: KuroAccountStatus,
    pub last_verified_at_ms: Option<i64>,
    pub invalidated_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

impl KuroAccountRow {
    pub fn to_summary(&self) -> KuroAccountSummary {
        KuroAccountSummary {
            kuro_user_id: self.kuro_user_id.clone(),
            region: self.region,
            display_name: self.display_name.clone(),
            status: self.status,
            updated_at_ms: self.updated_at_ms,
        }
    }

    /// 列出该账号名下所有需要回收的私有密钥键名。
    pub fn all_secret_keys(&self) -> Vec<String> {
        let mut keys = vec![self.token_secret_key.clone(), self.did_secret_key.clone()];
        if let Some(auto_key) = &self.auto_token_secret_key {
            keys.push(auto_key.clone());
        }
        keys
    }
}

/// 12 位小写 Base36 短票据长度（约 62 bit 密码学随机熵，兼顾链接简洁与防枚举安全）。
pub(crate) const SHORT_TICKET_LEN: usize = 12;
const SHORT_TICKET_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// 校验短登录票据格式（12 位小写字母与数字）。
pub(crate) fn is_valid_ticket_format(ticket: &str) -> bool {
    ticket.len() == SHORT_TICKET_LEN
        && ticket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// 基于密码学随机 UUID 字节生成 12 位小写 Base36 短票据。
pub(crate) fn generate_short_ticket() -> String {
    let mut val = u128::from_le_bytes(*uuid::Uuid::new_v4().as_bytes());
    let mut out = String::with_capacity(SHORT_TICKET_LEN);
    for _ in 0..SHORT_TICKET_LEN {
        let idx = (val % 36) as usize;
        val /= 36;
        out.push(SHORT_TICKET_ALPHABET[idx] as char);
    }
    out
}

/// 一次性 Web 登录票据（通过宿主 `nuono_plugin_kv` 带 TTL 存储）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginTicketPayload {
    pub user_id: i64,
    pub preferred_game: Option<KuroGame>,
    pub notification_target_json: Option<String>,
    pub expires_at_ms: i64,
    pub sms_count: u32,
    /// 最近一次登录尝试是否失败；失败后网页仍可原位重试，但用户回聊天再次触发登录时会立即作废并换发新链接。
    #[serde(default)]
    pub failed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveUserTicket {
    token: String,
    expires_at_ms: i64,
}

/// `kurohead` 数据仓储。
#[derive(Clone)]
pub struct KuroheadRepository {
    db: Database,
}

impl std::fmt::Debug for KuroheadRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KuroheadRepository").finish_non_exhaustive()
    }
}

impl KuroheadRepository {
    pub fn new(db: Database) -> Self {
        Self { db }
    }

    pub fn db(&self) -> &Database {
        &self.db
    }

    fn backend(&self) -> DbBackend {
        self.db.orm().get_database_backend()
    }

    fn ticket_collection() -> Result<PluginStateCollection> {
        Ok(PluginStateCollection::new(
            KUROHEAD_PLUGIN_ID,
            "login_tickets",
            nuono_plugin::PluginStateScope::global(),
        )?)
    }

    fn active_ticket_collection() -> Result<PluginStateCollection> {
        Ok(PluginStateCollection::new(
            KUROHEAD_PLUGIN_ID,
            "login_active_users",
            nuono_plugin::PluginStateScope::global(),
        )?)
    }

    fn bbs_daily_collection() -> Result<PluginStateCollection> {
        Ok(PluginStateCollection::new(
            KUROHEAD_PLUGIN_ID,
            "bbs_daily_tasks",
            nuono_plugin::PluginStateScope::global(),
        )?)
    }

    fn active_user_key(user_id: i64) -> String {
        format!("u:{user_id}")
    }

    fn hash_ticket(raw: &str) -> String {
        let digest = Sha256::digest(raw.as_bytes());
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// 获取或签发 Web 登录短票据（10 分钟有效期）：
    /// - 同一用户 10 分钟内尚有未过期、未失败且未耗尽短信额度的活跃链接时，直接复用原链接；
    /// - 若旧链接曾登录失败、已过期或短信次数用尽，立即作废旧票据并签发新链接。
    pub async fn get_or_create_login_ticket(
        &self,
        user_id: i64,
        preferred_game: Option<KuroGame>,
        notification_target_json: Option<String>,
    ) -> Result<(String, i64, bool)> {
        let now_ms = Utc::now().timestamp_millis();
        let tickets = Self::ticket_collection()?;
        let actives = Self::active_ticket_collection()?;
        let user_key = Self::active_user_key(user_id);

        if let Some(active_record) = self.db.state_record(&actives, &user_key).await? {
            let active_stamp = active_record.stamp();
            if let Ok(active) = serde_json::from_value::<ActiveUserTicket>(active_record.value) {
                let old_key = Self::hash_ticket(&active.token);
                if let Some(ticket_record) = self.db.state_record(&tickets, &old_key).await? {
                    let stamp = ticket_record.stamp();
                    if let Ok(mut payload) =
                        serde_json::from_value::<LoginTicketPayload>(ticket_record.value)
                    {
                        if payload.expires_at_ms > now_ms
                            && !payload.failed
                            && payload.sms_count < 5
                        {
                            // 复用原短码的同时，若用户换了会话或目标游戏则同步更新回执上下文。
                            let changed = payload.preferred_game != preferred_game
                                || (notification_target_json.is_some()
                                    && payload.notification_target_json
                                        != notification_target_json);
                            if changed {
                                payload.preferred_game = preferred_game;
                                if notification_target_json.is_some() {
                                    payload.notification_target_json = notification_target_json;
                                }
                                let _ = self
                                    .db
                                    .state_compare_exchange(
                                        &tickets,
                                        &old_key,
                                        &stamp,
                                        1,
                                        serde_json::to_value(&payload)?,
                                        Some(payload.expires_at_ms),
                                    )
                                    .await;
                            }
                            return Ok((active.token, payload.expires_at_ms, true));
                        }
                        // 旧票据已过期、曾登录失败或短信耗尽：彻底销毁旧票据后再签发新链接。
                        let _ = self.db.state_delete_if(&tickets, &old_key, &stamp).await;
                    }
                }
            }
            let _ = self
                .db
                .state_delete_if(&actives, &user_key, &active_stamp)
                .await;
        }

        let token = generate_short_ticket();
        let expires_at_ms = now_ms + 10 * 60 * 1000;
        let payload = LoginTicketPayload {
            user_id,
            preferred_game,
            notification_target_json,
            expires_at_ms,
            sms_count: 0,
            failed: false,
        };
        let key = Self::hash_ticket(&token);
        self.db
            .state_create(
                &tickets,
                &key,
                1,
                serde_json::to_value(payload)?,
                Some(expires_at_ms),
            )
            .await?;
        let active_value = serde_json::to_value(ActiveUserTicket {
            token: token.clone(),
            expires_at_ms,
        })?;
        self.upsert_state_record(&actives, &user_key, active_value, Some(expires_at_ms))
            .await;
        Ok((token, expires_at_ms, false))
    }

    async fn upsert_state_record(
        &self,
        collection: &PluginStateCollection,
        key: &str,
        value: serde_json::Value,
        expires_at_ms: Option<i64>,
    ) {
        if let Ok(Some(existing)) = self.db.state_record(collection, key).await {
            let _ = self
                .db
                .state_compare_exchange(collection, key, &existing.stamp(), 1, value, expires_at_ms)
                .await;
            return;
        }
        if let Ok(None) = self
            .db
            .state_create(collection, key, 1, value.clone(), expires_at_ms)
            .await
            && let Ok(Some(existing)) = self.db.state_record(collection, key).await
        {
            let _ = self
                .db
                .state_compare_exchange(collection, key, &existing.stamp(), 1, value, expires_at_ms)
                .await;
        }
    }

    /// 签发一次性 Web 登录票据（10 分钟有效期，兼容内部测试直接调用）。
    #[cfg(test)]
    pub async fn create_login_ticket(
        &self,
        user_id: i64,
        preferred_game: Option<KuroGame>,
        notification_target_json: Option<String>,
    ) -> Result<(String, i64)> {
        let (token, expires_at_ms, _) = self
            .get_or_create_login_ticket(user_id, preferred_game, notification_target_json)
            .await?;
        Ok((token, expires_at_ms))
    }

    /// 标记指定登录票据最近一次尝试已失败：网页端仍可原位重试，但用户再次发起登录指令时会换发全新链接。
    pub async fn mark_ticket_failed(&self, raw_token: &str) {
        let Ok(collection) = Self::ticket_collection() else {
            return;
        };
        let key = Self::hash_ticket(raw_token.trim());
        let Ok(Some(record)) = self.db.state_record(&collection, &key).await else {
            return;
        };
        let Ok(mut payload) = serde_json::from_value::<LoginTicketPayload>(record.value.clone())
        else {
            return;
        };
        if payload.failed || payload.expires_at_ms <= Utc::now().timestamp_millis() {
            return;
        }
        payload.failed = true;
        if let Ok(val) = serde_json::to_value(&payload) {
            let _ = self
                .db
                .state_compare_exchange(
                    &collection,
                    &key,
                    &record.stamp(),
                    1,
                    val,
                    Some(payload.expires_at_ms),
                )
                .await;
        }
    }

    /// 读取并验证尚未过期的登录票据。
    pub async fn load_login_ticket(&self, raw_token: &str) -> Result<LoginTicketPayload> {
        let collection = Self::ticket_collection()?;
        let key = Self::hash_ticket(raw_token.trim());
        let record = self
            .db
            .state_record(&collection, &key)
            .await?
            .ok_or_else(|| anyhow!("登录链接无效或已过期，请重新获取"))?;
        let payload: LoginTicketPayload = serde_json::from_value(record.value.clone())?;
        if payload.expires_at_ms <= Utc::now().timestamp_millis() {
            let _ = self
                .db
                .state_delete_if(&collection, &key, &record.stamp())
                .await;
            return Err(anyhow!("登录链接已过期，请重新获取"));
        }
        Ok(payload)
    }

    /// 登记一次短信验证码发送次数（单张票据最多发送 5 次，防止滥用）。
    pub async fn bump_ticket_sms_count(&self, raw_token: &str) -> Result<LoginTicketPayload> {
        let collection = Self::ticket_collection()?;
        let key = Self::hash_ticket(raw_token.trim());
        let record = self
            .db
            .state_record(&collection, &key)
            .await?
            .ok_or_else(|| anyhow!("登录链接无效或已过期"))?;
        let mut payload: LoginTicketPayload = serde_json::from_value(record.value.clone())?;
        if payload.expires_at_ms <= Utc::now().timestamp_millis() {
            return Err(anyhow!("登录链接已过期，请重新获取"));
        }
        if payload.sms_count >= 5 {
            return Err(anyhow!("当前登录链接发送验证码次数过多，请重新获取链接"));
        }
        payload.sms_count += 1;
        let updated = self
            .db
            .state_compare_exchange(
                &collection,
                &key,
                &record.stamp(),
                1,
                serde_json::to_value(&payload)?,
                Some(payload.expires_at_ms),
            )
            .await?;
        if updated.is_none() {
            return Err(anyhow!("登录状态并发冲突，请重试"));
        }
        Ok(payload)
    }

    /// 消费一次性登录票据（登录成功后立即销毁）。
    pub async fn consume_login_ticket(&self, raw_token: &str) -> Result<LoginTicketPayload> {
        let collection = Self::ticket_collection()?;
        let key = Self::hash_ticket(raw_token.trim());
        let record = self
            .db
            .state_record(&collection, &key)
            .await?
            .ok_or_else(|| anyhow!("登录链接无效或已过期，请重新获取"))?;
        let payload: LoginTicketPayload = serde_json::from_value(record.value.clone())?;
        if payload.expires_at_ms <= Utc::now().timestamp_millis() {
            let _ = self
                .db
                .state_delete_if(&collection, &key, &record.stamp())
                .await;
            return Err(anyhow!("登录链接已过期，请重新获取"));
        }
        let deleted = self
            .db
            .state_delete_if(&collection, &key, &record.stamp())
            .await?;
        if !deleted {
            return Err(anyhow!("登录链接已被使用，请重新获取"));
        }
        if let Ok(actives) = Self::active_ticket_collection() {
            let user_key = Self::active_user_key(payload.user_id);
            if let Ok(Some(active_record)) = self.db.state_record(&actives, &user_key).await
                && let Ok(active) =
                    serde_json::from_value::<ActiveUserTicket>(active_record.value.clone())
                && active.token == raw_token.trim()
            {
                let _ = self
                    .db
                    .state_delete_if(&actives, &user_key, &active_record.stamp())
                    .await;
            }
        }
        Ok(payload)
    }

    /// 新增或更新用户的库洛账号记录，返回需要回收的旧密钥键名列表。
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_account(
        &self,
        user_id: i64,
        region: KuroRegion,
        kuro_user_id: &str,
        display_name: Option<&str>,
        token_secret_key: &str,
        did_secret_key: &str,
        auto_token_secret_key: Option<&str>,
    ) -> Result<(KuroAccountRow, Vec<String>)> {
        let now = Utc::now().timestamp_millis();
        let existing = self.find_account(user_id, kuro_user_id).await?;
        let mut old_keys = Vec::new();
        if let Some(row) = existing.as_ref() {
            if row.token_secret_key != token_secret_key {
                old_keys.push(row.token_secret_key.clone());
            }
            if row.did_secret_key != did_secret_key {
                old_keys.push(row.did_secret_key.clone());
            }
            if let Some(old_auto) = &row.auto_token_secret_key
                && auto_token_secret_key != Some(old_auto.as_str())
            {
                old_keys.push(old_auto.clone());
            }
        }
        let sql = "INSERT INTO kuro_accounts \
            (user_id, region, kuro_user_id, display_name, token_secret_key, did_secret_key, auto_token_secret_key, status, last_verified_at_ms, invalidated_at_ms, created_at_ms, updated_at_ms) \
            VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, NULL, $8, $8) \
            ON CONFLICT (user_id, kuro_user_id) DO UPDATE SET \
            region = excluded.region, \
            display_name = COALESCE(excluded.display_name, kuro_accounts.display_name), \
            token_secret_key = excluded.token_secret_key, \
            did_secret_key = excluded.did_secret_key, \
            auto_token_secret_key = excluded.auto_token_secret_key, \
            status = 'active', \
            last_verified_at_ms = excluded.last_verified_at_ms, \
            invalidated_at_ms = NULL, \
            updated_at_ms = excluded.updated_at_ms";
        self.db
            .orm()
            .execute_raw(Statement::from_sql_and_values(
                self.backend(),
                sql,
                [
                    user_id.into(),
                    region.as_str().into(),
                    kuro_user_id.into(),
                    display_name.map(str::to_owned).into(),
                    token_secret_key.into(),
                    did_secret_key.into(),
                    auto_token_secret_key.map(str::to_owned).into(),
                    now.into(),
                ],
            ))
            .await?;
        let saved = self
            .find_account(user_id, kuro_user_id)
            .await?
            .ok_or_else(|| anyhow!("库洛账号写入后回读失败"))?;
        Ok((saved, old_keys))
    }

    pub async fn find_account(
        &self,
        user_id: i64,
        kuro_user_id: &str,
    ) -> Result<Option<KuroAccountRow>> {
        let row = self
            .db
            .orm()
            .query_one_raw(Statement::from_sql_and_values(
                self.backend(),
                "SELECT * FROM kuro_accounts WHERE user_id = $1 AND kuro_user_id = $2",
                [user_id.into(), kuro_user_id.into()],
            ))
            .await?;
        row.map(parse_account_row).transpose()
    }

    pub async fn list_accounts(&self, user_id: i64) -> Result<Vec<KuroAccountRow>> {
        let rows = self
            .db
            .orm()
            .query_all_raw(Statement::from_sql_and_values(
                self.backend(),
                "SELECT * FROM kuro_accounts WHERE user_id = $1 ORDER BY updated_at_ms DESC, id DESC",
                [user_id.into()],
            ))
            .await?;
        rows.into_iter().map(parse_account_row).collect()
    }

    pub async fn latest_active_account(&self, user_id: i64) -> Result<Option<KuroAccountRow>> {
        let row = self
            .db
            .orm()
            .query_one_raw(Statement::from_sql_and_values(
                self.backend(),
                "SELECT * FROM kuro_accounts WHERE user_id = $1 AND status = 'active' ORDER BY updated_at_ms DESC, id DESC LIMIT 1",
                [user_id.into()],
            ))
            .await?;
        row.map(parse_account_row).transpose()
    }

    /// 标记指定账号凭据已确认失效（由 `/gamer/role/list == 220` 触发）。
    pub async fn mark_account_invalid(
        &self,
        user_id: i64,
        kuro_user_id: &str,
    ) -> Result<Option<KuroAccountRow>> {
        let existing = self.find_account(user_id, kuro_user_id).await?;
        let now = Utc::now().timestamp_millis();
        self.db
            .orm()
            .execute_raw(Statement::from_sql_and_values(
                self.backend(),
                "UPDATE kuro_accounts SET status = 'invalid', invalidated_at_ms = $1, updated_at_ms = $1 WHERE user_id = $2 AND kuro_user_id = $3",
                [now.into(), user_id.into(), kuro_user_id.into()],
            ))
            .await?;
        Ok(existing)
    }

    /// 刷新账号最后验证时间戳。
    pub async fn touch_verified(&self, user_id: i64, kuro_user_id: &str) -> Result<()> {
        let now = Utc::now().timestamp_millis();
        self.db
            .orm()
            .execute_raw(Statement::from_sql_and_values(
                self.backend(),
                "UPDATE kuro_accounts SET last_verified_at_ms = $1, updated_at_ms = $1 WHERE user_id = $2 AND kuro_user_id = $3 AND status = 'active'",
                [now.into(), user_id.into(), kuro_user_id.into()],
            ))
            .await?;
        Ok(())
    }

    /// 读取指定签到缓存键的当日完成记录（命中且未过期时返回 `Some(reward_text)`）。
    pub async fn read_signin_daily_cache(&self, key: &str) -> Option<Option<String>> {
        let col = Self::bbs_daily_collection().ok()?;
        let record = self.db.state_record(&col, key).await.ok()??;
        let now_ms = Utc::now().timestamp_millis();
        if record.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
            return None;
        }
        let entry: BbsDailyCacheEntry = serde_json::from_value(record.value).ok()?;
        Some(entry.reward_text)
    }

    /// 写入指定签到缓存键的当日完成记录（48 小时 TTL 自动过期）。
    pub async fn write_signin_daily_cache(&self, key: &str, reward_text: Option<String>) {
        const DAILY_KV_TTL_MS: i64 = 48 * 3600 * 1000;
        let Ok(col) = Self::bbs_daily_collection() else {
            return;
        };
        let Ok(tx) = self.db.begin().await else {
            return;
        };
        let expires_at = Utc::now().timestamp_millis() + DAILY_KV_TTL_MS;
        let Ok(value) = serde_json::to_value(BbsDailyCacheEntry { reward_text }) else {
            return;
        };
        match tx.state_record(&col, key).await {
            Ok(Some(existing)) => {
                let _ = tx
                    .state_compare_exchange(
                        &col,
                        key,
                        &existing.stamp(),
                        1,
                        value,
                        Some(expires_at),
                    )
                    .await;
            }
            Ok(None) => {
                let _ = tx.state_create(&col, key, 1, value, Some(expires_at)).await;
            }
            Err(_) => return,
        }
        let _ = tx.commit().await;
    }

    /// 读取指定账号当日社区任务完成缓存（命中且未过期时返回 `Some(reward_text)`）。
    pub async fn read_bbs_daily_cache(
        &self,
        sign_date: &str,
        kuro_user_id: &str,
    ) -> Option<Option<String>> {
        self.read_signin_daily_cache(&format!("bbs:{sign_date}:{kuro_user_id}"))
            .await
    }

    /// 写入指定账号当日社区任务完成缓存（48 小时 TTL 自动过期）。
    pub async fn write_bbs_daily_cache(
        &self,
        sign_date: &str,
        kuro_user_id: &str,
        reward_text: Option<String>,
    ) {
        self.write_signin_daily_cache(&format!("bbs:{sign_date}:{kuro_user_id}"), reward_text)
            .await;
    }

    /// 删除指定库街区账号记录，返回被删行（供调用方清理密钥）。
    pub async fn delete_account(
        &self,
        user_id: i64,
        kuro_user_id: &str,
    ) -> Result<Option<KuroAccountRow>> {
        let existing = self.find_account(user_id, kuro_user_id).await?;
        if existing.is_none() {
            return Ok(None);
        }
        self.db
            .orm()
            .execute_raw(Statement::from_sql_and_values(
                self.backend(),
                "DELETE FROM kuro_accounts WHERE user_id = $1 AND kuro_user_id = $2",
                [user_id.into(), kuro_user_id.into()],
            ))
            .await?;
        Ok(existing)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BbsDailyCacheEntry {
    reward_text: Option<String>,
}

fn parse_account_row(row: QueryResult) -> Result<KuroAccountRow> {
    let status_raw: String = row.try_get("", "status")?;
    let status = match status_raw.as_str() {
        "active" => KuroAccountStatus::Active,
        _ => KuroAccountStatus::Invalid,
    };
    let region_raw: String = row.try_get("", "region")?;
    let region = match region_raw.as_str() {
        "overseas" => KuroRegion::Overseas,
        _ => KuroRegion::Cn,
    };
    Ok(KuroAccountRow {
        id: row.try_get("", "id")?,
        user_id: row.try_get("", "user_id")?,
        region,
        kuro_user_id: row.try_get("", "kuro_user_id")?,
        display_name: row.try_get("", "display_name")?,
        token_secret_key: row.try_get("", "token_secret_key")?,
        did_secret_key: row.try_get("", "did_secret_key")?,
        auto_token_secret_key: row.try_get("", "auto_token_secret_key")?,
        status,
        last_verified_at_ms: row.try_get("", "last_verified_at_ms")?,
        invalidated_at_ms: row.try_get("", "invalidated_at_ms")?,
        created_at_ms: row.try_get("", "created_at_ms")?,
        updated_at_ms: row.try_get("", "updated_at_ms")?,
    })
}

//! `kurohead` 账号合并参与方：单事务迁移 `kuro_accounts` 凭据归属。
//!
//! 当源账号与目标账号绑定了相同的库洛外部 `kuro_user_id` 时自动去重，
//! 优先保留状态为 `active` 且更新时间更晚的一条记录（同权重默认保留目标账号记录）。

use std::sync::Arc;

use chrono::Utc;
use nuono_host_ext::{
    AccountMergeContext, AccountMergeParticipant, AccountMergeRead, AccountMergeTransaction,
};
use nuono_plugin::error::{NuonoError, Result};
use nuono_plugin_orm::sea_orm::{DbBackend, Statement};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `kurohead` 插件账号合并参与方实现。
pub struct KuroheadMergeParticipant;

/// 返回可注册到宿主合并引擎的参与方句柄。
pub fn participant() -> Arc<dyn AccountMergeParticipant> {
    Arc::new(KuroheadMergeParticipant)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MergePlan {
    schema_version: u32,
    source_user_id: i64,
    target_user_id: i64,
    digest: String,
    account_count: usize,
    deduplicated_accounts: usize,
    summary: String,
}

#[derive(Debug)]
struct AccountMeta {
    id: i64,
    kuro_user_id: String,
    status: String,
    updated_at_ms: i64,
}

async fn load_accounts(data: &dyn AccountMergeRead, user_id: i64) -> Result<Vec<AccountMeta>> {
    let rows = data
        .query(Statement::from_sql_and_values(
            data.backend(),
            "SELECT id, kuro_user_id, status, updated_at_ms FROM kuro_accounts WHERE user_id = $1 ORDER BY id",
            [user_id.into()],
        ))
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok(AccountMeta {
                id: row
                    .try_get("", "id")
                    .map_err(|e| NuonoError::Validation(e.to_string()))?,
                kuro_user_id: row
                    .try_get("", "kuro_user_id")
                    .map_err(|e| NuonoError::Validation(e.to_string()))?,
                status: row
                    .try_get("", "status")
                    .map_err(|e| NuonoError::Validation(e.to_string()))?,
                updated_at_ms: row
                    .try_get("", "updated_at_ms")
                    .map_err(|e| NuonoError::Validation(e.to_string()))?,
            })
        })
        .collect()
}

fn source_account_wins(source: &AccountMeta, target: &AccountMeta) -> bool {
    (source.status == "active", source.updated_at_ms)
        > (target.status == "active", target.updated_at_ms)
}

async fn build_plan(
    data: &dyn AccountMergeRead,
    source_user_id: i64,
    target_user_id: i64,
) -> Result<MergePlan> {
    if source_user_id == target_user_id {
        return Err(NuonoError::Validation(
            "库街区合并源账号与目标账号相同".into(),
        ));
    }
    let source_accounts = load_accounts(data, source_user_id).await?;
    let target_accounts = load_accounts(data, target_user_id).await?;

    let deduplicated_accounts = source_accounts
        .iter()
        .filter(|src| {
            target_accounts
                .iter()
                .any(|dst| dst.kuro_user_id == src.kuro_user_id)
        })
        .count();

    let snapshot = serde_json::json!({
        "source_user_id": source_user_id,
        "target_user_id": target_user_id,
        "source_accounts": source_accounts.iter().map(|a| (a.id, &a.kuro_user_id, &a.status, a.updated_at_ms)).collect::<Vec<_>>(),
        "target_accounts": target_accounts.iter().map(|a| (a.id, &a.kuro_user_id, &a.status, a.updated_at_ms)).collect::<Vec<_>>(),
    });
    let digest = Sha256::digest(serde_json::to_vec(&snapshot)?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(MergePlan {
        schema_version: 1,
        source_user_id,
        target_user_id,
        digest,
        account_count: source_accounts.len(),
        deduplicated_accounts,
        summary: format!(
            "迁移 {} 个库街区账号（其中 {} 个重复库洛 userId 按有效/较新规则去重）",
            source_accounts.len(),
            deduplicated_accounts
        ),
    })
}

async fn apply_merge(
    tx: &dyn AccountMergeTransaction,
    source_user_id: i64,
    target_user_id: i64,
    approved: &serde_json::Value,
) -> Result<()> {
    let plan: MergePlan = serde_json::from_value(approved.clone())?;
    let current = build_plan(tx, source_user_id, target_user_id).await?;
    if plan.schema_version != 1
        || plan.source_user_id != source_user_id
        || plan.target_user_id != target_user_id
        || plan.digest != current.digest
    {
        return Err(NuonoError::Conflict(
            "库街区账号数据在确认后发生变化，请重新预览".into(),
        ));
    }

    let now = Utc::now().timestamp_millis();
    let backend: DbBackend = tx.backend();

    let source_accounts = load_accounts(tx, source_user_id).await?;
    let target_accounts = load_accounts(tx, target_user_id).await?;
    for src in &source_accounts {
        if let Some(dst) = target_accounts
            .iter()
            .find(|row| row.kuro_user_id == src.kuro_user_id)
        {
            if source_account_wins(src, dst) {
                tx.execute(Statement::from_sql_and_values(
                    backend,
                    "DELETE FROM kuro_accounts WHERE id = $1",
                    [dst.id.into()],
                ))
                .await?;
                tx.execute(Statement::from_sql_and_values(
                    backend,
                    "UPDATE kuro_accounts SET user_id = $1, updated_at_ms = $2 WHERE id = $3",
                    [target_user_id.into(), now.into(), src.id.into()],
                ))
                .await?;
            } else {
                tx.execute(Statement::from_sql_and_values(
                    backend,
                    "DELETE FROM kuro_accounts WHERE id = $1",
                    [src.id.into()],
                ))
                .await?;
            }
        }
    }
    tx.execute(Statement::from_sql_and_values(
        backend,
        "UPDATE kuro_accounts SET user_id = $1, updated_at_ms = $2 WHERE user_id = $3",
        [target_user_id.into(), now.into(), source_user_id.into()],
    ))
    .await?;

    Ok(())
}

#[async_trait::async_trait]
impl AccountMergeParticipant for KuroheadMergeParticipant {
    fn version(&self) -> i64 {
        1
    }

    async fn preflight(
        &self,
        context: &AccountMergeContext,
        data: &dyn AccountMergeRead,
    ) -> Result<serde_json::Value> {
        let plan = build_plan(data, context.source_user_id, context.target_user_id).await?;
        Ok(serde_json::to_value(plan)?)
    }

    async fn apply(
        &self,
        context: &AccountMergeContext,
        plan: &serde_json::Value,
        tx: &dyn AccountMergeTransaction,
    ) -> Result<()> {
        apply_merge(tx, context.source_user_id, context.target_user_id, plan).await
    }
}

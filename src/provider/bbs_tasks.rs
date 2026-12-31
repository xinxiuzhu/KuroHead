//! 库街区账号级社区每日任务（社区签到、浏览、点赞、分享）。
//!
//! 归属 `kurohead` 底座统一执行，供鸣潮、战双等所有库洛游戏插件共享：
//! - 按 `kuro_user_id` 维度加账号级并发锁（弱引用表，空闲自动回收，无常驻内存膨胀），
//!   避免多个游戏插件在同一时刻并发跑同一账号的社区任务；
//! - 按 `bbs:{北京时间日期}:{kuro_user_id}` 在宿主 KV 中缓存当日完成状态（48 小时 TTL），
//!   任意一个游戏插件完成社区任务后，其他插件再调用直接命中缓存，零重复请求；
//! - 社区帖子池在进程内缓存 1 小时并随机打乱帖子与任务顺序，降低风控风险。

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use nuono_plugin::{PluginServiceError, PluginServiceResult};
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::http_pool::{decode_kuro_data, kuro_code, kuro_message};
use crate::protocol::{BbsTaskStatus, KuroAuthMode, KuroRegion, RunBbsTasksResponse};

use super::{KuroheadService, shanghai_today_and_month};

const FORUM_CACHE_TTL: Duration = Duration::from_secs(3600);
/// 拉取公共社区热帖列表用于完成浏览/点赞任务的默认版块游戏 ID（库街区全站每日任务通用）。
const BBS_FORUM_GAME_ID: &str = "3";

pub(super) type BbsTaskLocks = Arc<AsyncMutex<HashMap<String, Weak<AsyncMutex<()>>>>>;
pub(super) type BbsForumCache = Arc<AsyncMutex<Option<CachedForumPosts>>>;

pub(super) struct CachedForumPosts {
    fetched_at: Instant,
    posts: Vec<(String, String)>,
}

impl KuroheadService {
    async fn acquire_bbs_account_lock(&self, kuro_user_id: &str) -> Arc<AsyncMutex<()>> {
        let mut guard = self.bbs_task_locks.lock().await;
        if let Some(existing) = guard.get(kuro_user_id).and_then(Weak::upgrade) {
            return existing;
        }
        // 清理已无人持有的弱引用条目，避免长期运行后积压大量历史账号键。
        if guard.len() >= 128 {
            guard.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(AsyncMutex::new(()));
        guard.insert(kuro_user_id.to_owned(), Arc::downgrade(&lock));
        lock
    }

    async fn cached_forum_posts(&self, user_id: i64, kuro_user_id: &str) -> Vec<(String, String)> {
        {
            let guard = self.bbs_forum_cache.lock().await;
            if let Some(cached) = guard.as_ref()
                && cached.fetched_at.elapsed() < FORUM_CACHE_TTL
                && !cached.posts.is_empty()
            {
                let mut shuffled = cached.posts.clone();
                shuffle_with_uuid(&mut shuffled);
                return shuffled;
            }
        }
        let Ok((_, resp)) = self
            .authorized_post_form(
                user_id,
                Some(kuro_user_id),
                "/forum/list",
                KuroAuthMode::AccountToken,
                None,
                None,
                &[("version".into(), "2.25".into())],
                &[
                    ("pageIndex".into(), "1".into()),
                    ("pageSize".into(), "20".into()),
                    ("timeType".into(), "0".into()),
                    ("searchType".into(), "1".into()),
                    ("forumId".into(), "9".into()),
                    ("gameId".into(), BBS_FORUM_GAME_ID.into()),
                ],
            )
            .await
        else {
            return Vec::new();
        };
        let posts: Vec<(String, String)> = decode_kuro_data(&resp)
            .and_then(|d| d.get("postList").and_then(Value::as_array).cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|p| {
                let post_id = p.get("postId")?.as_str()?.to_owned();
                let author_id = p
                    .get("userId")
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        _ => String::new(),
                    })
                    .unwrap_or_default();
                Some((post_id, author_id))
            })
            .collect();
        if !posts.is_empty() {
            let mut guard = self.bbs_forum_cache.lock().await;
            *guard = Some(CachedForumPosts {
                fetched_at: Instant::now(),
                posts: posts.clone(),
            });
        }
        let mut shuffled = posts;
        shuffle_with_uuid(&mut shuffled);
        shuffled
    }

    /// 为指定国服库街区账号执行当日社区每日任务（带账号级并发锁与当日完成去重缓存）。
    pub async fn run_bbs_tasks(
        &self,
        user_id: i64,
        kuro_user_id: Option<&str>,
    ) -> PluginServiceResult<RunBbsTasksResponse> {
        let (sign_date, _) = shanghai_today_and_month();
        let current = match self.resolve_active_row(user_id, kuro_user_id).await {
            Ok(row) => row,
            Err(err) if err.is_unauthorized() => {
                return Ok(RunBbsTasksResponse {
                    kuro_user_id: kuro_user_id.unwrap_or_default().to_owned(),
                    sign_date,
                    status: BbsTaskStatus::Unauthorized,
                    reward_text: None,
                    detail: err.to_string(),
                });
            }
            Err(err) => return Err(err),
        };
        if current.region != KuroRegion::Cn {
            return Err(PluginServiceError::invalid_argument(
                "当前账号为启动器国际服账号，不存在国服库街区社区任务",
            ));
        }

        let kuro_id = current.kuro_user_id;
        // 串行化同一库街区账号的社区任务调用，防止多游戏插件自动签到并发重复刷接口。
        let account_lock = self.acquire_bbs_account_lock(&kuro_id).await;
        let _guard = account_lock.lock().await;

        if let Some(reward_text) = self.repo.read_bbs_daily_cache(&sign_date, &kuro_id).await {
            return Ok(RunBbsTasksResponse {
                kuro_user_id: kuro_id,
                sign_date,
                status: BbsTaskStatus::AlreadySigned,
                reward_text,
                detail: "今日已完成".into(),
            });
        }

        let task_resp = match self
            .authorized_post_form(
                user_id,
                Some(&kuro_id),
                "/encourage/level/getTaskProcess",
                KuroAuthMode::AccountToken,
                None,
                None,
                &[],
                &[("gameId".into(), "0".into())],
            )
            .await
        {
            Ok((_, val)) => val,
            Err(err) if err.is_unauthorized() => {
                return Ok(RunBbsTasksResponse {
                    kuro_user_id: kuro_id,
                    sign_date,
                    status: BbsTaskStatus::Unauthorized,
                    reward_text: None,
                    detail: err.to_string(),
                });
            }
            Err(err) if err.is_rate_limited() => {
                return Ok(RunBbsTasksResponse {
                    kuro_user_id: kuro_id,
                    sign_date,
                    status: BbsTaskStatus::RateLimited,
                    reward_text: None,
                    detail: err.to_string(),
                });
            }
            Err(err) => {
                return Ok(RunBbsTasksResponse {
                    kuro_user_id: kuro_id,
                    sign_date,
                    status: BbsTaskStatus::Failed,
                    reward_text: None,
                    detail: err.to_string(),
                });
            }
        };

        let mut daily_tasks = decode_kuro_data(&task_resp)
            .and_then(|d| d.get("dailyTask").and_then(Value::as_array).cloned())
            .unwrap_or_default();
        if daily_tasks.is_empty() {
            let msg = kuro_message(&task_resp);
            return Ok(RunBbsTasksResponse {
                kuro_user_id: kuro_id,
                sign_date,
                status: BbsTaskStatus::Failed,
                reward_text: None,
                detail: if msg.is_empty() {
                    "未获取到社区每日任务列表".into()
                } else {
                    msg
                },
            });
        }

        let all_done = daily_tasks.iter().all(|t| {
            t.get("completeTimes").and_then(Value::as_i64).unwrap_or(0)
                >= t.get("needActionTimes")
                    .and_then(Value::as_i64)
                    .unwrap_or(1)
        });
        if all_done {
            let text = Some("社区每日任务全部完成".into());
            self.repo
                .write_bbs_daily_cache(&sign_date, &kuro_id, text.clone())
                .await;
            return Ok(RunBbsTasksResponse {
                kuro_user_id: kuro_id,
                sign_date,
                status: BbsTaskStatus::AlreadySigned,
                reward_text: text,
                detail: "今日已完成".into(),
            });
        }

        let need_posts = daily_tasks.iter().any(|t| {
            let complete = t.get("completeTimes").and_then(Value::as_i64).unwrap_or(0);
            let need = t
                .get("needActionTimes")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let remark = t.get("remark").and_then(Value::as_str).unwrap_or_default();
            complete < need && (remark.contains("浏览") || remark.contains("点赞"))
        });
        let posts = if need_posts {
            self.cached_forum_posts(user_id, &kuro_id).await
        } else {
            Vec::new()
        };

        // 随机打乱任务顺序，避免所有账号以完全一致的请求指纹触发社区风控。
        shuffle_with_uuid(&mut daily_tasks);

        let mut completed_steps = Vec::new();
        let mut failed_steps = Vec::new();
        for task in &daily_tasks {
            let complete = task
                .get("completeTimes")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let need = task
                .get("needActionTimes")
                .and_then(Value::as_i64)
                .unwrap_or(1);
            let remaining = (need - complete).max(0) as usize;
            if remaining == 0 {
                continue;
            }
            let remark = task
                .get("remark")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if remark.contains("签到") {
                match self
                    .authorized_post_form(
                        user_id,
                        Some(&kuro_id),
                        "/user/signIn",
                        KuroAuthMode::AccountToken,
                        None,
                        None,
                        &[],
                        &[("gameId".into(), "2".into())],
                    )
                    .await
                {
                    Ok((_, resp)) if matches!(kuro_code(&resp), Some(0 | 200)) => {
                        completed_steps.push("社区签到")
                    }
                    Err(err) if err.is_unauthorized() => {
                        return Ok(RunBbsTasksResponse {
                            kuro_user_id: kuro_id,
                            sign_date,
                            status: BbsTaskStatus::Unauthorized,
                            reward_text: None,
                            detail: err.to_string(),
                        });
                    }
                    Err(err) if err.is_rate_limited() => {
                        return Ok(RunBbsTasksResponse {
                            kuro_user_id: kuro_id,
                            sign_date,
                            status: BbsTaskStatus::RateLimited,
                            reward_text: None,
                            detail: err.to_string(),
                        });
                    }
                    _ => failed_steps.push("社区签到"),
                }
            } else if remark.contains("浏览") {
                let mut ok = 0usize;
                for (post_id, _) in posts.iter().take(remaining) {
                    match self
                        .authorized_post_form(
                            user_id,
                            Some(&kuro_id),
                            "/forum/getPostDetail",
                            KuroAuthMode::AccountToken,
                            None,
                            None,
                            &[],
                            &[
                                ("postId".into(), post_id.clone()),
                                ("showOrderType".into(), "2".into()),
                                ("isOnlyPublisher".into(), "0".into()),
                            ],
                        )
                        .await
                    {
                        Ok((_, resp)) if matches!(kuro_code(&resp), Some(0 | 200)) => ok += 1,
                        Err(err) if err.is_unauthorized() => {
                            return Ok(RunBbsTasksResponse {
                                kuro_user_id: kuro_id,
                                sign_date,
                                status: BbsTaskStatus::Unauthorized,
                                reward_text: None,
                                detail: err.to_string(),
                            });
                        }
                        Err(err) if err.is_rate_limited() => {
                            return Ok(RunBbsTasksResponse {
                                kuro_user_id: kuro_id,
                                sign_date,
                                status: BbsTaskStatus::RateLimited,
                                reward_text: None,
                                detail: err.to_string(),
                            });
                        }
                        _ => {}
                    }
                }
                if ok >= remaining {
                    completed_steps.push("浏览帖子");
                } else {
                    failed_steps.push("浏览帖子");
                }
            } else if remark.contains("点赞") {
                let mut ok = 0usize;
                for (post_id, author_id) in posts.iter().take(remaining) {
                    match self
                        .authorized_post_form(
                            user_id,
                            Some(&kuro_id),
                            "/forum/like",
                            KuroAuthMode::AccountToken,
                            None,
                            None,
                            &[],
                            &[
                                ("gameId".into(), BBS_FORUM_GAME_ID.into()),
                                ("likeType".into(), "1".into()),
                                ("operateType".into(), "1".into()),
                                ("postId".into(), post_id.clone()),
                                ("toUserId".into(), author_id.clone()),
                            ],
                        )
                        .await
                    {
                        Ok((_, resp)) if matches!(kuro_code(&resp), Some(0 | 200)) => ok += 1,
                        Err(err) if err.is_unauthorized() => {
                            return Ok(RunBbsTasksResponse {
                                kuro_user_id: kuro_id,
                                sign_date,
                                status: BbsTaskStatus::Unauthorized,
                                reward_text: None,
                                detail: err.to_string(),
                            });
                        }
                        Err(err) if err.is_rate_limited() => {
                            return Ok(RunBbsTasksResponse {
                                kuro_user_id: kuro_id,
                                sign_date,
                                status: BbsTaskStatus::RateLimited,
                                reward_text: None,
                                detail: err.to_string(),
                            });
                        }
                        _ => {}
                    }
                }
                if ok >= remaining {
                    completed_steps.push("点赞帖子");
                } else {
                    failed_steps.push("点赞帖子");
                }
            } else if remark.contains("分享") {
                match self
                    .authorized_post_form(
                        user_id,
                        Some(&kuro_id),
                        "/encourage/level/shareTask",
                        KuroAuthMode::AccountToken,
                        None,
                        None,
                        &[],
                        &[("gameId".into(), BBS_FORUM_GAME_ID.into())],
                    )
                    .await
                {
                    Ok((_, resp)) if matches!(kuro_code(&resp), Some(0 | 200)) => {
                        completed_steps.push("分享帖子")
                    }
                    Err(err) if err.is_unauthorized() => {
                        return Ok(RunBbsTasksResponse {
                            kuro_user_id: kuro_id,
                            sign_date,
                            status: BbsTaskStatus::Unauthorized,
                            reward_text: None,
                            detail: err.to_string(),
                        });
                    }
                    Err(err) if err.is_rate_limited() => {
                        return Ok(RunBbsTasksResponse {
                            kuro_user_id: kuro_id,
                            sign_date,
                            status: BbsTaskStatus::RateLimited,
                            reward_text: None,
                            detail: err.to_string(),
                        });
                    }
                    _ => failed_steps.push("分享帖子"),
                }
            }
        }

        let status = if failed_steps.is_empty() {
            BbsTaskStatus::Success
        } else {
            BbsTaskStatus::Failed
        };
        let reward_text = (!completed_steps.is_empty()).then(|| completed_steps.join("、"));
        if status == BbsTaskStatus::Success {
            self.repo
                .write_bbs_daily_cache(&sign_date, &kuro_id, reward_text.clone())
                .await;
        }
        let detail = if failed_steps.is_empty() {
            "社区每日任务已全部完成".into()
        } else {
            format!("未完成项：{}", failed_steps.join("、"))
        };
        Ok(RunBbsTasksResponse {
            kuro_user_id: kuro_id,
            sign_date,
            status,
            reward_text,
            detail,
        })
    }
}

fn shuffle_with_uuid<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = (Uuid::new_v4().as_u128() % (i as u128 + 1)) as usize;
        items.swap(i, j);
    }
}

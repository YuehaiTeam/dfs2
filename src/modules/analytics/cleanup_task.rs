use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info};

use crate::modules::analytics::SessionLogger;
use crate::modules::storage::data_store::DataStore;

pub struct SessionCleanupTask {
    redis: DataStore,
    logger: SessionLogger,
}

impl SessionCleanupTask {
    pub fn new(redis: DataStore) -> Self {
        let logger = SessionLogger::new(redis.clone());

        Self { redis, logger }
    }

    /// 启动清理任务（后台运行）
    pub async fn start_background_task(self: Arc<Self>) {
        if !self.is_enabled() {
            info!("Session cleanup task is disabled");
            return;
        }

        let interval_minutes = self.get_cleanup_interval();
        info!(
            "Starting session cleanup task with interval: {} minutes",
            interval_minutes
        );

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(interval_minutes * 60));

            loop {
                interval.tick().await;

                if let Err(e) = self.run_cleanup().await {
                    error!("Session cleanup task failed: {}", e);
                } else {
                    info!("Session cleanup task completed successfully");
                }
            }
        });
    }

    /// 执行一次清理任务
    pub async fn run_cleanup(&self) -> Result<(), String> {
        info!("Running session cleanup task");

        crate::modules::analytics::session_log_rotate::compress_stale_remembered().await;

        // 获取所有过期的会话ID
        let expired_sessions = self.find_expired_sessions().await?;

        if expired_sessions.is_empty() {
            info!("No expired sessions found");
            return Ok(());
        }

        info!("Found {} expired sessions", expired_sessions.len());

        // 处理每个过期的会话
        for (session_id, resource_id, client_ip, user_agent) in expired_sessions {
            if let Err(e) = self
                .process_expired_session(&session_id, &resource_id, client_ip, user_agent)
                .await
            {
                error!("Failed to process expired session {}: {}", session_id, e);
            } else {
                info!("Processed expired session: {}", session_id);
            }
        }

        Ok(())
    }

    /// 查找过期的会话
    async fn find_expired_sessions(
        &self,
    ) -> Result<Vec<(String, String, IpAddr, Option<String>)>, String> {
        let timeout_hours = self._get_session_timeout_hours();
        let timeout_seconds = timeout_hours * 3600;

        info!(
            "Scanning for expired sessions with timeout: {} hours ({} seconds)",
            timeout_hours, timeout_seconds
        );

        // 使用数据存储后端的扫描方法
        match self.redis.scan_expired_sessions(timeout_seconds).await {
            Ok(sessions) => {
                info!("Found {} potentially expired sessions", sessions.len());
                Ok(sessions)
            }
            Err(e) => {
                error!("Failed to scan expired sessions: {}", e);
                Err(e)
            }
        }
    }

    /// 处理单个过期的会话
    async fn process_expired_session(
        &self,
        session_id: &str,
        resource_id: &str,
        client_ip: IpAddr,
        user_agent: Option<String>,
    ) -> Result<(), String> {
        // 扫描到删除之间存在续期窗口：落盘与删除前重新确认会话仍存在且仍过期。
        // 若 expires_at 已被 refresh 顺延到 now 之后（或会话已被访问时收口淘汰），
        // 跳过超时日志与删除，避免误删活跃会话/重复落盘。
        match self.redis.get_session(session_id).await {
            Ok(Some(session)) => {
                let now = chrono::Utc::now().timestamp() as u64;
                if session
                    .expires_at
                    .is_some_and(|expires_at| expires_at > now)
                {
                    info!(
                        "Session {} was refreshed after scan; skipping timeout cleanup",
                        session_id
                    );
                    return Ok(());
                }
            }
            Ok(None) => {
                info!(
                    "Session {} already removed before cleanup; skipping",
                    session_id
                );
                return Ok(());
            }
            Err(e) => {
                error!(
                    "Failed to re-confirm session {} before cleanup: {}",
                    session_id, e
                );
                return Err(e);
            }
        }

        // 与访问时淘汰共用同一收口语义：先落 session_timeout（带 UA）再删除。
        // 此处沿用 scan 已提取的 ip/ua 直接落盘，避免重复读 session。
        if let Err(e) = self
            .logger
            .log_session_timeout(session_id, resource_id, client_ip, user_agent)
            .await
        {
            error!("Failed to log timeout for session {}: {}", session_id, e);
        }

        // 清理会话数据
        if let Err(e) = self.redis.remove_session(session_id).await {
            error!("Failed to remove expired session {}: {}", session_id, e);
        }

        Ok(())
    }

    /// 检查是否启用清理任务
    fn is_enabled(&self) -> bool {
        std::env::var("SESSION_CLEANUP_ENABLED")
            .unwrap_or_else(|_| "true".to_string())
            .parse::<bool>()
            .unwrap_or(true)
    }

    /// 获取清理任务间隔（分钟）
    fn get_cleanup_interval(&self) -> u64 {
        std::env::var("SESSION_CLEANUP_INTERVAL_MIN")
            .unwrap_or_else(|_| "5".to_string())
            .parse::<u64>()
            .unwrap_or(5)
    }

    /// 获取会话超时时间（小时）
    fn _get_session_timeout_hours(&self) -> u64 {
        std::env::var("SESSION_TIMEOUT_HOURS")
            .unwrap_or_else(|_| "2".to_string())
            .parse::<u64>()
            .unwrap_or(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::storage::data_store::FileDataStore;

    fn temp_store(tag: &str) -> DataStore {
        let dir =
            std::env::temp_dir().join(format!("dfs2-cleanup-test-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(FileDataStore {
            base_path: dir,
            rmw_lock: tokio::sync::Mutex::new(()),
        })
    }

    fn expired_chunk_session() -> crate::models::Session {
        let now = chrono::Utc::now().timestamp() as u64;
        crate::models::Session {
            resource_id: "test_resource".into(),
            version: "1.0.0".into(),
            chunks: vec!["0-".into()],
            sub_path: None,
            cdn_records: Default::default(),
            extras: serde_json::json!({"client_ip": "10.1.2.3", "user_agent": "cleanup-test-ua"}),
            created_at: now - 7200,
            kind: crate::models::SessionKind::Chunk,
            expires_at: Some(now - 100),
        }
    }

    #[tokio::test]
    async fn cleanup_removes_still_expired_session() {
        let store = temp_store("positive");
        let sid = format!("cleanup-pos-{}", std::process::id());
        store
            .store_session(&sid, &expired_chunk_session())
            .await
            .unwrap();

        let task = SessionCleanupTask::new(store.clone());
        task.run_cleanup().await.unwrap();

        assert!(
            store.get_session(&sid).await.unwrap().is_none(),
            "still-expired session must be removed by cleanup"
        );
    }

    #[tokio::test]
    async fn cleanup_logs_timeout_with_ua_for_legacy_shaped_session() {
        let store = temp_store("legacy");
        let suffix = format!("{}", std::process::id());
        let sid = format!("legacy-cleanup-{suffix}");
        let now = chrono::Utc::now().timestamp() as u64;
        // legacy Direct 会话形态：kind Direct、expires_at 已过、extras 带 ip/ua
        let session = crate::models::Session {
            resource_id: "test_resource".into(),
            version: "1.0.0".into(),
            chunks: vec!["0-".into()],
            sub_path: None,
            cdn_records: Default::default(),
            extras: serde_json::json!({
                "client_ip": "198.51.100.9",
                "user_agent": format!("legacy-ua-{suffix}")
            }),
            created_at: now - 7200,
            kind: crate::models::SessionKind::Direct,
            expires_at: Some(now - 50),
        };
        store.store_session(&sid, &session).await.unwrap();

        let task = SessionCleanupTask::new(store.clone());
        task.run_cleanup().await.unwrap();

        assert!(
            store.get_session(&sid).await.unwrap().is_none(),
            "expired legacy session must be removed"
        );

        // 日志必须落一条 session_timeout 且带出 UA
        let mut logged = false;
        if let Ok(entries) = std::fs::read_dir("logs/sessions") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "zst") {
                    continue;
                }
                if let Ok(content) = std::fs::read_to_string(&path) {
                    for line in content.lines() {
                        if line.contains(&sid) && line.contains("session_timeout") {
                            logged = true;
                            assert!(
                                line.contains(&format!("legacy-ua-{suffix}")),
                                "timeout log must carry user_agent: {line}"
                            );
                        }
                    }
                }
            }
        }
        assert!(
            logged,
            "session_timeout for legacy session {sid} must be logged"
        );
    }

    #[tokio::test]
    async fn cleanup_skips_session_refreshed_after_scan() {
        let store = temp_store("race");
        let sid = format!("cleanup-race-{}", std::process::id());
        store
            .store_session(&sid, &expired_chunk_session())
            .await
            .unwrap();

        // 扫描确认命中（模拟清理任务已收集到该会话）
        let found = store.scan_expired_sessions(3600).await.unwrap();
        assert!(
            found.iter().any(|(s, _, _, _)| s == &sid),
            "scan must find it"
        );

        // 竞速窗口内客户端续期：expires_at 顺延到未来
        store.refresh_session(&sid).await.unwrap();
        let refreshed = store.get_session(&sid).await.unwrap().unwrap();
        let now = chrono::Utc::now().timestamp() as u64;
        assert!(
            refreshed.expires_at.is_some_and(|e| e > now),
            "refresh must extend expires_at beyond now"
        );

        // 清理执行：不得误删已续期会话
        let task = SessionCleanupTask::new(store.clone());
        task.run_cleanup().await.unwrap();
        assert!(
            store.get_session(&sid).await.unwrap().is_some(),
            "refreshed session must survive cleanup"
        );

        // 日志中不得出现该 sid 的 session_timeout
        if let Ok(entries) = std::fs::read_dir("logs/sessions") {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "zst") {
                    continue;
                }
                if let Ok(content) = std::fs::read_to_string(&path) {
                    for line in content.lines() {
                        assert!(
                            !(line.contains(&sid) && line.contains("session_timeout")),
                            "refreshed session must not get timeout log: {line}"
                        );
                    }
                }
            }
        }
    }
}

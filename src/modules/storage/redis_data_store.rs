use crate::models::{CdnRecord, Session, SessionKind};
use crate::modules::server::HealthInfo;
use crate::modules::storage::data_store::{
    BANDWIDTH_MINUTE_RING_SIZE, CacheMetadata, DataStoreBackend, SessionStats,
};
use redis::{AsyncCommands, Client};
use std::collections::HashMap;
use tracing::{debug, warn};

#[derive(Clone)]
pub struct RedisDataStore {
    client: Client,
}

impl RedisDataStore {
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// 生成带前缀的Redis键
    /// 格式: prefix:namespace:key 或者 namespace:key (如果没有设置前缀)
    /// 前缀通过环境变量 REDIS_PREFIX 设置
    fn redis_key(&self, namespace: &str, key: &str) -> String {
        if let Ok(prefix) = std::env::var("REDIS_PREFIX")
            && !prefix.is_empty()
        {
            return format!("{prefix}:{namespace}:{key}");
        }
        format!("{namespace}:{key}")
    }

    fn session_ttl_seconds(session: &Session) -> i64 {
        // 两阶段过期：`expires_at` 是业务超时点，Redis 键在其后额外保留一个清理周期，
        // 让清理任务必先于 Redis 回收扫描到，保证 session_timeout 100% 落盘。
        // 无 expires_at 的旧格式 Chunk 会话回退固定 3600s（保持旧行为）。
        if session.expires_at.is_some() {
            let now = chrono::Utc::now().timestamp() as u64;
            let cleanup_interval = Self::cleanup_interval_seconds();
            return session
                .expires_at
                .unwrap_or(now)
                .saturating_sub(now)
                .saturating_add(cleanup_interval)
                .max(60) as i64;
        }
        3600
    }

    fn cleanup_interval_seconds() -> u64 {
        std::env::var("SESSION_CLEANUP_INTERVAL_MIN")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(5)
            * 60
    }
}

#[async_trait::async_trait]
impl DataStoreBackend for RedisDataStore {
    async fn store_session(&self, sid: &str, session: &Session) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let session_key = self.redis_key("session", sid);
        let counts_key = self.redis_key("counts", sid);

        let mut pipe = redis::pipe();
        pipe.atomic()
            // 存储会话数据
            .hset(&session_key, "resource_id", &session.resource_id)
            .hset(&session_key, "version", &session.version)
            .hset(
                &session_key,
                "chunks",
                serde_json::to_string(&session.chunks).map_err(|e| e.to_string())?,
            )
            .hset(
                &session_key,
                "sub_path",
                serde_json::to_string(&session.sub_path).map_err(|e| e.to_string())?,
            )
            .hset(
                &session_key,
                "cdn_records",
                serde_json::to_string(&session.cdn_records).map_err(|e| e.to_string())?,
            )
            .hset(
                &session_key,
                "extras",
                serde_json::to_string(&session.extras).map_err(|e| e.to_string())?,
            )
            .hset(&session_key, "created_at", session.created_at)
            .hset(
                &session_key,
                "kind",
                serde_json::to_string(&session.kind).map_err(|e| e.to_string())?,
            )
            .hset(
                &session_key,
                "expires_at",
                serde_json::to_string(&session.expires_at).map_err(|e| e.to_string())?,
            )
            .expire(&session_key, Self::session_ttl_seconds(session));

        // 初始化所有chunk的下载计数为0
        for chunk in &session.chunks {
            debug!(
                "Setting Redis hash field for chunk: {} in {}",
                chunk, counts_key
            );
            pipe.hset(&counts_key, chunk, 0);
        }
        pipe.expire(&counts_key, Self::session_ttl_seconds(session));

        let _: () = pipe
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn get_session(&self, sid: &str) -> Result<Option<Session>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("session", sid);

        // 使用Pipeline一次获取所有字段
        let (
            resource_id,
            version,
            chunks,
            sub_path,
            cdn_records,
            extras,
            created_at,
            kind,
            expires_at,
        ): (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<u64>,
            Option<String>,
            Option<String>,
        ) = redis::pipe()
            .atomic()
            .hget(&key, "resource_id")
            .hget(&key, "version")
            .hget(&key, "chunks")
            .hget(&key, "sub_path")
            .hget(&key, "cdn_records")
            .hget(&key, "extras")
            .hget(&key, "created_at")
            .hget(&key, "kind")
            .hget(&key, "expires_at")
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        match (resource_id, version, chunks, cdn_records) {
            (Some(resource_id), Some(version), Some(chunks_json), Some(cdn_records_json)) => {
                let chunks: Vec<String> = serde_json::from_str(&chunks_json).unwrap_or_default();
                let cdn_records: HashMap<String, Vec<CdnRecord>> =
                    serde_json::from_str(&cdn_records_json).unwrap_or_default();
                let sub_path_value: Option<String> =
                    sub_path.and_then(|s| serde_json::from_str(&s).ok());
                let extras: serde_json::Value = extras
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| serde_json::json!({}));
                Ok(Some(Session {
                    resource_id,
                    version,
                    chunks,
                    sub_path: sub_path_value,
                    cdn_records,
                    extras,
                    created_at: created_at.unwrap_or(0), // 如果没有created_at字段，默认为0
                    kind: kind
                        .and_then(|value| serde_json::from_str(&value).ok())
                        .unwrap_or_default(),
                    expires_at: expires_at.and_then(|value| serde_json::from_str(&value).ok()),
                }))
            }
            _ => Ok(None),
        }
    }

    async fn remove_session(&self, sid: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let session_key = self.redis_key("session", sid);
        let counts_key = self.redis_key("counts", sid);

        // 删除session hash和下载计数hash
        let _: () = redis::pipe()
            .atomic()
            .del(&session_key)
            .del(&counts_key)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn update_session_extras(
        &self,
        sid: &str,
        patch: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<bool, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let session_key = self.redis_key("session", sid);

        // 只读写 extras 字段：整写 session 会用过期副本覆盖并发追加的
        // cdn_records，且 store_session 会把下载计数重置为 0。
        let exists: bool = redis::cmd("EXISTS")
            .arg(&session_key)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        if !exists {
            return Ok(false);
        }

        let raw: Option<String> = conn
            .hget(&session_key, "extras")
            .await
            .map_err(|e| e.to_string())?;
        let mut extras: serde_json::Map<String, serde_json::Value> = raw
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        for (key, value) in patch {
            extras.insert(key.clone(), value.clone());
        }
        let merged = serde_json::to_string(&extras).map_err(|e| e.to_string())?;
        let _: () = conn
            .hset(&session_key, "extras", merged)
            .await
            .map_err(|e| e.to_string())?;
        Ok(true)
    }

    async fn increment_download_count(
        &self,
        sid: &str,
        chunk: &str,
    ) -> Result<Option<u32>, String> {
        let session = match self.get_session(sid).await? {
            Some(session) => session,
            None => return Ok(None),
        };

        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let counts_key = self.redis_key("counts", sid);
        let ttl = Self::session_ttl_seconds(&session);

        // counts 只是计数器：会话存在就 HINCRBY，字段不存在则创建。
        let count: [u32; 2] = redis::pipe()
            .atomic()
            .hincr(&counts_key, chunk, 1)
            .expire(&counts_key, ttl)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(Some(count[0]))
    }

    async fn refresh_session(&self, sid: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let session_key = self.redis_key("session", sid);
        let counts_key = self.redis_key("counts", sid);

        let session = self.get_session(sid).await?;

        let ttl = session
            .as_ref()
            .map(Self::session_ttl_seconds)
            .unwrap_or(3600);

        // Direct session 固定到期不顺延；Chunk session 续期同步顺延 expires_at
        // 与 Redis EXPIRE（业务超时从活跃点重新计 CHUNK_TTL_SECONDS）。
        let mut pipe = redis::pipe();
        pipe.atomic();
        if let Some(session) = session.as_ref()
            && session.kind == SessionKind::Chunk
        {
            let now = chrono::Utc::now().timestamp() as u64;
            let new_expires_at = Session::chunk_expires_at(now);
            pipe.hset(
                &session_key,
                "expires_at",
                serde_json::to_string(&Some(new_expires_at)).map_err(|e| e.to_string())?,
            );
            let chunk_ttl = (Session::CHUNK_TTL_SECONDS + Self::cleanup_interval_seconds()) as i64;
            pipe.expire(&session_key, chunk_ttl);
            pipe.expire(&counts_key, chunk_ttl);
        } else {
            pipe.expire(&session_key, ttl);
            pipe.expire(&counts_key, ttl);
        }

        let _: () = pipe
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn get_download_counts(&self, sid: &str) -> Result<HashMap<String, u32>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let counts_key = self.redis_key("counts", sid);

        // 获取所有下载计数
        conn.hgetall(&counts_key).await.map_err(|e| e.to_string())
    }

    async fn update_cdn_record_v2(
        &self,
        sid: &str,
        chunk: &str,
        record: CdnRecord,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("session", sid);
        let ttl = self
            .get_session(sid)
            .await?
            .map(|session| Self::session_ttl_seconds(&session))
            .unwrap_or(3600);

        // 先获取现有记录
        let cdn_records: Option<String> = conn
            .hget(&key, "cdn_records")
            .await
            .map_err(|e| e.to_string())?;
        let mut records: HashMap<String, Vec<CdnRecord>> = cdn_records
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();

        // 更新记录
        records.entry(chunk.to_string()).or_default().push(record);

        // 保存更新后的记录
        let _: () = redis::pipe()
            .atomic()
            .hset(
                &key,
                "cdn_records",
                serde_json::to_string(&records).map_err(|e| e.to_string())?,
            )
            .expire(&key, ttl)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn get_cdn_records(&self, sid: &str, chunk: &str) -> Result<Vec<CdnRecord>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("session", sid);

        let cdn_records: Option<String> = conn
            .hget(&key, "cdn_records")
            .await
            .map_err(|e| e.to_string())?;

        if let Some(records_json) = cdn_records {
            let all_records: HashMap<String, Vec<CdnRecord>> =
                serde_json::from_str(&records_json).unwrap_or_default();
            Ok(all_records.get(chunk).cloned().unwrap_or_default())
        } else {
            Ok(Vec::new())
        }
    }

    async fn get_session_stats(&self, sid: &str) -> Result<Option<SessionStats>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let session_key = self.redis_key("session", sid);
        let counts_key = self.redis_key("counts", sid);

        // 使用Pipeline同时获取所有信息
        let (resource_id, version, chunks, cdn_records, created_at, counts): (
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<u64>,
            HashMap<String, u32>,
        ) = redis::pipe()
            .atomic()
            .hget(&session_key, "resource_id")
            .hget(&session_key, "version")
            .hget(&session_key, "chunks")
            .hget(&session_key, "cdn_records")
            .hget(&session_key, "created_at")
            .hgetall(&counts_key)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        match (resource_id, version, chunks, cdn_records) {
            (Some(resource_id), Some(version), Some(chunks_json), Some(cdn_records_json)) => {
                let chunks: Vec<String> = serde_json::from_str(&chunks_json).unwrap_or_default();
                let cdn_records: HashMap<String, Vec<CdnRecord>> =
                    serde_json::from_str(&cdn_records_json).unwrap_or_default();
                Ok(Some(SessionStats {
                    resource_id,
                    version,
                    chunks,
                    download_counts: counts,
                    cdn_records,
                    created_at: created_at.unwrap_or(0), // 如果没有created_at字段，默认为0
                }))
            }
            _ => Ok(None),
        }
    }

    async fn read_js_storage(&self, key: String) -> Option<String> {
        let conn = self.client.get_multiplexed_async_connection().await;
        if conn.is_err() {
            return None;
        }
        let mut conn = match conn {
            Ok(conn) => conn,
            Err(e) => {
                warn!("Failed to get Redis connection for JS storage read: {}", e);
                return None;
            }
        };
        let redis_key = self.redis_key("js_storage", &key);
        let value = conn.get(&redis_key).await;
        match value {
            Ok(Some(value)) => Some(value),
            Ok(None) => None,
            Err(_) => None,
        }
    }

    async fn write_js_storage(&self, key: String, value: String, expires: u32) -> bool {
        let conn = self.client.get_multiplexed_async_connection().await;
        if conn.is_err() {
            return false;
        }
        let mut conn = match conn {
            Ok(conn) => conn,
            Err(e) => {
                warn!("Failed to get Redis connection for JS storage write: {}", e);
                return false;
            }
        };
        let redis_key = self.redis_key("js_storage", &key);
        let ret: Result<String, redis::RedisError> =
            conn.set_ex(redis_key, value, expires.into()).await;
        ret.is_ok()
    }

    async fn get_cached_metadata(&self, key: &str) -> Result<Option<String>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let cache_key = self.redis_key("metadata_cache", key);
        conn.get(&cache_key).await.map_err(|e| e.to_string())
    }

    async fn set_cached_metadata(
        &self,
        key: &str,
        value: &str,
        expires: u32,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let cache_key = self.redis_key("metadata_cache", key);
        conn.set_ex(cache_key, value, expires as u64)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_string(&self, key: &str) -> Result<Option<String>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        conn.get(key).await.map_err(|e| e.to_string())
    }

    async fn set_string(&self, key: &str, value: &str, expires: Option<u32>) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        if let Some(expires) = expires {
            conn.set_ex(key, value, expires as u64)
                .await
                .map_err(|e| e.to_string())
        } else {
            conn.set(key, value).await.map_err(|e| e.to_string())
        }
    }

    async fn take_string(&self, key: &str) -> Result<Option<String>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        // 同一个 MULTI/EXEC 里 GET + DEL，各版本 Redis 都可用。
        let (value,): (Option<String>,) = redis::pipe()
            .atomic()
            .get(key)
            .del(key)
            .ignore()
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok(value)
    }

    async fn incr_fixed_window(&self, key: &str, window: u32) -> Result<u64, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        // `SET NX EX` 只在 key 不存在时建出带过期的 0，INCR 保留已有 TTL，窗口因此固定。
        let (count,): (u64,) = redis::pipe()
            .atomic()
            .cmd("SET")
            .arg(key)
            .arg(0)
            .arg("NX")
            .arg("EX")
            .arg(window.max(1))
            .ignore()
            .incr(key, 1)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok(count)
    }

    async fn get_override_ticket(
        &self,
        uuid: &str,
    ) -> Result<Option<(String, Option<u32>)>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("override", uuid);
        let (value, ttl): (Option<String>, i64) = redis::pipe()
            .get(&key)
            .ttl(&key)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        match value {
            None => Ok(None),
            Some(csv) => match ttl {
                -1 => Ok(Some((csv, None))),
                n if n > 0 => Ok(Some((csv, Some(n as u32)))),
                _ => Ok(None),
            },
        }
    }

    async fn get_override_binding(&self, bind_suffix: &str) -> Result<Option<String>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("override", &format!("bind:{bind_suffix}"));
        conn.get(key).await.map_err(|e| e.to_string())
    }

    async fn set_override_binding(
        &self,
        bind_suffix: &str,
        json: &str,
        expires: u32,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("override", &format!("bind:{bind_suffix}"));
        conn.set_ex(key, json, expires as u64)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_health_info(
        &self,
        server_id: &str,
        path: &str,
    ) -> Result<Option<HealthInfo>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("health", &format!("{server_id}:{path}"));

        let result: Option<String> = conn.get(key).await.map_err(|e| e.to_string())?;
        if let Some(json_str) = result {
            serde_json::from_str(&json_str)
                .map_err(|e| format!("Failed to deserialize health info: {e}"))
        } else {
            Ok(None)
        }
    }

    async fn set_health_info(
        &self,
        server_id: &str,
        path: &str,
        info: &HealthInfo,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("health", &format!("{server_id}:{path}"));
        let json_str = serde_json::to_string(info)
            .map_err(|e| format!("Failed to serialize health info: {e}"))?;
        conn.set_ex(key, json_str, 300)
            .await
            .map_err(|e| e.to_string()) // 5分钟过期
    }

    async fn get_cache_metadata(&self, key: &str) -> Result<Option<CacheMetadata>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let result: Option<String> = conn.get(key).await.map_err(|e| e.to_string())?;
        if let Some(json_str) = result {
            let metadata: CacheMetadata = serde_json::from_str(&json_str)
                .map_err(|e| format!("Failed to deserialize cache metadata: {e}"))?;
            if metadata.is_expired() {
                // 过期，删除键并返回None
                let _: Result<i32, _> = conn.del(key).await;
                Ok(None)
            } else {
                Ok(Some(metadata))
            }
        } else {
            Ok(None)
        }
    }

    async fn get_cache_content(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let result: Option<Vec<u8>> = conn.get(key).await.map_err(|e| e.to_string())?;
        Ok(result)
    }

    async fn set_cache_entry(
        &self,
        meta_key: &str,
        content_key: &str,
        metadata: &CacheMetadata,
        content: &[u8],
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let metadata_json = serde_json::to_string(metadata)
            .map_err(|e| format!("Failed to serialize cache metadata: {e}"))?;

        // 使用Pipeline提高性能
        let mut pipe = redis::pipe();
        pipe.atomic()
            // 设置元数据（JSON，小）
            .set_ex(meta_key, metadata_json, metadata.max_age as u64)
            // 设置内容（二进制，直接存储）
            .set_ex(content_key, content, metadata.max_age as u64);

        let _: () = pipe
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    async fn store_challenge(&self, sid: &str, challenge_data: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("challenge", sid);
        // Store challenge for 10 minutes
        conn.set_ex(key, challenge_data, 600)
            .await
            .map_err(|e| e.to_string())
    }

    async fn get_challenge(&self, sid: &str) -> Result<Option<String>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("challenge", sid);
        conn.get(&key).await.map_err(|e| e.to_string())
    }

    async fn remove_challenge(&self, sid: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        let key = self.redis_key("challenge", sid);
        conn.del(key).await.map_err(|e| e.to_string())
    }

    async fn delete(&self, key: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;
        conn.del(key).await.map_err(|e| e.to_string())
    }

    async fn update_server_daily_bandwidth(
        &self,
        server_id: &str,
        bytes: u64,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let cache_key = self.redis_key("server_bw_daily", &format!("{server_id}:{today}"));

        // 使用 INCRBY 原子性增加计数，并设置24小时过期时间
        let _: () = redis::pipe()
            .atomic()
            .cmd("INCRBY")
            .arg(&cache_key)
            .arg(bytes)
            .expire(&cache_key, 86400) // 24小时过期
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn update_resource_daily_bandwidth(
        &self,
        resource_id: &str,
        bytes: u64,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let cache_key = self.redis_key("resource_bw_daily", &format!("{resource_id}:{today}"));

        // 使用 INCRBY 原子性增加计数，并设置24小时过期时间
        let _: () = redis::pipe()
            .atomic()
            .cmd("INCRBY")
            .arg(&cache_key)
            .arg(bytes)
            .expire(&cache_key, 86400) // 24小时过期
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn update_global_daily_bandwidth(&self, bytes: u64) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let cache_key = self.redis_key("global_bw_daily", &today);

        // 使用 INCRBY 原子性增加计数，并设置24小时过期时间
        let _: () = redis::pipe()
            .atomic()
            .cmd("INCRBY")
            .arg(&cache_key)
            .arg(bytes)
            .expire(&cache_key, 86400) // 24小时过期
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn get_server_daily_bandwidth(&self, server_id: &str) -> Result<u64, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let cache_key = self.redis_key("server_bw_daily", &format!("{server_id}:{today}"));

        let result: Option<String> = conn.get(&cache_key).await.map_err(|e| e.to_string())?;
        Ok(result.and_then(|s| s.parse().ok()).unwrap_or(0))
    }

    async fn get_resource_daily_bandwidth(&self, resource_id: &str) -> Result<u64, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let cache_key = self.redis_key("resource_bw_daily", &format!("{resource_id}:{today}"));

        let result: Option<String> = conn.get(&cache_key).await.map_err(|e| e.to_string())?;
        Ok(result.and_then(|s| s.parse().ok()).unwrap_or(0))
    }

    async fn get_global_daily_bandwidth(&self) -> Result<u64, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let cache_key = self.redis_key("global_bw_daily", &today);

        let result: Option<String> = conn.get(&cache_key).await.map_err(|e| e.to_string())?;
        Ok(result.and_then(|s| s.parse().ok()).unwrap_or(0))
    }

    async fn update_bandwidth_batch(
        &self,
        batch: crate::modules::storage::data_store::BandwidthUpdateBatch,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let today = chrono::Local::now().format("%Y-%m-%d").to_string();

        // 构建三个Redis键
        let resource_key = self.redis_key(
            "resource_bw_daily",
            &format!("{}:{}", batch.resource_id, today),
        );
        let server_key =
            self.redis_key("server_bw_daily", &format!("{}:{}", batch.server_id, today));
        let global_key = self.redis_key("global_bw_daily", &today);

        // 使用Redis MULTI/EXEC事务原子性更新所有统计
        let _: () = redis::pipe()
            .atomic()
            .cmd("INCRBY")
            .arg(&resource_key)
            .arg(batch.bytes)
            .expire(&resource_key, 86400)
            .cmd("INCRBY")
            .arg(&server_key)
            .arg(batch.bytes)
            .expire(&server_key, 86400)
            .cmd("INCRBY")
            .arg(&global_key)
            .arg(batch.bytes)
            .expire(&global_key, 86400)
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn batch_check_and_increment_downloads(
        &self,
        sid: &str,
        chunks: &[String],
    ) -> Result<crate::models::BatchChunkData, String> {
        if chunks.is_empty() {
            return Ok(crate::models::BatchChunkData {
                valid_chunks: HashMap::new(),
                invalid_chunks: Vec::new(),
                cdn_records: HashMap::new(),
            });
        }

        let session = match self.get_session(sid).await? {
            Some(session) => session,
            None => {
                return Ok(crate::models::BatchChunkData {
                    valid_chunks: HashMap::new(),
                    invalid_chunks: chunks.to_vec(),
                    cdn_records: HashMap::new(),
                });
            }
        };

        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let counts_key = self.redis_key("counts", sid);
        let session_key = self.redis_key("session", sid);
        let ttl = Self::session_ttl_seconds(&session);

        let mut pipe = redis::pipe();
        pipe.atomic();

        for chunk in chunks {
            pipe.hincr(&counts_key, chunk, 1);
        }
        pipe.hget(&session_key, "cdn_records");
        pipe.expire(&counts_key, ttl);
        pipe.expire(&session_key, ttl);

        let results: Vec<redis::Value> = pipe
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        let mut valid_chunks = HashMap::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let new_count: u32 = redis::from_redis_value(&results[i]).map_err(|e| e.to_string())?;
            valid_chunks.insert(chunk.clone(), new_count);
        }

        let cdn_records_json: Option<String> =
            redis::from_redis_value(&results[chunks.len()]).map_err(|e| e.to_string())?;

        let all_cdn_records: HashMap<String, Vec<crate::models::CdnRecord>> = cdn_records_json
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();

        let mut cdn_records = HashMap::new();
        for chunk in chunks {
            if let Some(records) = all_cdn_records.get(chunk) {
                cdn_records.insert(chunk.clone(), records.clone());
            }
        }

        Ok(crate::models::BatchChunkData {
            valid_chunks,
            invalid_chunks: Vec::new(),
            cdn_records,
        })
    }

    async fn batch_write_cdn_and_bandwidth(
        &self,
        sid: &str,
        cdn_records: &[crate::modules::storage::data_store::BatchCdnRecord],
        bandwidth_batch: &crate::modules::storage::data_store::MultiBandwidthUpdateBatch,
    ) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let session_key = self.redis_key("session", sid);
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();

        // 构建大Pipeline
        let mut pipe = redis::pipe();
        pipe.atomic();

        // 1. 批量更新CDN记录
        if !cdn_records.is_empty() {
            // 先获取现有记录
            let existing_records: Option<String> = conn
                .hget(&session_key, "cdn_records")
                .await
                .map_err(|e| e.to_string())?;

            // 与 store_session/refresh_session 同一两阶段 TTL 口径：
            // 业务到期后仍保留 cleanup_interval 供清理任务捕获，不得覆写回裸 3600s。
            let session_ttl = self
                .get_session(sid)
                .await?
                .as_ref()
                .map(Self::session_ttl_seconds)
                .unwrap_or(3600);

            let mut all_records: std::collections::HashMap<String, Vec<crate::models::CdnRecord>> =
                existing_records
                    .and_then(|json| serde_json::from_str(&json).ok())
                    .unwrap_or_default();

            // 合并新记录
            for batch_record in cdn_records {
                all_records
                    .entry(batch_record.chunk_id.clone())
                    .or_default()
                    .push(batch_record.record.clone());
            }

            // 写回Redis
            let records_json = serde_json::to_string(&all_records).map_err(|e| e.to_string())?;
            pipe.hset(&session_key, "cdn_records", records_json);
            pipe.expire(&session_key, session_ttl);
        }

        // 2. 批量更新带宽统计
        if bandwidth_batch.total_bytes > 0 {
            let resource_key = self.redis_key(
                "resource_bw_daily",
                &format!("{}:{}", bandwidth_batch.resource_id, today),
            );
            let global_key = self.redis_key("global_bw_daily", &today);

            // 全局和资源级统计
            pipe.cmd("INCRBY")
                .arg(&resource_key)
                .arg(bandwidth_batch.total_bytes);
            pipe.expire(&resource_key, 86400);
            pipe.cmd("INCRBY")
                .arg(&global_key)
                .arg(bandwidth_batch.total_bytes);
            pipe.expire(&global_key, 86400);

            // 服务器级统计
            for (server_id, bytes) in &bandwidth_batch.server_updates {
                let server_key =
                    self.redis_key("server_bw_daily", &format!("{}:{}", server_id, today));
                pipe.cmd("INCRBY").arg(&server_key).arg(*bytes);
                pipe.expire(&server_key, 86400);
            }
        }

        // 执行Pipeline
        let _: () = pipe
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn scan_expired_sessions(
        &self,
        timeout_seconds: u64,
    ) -> Result<Vec<(String, String, std::net::IpAddr, Option<String>)>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let mut expired_sessions = Vec::new();
        let mut cursor = 0u64;

        // 生成扫描模式，包含前缀支持
        let scan_pattern = if let Ok(prefix) = std::env::var("REDIS_PREFIX") {
            if !prefix.is_empty() {
                format!("{prefix}:session:*")
            } else {
                "session:*".to_string()
            }
        } else {
            "session:*".to_string()
        };

        loop {
            // 使用 SCAN 命令扫描匹配的键，每次返回最多100个键
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&scan_pattern)
                .arg("COUNT")
                .arg(100u64)
                .query_async(&mut conn)
                .await
                .map_err(|e| e.to_string())?;

            // 检查每个会话键的 TTL
            for key in keys {
                let expires_at: Option<String> = redis::cmd("HGET")
                    .arg(&key)
                    .arg("expires_at")
                    .query_async(&mut conn)
                    .await
                    .ok();
                let direct_expired = expires_at
                    .and_then(|value| serde_json::from_str::<Option<u64>>(&value).ok())
                    .flatten()
                    .is_some_and(|expires_at| chrono::Utc::now().timestamp() as u64 >= expires_at);

                if direct_expired {
                    if let Some(session_id) = self.extract_session_id(&key)
                        && let Ok(Some(session_info)) = self.get_session_info(&session_id).await
                    {
                        expired_sessions.push(session_info);
                    }
                    continue;
                }

                match redis::cmd("TTL")
                    .arg(&key)
                    .query_async::<i64>(&mut conn)
                    .await
                {
                    Ok(ttl) if ttl > 0 && ttl < 60 => {
                        // TTL > 0 表示键存在且有过期时间，TTL < 60 表示即将过期
                        if let Some(session_id) = self.extract_session_id(&key)
                            && let Ok(Some(session_info)) = self.get_session_info(&session_id).await
                        {
                            expired_sessions.push(session_info);
                        }
                    }
                    Ok(-1) => {
                        // TTL = -1 表示键存在但没有设置过期时间，这是异常情况
                        // 根据创建时间判断是否应该过期
                        if let Some(session_id) = self.extract_session_id(&key)
                            && let Ok(Some(session_info)) = self
                                .check_session_timeout(&session_id, timeout_seconds)
                                .await
                        {
                            expired_sessions.push(session_info);
                        }
                    }
                    _ => {
                        // TTL = -2 表示键不存在，TTL = 0 表示键已过期，忽略
                    }
                }
            }

            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }

        Ok(expired_sessions)
    }

    /// 按小时分桶存储分钟级带宽：`{prefix:}server_bw_hour:{server_id}:{unix_hour}`，
    /// field 为绝对分钟戳，TTL 25 小时以完整覆盖 1440 分钟读取窗口。
    async fn update_server_minute_bandwidth_direct(
        &self,
        server_id: &str,
        minute_timestamp: u64,
        bytes: u64,
    ) -> Result<(), String> {
        if bytes == 0 {
            return Ok(());
        }

        let hour_bucket = minute_timestamp / 60;
        let hour_key = self.redis_key("server_bw_hour", &format!("{server_id}:{hour_bucket}"));
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let _: () = redis::pipe()
            .cmd("HINCRBY")
            .arg(&hour_key)
            .arg(minute_timestamp.to_string())
            .arg(bytes as i64)
            .ignore()
            .cmd("EXPIRE")
            .arg(&hour_key)
            .arg(90000u32)
            .ignore()
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        Ok(())
    }

    async fn get_server_minutes_bandwidth_direct(
        &self,
        server_id: &str,
        minutes: u32,
    ) -> Result<u64, String> {
        let minutes = minutes.min(BANDWIDTH_MINUTE_RING_SIZE);
        if minutes == 0 {
            return Ok(0);
        }

        let current_minute = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 60;

        let mut fields_by_hour: std::collections::BTreeMap<u64, Vec<String>> =
            std::collections::BTreeMap::new();
        for i in 0..minutes {
            let target_minute = current_minute.saturating_sub(i as u64);
            fields_by_hour
                .entry(target_minute / 60)
                .or_default()
                .push(target_minute.to_string());
        }

        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let mut pipe = redis::pipe();
        for (hour_bucket, fields) in &fields_by_hour {
            let hour_key = self.redis_key("server_bw_hour", &format!("{server_id}:{hour_bucket}"));
            let mut cmd = redis::cmd("HMGET");
            cmd.arg(&hour_key);
            for field in fields {
                cmd.arg(field);
            }
            pipe.add_command(cmd);
        }

        let rows: Vec<Vec<Option<String>>> = pipe
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        let mut total_bytes = 0u64;
        for row in rows {
            for value in row.into_iter().flatten() {
                if let Ok(bytes) = value.parse::<u64>() {
                    total_bytes = total_bytes.saturating_add(bytes);
                }
            }
        }

        Ok(total_bytes)
    }
}

impl RedisDataStore {
    /// 从 Redis 键中提取会话 ID
    fn extract_session_id(&self, key: &str) -> Option<String> {
        // key 格式: "session:session_id" 或 "prefix:session:session_id"
        if let Ok(prefix) = std::env::var("REDIS_PREFIX")
            && !prefix.is_empty()
        {
            let expected_prefix = format!("{prefix}:session:");
            if key.starts_with(&expected_prefix) {
                return Some(key[expected_prefix.len()..].to_string());
            }
        }

        key.strip_prefix("session:").map(str::to_string)
    }

    /// 获取会话信息（resource_id 和 client_ip）
    async fn get_session_info(
        &self,
        session_id: &str,
    ) -> Result<Option<(String, String, std::net::IpAddr, Option<String>)>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| e.to_string())?;

        let session_key = self.redis_key("session", session_id);

        let (resource_id, extras): (Option<String>, Option<String>) = redis::pipe()
            .hget(&session_key, "resource_id")
            .hget(&session_key, "extras")
            .query_async(&mut conn)
            .await
            .map_err(|e| e.to_string())?;

        if let (Some(resource_id), Some(extras_json)) = (resource_id, extras)
            && let Ok(extras) = serde_json::from_str::<serde_json::Value>(&extras_json)
            && let Some(client_ip_str) = extras.get("client_ip").and_then(|v| v.as_str())
            && let Ok(client_ip) = client_ip_str.parse::<std::net::IpAddr>()
        {
            let user_agent = extras
                .get("user_agent")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            return Ok(Some((
                session_id.to_string(),
                resource_id,
                client_ip,
                user_agent,
            )));
        }

        Ok(None)
    }

    /// 检查没有设置TTL的会话是否超时
    async fn check_session_timeout(
        &self,
        session_id: &str,
        _timeout_seconds: u64,
    ) -> Result<Option<(String, String, std::net::IpAddr, Option<String>)>, String> {
        // 这里可以根据会话的创建时间来判断是否超时
        // 但由于当前实现中没有存储创建时间，我们暂时跳过这些会话
        // 在实际生产环境中，建议所有会话都设置TTL
        warn!("Found session without TTL: {}, skipping", session_id);
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn batch_write_ttl_uses_two_phase_for_chunk_sessions() {
        // batch_write_cdn_and_bandwidth 必须与 store/refresh 共用同一两阶段 TTL：
        // 新鲜 Chunk 会话的 Redis TTL = expires_at - now + cleanup_interval（默认 3600+300），
        // 绝不能退回裸 3600，否则业务到期即被 Redis 淘汰、清理任务扫不到。
        let now = chrono::Utc::now().timestamp() as u64;
        let mut session = crate::models::Session {
            resource_id: "r".into(),
            version: "1.0.0".into(),
            chunks: vec![],
            sub_path: None,
            cdn_records: Default::default(),
            extras: serde_json::json!({}),
            created_at: now,
            kind: crate::models::SessionKind::Chunk,
            expires_at: Some(crate::models::Session::chunk_expires_at(now)),
        };
        let ttl = super::RedisDataStore::session_ttl_seconds(&session) as u64;
        let cleanup = super::RedisDataStore::cleanup_interval_seconds();
        // 两阶段：明显大于裸 3600（业务 TTL）
        assert!(
            ttl > crate::models::Session::CHUNK_TTL_SECONDS,
            "chunk session ttl {ttl} must exceed bare {}",
            crate::models::Session::CHUNK_TTL_SECONDS
        );
        assert!(ttl <= crate::models::Session::CHUNK_TTL_SECONDS + cleanup + 2);

        // 已过业务期但仍在清理窗口内的会话：TTL 只剩 cleanup 余量但有下限
        session.expires_at = Some(now.saturating_sub(100));
        let ttl_after = super::RedisDataStore::session_ttl_seconds(&session) as u64;
        assert!(
            ttl_after >= 60,
            "expired session keeps floor ttl, got {ttl_after}"
        );
        assert!(ttl_after <= cleanup + 2);
    }

    use crate::tests::mocks::MockDataStore;
    use std::collections::HashMap;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_batch_check_and_increment_downloads_success() {
        let mock_store = Arc::new(MockDataStore::new());
        let data_store: crate::modules::storage::data_store::DataStore = mock_store.clone();

        let test_sid = "test_batch_session_001";
        let test_chunks = vec![
            "0-1023".to_string(),
            "1024-2047".to_string(),
            "2048-4095".to_string(),
        ];

        // MockDataStore的batch_check_and_increment_downloads已经实现了
        // 它会将所有chunks标记为有效，计数为1
        let result = data_store
            .batch_check_and_increment_downloads(test_sid, &test_chunks)
            .await;

        // 验证结果
        assert!(result.is_ok());
        let batch_data = result.unwrap();

        // 验证所有chunks都被识别为有效
        assert_eq!(batch_data.valid_chunks.len(), 3);
        assert!(batch_data.invalid_chunks.is_empty());

        // 验证下载计数都设置为1（根据mock实现）
        for chunk in &test_chunks {
            assert_eq!(batch_data.valid_chunks.get(chunk), Some(&1));
        }

        // 验证CDN记录（mock实现为第一个chunk提供CDN记录）
        assert_eq!(batch_data.cdn_records.len(), 1);
        assert!(batch_data.cdn_records.contains_key("0-1023"));
    }

    #[tokio::test]
    async fn test_batch_check_and_increment_downloads_empty_chunks() {
        let mock_store = Arc::new(MockDataStore::new());
        let data_store: crate::modules::storage::data_store::DataStore = mock_store.clone();

        let test_sid = "test_batch_session_002";
        let empty_chunks: Vec<String> = vec![];

        // 调用批量函数
        let result = data_store
            .batch_check_and_increment_downloads(test_sid, &empty_chunks)
            .await;

        // 验证结果
        assert!(result.is_ok());
        let batch_data = result.unwrap();

        assert!(batch_data.valid_chunks.is_empty());
        assert!(batch_data.invalid_chunks.is_empty());
        assert!(batch_data.cdn_records.is_empty());
    }

    #[tokio::test]
    async fn test_batch_write_cdn_and_bandwidth_success() {
        let mock_store = Arc::new(MockDataStore::new());
        let data_store: crate::modules::storage::data_store::DataStore = mock_store.clone();

        let test_sid = "test_batch_session_003";

        // 准备测试数据
        let cdn_records = vec![
            crate::modules::storage::data_store::BatchCdnRecord {
                chunk_id: "0-1023".to_string(),
                record: crate::models::CdnRecord {
                    mode: None,
                    rsn: None,
                    url: "https://test-cdn.com/file1".to_string(),
                    server_id: Some("server1".to_string()),
                    skip_penalty: false,
                    timestamp: 1234567890,
                    weight: 10,
                    size: Some(1024),
                },
            },
            crate::modules::storage::data_store::BatchCdnRecord {
                chunk_id: "1024-2047".to_string(),
                record: crate::models::CdnRecord {
                    mode: None,
                    rsn: None,
                    url: "https://test-cdn.com/file2".to_string(),
                    server_id: Some("server2".to_string()),
                    skip_penalty: false,
                    timestamp: 1234567891,
                    weight: 15,
                    size: Some(1024),
                },
            },
        ];

        let mut server_updates = HashMap::new();
        server_updates.insert("server1".to_string(), 1024u64);
        server_updates.insert("server2".to_string(), 1024u64);

        let bandwidth_batch = crate::modules::storage::data_store::MultiBandwidthUpdateBatch {
            resource_id: "test_resource".to_string(),
            server_updates,
            total_bytes: 2048,
        };

        // 调用批量写入函数
        let result = data_store
            .batch_write_cdn_and_bandwidth(test_sid, &cdn_records, &bandwidth_batch)
            .await;

        // 验证结果 - MockDataStore总是返回成功
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_batch_write_cdn_and_bandwidth_empty_data() {
        let mock_store = Arc::new(MockDataStore::new());
        let data_store: crate::modules::storage::data_store::DataStore = mock_store.clone();

        let test_sid = "test_batch_session_004";
        let empty_cdn_records: Vec<crate::modules::storage::data_store::BatchCdnRecord> = vec![];
        let empty_bandwidth_batch =
            crate::modules::storage::data_store::MultiBandwidthUpdateBatch {
                resource_id: "test_resource".to_string(),
                server_updates: HashMap::new(),
                total_bytes: 0,
            };

        // 调用批量写入函数
        let result = data_store
            .batch_write_cdn_and_bandwidth(test_sid, &empty_cdn_records, &empty_bandwidth_batch)
            .await;

        // 验证结果
        assert!(result.is_ok());
    }
    fn chunk_session_with_expiry(expires_at: Option<u64>) -> crate::models::Session {
        crate::models::Session {
            resource_id: "res".to_string(),
            version: "1.0".to_string(),
            chunks: vec!["0-".to_string()],
            sub_path: None,
            cdn_records: std::collections::HashMap::new(),
            extras: serde_json::json!({}),
            created_at: 100,
            kind: crate::models::SessionKind::Chunk,
            expires_at,
        }
    }

    #[test]
    fn chunk_session_uses_two_phase_ttl() {
        // 新格式 Chunk 会话：Redis EXPIRE = (expires_at - now) + cleanup_interval
        let now = chrono::Utc::now().timestamp() as u64;
        let session =
            chunk_session_with_expiry(Some(crate::models::Session::chunk_expires_at(now)));
        let ttl = super::RedisDataStore::session_ttl_seconds(&session);
        let cleanup = super::RedisDataStore::cleanup_interval_seconds();
        let expect = (crate::models::Session::CHUNK_TTL_SECONDS + cleanup) as i64;
        assert!(
            (ttl - expect).abs() <= 2,
            "ttl {ttl} should be CHUNK_TTL + cleanup_interval ({expect})"
        );
    }

    #[test]
    fn legacy_chunk_session_without_expiry_falls_back_to_flat_ttl() {
        // 旧格式 Chunk 会话（无 expires_at）保持固定 3600s 行为
        let session = chunk_session_with_expiry(None);
        assert_eq!(super::RedisDataStore::session_ttl_seconds(&session), 3600);
    }
}

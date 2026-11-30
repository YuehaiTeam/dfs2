//! `map:` 分片清单解析、区间换算与版本级缓存。
//!
//! 物理映射只关心根 JSON 对象上的 `{ size, extents }`，忽略同根并列的其它元数据字段。
//! 节点连通性完全复用 [`ServerImpl::is_alive`] 对清单路径的 256B `Range` 探测与 300s 健康缓存；
//! 本模块仅按 `(resid, version)` 缓存精简后的区间表，跨镜像节点共享同一份解析结果。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::ServerConfig;
use crate::error::{DfsError, DfsResult};
use crate::modules::server::{HealthInfo, ServerImpl};
use crate::modules::storage::data_store::DataStore;

pub const MAP_PATH_PREFIX: &str = "map:";
pub const EXTENT_MAP_MAX_BYTES: u64 = 16 * 1024 * 1024;
pub const EXTENT_MAP_VERSION_TTL_SECONDS: u32 = 3600;
pub const MAX_ADDRESSABLE_EXTENT_BYTES: u64 = (u32::MAX as u64) + 1;

const EXTENT_MAP_FETCH_TIMEOUT: Duration = Duration::from_secs(6);
const MEM_CACHE_MAX_ENTRIES: usize = 1024;

/// 解析后的 `map:` 配置路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapPathSpec {
    /// 存储后端上的清单绝对路径（如 `"/bgi/pack/0.67.0.json"`）。
    pub manifest_path: String,
    /// 清单所在目录（如 `"/bgi/pack"` 或 `"/"`），用于拼接相对 `cas/*` 对象路径。
    pub base_dir: String,
}

impl MapPathSpec {
    /// 将清单内的相对分片路径拼接为后端对象绝对路径。
    pub fn resolve_extent_path(&self, rel_path: &str) -> String {
        join_base_dir(&self.base_dir, rel_path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawExtentMap {
    size: u64,
    extents: Vec<RawExtent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawExtent {
    offset: u64,
    len: u64,
    #[serde(default)]
    phys_offset: u64,
    path: String,
}

/// 校验通过的单条逻辑到物理分片映射。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedExtent {
    pub offset: u64,
    pub len: u64,
    pub phys_offset: u64,
    pub rel_path: String,
    pub is_full_object: bool,
}

/// 校验通过且按逻辑偏移升序排列的分片清单。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedManifest {
    pub size: u64,
    pub extents: Vec<ValidatedExtent>,
}

/// 单次客户端区间换算出的物理签名参数与 URL `#fragment` 片段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSlice {
    pub object_path: String,
    pub sign_ranges: Option<Vec<(u32, u32)>>,
    pub fragment_range: String,
}

pub fn is_map_path(path: &str) -> bool {
    path.starts_with(MAP_PATH_PREFIX)
}

/// 若路径带 `map:` 前缀则提取其清单路径，否则原样返回。
pub fn strip_map_prefix(path: &str) -> String {
    if is_map_path(path)
        && let Ok(spec) = parse_map_path(path)
    {
        return spec.manifest_path;
    }
    path.to_string()
}

fn has_forbidden_path_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_control() || matches!(b, b'\\' | b'?' | b'#' | b'%'))
}

/// 校验用于替换路径模板 `${version}` 的版本段，拒绝路径穿越与编码歧义字符。
pub fn validate_version_segment(version: &str) -> Result<(), String> {
    if version.is_empty() || version == "." || version == ".." {
        return Err("invalid version segment".to_string());
    }
    if version.contains('/') || has_forbidden_path_chars(version) {
        return Err(format!(
            "version '{version}' contains forbidden path characters"
        ));
    }
    Ok(())
}

/// 解析并校验 `map:/dir/ver.json` 形式的路径声明。
pub fn parse_map_path(raw: &str) -> Result<MapPathSpec, String> {
    let rest = raw
        .strip_prefix(MAP_PATH_PREFIX)
        .ok_or_else(|| "path does not start with 'map:'".to_string())?;
    if rest.is_empty() || rest.ends_with('/') {
        return Err("map manifest path must name a file".to_string());
    }
    if has_forbidden_path_chars(rest) {
        return Err("map manifest path contains forbidden characters".to_string());
    }

    let normalized = if rest.starts_with('/') {
        rest.to_string()
    } else {
        format!("/{rest}")
    };

    for seg in normalized[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid segment '{seg}' in map manifest path"));
        }
    }

    let (parent, _) = normalized
        .rsplit_once('/')
        .ok_or_else(|| "map manifest path missing '/'".to_string())?;
    let base_dir = if parent.is_empty() {
        "/".to_string()
    } else {
        parent.to_string()
    };

    Ok(MapPathSpec {
        manifest_path: normalized,
        base_dir,
    })
}

fn normalize_rel_extent_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') {
        return Err(format!("extent path '{raw}' must be a relative file path"));
    }
    if has_forbidden_path_chars(raw) {
        return Err(format!(
            "extent path '{raw}' contains forbidden path characters"
        ));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "extent path '{raw}' contains invalid segment '{seg}'"
            ));
        }
    }
    Ok(raw.to_string())
}

fn join_base_dir(base_dir: &str, rel_path: &str) -> String {
    if base_dir == "/" {
        format!("/{rel_path}")
    } else {
        format!("{base_dir}/{rel_path}")
    }
}

impl ValidatedManifest {
    /// 解析清单 JSON 并返回校验后的内存结构与精简 `{ size, extents }` 序列化串。
    pub fn from_json_bytes(bytes: &[u8]) -> Result<(Self, String), String> {
        let mut raw: RawExtentMap =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid manifest JSON: {e}"))?;
        if raw.size == 0 || raw.size > MAX_ADDRESSABLE_EXTENT_BYTES {
            return Err(format!(
                "manifest size {} out of addressable range 1..={MAX_ADDRESSABLE_EXTENT_BYTES}",
                raw.size
            ));
        }
        if raw.extents.is_empty() {
            return Err("manifest extents cannot be empty".to_string());
        }

        raw.extents.sort_by_key(|e| e.offset);

        let mut prev_end = 0u64;
        let mut max_phys_end: HashMap<String, u64> = HashMap::with_capacity(raw.extents.len());
        for ext in &mut raw.extents {
            if ext.len == 0 {
                return Err(format!("extent at offset {} has zero length", ext.offset));
            }
            if ext.offset < prev_end {
                return Err(format!(
                    "overlapping extent at offset {} (previous ended at {prev_end})",
                    ext.offset
                ));
            }
            let logical_end = ext
                .offset
                .checked_add(ext.len)
                .ok_or_else(|| "extent logical end overflow".to_string())?;
            if logical_end > raw.size {
                return Err(format!(
                    "extent {logical_end} exceeds manifest size {}",
                    raw.size
                ));
            }
            let phys_end = ext
                .phys_offset
                .checked_add(ext.len)
                .ok_or_else(|| "extent physical end overflow".to_string())?;
            if phys_end > MAX_ADDRESSABLE_EXTENT_BYTES {
                return Err(format!(
                    "extent physical end {phys_end} exceeds {MAX_ADDRESSABLE_EXTENT_BYTES}"
                ));
            }
            ext.path = normalize_rel_extent_path(&ext.path)?;
            max_phys_end
                .entry(ext.path.clone())
                .and_modify(|cur| *cur = (*cur).max(phys_end))
                .or_insert(phys_end);
            prev_end = logical_end;
        }

        let compact_json = serde_json::to_string(&raw)
            .map_err(|e| format!("failed to serialize compact manifest: {e}"))?;

        let extents = raw
            .extents
            .into_iter()
            .map(|ext| {
                let is_full_object =
                    ext.phys_offset == 0 && max_phys_end.get(&ext.path).copied() == Some(ext.len);
                ValidatedExtent {
                    offset: ext.offset,
                    len: ext.len,
                    phys_offset: ext.phys_offset,
                    rel_path: ext.path,
                    is_full_object,
                }
            })
            .collect();

        Ok((
            Self {
                size: raw.size,
                extents,
            },
            compact_json,
        ))
    }

    /// 将逻辑闭区间换算为单对象物理路径、签名区间与 `#range=` 片段；跨段或越界一律报 `416`。
    pub fn resolve_target_ranges(
        &self,
        ranges: Option<&[(u32, u32)]>,
        cdn_full_range: bool,
        base_dir: &str,
    ) -> DfsResult<ResolvedSlice> {
        if cdn_full_range {
            return Err(DfsError::range_not_satisfiable(
                "full-file range mode is not supported on map resources",
            ));
        }
        let (start, end) = match ranges {
            None | Some([]) => {
                return Err(DfsError::range_not_satisfiable(
                    "open or empty range is not satisfiable on map resources",
                ));
            }
            Some([single]) => *single,
            Some(_) => {
                return Err(DfsError::range_not_satisfiable(
                    "multipart ranges are not supported on map resources",
                ));
            }
        };
        if start > end {
            return Err(DfsError::range_not_satisfiable(format!(
                "invalid range {start}-{end}"
            )));
        }

        let req_start = u64::from(start);
        let req_end_excl = u64::from(end) + 1;
        if req_end_excl > self.size {
            return Err(DfsError::range_not_satisfiable(format!(
                "range {start}-{end} exceeds resource size {}",
                self.size
            )));
        }

        let idx = self.extents.partition_point(|e| e.offset <= req_start);
        if idx == 0 {
            return Err(DfsError::range_not_satisfiable(format!(
                "range {start}-{end} starts before first mapped extent"
            )));
        }
        let extent = &self.extents[idx - 1];
        let extent_end = extent.offset + extent.len;
        if req_start >= extent_end {
            return Err(DfsError::range_not_satisfiable(format!(
                "range {start}-{end} falls in unmapped gap"
            )));
        }
        if req_end_excl > extent_end {
            return Err(DfsError::range_not_satisfiable(format!(
                "range {start}-{end} crosses extent boundary at {extent_end}"
            )));
        }

        let req_len = req_end_excl - req_start;
        let rel_start = req_start - extent.offset;
        let object_path = join_base_dir(base_dir, &extent.rel_path);

        if rel_start == 0 && req_len == extent.len && extent.is_full_object {
            Ok(ResolvedSlice {
                object_path,
                sign_ranges: None,
                fragment_range: "0-".to_string(),
            })
        } else {
            let phys_start = (extent.phys_offset + rel_start) as u32;
            let phys_end = (extent.phys_offset + rel_start + req_len - 1) as u32;
            Ok(ResolvedSlice {
                object_path,
                sign_ranges: Some(vec![(phys_start, phys_end)]),
                fragment_range: format!("{phys_start}-{phys_end}"),
            })
        }
    }
}

/// 在协议重写后的 URL 上追加或替换 `range=` fragment 键，保留已有的 `#cert=` / `#user=` 等参数。
pub fn append_range_fragment(url: &str, fragment_range: &str) -> String {
    if let Some((base, frag)) = url.split_once('#') {
        let kept: Vec<&str> = frag
            .split('&')
            .filter(|part| !part.is_empty() && !part.starts_with("range="))
            .collect();
        if kept.is_empty() {
            format!("{base}#range={fragment_range}")
        } else {
            format!("{base}#{}&range={fragment_range}", kept.join("&"))
        }
    } else {
        format!("{url}#range={fragment_range}")
    }
}

/// 剥离 URL `#fragment` 中的 `range=` 键，返回剥离后的 URL 与物理 Range 指令：
/// - `None`：未携带 `range=`（按原逻辑区间发头）；
/// - `Some(None)`：`#range=0-`（整物理对象，不发 `Range` 请求头）；
/// - `Some(Some((start, end)))`：`#range=start-end`（按物理闭区间发 `Range` 请求头）。
pub fn strip_range_fragment(url: &str) -> (String, Option<Option<(u32, u32)>>) {
    let Some((base, frag)) = url.split_once('#') else {
        return (url.to_string(), None);
    };
    let mut directive: Option<Option<(u32, u32)>> = None;
    let mut kept = Vec::new();
    for part in frag.split('&') {
        if let Some(val) = part.strip_prefix("range=") {
            if val == "0-" {
                directive = Some(None);
            } else if let Some((s, e)) = val.split_once('-')
                && let (Ok(start), Ok(end)) = (s.parse::<u32>(), e.parse::<u32>())
            {
                directive = Some(Some((start, end)));
            }
        } else if !part.is_empty() {
            kept.push(part);
        }
    }
    let cleaned = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}#{}", kept.join("&"))
    };
    (cleaned, directive)
}

fn extent_map_redis_key(resid: &str, version: &str) -> String {
    if let Ok(prefix) = std::env::var("REDIS_PREFIX")
        && !prefix.is_empty()
    {
        return format!("{prefix}:extent_map_ver:{resid}:{version}");
    }
    format!("extent_map_ver:{resid}:{version}")
}

type VersionKey = (String, String);
type MemEntry = (Instant, Arc<ValidatedManifest>);
type FlightKey = (String, String);
type FlightOutcome = Option<(Arc<ValidatedManifest>, Bytes)>;
type FlightFuture = futures::future::Shared<Pin<Box<dyn Future<Output = FlightOutcome> + Send>>>;

struct FlightCleanup {
    inflight: Arc<DashMap<FlightKey, FlightFuture>>,
    key: Option<FlightKey>,
}

impl FlightCleanup {
    fn finish(&mut self) {
        if let Some(key) = self.key.take() {
            self.inflight.remove(&key);
        }
    }
}

impl Drop for FlightCleanup {
    fn drop(&mut self) {
        self.finish();
    }
}

/// 版本级分片清单缓存（进程内 `DashMap` + `DataStore` 精简投影 + 单节点 `(server_id, manifest_path)` 在途共享）。
#[derive(Clone, Default)]
pub struct ExtentMapStore {
    mem: Arc<DashMap<VersionKey, MemEntry>>,
    inflight: Arc<DashMap<FlightKey, FlightFuture>>,
}

impl ExtentMapStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert_mem(&self, key: (String, String), manifest: Arc<ValidatedManifest>) {
        let now = Instant::now();
        if self.mem.len() >= MEM_CACHE_MAX_ENTRIES {
            self.mem.retain(|_, (exp, _)| now < *exp);
            if self.mem.len() >= MEM_CACHE_MAX_ENTRIES
                && let Some(oldest) = self
                    .mem
                    .iter()
                    .min_by_key(|entry| entry.value().0)
                    .map(|entry| entry.key().clone())
            {
                self.mem.remove(&oldest);
            }
        }
        let expires_at = now + Duration::from_secs(u64::from(EXTENT_MAP_VERSION_TTL_SECONDS));
        self.mem.insert(key, (expires_at, manifest));
    }

    /// 仅查询内存与 `DataStore` 中的已缓存版本清单，不触发任何网络请求。
    pub async fn get_cached(
        &self,
        data_store: &DataStore,
        resid: &str,
        version: &str,
    ) -> Option<Arc<ValidatedManifest>> {
        let key = (resid.to_string(), version.to_string());
        let now = Instant::now();
        if let Some(entry) = self.mem.get(&key) {
            if now < entry.0 {
                return Some(entry.1.clone());
            }
            drop(entry);
            self.mem.remove_if(&key, |_, (exp, _)| now >= *exp);
        }

        let redis_key = extent_map_redis_key(resid, version);
        if let Ok(Some(compact)) = data_store.get_string(&redis_key).await {
            match ValidatedManifest::from_json_bytes(compact.as_bytes()) {
                Ok((manifest, _)) => {
                    let arc = Arc::new(manifest);
                    self.insert_mem(key, arc.clone());
                    return Some(arc);
                }
                Err(e) => {
                    warn!("Ignoring corrupt cached extent map {redis_key}: {e}");
                }
            }
        }
        None
    }

    /// 校验原始清单字节并将精简投影写入内存与 `DataStore`。
    pub async fn store_bytes(
        &self,
        data_store: &DataStore,
        resid: &str,
        version: &str,
        raw_bytes: &[u8],
    ) -> Result<Arc<ValidatedManifest>, String> {
        let (manifest, compact_json) = ValidatedManifest::from_json_bytes(raw_bytes)?;
        let redis_key = extent_map_redis_key(resid, version);
        if let Err(e) = data_store
            .set_string(
                &redis_key,
                &compact_json,
                Some(EXTENT_MAP_VERSION_TTL_SECONDS),
            )
            .await
        {
            warn!("Failed to persist compact extent map {redis_key}: {e}");
        }
        let arc = Arc::new(manifest);
        self.insert_mem((resid.to_string(), version.to_string()), arc.clone());
        Ok(arc)
    }

    /// 从指定节点拉取完整清单并写入版本缓存，按 `(server_id, manifest_path)` 共享同一次在途请求：
    /// 同节点并发请求合并为单次拉取并在同一时限内同时返回，慢节点绝不阻塞其它镜像节点。
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_from_server(
        &self,
        data_store: &DataStore,
        resid: &str,
        version: &str,
        server_id: &str,
        server_config: &ServerConfig,
        server_impl: &ServerImpl,
        manifest_path: &str,
    ) -> FlightOutcome {
        if data_store
            .get_health_info(server_id, manifest_path)
            .await
            .ok()
            .flatten()
            .is_some_and(|h| !h.is_alive)
        {
            return None;
        }

        let flight_key = (server_id.to_string(), manifest_path.to_string());
        let shared = match self.inflight.entry(flight_key.clone()) {
            dashmap::mapref::entry::Entry::Occupied(entry) => entry.get().clone(),
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let store = self.clone();
                let ds = data_store.clone();
                let resid = resid.to_string();
                let version = version.to_string();
                let sid = server_id.to_string();
                let sc = server_config.clone();
                let si = server_impl.clone();
                let mpath = manifest_path.to_string();
                let inflight_map = self.inflight.clone();

                let handle = tokio::spawn(async move {
                    let mut cleanup = FlightCleanup {
                        inflight: inflight_map,
                        key: Some(flight_key),
                    };
                    let probe = si
                        .fetch_small_file_with_timeout(
                            &sc,
                            &mpath,
                            Some(&ds),
                            EXTENT_MAP_MAX_BYTES,
                            EXTENT_MAP_FETCH_TIMEOUT,
                        )
                        .await;

                    let res = match probe.body.filter(|_| probe.is_alive) {
                        Some(vec_body) => {
                            let raw = Bytes::from(vec_body);
                            match store.store_bytes(&ds, &resid, &version, &raw).await {
                                Ok(manifest) => Some((manifest, raw)),
                                Err(e) => {
                                    warn!(
                                        "Invalid extent manifest from server {sid} path {mpath}: {e}"
                                    );
                                    Self::mark_manifest_dead(
                                        &ds,
                                        &sid,
                                        &mpath,
                                        probe.observed_cert_hash,
                                    )
                                    .await;
                                    None
                                }
                            }
                        }
                        None => {
                            warn!("Failed to fetch extent manifest from server {sid} path {mpath}");
                            Self::mark_manifest_dead(&ds, &sid, &mpath, probe.observed_cert_hash)
                                .await;
                            None
                        }
                    };
                    cleanup.finish();
                    res
                });

                let fut: Pin<Box<dyn Future<Output = FlightOutcome> + Send>> =
                    Box::pin(async move { handle.await.ok().flatten() });
                let shared = fut.shared();
                entry.insert(shared.clone());
                shared
            }
        };

        shared.await
    }

    /// 命中版本缓存则直接返回；未命中时从指定节点合并单次拉取，拉取或校验失败将该节点标死。
    #[allow(clippy::too_many_arguments)]
    pub async fn get_or_fetch(
        &self,
        data_store: &DataStore,
        resid: &str,
        version: &str,
        server_id: &str,
        server_config: &ServerConfig,
        server_impl: &ServerImpl,
        manifest_path: &str,
    ) -> Option<Arc<ValidatedManifest>> {
        if let Some(cached) = self.get_cached(data_store, resid, version).await {
            return Some(cached);
        }
        self.fetch_from_server(
            data_store,
            resid,
            version,
            server_id,
            server_config,
            server_impl,
            manifest_path,
        )
        .await
        .map(|(manifest, _)| manifest)
    }

    /// 解析 `map:` 资源在指定节点上的首条物理分片路径与有界探测区间 `(path, phys_start, phys_end, logical_size)`。
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_probe_slice(
        &self,
        data_store: &DataStore,
        resid: &str,
        version: &str,
        server_id: &str,
        server_config: &ServerConfig,
        server_impl: &ServerImpl,
        raw_path: &str,
        max_bytes: u64,
    ) -> Result<(String, u32, u32, u64), String> {
        let spec = parse_map_path(raw_path).map_err(|e| format!("invalid map path: {e}"))?;
        let Some(manifest) = self
            .get_or_fetch(
                data_store,
                resid,
                version,
                server_id,
                server_config,
                server_impl,
                &spec.manifest_path,
            )
            .await
        else {
            return Err("map manifest is unavailable or invalid on the specified server".into());
        };
        let Some(first_extent) = manifest.extents.first() else {
            return Err("map manifest contains no extents".into());
        };
        let slice_cap = first_extent.len.min(max_bytes);
        if slice_cap == 0 {
            return Err("extent length is 0".into());
        }
        let p_start = first_extent.phys_offset;
        let p_end = p_start.saturating_add(slice_cap - 1);
        let (Ok(s32), Ok(e32)) = (u32::try_from(p_start), u32::try_from(p_end)) else {
            return Err("physical extent range exceeds a single 32-bit Range limit".into());
        };
        Ok((
            spec.resolve_extent_path(&first_extent.rel_path),
            s32,
            e32,
            manifest.size,
        ))
    }

    pub(crate) async fn mark_manifest_dead(
        data_store: &DataStore,
        server_id: &str,
        manifest_path: &str,
        observed_cert_hash: Option<String>,
    ) {
        let dead = HealthInfo {
            is_alive: false,
            file_size: None,
            last_check: chrono::Utc::now().timestamp() as u64,
            observed_cert_hash,
            content_hash: None,
        };
        let _ = data_store
            .set_health_info(server_id, manifest_path, &dead)
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_map_path_validates_and_extracts_base_dir() {
        let spec = parse_map_path("map:/bgi/pack/0.67.0.json").unwrap();
        assert_eq!(spec.manifest_path, "/bgi/pack/0.67.0.json");
        assert_eq!(spec.base_dir, "/bgi/pack");

        let root_spec = parse_map_path("map:0.67.0.json").unwrap();
        assert_eq!(root_spec.manifest_path, "/0.67.0.json");
        assert_eq!(root_spec.base_dir, "/");

        for bad in [
            "map:",
            "map:/bgi/pack/",
            "map:/bgi/../0.67.0.json",
            "map:/bgi/./0.67.0.json",
            "map:/bgi//0.67.0.json",
            "map:/bgi/0.67.0.json?x=1",
            "map:/bgi/0.67.0.json#frag",
            "map:/bgi/%2e%2e/0.67.0.json",
            "map:\\bgi\\0.67.0.json",
        ] {
            assert!(parse_map_path(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn manifest_resolves_full_object_subrange_packed_tail_and_416_cases() {
        let raw = json!({
            "size": 5000,
            "extents": [
                { "offset": 0, "len": 1000, "phys_offset": 0, "path": "cas/aaa" },
                { "offset": 1000, "len": 1500, "phys_offset": 0, "path": "cas/packed" },
                { "offset": 3000, "len": 1000, "phys_offset": 1500, "path": "cas/packed" }
            ],
            "installer_end": 900,
            "index": { "a": 1 },
            "metadata": { "tag": "v1" }
        });
        let (manifest, compact) =
            ValidatedManifest::from_json_bytes(raw.to_string().as_bytes()).unwrap();
        assert!(!compact.contains("installer_end"));

        // Whole standalone CAS object -> sign_ranges = None, #range=0-
        let full = manifest
            .resolve_target_ranges(Some(&[(0, 999)]), false, "/bgi/pack")
            .unwrap();
        assert_eq!(full.object_path, "/bgi/pack/cas/aaa");
        assert_eq!(full.sign_ranges, None);
        assert_eq!(full.fragment_range, "0-");

        // Whole first slice of a shared packed CAS object -> must NOT emit #range=0-
        let packed_first = manifest
            .resolve_target_ranges(Some(&[(1000, 2499)]), false, "/bgi/pack")
            .unwrap();
        assert_eq!(packed_first.object_path, "/bgi/pack/cas/packed");
        assert_eq!(packed_first.sign_ranges, Some(vec![(0, 1499)]));
        assert_eq!(packed_first.fragment_range, "0-1499");

        // Subrange inside second slice of shared packed CAS object
        let packed_sub = manifest
            .resolve_target_ranges(Some(&[(3100, 3299)]), false, "/bgi/pack")
            .unwrap();
        assert_eq!(packed_sub.object_path, "/bgi/pack/cas/packed");
        assert_eq!(packed_sub.sign_ranges, Some(vec![(1600, 1799)]));
        assert_eq!(packed_sub.fragment_range, "1600-1799");

        // Cross-extent, unmapped gap [2500, 3000), OOB, open range, multipart -> all 416
        for bad in [
            manifest.resolve_target_ranges(Some(&[(500, 1200)]), false, "/bgi"),
            manifest.resolve_target_ranges(Some(&[(2500, 2600)]), false, "/bgi"),
            manifest.resolve_target_ranges(Some(&[(3500, 5000)]), false, "/bgi"),
            manifest.resolve_target_ranges(None, false, "/bgi"),
            manifest.resolve_target_ranges(Some(&[(0, 99), (100, 199)]), false, "/bgi"),
            manifest.resolve_target_ranges(Some(&[(0, 99)]), true, "/bgi"),
        ] {
            let err = bad.unwrap_err();
            assert_eq!(err.http_status_code(), 416);
            assert!(err.to_string().starts_with("ERR_RANGE_NOT_SATISFIABLE:"));
        }
    }

    #[test]
    fn fragment_helpers_preserve_transport_keys() {
        let u = append_range_fragment("http3://node.example/cas/x?s=1#cert=abcd", "0-255");
        assert_eq!(u, "http3://node.example/cas/x?s=1#cert=abcd&range=0-255");
        let (clean, dir) = strip_range_fragment(&u);
        assert_eq!(clean, "http3://node.example/cas/x?s=1#cert=abcd");
        assert_eq!(dir, Some(Some((0, 255))));

        let u2 = append_range_fragment("https://node.example/cas/x", "0-");
        assert_eq!(u2, "https://node.example/cas/x#range=0-");
        let (clean2, dir2) = strip_range_fragment(&u2);
        assert_eq!(clean2, "https://node.example/cas/x");
        assert_eq!(dir2, Some(None));
    }

    #[tokio::test]
    async fn cold_corrupt_manifest_singleflight_coalesces_failure_and_preserves_other_nodes() {
        use axum::{Router, http::StatusCode, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let bad_hits = Arc::new(AtomicUsize::new(0));
        let bad_hits_route = bad_hits.clone();
        let bad_app = Router::new().route(
            "/0.1.0.json",
            get(move || {
                let hits = bad_hits_route.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    (StatusCode::OK, b"{not valid json".to_vec())
                }
            }),
        );
        let good_hits = Arc::new(AtomicUsize::new(0));
        let good_hits_route = good_hits.clone();
        let good_app = Router::new().route(
            "/0.1.0.json",
            get(move || {
                let hits = good_hits_route.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&json!({
                            "size": 1024,
                            "extents": [{ "offset": 0, "len": 1024, "phys_offset": 0, "path": "cas/a" }]
                        }))
                        .unwrap(),
                    )
                }
            }),
        );

        let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_srv = tokio::spawn(async move {
            let _ = axum::serve(bad_listener, bad_app).await;
        });

        let good_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let good_srv = tokio::spawn(async move {
            let _ = axum::serve(good_listener, good_app).await;
        });

        let env = crate::tests::common::TestEnvironment::new().await;
        let store = Arc::new(ExtentMapStore::new());
        let bad_cfg = ServerConfig {
            id: "bad".to_string(),
            url: format!("http://{bad_addr}"),
            r#type: "direct".to_string(),
            ..Default::default()
        };
        let bad_impl = ServerImpl::new(&bad_cfg).unwrap();
        let good_cfg = ServerConfig {
            id: "good".to_string(),
            url: format!("http://{good_addr}"),
            r#type: "direct".to_string(),
            ..Default::default()
        };
        let good_impl = ServerImpl::new(&good_cfg).unwrap();

        let t0 = Instant::now();
        let mut bad_tasks = Vec::new();
        for _ in 0..8 {
            let store = store.clone();
            let ds = env.app_context.data_store.clone();
            let cfg = bad_cfg.clone();
            let imp = bad_impl.clone();
            bad_tasks.push(tokio::spawn(async move {
                store
                    .get_or_fetch(&ds, "pkg", "0.1.0", "bad", &cfg, &imp, "/0.1.0.json")
                    .await
            }));
        }
        // Launch good node fetch concurrently while bad node is stalled for 250ms
        let good_task = {
            let store = store.clone();
            let ds = env.app_context.data_store.clone();
            let cfg = good_cfg.clone();
            let imp = good_impl.clone();
            tokio::spawn(async move {
                let res = store
                    .get_or_fetch(&ds, "pkg", "0.1.0", "good", &cfg, &imp, "/0.1.0.json")
                    .await;
                (res, t0.elapsed())
            })
        };

        let (recovered, good_elapsed) = good_task.await.unwrap();
        assert!(recovered.is_some());
        assert!(
            good_elapsed < Duration::from_millis(180),
            "healthy node must not wait on stalled peer ({good_elapsed:?})"
        );
        assert_eq!(good_hits.load(Ordering::SeqCst), 1);

        for t in bad_tasks {
            assert!(t.await.unwrap().is_none());
        }
        assert!(
            t0.elapsed() < Duration::from_millis(800),
            "8 concurrent failures must share one flight instead of stacking K*250ms"
        );
        assert_eq!(bad_hits.load(Ordering::SeqCst), 1);
        assert_eq!(store.inflight.len(), 0);

        let (slice_path, ps, pe, total_sz) = store
            .resolve_probe_slice(
                &env.app_context.data_store,
                "pkg",
                "0.1.0",
                "good",
                &good_cfg,
                &good_impl,
                "map:/mirror/pack/0.1.0.json",
                256,
            )
            .await
            .unwrap();
        assert_eq!(slice_path, "/mirror/pack/cas/a");
        assert_eq!((ps, pe, total_sz), (0, 255, 1024));

        bad_srv.abort();
        good_srv.abort();
    }
}

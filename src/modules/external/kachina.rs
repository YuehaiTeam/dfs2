use bytes::Bytes;
use serde_json::{Value, json};

use crate::config::SharedConfig;
use crate::container::FETCH_CLIENT;
use crate::error::{DfsError, DfsResult};
use crate::models::{FlowContext, FlowOptions, FlowTarget};
use crate::services::FlowService;

/// KachinaInstaller 解析结果
#[derive(Debug)]
pub struct KachinaMetadata {
    pub index: Value,
    pub metadata: Value,
    pub installer_end: u32,
}

/// 错误码常量定义
const E_READ_RESPONSE_FAILED: &str = "E_READ_RESPONSE_FAILED";

/// 在字节数组中搜索指定的模式
///
/// # Arguments
/// * `haystack` - 要搜索的字节数组
/// * `needle` - 要查找的模式
///
/// # Returns
/// 返回找到的位置，如果没找到则返回None
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }

    (0..=(haystack.len() - needle.len())).find(|&i| &haystack[i..i + needle.len()] == needle)
}

/// 解析文件头部信息，查找 KachinaInstaller 标识符并提取索引信息
///
/// # Arguments
/// * `data` - 文件的前256字节数据
///
/// # Returns
/// 返回 Result<serde_json::Value, String>，成功时包含解析后的头部信息
pub fn parse_file_header(data: &[u8]) -> Result<Value, String> {
    // 直接在字节数组中搜索标识符，避免UTF-8转换问题
    let header_marker = b"!KachinaInstaller!";
    let header_offset = match find_bytes(data, header_marker) {
        Some(offset) => offset,
        None => {
            return Ok(json!({
                "type": "unknown",
                "message": "Not a KachinaInstaller file"
            }));
        }
    };

    let index_offset = header_offset + header_marker.len();

    // 确保有足够的字节来读取索引信息（至少需要20字节：5个uint32）
    if index_offset + 20 > data.len() {
        return Err("Insufficient data to read index information".to_string());
    }

    // 读取索引信息（大端序）
    let index_start = u32::from_be_bytes([
        data[index_offset],
        data[index_offset + 1],
        data[index_offset + 2],
        data[index_offset + 3],
    ]);

    let config_sz = u32::from_be_bytes([
        data[index_offset + 4],
        data[index_offset + 5],
        data[index_offset + 6],
        data[index_offset + 7],
    ]);

    let theme_sz = u32::from_be_bytes([
        data[index_offset + 8],
        data[index_offset + 9],
        data[index_offset + 10],
        data[index_offset + 11],
    ]);

    let index_sz = u32::from_be_bytes([
        data[index_offset + 12],
        data[index_offset + 13],
        data[index_offset + 14],
        data[index_offset + 15],
    ]);

    let metadata_sz = u32::from_be_bytes([
        data[index_offset + 16],
        data[index_offset + 17],
        data[index_offset + 18],
        data[index_offset + 19],
    ]);

    // 验证读取到的大小值是否合理（避免读取到损坏的数据）
    const MAX_REASONABLE_SIZE: u32 = 100 * 1024 * 1024; // 100MB
    if index_sz > MAX_REASONABLE_SIZE
        || config_sz > MAX_REASONABLE_SIZE
        || theme_sz > MAX_REASONABLE_SIZE
        || metadata_sz > MAX_REASONABLE_SIZE
    {
        return Err(format!(
            "Unreasonable size values detected: index_sz={index_sz}, config_sz={config_sz}, theme_sz={theme_sz}, metadata_sz={metadata_sz}"
        ));
    }

    // 使用 checked_add 防止溢出
    let data_end = index_start
        .checked_add(index_sz)
        .and_then(|sum| sum.checked_add(config_sz))
        .and_then(|sum| sum.checked_add(theme_sz))
        .and_then(|sum| sum.checked_add(metadata_sz))
        .ok_or_else(|| format!(
            "Integer overflow when calculating data_end: index_start={index_start}, index_sz={index_sz}, config_sz={config_sz}, theme_sz={theme_sz}, metadata_sz={metadata_sz}"
        ))?;

    Ok(json!({
        "type": "kachina_installer",
        "header_offset": header_offset,
        "index_offset": index_offset,
        "index_start": index_start,
        "config_size": config_sz,
        "theme_size": theme_sz,
        "index_size": index_sz,
        "metadata_size": metadata_sz,
        "data_end": data_end,
        "installer_end": index_start
            .checked_add(config_sz)
            .and_then(|sum| sum.checked_add(theme_sz))
            .ok_or_else(|| "Integer overflow when calculating installer_end".to_string())?
    }))
}

/// 获取文件指定范围的内容
///
/// # Arguments
/// * `config` - 应用配置
/// * `runner` - Flow运行器
/// * `resid` - 资源ID
/// * `version` - 版本（可选，默认使用latest）
/// * `ranges` - 字节范围，格式如 Some(vec![(0, 255)])
///
/// # Returns
/// 返回 Result<Bytes, String>，成功时包含文件字节数据，失败时包含错误信息
pub async fn fetch_file_range(
    shared_config: &SharedConfig,
    flow_service: &FlowService,
    resid: &str,
    version: &str,
    sub_path: Option<String>,
    ranges: Option<Vec<(u32, u32)>>,
) -> DfsResult<Bytes> {
    // 读锁访问配置
    let config_guard = shared_config.load();

    // 检查资源是否存在
    let resource_config = match config_guard.get_resource(resid) {
        Some(rc) => rc,
        None => return Err(DfsError::resource_not_found(resid.to_string())),
    };

    // 使用 FlowService 获取文件的下载 URL
    let flow_list = &resource_config.flow;
    // 根据range计算文件大小
    let request_file_size = ranges.as_ref().map(|ranges| {
        ranges
            .iter()
            .map(|(start, end)| u64::from(*end).saturating_sub(u64::from(*start)) + 1)
            .sum()
    });

    // 构建新的Flow参数结构
    let target = FlowTarget {
        resource_id: resid.to_string(),
        version: version.to_string(),
        sub_path,
        ranges: ranges.clone(),
        file_size: request_file_size,
    };

    // 元数据解析由服务端自己取件，不代表任何客户端
    let context = FlowContext::internal(config_guard.internal.egress_ip());

    let options = FlowOptions {
        cdn_full_range: false, // Kachina解析不使用全范围模式
        raw_manifest: false,
    };

    // 执行Flow获取URL
    let flow_result = flow_service
        .execute_flow(
            &target,
            &context,
            &options,
            flow_list,
            crate::models::FlowPenalties::default(),
            None,
        )
        .await?;
    let (request_url, frag_directive) =
        crate::modules::extent_map::strip_range_fragment(&flow_result.url);

    let (range_header, single_range) = match frag_directive {
        Some(None) => (String::new(), None),
        Some(Some((ps, pe))) => (format!("bytes={ps}-{pe}"), Some((ps, pe))),
        None => {
            if let Some(ranges) = &ranges {
                if ranges.len() == 1 {
                    (
                        format!("bytes={}-{}", ranges[0].0, ranges[0].1),
                        Some(ranges[0]),
                    )
                } else {
                    let range_parts: Vec<String> = ranges
                        .iter()
                        .map(|(start, end)| format!("{start}-{end}"))
                        .collect();
                    (format!("bytes={}", range_parts.join(",")), None)
                }
            } else {
                (String::new(), None)
            }
        }
    };

    // 使用全局 HTTP 客户端下载文件
    let mut request = FETCH_CLIENT.get(&request_url);

    if !range_header.is_empty() {
        request = request.header("Range", &range_header);
    }

    let response = match request.send().await {
        Ok(resp) => Ok(resp),
        Err(e) => Err(DfsError::NetworkError {
            reason: e.to_string(),
        }),
    }?;

    let status = response.status();
    if status == axum::http::StatusCode::RANGE_NOT_SATISFIABLE {
        if ranges.as_deref() == Some(&[(0, 255)])
            && unsatisfiable_total_len(response.headers()).is_some_and(|total| total < 256)
        {
            return Ok(Bytes::new());
        }
        return Err(DfsError::NetworkError {
            reason: format!("{E_READ_RESPONSE_FAILED}: {status}"),
        });
    }
    if !status.is_success() {
        return Err(DfsError::NetworkError {
            reason: format!("{E_READ_RESPONSE_FAILED}: {status}"),
        });
    }

    let bytes = response.bytes().await.map_err(|e| DfsError::NetworkError {
        reason: e.to_string(),
    })?;

    if status == axum::http::StatusCode::OK
        && let Some((start, end)) = single_range
    {
        let s = start as usize;
        let e = end as usize;
        if s < bytes.len() {
            return Ok(bytes.slice(s..bytes.len().min(e.saturating_add(1))));
        }
        if start > 0 {
            return Err(DfsError::NetworkError {
                reason: format!(
                    "{E_READ_RESPONSE_FAILED}: 200 response shorter than range start {start}"
                ),
            });
        }
    }

    Ok(bytes)
}

fn unsatisfiable_total_len(headers: &axum::http::HeaderMap) -> Option<u64> {
    let raw = headers
        .get(axum::http::header::CONTENT_RANGE)?
        .to_str()
        .ok()?;
    let suffix = raw.trim().strip_prefix("bytes */")?;
    suffix.parse::<u64>().ok()
}

/// 从已通过分片校验的同根 `{ver}.json` 提取 `{ installer_end, index, metadata }`：
/// - `Ok(None)`：根对象未声明 `installer_end`（缺失、`null` 或 `0`），表明不是 Kachina 安装包；
/// - `Ok(Some(meta))`：`installer_end` 为不超过 `logical_size` 的正整数，缺失或 `null` 的 `index`/`metadata` 视为 `{}`；
/// - `Err(reason)`：Kachina 投影字段类型非法或 `installer_end > logical_size`。
pub fn project_kachina_metadata_from_manifest(
    bytes: &[u8],
    logical_size: u64,
) -> Result<Option<KachinaMetadata>, String> {
    let Value::Object(mut root) =
        serde_json::from_slice::<Value>(bytes).map_err(|e| format!("invalid root JSON: {e}"))?
    else {
        return Err("manifest root is not a JSON object".to_string());
    };

    let installer_end = match root.remove("installer_end") {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => {
            let raw = v
                .as_u64()
                .ok_or_else(|| "installer_end must be a non-negative integer".to_string())?;
            u32::try_from(raw).map_err(|_| "installer_end overflows u32".to_string())?
        }
    };
    if installer_end == 0 {
        return Ok(None);
    }
    if u64::from(installer_end) > logical_size {
        return Err(format!(
            "installer_end ({installer_end}) exceeds logical size ({logical_size})"
        ));
    }

    let index = extract_optional_object(&mut root, "index")?;
    let metadata = extract_optional_object(&mut root, "metadata")?;

    Ok(Some(KachinaMetadata {
        index: Value::Object(index),
        metadata: Value::Object(metadata),
        installer_end,
    }))
}

fn extract_optional_object(
    root: &mut serde_json::Map<String, Value>,
    field: &str,
) -> Result<serde_json::Map<String, Value>, String> {
    match root.remove(field) {
        None | Some(Value::Null) => Ok(serde_json::Map::new()),
        Some(Value::Object(map)) => Ok(map),
        Some(_) => Err(format!("'{field}' must be a JSON object")),
    }
}

enum MapMetadataAttempt {
    Projected(KachinaMetadata),
    NotKachina,
    FallbackToRange,
}

async fn try_fetch_map_kachina_metadata(
    shared_config: &SharedConfig,
    flow_service: &FlowService,
    resid: &str,
    version: &str,
) -> DfsResult<MapMetadataAttempt> {
    let (validated_resid, effective_version) = flow_service
        .resource_service()
        .validate_resource_and_version(resid, version, None)
        .await?;
    let config_guard = shared_config.load();
    let Some(resource_config) = config_guard.get_resource(&validated_resid) else {
        return Err(DfsError::resource_not_found(validated_resid));
    };
    if !crate::services::resource_service::resource_uses_map_for_version(
        resource_config,
        &effective_version,
    ) {
        return Ok(MapMetadataAttempt::FallbackToRange);
    }

    let target = FlowTarget {
        resource_id: validated_resid.clone(),
        version: effective_version.clone(),
        sub_path: None,
        ranges: None,
        file_size: None,
    };
    let context = FlowContext::internal(config_guard.internal.egress_ip());
    let options = FlowOptions {
        cdn_full_range: false,
        raw_manifest: true,
    };
    let mut penalties = crate::models::FlowPenalties::default();

    for _ in 0..3 {
        let Ok(flow_result) = flow_service
            .execute_flow(
                &target,
                &context,
                &options,
                &resource_config.flow,
                penalties.clone(),
                None,
            )
            .await
        else {
            return Ok(MapMetadataAttempt::FallbackToRange);
        };
        let Some(server_id) = flow_result.selected_server_id else {
            return Ok(MapMetadataAttempt::FallbackToRange);
        };
        let Some(raw_path) = crate::services::resource_service::version_path_for_resource(
            resource_config,
            &effective_version,
            Some(&server_id),
            None,
        ) else {
            return Ok(MapMetadataAttempt::FallbackToRange);
        };
        if !crate::modules::extent_map::is_map_path(&raw_path) {
            return Ok(MapMetadataAttempt::FallbackToRange);
        }
        let spec = crate::modules::extent_map::parse_map_path(&raw_path)
            .map_err(DfsError::invalid_config)?;
        let (Some(server_impl), Some(server_config)) = (
            config_guard.get_server(&server_id),
            config_guard.servers.get(&server_id),
        ) else {
            return Ok(MapMetadataAttempt::FallbackToRange);
        };

        let probe = server_impl
            .fetch_small_file_with_timeout(
                server_config,
                &spec.manifest_path,
                Some(flow_service.data_store()),
                crate::modules::extent_map::EXTENT_MAP_MAX_BYTES,
                std::time::Duration::from_secs(6),
            )
            .await;

        if let Some(body) = probe.body.as_deref().filter(|_| probe.is_alive)
            && let Ok(manifest) = flow_service
                .extent_maps()
                .store_bytes(
                    flow_service.data_store(),
                    &validated_resid,
                    &effective_version,
                    body,
                )
                .await
        {
            return match project_kachina_metadata_from_manifest(body, manifest.size) {
                Ok(Some(meta)) => Ok(MapMetadataAttempt::Projected(meta)),
                Ok(None) => Ok(MapMetadataAttempt::NotKachina),
                Err(reason) => Err(DfsError::internal_error(format!(
                    "Invalid kachina metadata in extent manifest for {validated_resid}@{effective_version}: {reason}"
                ))),
            };
        }

        crate::modules::extent_map::ExtentMapStore::mark_manifest_dead(
            flow_service.data_store(),
            &server_id,
            &spec.manifest_path,
            probe.observed_cert_hash,
        )
        .await;
        penalties.banned.push(server_id);
    }

    Ok(MapMetadataAttempt::FallbackToRange)
}

/// 解析 KachinaInstaller 索引数据
///
/// # Arguments
/// * `index_data` - 索引区的字节数据
/// * `index_start` - 索引区的起始偏移量
///
/// # Returns
/// 返回解析后的段数据
pub fn parse_index_data(index_data: &[u8], index_start: u32) -> Value {
    let mut segments = json!({});
    let mut offset = 0;

    while offset < index_data.len() {
        // 查找段标识符 "!IN\0"
        if offset + 4 > index_data.len() {
            break;
        }

        let magic = &index_data[offset..offset + 4];
        if magic != b"!IN\0" {
            offset += 1;
            continue;
        }

        // 找到段，开始解析
        offset += 4; // 跳过魔术字节

        if offset + 2 > index_data.len() {
            break;
        }

        // 读取名称长度 (大端序)
        let name_len = u16::from_be_bytes([index_data[offset], index_data[offset + 1]]) as usize;
        offset += 2;

        if offset + name_len > index_data.len() {
            break;
        }

        // 读取名称
        let name = String::from_utf8_lossy(&index_data[offset..offset + name_len]).to_string();
        offset += name_len;

        if offset + 4 > index_data.len() {
            break;
        }

        // 读取数据大小 (大端序)
        let size = u32::from_be_bytes([
            index_data[offset],
            index_data[offset + 1],
            index_data[offset + 2],
            index_data[offset + 3],
        ]) as usize;
        offset += 4;

        if offset + size > index_data.len() {
            break;
        }

        // 读取数据
        let data = &index_data[offset..offset + size];
        offset += size;

        match name.as_str() {
            "\0CONFIG" => {
                if let Ok(config_str) = String::from_utf8(data.to_vec())
                    && let Ok(config_json) = serde_json::from_str::<Value>(&config_str)
                {
                    segments["config"] = config_json;
                }
            }
            "\0META" => {
                if let Ok(meta_str) = String::from_utf8(data.to_vec())
                    && let Ok(meta_json) = serde_json::from_str::<Value>(&meta_str)
                {
                    segments["metadata"] = meta_json;
                }
            }
            "\0THEME" => {
                if let Ok(theme_str) = String::from_utf8(data.to_vec()) {
                    segments["theme"] = json!(theme_str);
                }
            }
            "\0INDEX" => {
                let mut index_map = json!({});
                let mut idx_offset = 0;

                while idx_offset < data.len() {
                    if idx_offset + 1 > data.len() {
                        break;
                    }

                    let file_name_len = data[idx_offset] as usize;
                    idx_offset += 1;

                    if idx_offset + file_name_len > data.len() {
                        break;
                    }

                    let file_name =
                        String::from_utf8_lossy(&data[idx_offset..idx_offset + file_name_len])
                            .to_string();
                    idx_offset += file_name_len;

                    if idx_offset + 8 > data.len() {
                        break;
                    }

                    let file_size = u32::from_be_bytes([
                        data[idx_offset],
                        data[idx_offset + 1],
                        data[idx_offset + 2],
                        data[idx_offset + 3],
                    ]);
                    idx_offset += 4;

                    let file_offset = u32::from_be_bytes([
                        data[idx_offset],
                        data[idx_offset + 1],
                        data[idx_offset + 2],
                        data[idx_offset + 3],
                    ]);
                    idx_offset += 4;

                    index_map[&file_name] = json!({
                        "name": file_name,
                        "offset": index_start + file_offset,
                        "raw_offset": 0,
                        "size": file_size
                    });
                }
                segments["index"] = index_map;
            }
            _ => {
                // 未知段，忽略
            }
        }
    }

    segments
}

/// 解析 KachinaInstaller 文件的元数据
///
/// # Arguments
/// * `config` - 应用配置
/// * `runner` - Flow运行器
/// * `resid` - 资源ID
/// * `version` - 版本（可选，默认使用latest）
///
/// # Returns
/// 返回 `DfsResult<Option<KachinaMetadata>>`，成功时返回解析结果，`None` 表示不是 KachinaInstaller 文件
pub async fn parse_kachina_metadata(
    shared_config: &SharedConfig,
    flow_service: &FlowService,
    resid: &str,
    version: &str,
    sub_path: Option<String>,
) -> DfsResult<Option<KachinaMetadata>> {
    if sub_path.is_none() {
        match try_fetch_map_kachina_metadata(shared_config, flow_service, resid, version).await? {
            MapMetadataAttempt::Projected(meta) => return Ok(Some(meta)),
            MapMetadataAttempt::NotKachina => return Ok(None),
            MapMetadataAttempt::FallbackToRange => {}
        }
    }

    // 获取文件的前256字节
    let header_bytes = fetch_file_range(
        shared_config,
        flow_service,
        resid,
        version,
        sub_path.clone(),
        Some(vec![(0, 255)]),
    )
    .await?;

    // 解析文件头部信息
    let parsed_header = parse_file_header(&header_bytes)?;

    // 检查是否为 KachinaInstaller 文件
    if parsed_header["type"] != "kachina_installer" {
        return Ok(None);
    }

    let index_start = parsed_header["index_start"]
        .as_u64()
        .ok_or_else(|| "Missing or invalid index_start in header".to_string())?
        as u32;
    let config_sz = parsed_header["config_size"]
        .as_u64()
        .ok_or_else(|| "Missing or invalid config_size in header".to_string())?
        as u32;
    let theme_sz = parsed_header["theme_size"]
        .as_u64()
        .ok_or_else(|| "Missing or invalid theme_size in header".to_string())?
        as u32;
    let index_sz = parsed_header["index_size"]
        .as_u64()
        .ok_or_else(|| "Missing or invalid index_size in header".to_string())?
        as u32;
    let metadata_sz = parsed_header["metadata_size"]
        .as_u64()
        .ok_or_else(|| "Missing or invalid metadata_size in header".to_string())?
        as u32;
    let data_end = index_start + index_sz + config_sz + theme_sz + metadata_sz;

    // 下载索引数据
    let index_data = fetch_file_range(
        shared_config,
        flow_service,
        resid,
        version,
        sub_path,
        Some(vec![(index_start, data_end - 1)]),
    )
    .await?;

    // 解析索引数据
    let segments = parse_index_data(&index_data, index_start);

    Ok(Some(KachinaMetadata {
        index: segments.get("index").cloned().unwrap_or_else(|| json!({})),
        metadata: segments
            .get("metadata")
            .cloned()
            .unwrap_or_else(|| json!({})),
        installer_end: index_start + config_sz + theme_sz,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::flow::{FlowItem, FlowMode, FlowUse};
    use crate::tests::common::TestEnvironment;
    use axum::{Router, http::StatusCode, routing::get};
    use std::collections::HashMap;

    #[tokio::test]
    async fn fetch_file_range_slices_200_ok_origins_and_handles_tiny_416() {
        let app = Router::new()
            .route(
                "/full200.bin",
                get(|| async { (StatusCode::OK, vec![42u8; 2048]) }),
            )
            .route(
                "/tiny.bin",
                get(|| async {
                    (
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        [(axum::http::header::CONTENT_RANGE, "bytes */32")],
                        "416",
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = crate::tests::mocks::create_default_test_config();
        let sc = crate::config::ServerConfig {
            id: "origin".to_string(),
            url: format!("http://{addr}"),
            r#type: "direct".to_string(),
            ..Default::default()
        };
        cfg.server_impl.insert(
            "origin".to_string(),
            crate::modules::server::ServerImpl::new(&sc).unwrap(),
        );
        cfg.servers.insert("origin".to_string(), sc);
        let flow = vec![FlowItem {
            insert: None,
            rules: vec![],
            mode: FlowMode::AND,
            r#use: vec![FlowUse::Server {
                id: "origin".to_string(),
                weight: 10,
            }],
            tier: 0,
        }];
        for (rid, path) in [("r200", "/full200.bin"), ("rtiny", "/tiny.bin")] {
            let mut v = HashMap::new();
            v.insert("default".to_string(), path.to_string());
            let mut versions = HashMap::new();
            versions.insert("default".to_string(), v);
            cfg.resources.insert(
                rid.to_string(),
                crate::config::ResourceConfig {
                    latest: "1.0.0".to_string(),
                    versions,
                    tries: vec![],
                    server: vec![],
                    flow: flow.clone(),
                    challenge: None,
                    download: crate::config::DownloadPolicy::Disabled,
                    resource_type: "file".to_string(),
                    cache_enabled: false,
                    cache_subpaths: vec![],
                    cache_max_age: 300,
                    legacy_client_support: false,
                    legacy_client_full_range: false,
                    changelog: None,
                    version_provider: None,
                    version_files: vec![],
                    version_file_split_ttl: 0,
                },
            );
        }

        let env = TestEnvironment::with_config(cfg).await;
        env.app_context
            .data_store
            .set_health_info(
                "origin",
                "/tiny.bin",
                &crate::modules::server::HealthInfo::connectivity(true, Some(0)),
            )
            .await
            .unwrap();

        let slice = fetch_file_range(
            &env.app_context.shared_config,
            &env.services.flow_service,
            "r200",
            "1.0.0",
            None,
            Some(vec![(500, 699)]),
        )
        .await
        .unwrap();
        assert_eq!(slice.len(), 200);

        let tiny = parse_kachina_metadata(
            &env.app_context.shared_config,
            &env.services.flow_service,
            "rtiny",
            "1.0.0",
            None,
        )
        .await
        .unwrap();
        assert!(tiny.is_none());

        handle.abort();
    }

    #[tokio::test]
    async fn map_metadata_distinguishes_non_kachina_and_corrupt_projection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cas_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let cas_hits_route = cas_hits.clone();
        let app = Router::new()
            .route(
                "/plain/1.0.0.json",
                get(|| async {
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&json!({
                            "size": 64,
                            "extents": [{ "offset": 0, "len": 64, "phys_offset": 0, "path": "cas/tiny" }]
                        }))
                        .unwrap(),
                    )
                }),
            )
            .route(
                "/corrupt/1.0.0.json",
                get(|| async {
                    (
                        StatusCode::OK,
                        serde_json::to_vec(&json!({
                            "size": 64,
                            "installer_end": 512,
                            "index": {},
                            "metadata": {},
                            "extents": [{ "offset": 0, "len": 64, "phys_offset": 0, "path": "cas/tiny" }]
                        }))
                        .unwrap(),
                    )
                }),
            )
            .route(
                "/plain/cas/tiny",
                get(move || {
                    let hits = cas_hits_route.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, vec![0u8; 64])
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut cfg = crate::tests::mocks::create_default_test_config();
        let sc = crate::config::ServerConfig {
            id: "origin".to_string(),
            url: format!("http://{addr}"),
            r#type: "direct".to_string(),
            ..Default::default()
        };
        cfg.server_impl.insert(
            "origin".to_string(),
            crate::modules::server::ServerImpl::new(&sc).unwrap(),
        );
        cfg.servers.insert("origin".to_string(), sc);

        let flow = vec![FlowItem {
            insert: None,
            rules: vec![],
            mode: FlowMode::AND,
            r#use: vec![FlowUse::Server {
                id: "origin".to_string(),
                weight: 10,
            }],
            tier: 0,
        }];

        for (id, path) in [
            ("map_plain", "map:/plain/1.0.0.json"),
            ("map_corrupt", "map:/corrupt/1.0.0.json"),
        ] {
            let mut v = HashMap::new();
            v.insert("default".to_string(), path.to_string());
            let mut versions = HashMap::new();
            versions.insert("default".to_string(), v);
            cfg.resources.insert(
                id.to_string(),
                crate::config::ResourceConfig {
                    latest: "1.0.0".to_string(),
                    versions,
                    tries: vec![],
                    server: vec![],
                    flow: flow.clone(),
                    challenge: None,
                    download: crate::config::DownloadPolicy::Disabled,
                    resource_type: "file".to_string(),
                    cache_enabled: false,
                    cache_subpaths: vec![],
                    cache_max_age: 300,
                    legacy_client_support: false,
                    legacy_client_full_range: false,
                    changelog: None,
                    version_provider: None,
                    version_files: vec![],
                    version_file_split_ttl: 0,
                },
            );
        }

        let env = TestEnvironment::with_config(cfg).await;

        let plain = parse_kachina_metadata(
            &env.app_context.shared_config,
            &env.services.flow_service,
            "map_plain",
            "1.0.0",
            None,
        )
        .await
        .unwrap();
        assert!(plain.is_none());
        assert_eq!(cas_hits.load(Ordering::SeqCst), 0);

        let err = parse_kachina_metadata(
            &env.app_context.shared_config,
            &env.services.flow_service,
            "map_corrupt",
            "1.0.0",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.http_status_code(), 500);
        assert_eq!(cas_hits.load(Ordering::SeqCst), 0);

        let minimal =
            project_kachina_metadata_from_manifest(br#"{"size":1024,"installer_end":256}"#, 1024)
                .unwrap()
                .unwrap();
        assert_eq!(minimal.installer_end, 256);
        assert_eq!(minimal.index, json!({}));
        assert_eq!(minimal.metadata, json!({}));

        handle.abort();
    }
}

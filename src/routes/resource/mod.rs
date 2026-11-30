use axum::{Router, routing::get};

pub mod batch;
pub mod chunk;
pub mod downloads;
pub mod metadata;
pub mod schedule_override;
pub mod sessions;

// 校验并解析下载端点的 range 字符串：
// - "0-" -> Ok(None)（整文件）
// - "X-" (X > 0) -> Ok(Some(vec![(start, u32::MAX)]))
// - "X-Y" (X <= Y) -> Ok(Some(vec![(start, end)]))
// - 倒置区间或语法非法 -> Err(reason)
pub fn parse_range_for_flow(range_str: &str) -> Result<Option<Vec<(u32, u32)>>, &'static str> {
    let parts: Vec<&str> = range_str.split('-').collect();
    if parts.len() != 2 {
        return Err("Invalid range format");
    }

    let start = parts[0]
        .parse::<u32>()
        .map_err(|_| "Invalid range format")?;

    if parts[1].is_empty() {
        if start == 0 {
            return Ok(None);
        }
        return Ok(Some(vec![(start, u32::MAX)]));
    }

    let end = parts[1]
        .parse::<u32>()
        .map_err(|_| "Invalid range format")?;
    if start > end {
        return Err("Invalid range bounds");
    }

    Ok(Some(vec![(start, end)]))
}

// 计算range覆盖的实际字节数
pub fn calculate_actual_bytes_from_range(range_str: Option<&str>, full_file_size: u64) -> u64 {
    match range_str {
        None => full_file_size,
        Some(range_str) => match parse_range_for_flow(range_str) {
            Ok(None) => full_file_size,
            Ok(Some(ranges)) => ranges
                .iter()
                .map(|(start, end)| {
                    if *end == u32::MAX {
                        full_file_size.saturating_sub(u64::from(*start))
                    } else {
                        u64::from(*end).saturating_sub(u64::from(*start)) + 1
                    }
                })
                .sum(),
            Err(_) => 0,
        },
    }
}

// 宏用于记录请求指标
#[macro_export]
macro_rules! record_request_metrics {
    ($metrics:expr, $start_time:expr) => {
        $metrics.record_request();
        $metrics.record_request_duration($start_time.elapsed().as_secs_f64());
    };
}

// 宏用于记录流程执行指标
#[macro_export]
macro_rules! record_flow_metrics {
    ($metrics:expr, $success:expr) => {
        $metrics.record_flow_execution();
        if !$success {
            $metrics.record_flow_failure();
        }
    };
}

// 路由设置
pub fn routes() -> Router {
    Router::new()
        .route(
            "/resource/{resid}",
            get(metadata::get_metadata).post(sessions::create_session),
        )
        .route(
            "/resource/{resid}/{*sub_path}",
            get(metadata::get_prefix_metadata).post(sessions::create_prefix_session),
        )
        .route(
            "/session/{sessionid}/{resid}",
            get(chunk::get_cdn)
                .post(batch::post_batch_cdn)
                .delete(sessions::delete_session),
        )
        .route(
            "/download/{resid}",
            get(downloads::download_redirect).post(downloads::download_json),
        )
        .route(
            "/download/{resid}/{*sub_path}",
            get(downloads::download_prefix_redirect).post(downloads::download_prefix_json),
        )
        .route("/override", get(schedule_override::claim))
}

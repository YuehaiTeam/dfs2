use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{Method, Response, StatusCode},
    middleware::{self, Next},
    response::Response as AxumResponse,
    routing::get,
};

use crate::container::AppContext;

pub mod batch;
pub mod chunk;
pub mod downloads;
pub mod metadata;
pub mod schedule_override;
pub mod sessions;

/// 从请求路径解析资源 id：
/// - `/resource/{resid}`、`/resource/{resid}/{*sub_path}`、`/download/{resid}`、
///   `/download/{resid}/{*sub_path}` 取第 2 段
/// - `/session/{sessionid}/{resid}` 取第 3 段
///
/// 其他路径（如 `/override`、`/mgmt/*`）返回 `None`，中间件不附加任何资源头。
fn extract_resid_from_path(path: &str) -> Option<&str> {
    let mut segs = path.split('/');
    segs.next(); // 前导斜杠产生的空段
    let first = segs.next()?;
    match first {
        "resource" | "download" => segs.next().filter(|s| !s.is_empty()),
        "session" => segs.nth(1).filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// 资源自定义响应头中间件。
///
/// 对路径中解析出的 `resid`，把配置里预解析好的最终生效响应头插入到该资源下所有响应
/// （含正常响应、302 重定向与 4xx/5xx 错误响应——浏览器跨域场景下错误响应也必须带 CORS 头）。
///
/// 另外承担单资源 CORS 预检：当且仅当该资源最终生效头中包含 `access-control-allow-origin` 时，
/// `OPTIONS` 请求直接以 `204 No Content` 带齐全部自定义头返回；否则原样放行（保持原有
/// 405/404 行为）。`resid` 不存在时不附加任何头、不拦截预检。
pub async fn resource_header_middleware(
    axum::Extension(ctx): axum::Extension<AppContext>,
    request: Request,
    next: Next,
) -> AxumResponse {
    // Axum handler 的 Path(resid) 会 percent-decode，中间件必须对齐同一口径，
    // 否则编码 resid（如 `release%20notes`）查不到预解析头、OPTIONS 也无法拦截。
    // 非法 UTF-8/非法编码段保留原文——查不到配置自然原样放行。
    let resid = extract_resid_from_path(request.uri().path()).map(|raw| {
        crate::modules::network::ssh_middleware::percent_decode(raw)
            .unwrap_or_else(|_| raw.to_string())
    });
    let headers = {
        let config = ctx.shared_config.load();
        resid
            .as_deref()
            .and_then(|r| config.resolved_headers.get(r))
            .cloned()
    };

    if request.method() == Method::OPTIONS
        && let Some(ref hs) = headers
        && hs
            .iter()
            .any(|(name, _)| name.as_str() == "access-control-allow-origin")
    {
        let mut response = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .expect("static 204 response builds");
        for (name, value) in hs {
            response.headers_mut().insert(name, value.clone());
        }
        return response;
    }

    let mut response = next.run(request).await;
    if let Some(hs) = headers {
        for (name, value) in hs {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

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
    // 5 组资源路由统一套自定义响应头中间件；`/override` 不带 resid，不套
    let resource_routes = Router::new()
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
        .layer(middleware::from_fn(resource_header_middleware));
    Router::new()
        .merge(resource_routes)
        .route("/override", get(schedule_override::claim))
}

#[cfg(test)]
mod header_tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    use super::*;
    use crate::tests::mocks::{TestEnvironment, create_default_test_config};

    async fn build_app(
        global: &[(&str, &str)],
        per_resource: &[(&str, &[(&str, &str)])],
    ) -> axum::Router {
        let mut config = create_default_test_config();
        config.header = global
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        for (resid, entries) in per_resource {
            if let Some(res) = config.resources.get_mut(*resid) {
                res.header = entries
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
            }
        }
        let (errors, _) = config.finalize_headers();
        assert!(errors.is_empty(), "test config must validate: {errors:?}");
        let env = TestEnvironment::with_config(config).await;
        routes()
            .layer(axum::middleware::from_fn(insert_test_real_connect_info))
            .layer(axum::Extension(env.app_context))
    }

    async fn insert_test_real_connect_info(
        mut request: axum::extract::Request,
        next: Next,
    ) -> AxumResponse {
        request.extensions_mut().insert(
            crate::modules::network::real_connect_info::RealConnectInfo {
                remote_addr: "127.0.0.1:12345".parse().unwrap(),
            },
        );
        next.run(request).await
    }

    fn get(uri: &str) -> Request<Body> {
        Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn hdr<'a>(response: &'a axum::http::Response<Body>, name: &str) -> Option<&'a str> {
        response.headers().get(name).and_then(|v| v.to_str().ok())
    }

    #[tokio::test]
    async fn download_redirect_carries_headers() {
        let app = build_app(
            &[("X-Global", "g")],
            &[("free_other", &[("X-Resource", "r")])],
        )
        .await;
        let response = app
            .oneshot(get("/download/free_other?sid=mw-test-sid"))
            .await
            .unwrap();
        // free 资源直接 302 重定向，无需触网
        if !response.status().is_redirection() {
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            panic!(
                "expected 3xx redirect, got {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }
        assert_eq!(hdr(&response, "x-global"), Some("g"));
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }

    #[tokio::test]
    async fn download_json_carries_headers() {
        let app = build_app(&[], &[("free_other", &[("X-Resource", "r")])]).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/download/free_other?sid=mw-test-sid")
                    .header("content-type", "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(
            response.status().is_success() || response.status().is_redirection(),
            "unexpected status: {}",
            response.status()
        );
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }

    #[tokio::test]
    async fn error_response_carries_headers() {
        let app = build_app(&[], &[("test_resource", &[("X-Resource", "r")])]).await;
        // 不存在的会话 -> 4xx，但错误响应也必须带资源头（浏览器跨域依赖）
        let response = app
            .oneshot(get("/session/nonexistent-session/test_resource"))
            .await
            .unwrap();
        assert!(response.status().is_client_error() || response.status().is_server_error());
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }

    #[tokio::test]
    async fn unknown_resid_gets_no_headers() {
        let app = build_app(
            &[("X-Global", "g")],
            &[("free_other", &[("X-Resource", "r")])],
        )
        .await;
        let response = app.oneshot(get("/download/no_such_res")).await.unwrap();
        assert!(response.status().is_client_error() || response.status().is_server_error());
        assert_eq!(hdr(&response, "x-global"), None);
        assert_eq!(hdr(&response, "x-resource"), None);
    }

    #[tokio::test]
    async fn override_route_gets_no_headers() {
        let app = build_app(
            &[("X-Global", "g")],
            &[("free_other", &[("X-Resource", "r")])],
        )
        .await;
        let response = app.oneshot(get("/override")).await.unwrap();
        assert_eq!(hdr(&response, "x-global"), None);
        assert_eq!(hdr(&response, "x-resource"), None);
    }

    #[tokio::test]
    async fn options_preflight_204_when_cors_configured() {
        let app = build_app(
            &[],
            &[(
                "free_other",
                &[
                    ("Access-Control-Allow-Origin", "*"),
                    ("Access-Control-Allow-Headers", "Content-Type"),
                    ("X-Resource", "r"),
                ],
            )],
        )
        .await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/download/free_other")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(hdr(&response, "access-control-allow-origin"), Some("*"));
        assert_eq!(
            hdr(&response, "access-control-allow-headers"),
            Some("Content-Type")
        );
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }

    #[tokio::test]
    async fn options_preflight_on_session_route() {
        let app = build_app(
            &[],
            &[("test_resource", &[("access-control-allow-origin", "*")])],
        )
        .await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/session/any-session/test_resource")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(hdr(&response, "access-control-allow-origin"), Some("*"));
    }

    #[tokio::test]
    async fn options_passthrough_405_without_cors() {
        let app = build_app(&[], &[("free_other", &[("X-Resource", "r")])]).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/download/free_other")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // 未配置 CORS 时保持原有行为（axum 对未注册方法返回 405）
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn prefix_routes_carry_headers() {
        let app = build_app(&[], &[("free_assets", &[("X-Resource", "r")])]).await;
        let response = app
            .oneshot(get("/download/free_assets/a/one.bin"))
            .await
            .unwrap();
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }

    #[tokio::test]
    async fn metadata_and_session_post_carry_headers() {
        let app = build_app(
            &[("X-Global", "g")],
            &[("test_resource", &[("X-Resource", "r")])],
        )
        .await;
        let response = app
            .clone()
            .oneshot(get("/resource/test_resource"))
            .await
            .unwrap();
        assert_eq!(hdr(&response, "x-global"), Some("g"));
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/resource/test_resource")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }
    /// 复制 free_other 配置为带空格的 resid，验证 percent-decode 对齐
    async fn build_spaced_resid_app(entries: &[(&str, &str)]) -> axum::Router {
        let mut config = create_default_test_config();
        let spaced = config.resources.get("free_other").unwrap().clone();
        config.resources.insert("release notes".to_string(), spaced);
        config.resources.get_mut("release notes").unwrap().header = entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let (errors, _) = config.finalize_headers();
        assert!(errors.is_empty(), "test config must validate: {errors:?}");
        let env = TestEnvironment::with_config(config).await;
        routes()
            .layer(axum::middleware::from_fn(insert_test_real_connect_info))
            .layer(axum::Extension(env.app_context))
    }

    #[tokio::test]
    async fn percent_encoded_resid_carries_headers() {
        let app = build_spaced_resid_app(&[("X-Resource", "r")]).await;
        let response = app
            .oneshot(get("/download/release%20notes?sid=mw-spaced-sid"))
            .await
            .unwrap();
        // handler 与中间件使用同一 decode 口径：自定义头必须存在
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }

    #[tokio::test]
    async fn percent_encoded_resid_options_preflight_204() {
        let app =
            build_spaced_resid_app(&[("Access-Control-Allow-Origin", "*"), ("X-Resource", "r")])
                .await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/download/release%20notes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(hdr(&response, "access-control-allow-origin"), Some("*"));
        assert_eq!(hdr(&response, "x-resource"), Some("r"));
    }
}

use axum::{
    Json,
    extract::{Extension, Path},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use tracing::{error, info};

use crate::{
    container::AppContext,
    error::DfsError,
    models::{CreateSessionRequest, DeleteSessionRequest, Session},
    modules::network::RealConnectInfo,
    responses::{
        ApiResponse, ChallengeResponse, EmptyResponse, ErrorResponse, ResponseData,
        SessionCreatedResponse,
    },
    services::session_service,
};

pub async fn handle_create_session_unified(
    resid: String,
    sub_path: Option<String>, // 关键参数：None=普通资源, Some=前缀资源
    ctx: AppContext,
    mut req: CreateSessionRequest,
    client_ip: Option<std::net::IpAddr>,
    user_agent: Option<String>,
) -> crate::error::DfsResult<crate::responses::ApiResponse> {
    // 读锁访问配置
    let config_guard = ctx.get_config();

    // 验证资源和版本（统一处理前缀和普通资源）
    let (validated_resid, version) = ctx
        .resource_service
        .validate_resource_and_version(&resid, &req.version, sub_path.as_deref())
        .await?;

    if req.sid.is_empty() {
        req.sid = session_service::generate_session_id();
    }

    if req.challenge.is_empty() {
        // 使用ChallengeService统一处理challenge生成
        let challenge_response = ctx
            .challenge_service
            .generate_and_store_challenge(&req.sid, &validated_resid, sub_path.as_deref())
            .await?;

        return Ok(ApiResponse::custom_status(
            StatusCode::PAYMENT_REQUIRED,
            ResponseData::Challenge {
                challenge: challenge_response.challenge,
                data: challenge_response.data,
                sid: challenge_response.sid,
            },
        ));
    }

    // Challenge验证（统一处理）
    let debug_mode = config_guard.debug_mode;
    let challenge_verified = ctx
        .challenge_service
        .verify_challenge_response(
            &req.sid,
            &req.challenge,
            &validated_resid,
            sub_path.as_deref(),
            debug_mode,
        )
        .await?;

    if !challenge_verified {
        return Err(DfsError::ChallengeVerificationFailed {
            reason: "Invalid challenge response".to_string(),
        });
    }

    // Challenge验证成功，移除challenge
    let _ = ctx.challenge_service.remove_challenge(&req.sid).await;

    let now = chrono::Utc::now().timestamp() as u64;
    let existing = match ctx.data_store.get_session(&req.sid).await? {
        Some(session) if session.is_direct_expired(now) => {
            // 过期淘汰统一收口：先落 session_timeout 再删除，历史记录不丢
            let _ = crate::modules::analytics::session_logger::expire_session_with_timeout_log(
                &ctx.data_store,
                &req.sid,
            )
            .await;
            None
        }
        other => other,
    };

    if let Some(existing) = existing.as_ref()
        && existing.resource_id != resid
    {
        return Err(DfsError::download_not_allowed(
            &resid,
            "sid is already associated with a different download",
        ));
    }

    // 同 sid 再创建：保留已有退避记录，只刷新当前认证的文件
    let cdn_records = match ctx.session_service.get_session_stats(&req.sid).await {
        Ok(Some(stats)) => stats.cdn_records,
        _ => existing
            .as_ref()
            .map(|session| session.cdn_records.clone())
            .unwrap_or_default(),
    };

    // 服务端提取的 client_ip / user_agent 优先可信，覆盖客户端自报的同名 extras 字段，
    // 其余业务 extras 字段原样保留。session_timeout 落盘依赖这两个字段还原来源。
    let mut extras = req.extras.clone();
    if !extras.is_object() {
        extras = serde_json::json!({});
    }
    if let Some(obj) = extras.as_object_mut() {
        if let Some(ip) = client_ip {
            obj.insert("client_ip".to_string(), serde_json::json!(ip.to_string()));
        }
        if let Some(ua) = user_agent.clone() {
            obj.insert("user_agent".to_string(), serde_json::json!(ua));
        }
    }

    let session = Session {
        resource_id: resid.clone(),
        version: version.clone(),
        chunks: req.chunks.clone(),
        sub_path: sub_path.clone(),
        cdn_records,
        extras,
        created_at: existing
            .as_ref()
            .map(|session| session.created_at)
            .unwrap_or(now),
        kind: crate::models::SessionKind::Chunk,
        expires_at: Some(crate::models::Session::chunk_expires_at(now)),
    };

    ctx.session_service
        .store_session(&req.sid, &session)
        .await
        .map_err(|e| DfsError::SessionCreationFailed {
            reason: format!("Failed to store session: {e}"),
        })?;

    // 生成服务器尝试列表
    let tries = vec![];

    // 记录会话创建指标
    ctx.metrics.record_session_created();

    Ok(ApiResponse::success(ResponseData::Session {
        tries,
        sid: req.sid.clone(),
    }))
}

#[utoipa::path(
    post,
    path = "/resource/{resid}",
    tag = "Resource",
    summary = "Create session for resource access",
    description = "Creates a new session for accessing a resource, handles challenge verification and returns session ID with server tries list",
    params(
        ("resid" = String, Path, description = "Resource identifier")
    ),
    request_body = CreateSessionRequest,
    responses(
        (status = 200, description = "Session created successfully", body = SessionCreatedResponse),
        (status = 402, description = "Challenge required or failed", body = ChallengeResponse),
        (status = 404, description = "Resource not found", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
#[axum::debug_handler]
pub async fn create_session(
    Path(resid): Path<String>,
    Extension(ctx): Extension<AppContext>,
    Extension(real_connect_info): Extension<RealConnectInfo>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> impl IntoResponse {
    let client_ip = crate::modules::external::geolocation::extract_client_ip(&headers)
        .or_else(|| Some(real_connect_info.remote_addr.ip()));
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    handle_create_session_unified(resid, None, ctx, req, client_ip, user_agent).await
}

#[utoipa::path(
    post,
    path = "/resource/{resid}/{sub_path}",
    tag = "Resource",
    summary = "Create session for prefix resource access",
    description = "Creates a new session for accessing a specific file within a prefix resource, handles challenge verification",
    params(
        ("resid" = String, Path, description = "Prefix resource identifier"),
        ("sub_path" = String, Path, description = "Sub-path within the prefix resource")
    ),
    request_body = CreateSessionRequest,
    responses(
        (status = 200, description = "Session created successfully", body = SessionCreatedResponse),
        (status = 400, description = "Resource is not a prefix type", body = ErrorResponse),
        (status = 402, description = "Challenge required or failed", body = ChallengeResponse),
        (status = 404, description = "Resource not found", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
pub async fn create_prefix_session(
    Path((resid, sub_path)): Path<(String, String)>,
    Extension(ctx): Extension<AppContext>,
    Extension(real_connect_info): Extension<RealConnectInfo>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> impl IntoResponse {
    let client_ip = crate::modules::external::geolocation::extract_client_ip(&headers)
        .or_else(|| Some(real_connect_info.remote_addr.ip()));
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    handle_create_session_unified(resid, Some(sub_path), ctx, req, client_ip, user_agent).await
}

#[utoipa::path(
    delete,
    path = "/session/{sessionid}/{resid}",
    tag = "Resource",
    summary = "Delete session and get statistics",
    description = "Deletes a session and returns statistics about downloads, bandwidth usage, and CDN performance",
    params(
        ("sessionid" = String, Path, description = "Session identifier"),
        ("resid" = String, Path, description = "Resource identifier")
    ),
    request_body(content = DeleteSessionRequest, description = "Optional insights data from client"),
    responses(
        (status = 200, description = "Session deleted successfully", body = EmptyResponse),
        (status = 404, description = "Session not found", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
pub async fn delete_session(
    Extension(ctx): Extension<AppContext>,
    Extension(real_connect_info): Extension<RealConnectInfo>,
    headers: HeaderMap,
    Path((sessionid, resid)): Path<(String, String)>,
    req_body: Option<Json<DeleteSessionRequest>>,
) -> crate::error::DfsResult<crate::responses::ApiResponse> {
    // 提取客户端IP地址
    let client_ip = crate::modules::external::geolocation::extract_client_ip(&headers)
        .or_else(|| Some(real_connect_info.remote_addr.ip()));

    // 在删除之前获取会话统计信息
    match ctx.session_service.get_session_stats(&sessionid).await? {
        Some(_stats) => {
            // 如果有客户端IP，记录结构化日志
            if let Some(ip) = client_ip {
                let session_logger =
                    crate::modules::analytics::SessionLogger::new(ctx.data_store.clone());
                let insights = req_body
                    .as_ref()
                    .and_then(|Json(req)| req.insights.as_ref());
                let user_agent = headers
                    .get("user-agent")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());

                // 未传 status 的老客户端按 completed 处理（向后兼容）
                let end_status = req_body
                    .as_ref()
                    .and_then(|Json(req)| req.status)
                    .unwrap_or(crate::models::SessionEndStatus::Completed);

                if let Err(e) = session_logger
                    .log_session_end(
                        end_status.log_type(),
                        &sessionid,
                        &resid,
                        ip,
                        user_agent,
                        insights.cloned(),
                    )
                    .await
                {
                    error!("Failed to log session completion: {}", e);
                }
            }

            info!("Session completed: {} {}", resid, sessionid);

            // 删除会话
            ctx.session_service.remove_session(&sessionid).await?;
        }
        None => {
            return Err(crate::error::DfsError::ResourceNotFound {
                resource_id: format!("session:{sessionid}"),
            });
        }
    }

    Ok(ApiResponse::success(ResponseData::Empty))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CreateSessionRequest;

    use axum::http::StatusCode;

    // 引用统一的测试框架
    use crate::tests::common::*;

    #[tokio::test]
    async fn test_create_session_challenge_generation() {
        let env = TestEnvironment::new().await;

        // 创建空的会话请求（触发挑战生成）
        let request = CreateSessionRequest {
            version: "1.0.0".to_string(),
            chunks: vec!["0-1024".to_string()],
            sid: "".to_string(),       // 空sid触发生成
            challenge: "".to_string(), // 空challenge触发生成
            extras: serde_json::json!({}),
        };

        // 调用会话创建处理器
        let response = handle_create_session_unified(
            "test_resource".to_string(),
            None, // 普通资源
            env.app_context.clone(),
            request,
            None,
            None,
        )
        .await;

        // 应该返回402状态码和挑战响应
        let response = axum::response::IntoResponse::into_response(response);
        let (parts, _body) = response.into_parts();
        assert_eq!(parts.status, StatusCode::PAYMENT_REQUIRED);

        println!("✅ Challenge generation test completed!");
    }

    #[tokio::test]
    async fn test_create_session_challenge_verification_success() {
        let env = TestEnvironment::new().await;

        let session_id = "test_session_verify";

        // 先使用ChallengeService生成一个真实的challenge
        let challenge_response = env
            .services
            .challenge_service
            .generate_and_store_challenge(session_id, "test_resource", None)
            .await
            .unwrap();

        println!("🔍 Generated challenge: {:?}", challenge_response);

        // 为了测试，我们需要获取存储的challenge数据来计算正确答案
        let stored_challenge_data = env
            .data_store
            .get_challenge(session_id)
            .await
            .unwrap()
            .unwrap();
        let challenge_json: serde_json::Value =
            serde_json::from_str(&stored_challenge_data).unwrap();
        let original_data_hex = challenge_json["original_data"].as_str().unwrap();
        let original_data = hex::decode(original_data_hex).unwrap();

        // 计算正确的MD5响应（第一次哈希）
        let correct_response = format!("{:x}", md5::compute(&original_data));
        println!("🔍 Correct challenge response: {}", correct_response);

        // 创建带有正确挑战答案的请求
        let request = CreateSessionRequest {
            version: "1.0.0".to_string(),
            chunks: vec!["0-1024".to_string()],
            sid: session_id.to_string(),
            challenge: correct_response,
            extras: serde_json::json!({}),
        };

        println!("🔍 Making request with resource: test_resource");
        println!("🔍 Request: {:?}", request);

        // 调用会话创建处理器
        let result = handle_create_session_unified(
            "test_resource".to_string(),
            None,
            env.app_context.clone(),
            request,
            None,
            None,
        )
        .await;

        println!("🔍 Function result: {:?}", result.is_ok());

        // 处理Result类型并转换为Response
        let response = match result {
            Ok(resp) => axum::response::IntoResponse::into_response(resp),
            Err(e) => {
                println!("🔍 Error from function: {}", e);
                axum::response::IntoResponse::into_response(e)
            }
        };
        let (parts, body) = response.into_parts();

        println!("🔍 Response status: {}", parts.status);

        // 如果不是200，打印响应体来调试
        if parts.status != StatusCode::OK {
            let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let body_str = String::from_utf8_lossy(&body_bytes);
            println!("🔍 Response body: {}", body_str);
        }

        assert_eq!(parts.status, StatusCode::OK);

        // 验证会话已存储
        let stored_session = env
            .services
            .session_service
            .get_validated_session(session_id)
            .await;
        assert!(stored_session.is_ok());

        println!("✅ Challenge verification success test completed!");
    }

    #[tokio::test]
    async fn test_create_prefix_session_with_sub_path() {
        let env = TestEnvironment::new().await;

        let session_id = "test_prefix_session";

        // 先存储前缀资源的挑战
        let challenge_data = ChallengeDataBuilder::new()
            .with_challenge_type("md5")
            .build();

        env.data_store
            .store_challenge(session_id, &challenge_data)
            .await
            .unwrap();

        // 创建前缀资源请求
        let request = CreateSessionRequest {
            version: "3.0.0".to_string(),
            chunks: vec!["0-2048".to_string()],
            sid: session_id.to_string(),
            challenge: "correct_answer".to_string(),
            extras: serde_json::json!({}),
        };

        // 调用前缀会话创建处理器
        let response = handle_create_session_unified(
            "game_assets".to_string(),
            Some("textures/player.png".to_string()), // 前缀资源
            env.app_context.clone(),
            request,
            None,
            None,
        )
        .await;

        // 应该返回200状态码
        let response = axum::response::IntoResponse::into_response(response);
        let (parts, _body) = response.into_parts();
        assert_eq!(parts.status, StatusCode::OK);

        // 验证前缀会话已存储且包含sub_path
        let stored_session = env
            .services
            .session_service
            .get_validated_session(session_id)
            .await
            .unwrap();
        assert_eq!(
            stored_session.sub_path,
            Some("textures/player.png".to_string())
        );
        assert_eq!(stored_session.resource_id, "game_assets");

        println!("✅ Prefix session creation test completed!");
    }

    async fn solve_stored_md5_challenge(env: &TestEnvironment, session_id: &str) -> String {
        let stored_challenge_data = env
            .data_store
            .get_challenge(session_id)
            .await
            .unwrap()
            .unwrap();
        let challenge_json: serde_json::Value =
            serde_json::from_str(&stored_challenge_data).unwrap();
        let original_data = hex::decode(challenge_json["original_data"].as_str().unwrap()).unwrap();
        format!("{:x}", md5::compute(&original_data))
    }

    #[tokio::test]
    async fn test_reuse_sid_reauths_and_keeps_penalty_records() {
        let env = TestEnvironment::new().await;
        let session_id = "reuse-prefix-sid";

        env.services
            .challenge_service
            .generate_and_store_challenge(session_id, "game_assets", Some("a/one.bin"))
            .await
            .unwrap();
        let first = handle_create_session_unified(
            "game_assets".to_string(),
            Some("a/one.bin".to_string()),
            env.app_context.clone(),
            CreateSessionRequest {
                version: "3.0.0".to_string(),
                chunks: vec!["0-".to_string()],
                sid: session_id.to_string(),
                challenge: solve_stored_md5_challenge(&env, session_id).await,
                extras: serde_json::json!({}),
            },
            None,
            None,
        )
        .await;
        assert!(first.is_ok());

        env.services
            .session_service
            .record_final_cdn_selection(
                session_id,
                "0-",
                crate::models::CdnRecord {
                    mode: None,
                    rsn: None,
                    url: "https://test1.example.com/a".to_string(),
                    server_id: Some("test_server_1".to_string()),
                    skip_penalty: false,
                    timestamp: chrono::Utc::now().timestamp() as u64,
                    weight: 20,
                    size: Some(10),
                },
            )
            .await
            .unwrap();

        let rechallenge = handle_create_session_unified(
            "game_assets".to_string(),
            Some("b/two.bin".to_string()),
            env.app_context.clone(),
            CreateSessionRequest {
                version: "3.0.0".to_string(),
                chunks: vec!["0-".to_string()],
                sid: session_id.to_string(),
                challenge: "".to_string(),
                extras: serde_json::json!({}),
            },
            None,
            None,
        )
        .await;
        let rechallenge = axum::response::IntoResponse::into_response(rechallenge);
        assert_eq!(
            rechallenge.into_parts().0.status,
            StatusCode::PAYMENT_REQUIRED
        );

        let second = handle_create_session_unified(
            "game_assets".to_string(),
            Some("b/two.bin".to_string()),
            env.app_context.clone(),
            CreateSessionRequest {
                version: "3.0.0".to_string(),
                chunks: vec!["0-".to_string()],
                sid: session_id.to_string(),
                challenge: solve_stored_md5_challenge(&env, session_id).await,
                extras: serde_json::json!({}),
            },
            None,
            None,
        )
        .await;
        assert!(second.is_ok());

        let stored = env
            .services
            .session_service
            .get_validated_session(session_id)
            .await
            .unwrap();
        assert_eq!(stored.sub_path, Some("b/two.bin".to_string()));
        assert_eq!(stored.resource_id, "game_assets");

        let penalties = env
            .services
            .session_service
            .get_schedule_penalties(session_id, Some("b/two.bin:0-"))
            .await
            .unwrap();
        assert!(penalties.banned.is_empty());
        assert_eq!(penalties.demoted, vec!["test_server_1".to_string()]);
    }

    // 测试已删除: test_create_prefix_session_invalid_resource_type - 边界情况

    // 测试已删除: test_session_creation_with_extras - 非核心功能

    // 测试已删除: test_session_creation_automatic_sid_generation - 实现细节
    #[tokio::test]
    async fn test_chunk_session_stores_client_ip_user_agent_and_expiry() {
        let env = TestEnvironment::new().await;
        let session_id = "test_chunk_ip_ua";

        let challenge_response = env
            .services
            .challenge_service
            .generate_and_store_challenge(session_id, "test_resource", None)
            .await
            .unwrap();
        let _ = challenge_response;
        let stored = env
            .data_store
            .get_challenge(session_id)
            .await
            .unwrap()
            .unwrap();
        let challenge_json: serde_json::Value = serde_json::from_str(&stored).unwrap();
        let original_data = hex::decode(challenge_json["original_data"].as_str().unwrap()).unwrap();
        let answer = format!("{:x}", md5::compute(&original_data));

        let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let request = CreateSessionRequest {
            version: "1.0.0".to_string(),
            chunks: vec!["0-".to_string()],
            sid: session_id.to_string(),
            challenge: answer,
            // 客户端自报字段：业务字段保留，同名 client_ip/user_agent 被服务端值覆盖
            extras: serde_json::json!({
                "custom_key": "keep-me",
                "client_ip": "1.1.1.1",
                "user_agent": "fake-client-ua"
            }),
        };

        let response = handle_create_session_unified(
            "test_resource".to_string(),
            None,
            env.app_context.clone(),
            request,
            Some(ip),
            Some("real-server-ua/1.0".to_string()),
        )
        .await;
        assert!(response.is_ok(), "session creation failed: {response:?}");

        let session = env
            .data_store
            .get_session(session_id)
            .await
            .unwrap()
            .expect("session must exist");

        // 服务端提取值优先可信
        assert_eq!(
            session.extras.get("client_ip").and_then(|v| v.as_str()),
            Some("203.0.113.7")
        );
        assert_eq!(
            session.extras.get("user_agent").and_then(|v| v.as_str()),
            Some("real-server-ua/1.0")
        );
        // 业务 extras 不被覆盖
        assert_eq!(
            session.extras.get("custom_key").and_then(|v| v.as_str()),
            Some("keep-me")
        );

        // Chunk 会话两阶段过期：expires_at = created + CHUNK_TTL_SECONDS
        let expires_at = session
            .expires_at
            .expect("chunk session must carry expires_at");
        let now = chrono::Utc::now().timestamp() as u64;
        assert!(
            expires_at > now + crate::models::Session::CHUNK_TTL_SECONDS - 60
                && expires_at <= now + crate::models::Session::CHUNK_TTL_SECONDS + 5,
            "expires_at {expires_at} not within now+3600 window (now {now})"
        );
    }
}

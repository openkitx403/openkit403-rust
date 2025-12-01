use crate::{create_challenge, types::Challenge, verify_authorization, Config};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use std::{collections::HashMap, sync::Arc};

/// User information extracted from authentication
#[derive(Clone, Debug)]
pub struct OpenKit403User {
    pub address: String,
    pub challenge: Challenge,
}

/// Axum middleware for OpenKit403 authentication
pub async fn openkit403_middleware(
    State(config): State<Arc<Config>>,
    headers: HeaderMap,
    mut request: Request,
    next: Next,
) -> Response {
    let auth_header = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    let method = request.method().to_string();
    let path = request.uri().path().to_string();

    if auth_header.is_none() {
        // No auth header - send challenge
        let (header_value, _) = match create_challenge(&method, &path, &config, None) {
            Ok(result) => result,
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "Internal server error"})),
                )
                    .into_response()
            }
        };

        return (
            StatusCode::FORBIDDEN,
            [(
                axum::http::header::WWW_AUTHENTICATE,
                header_value.as_str(),
            )],
            Json(json!({
                "error": "wallet_auth_required",
                "detail": "Sign the challenge using your Solana wallet and resend the request."
            })),
        )
            .into_response();
    }

    // Convert headers to HashMap
    let headers_map: HashMap<String, String> = headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_lowercase(), v.to_string()))
        })
        .collect();

    // Verify authorization
    let result = verify_authorization(
        &auth_header.unwrap(),
        &method,
        &path,
        &config,
        Some(&headers_map),
    )
    .await;

    if !result.ok {
        // Invalid auth - send new challenge
        let (header_value, _) = match create_challenge(&method, &path, &config, None) {
            Ok(result) => result,
            Err(_) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({"error": "Internal server error"})),
                )
                    .into_response()
            }
        };

        return (
            StatusCode::FORBIDDEN,
            [(
                axum::http::header::WWW_AUTHENTICATE,
                header_value.as_str(),
            )],
            Json(json!({
                "error": result.error.unwrap_or_default(),
                "detail": "Authentication failed. Please sign the new challenge."
            })),
        )
            .into_response();
    }

    // Success - attach user to extensions
    let user = OpenKit403User {
        address: result.address.unwrap(),
        challenge: result.challenge.unwrap(),
    };

    request.extensions_mut().insert(user);

    next.run(request).await
}

/// Extract authenticated user from request extensions
pub fn extract_user(request: &Request<Body>) -> Option<&OpenKit403User> {
    request.extensions().get::<OpenKit403User>()
}
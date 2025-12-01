use crate::{create_challenge, types::Challenge, verify_authorization, Config};
use actix_web::{
    body::MessageBody,
    dev::{ServiceRequest, ServiceResponse},
    error::{ErrorForbidden, ErrorInternalServerError},
    http::header,
    Error, HttpMessage, HttpResponse,
};
use actix_web_lab::middleware::Next;
use serde_json::json;
use std::{collections::HashMap, sync::Arc};

/// User information extracted from authentication
#[derive(Clone, Debug)]
pub struct OpenKit403User {
    pub address: String,
    pub challenge: Challenge,
}

/// Actix-Web middleware for OpenKit403 authentication
pub async fn openkit403_middleware(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
    config: Arc<Config>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.to_string());

    let method = req.method().to_string();
    let path = req.path().to_string();

    if auth_header.is_none() {
        // No auth header - send challenge
        let (header_value, _) = create_challenge(&method, &path, &config, None)
            .map_err(|_| ErrorInternalServerError("Failed to create challenge"))?;

        return Ok(req.into_response(
            HttpResponse::Forbidden()
                .insert_header((header::WWW_AUTHENTICATE, header_value))
                .json(json!({
                    "error": "wallet_auth_required",
                    "detail": "Sign the challenge using your Solana wallet and resend the request."
                })),
        ));
    }

    // Convert headers to HashMap
    let headers_map: HashMap<String, String> = req
        .headers()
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
        let (header_value, _) = create_challenge(&method, &path, &config, None)
            .map_err(|_| ErrorInternalServerError("Failed to create challenge"))?;

        return Ok(req.into_response(
            HttpResponse::Forbidden()
                .insert_header((header::WWW_AUTHENTICATE, header_value))
                .json(json!({
                    "error": result.error.unwrap_or_default(),
                    "detail": "Authentication failed. Please sign the new challenge."
                })),
        ));
    }

    // Success - attach user to extensions
    let user = OpenKit403User {
        address: result.address.unwrap(),
        challenge: result.challenge.unwrap(),
    };

    req.extensions_mut().insert(user);

    next.call(req).await
}
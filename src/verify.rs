use crate::errors::{OpenKit403Error, Result};
use crate::header::parse_authorization_header;
use crate::signing_string::build_signing_string;
use crate::types::{Challenge, Config, VerifyResult};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::collections::HashMap;

/// Verify OpenKitx403 authorization header
pub async fn verify_authorization(
    auth_header: &str,
    method: &str,
    path: &str,
    config: &Config,
    headers: Option<&HashMap<String, String>>,
) -> VerifyResult {
    match verify_authorization_internal(auth_header, method, path, config, headers).await {
        Ok((address, challenge)) => VerifyResult::success(address, challenge),
        Err(e) => VerifyResult::failure(e.to_string()),
    }
}

async fn verify_authorization_internal(
    auth_header: &str,
    method: &str,
    path: &str,
    config: &Config,
    headers: Option<&HashMap<String, String>>,
) -> Result<(String, Challenge)> {
    // Parse authorization header
    let params = parse_authorization_header(auth_header)?;

    // Decode challenge
    let challenge_json = URL_SAFE_NO_PAD
        .decode(params.challenge.as_bytes())
        .map_err(|e| OpenKit403Error::InvalidChallengeFormat(e.to_string()))?;

    let challenge: Challenge = serde_json::from_slice(&challenge_json)
        .map_err(|e| OpenKit403Error::InvalidChallengeFormat(e.to_string()))?;

    // Check protocol version
    if challenge.v != 1 {
        return Err(OpenKit403Error::UnsupportedVersion);
    }

    // Check algorithm
    if challenge.alg != "ed25519-solana" {
        return Err(OpenKit403Error::UnsupportedAlgorithm);
    }

    // Check expiration
    let expiry = DateTime::parse_from_rfc3339(&challenge.exp)
        .map_err(|e| OpenKit403Error::TimeParseError(e.to_string()))?
        .with_timezone(&Utc);

    if Utc::now() > expiry {
        return Err(OpenKit403Error::ChallengeExpired);
    }

    // Check audience
    if challenge.aud != config.audience {
        return Err(OpenKit403Error::InvalidAudience);
    }

    // Check server ID
    if challenge.server_id != config.issuer {
        return Err(OpenKit403Error::InvalidServerId);
    }

    // Check timestamp skew
    let client_ts = DateTime::parse_from_rfc3339(&params.ts)
        .map_err(|e| OpenKit403Error::TimeParseError(e.to_string()))?
        .with_timezone(&Utc);

    let now = Utc::now();
    let diff = (now - client_ts).num_seconds().abs();

    if diff > config.clock_skew_seconds as i64 {
        return Err(OpenKit403Error::TimestampSkew);
    }

    // Check method/path binding
    if config.bind_method_path || params.bind.is_some() {
        if challenge.method != method || challenge.path != path {
            return Err(OpenKit403Error::BindMismatch);
        }

        if let Some(bind) = &params.bind {
            let expected_bind = format!("{}:{}", method, path);
            if bind != &expected_bind {
                return Err(OpenKit403Error::BindMismatch);
            }
        }
    }

    // Check origin binding
    if challenge.origin_bind {
        if let Some(headers) = headers {
            let origin = headers.get("origin").or_else(|| headers.get("referer"));

            if origin.is_none() {
                return Err(OpenKit403Error::OriginRequired);
            }

            let origin = origin.unwrap();
            let origin_url = url::Url::parse(origin)
                .map_err(|_| OpenKit403Error::OriginMismatch)?;
            let aud_url = url::Url::parse(&challenge.aud)
                .map_err(|_| OpenKit403Error::OriginMismatch)?;

            if origin_url.origin() != aud_url.origin() {
                return Err(OpenKit403Error::OriginMismatch);
            }
        }
    }

    // Check UA binding
    if challenge.ua_bind {
        if let Some(headers) = headers {
            if !headers.contains_key("user-agent") {
                return Err(OpenKit403Error::UARequired);
            }
        }
    }

    // Check replay
    if let Some(replay_store) = &config.replay_store {
        let replay_key = format!("{}:{}", params.addr, params.nonce);

        let is_replay = replay_store
            .check(&replay_key, config.ttl_seconds)
            .map_err(|e| OpenKit403Error::Custom(format!("Replay check failed: {}", e)))?;

        if is_replay {
            return Err(OpenKit403Error::ReplayDetected);
        }

        replay_store
            .store(&replay_key, config.ttl_seconds)
            .map_err(|e| OpenKit403Error::Custom(format!("Replay store failed: {}", e)))?;
    }

    // Verify signature
    let public_key_bytes = bs58::decode(&params.addr)
        .into_vec()
        .map_err(|_| OpenKit403Error::InvalidSignature)?;

    let signature_bytes = bs58::decode(&params.sig)
        .into_vec()
        .map_err(|_| OpenKit403Error::InvalidSignature)?;

    let signing_string = build_signing_string(&challenge)
        .map_err(|e| OpenKit403Error::SignatureVerification(e.to_string()))?;

    let message = signing_string.as_bytes();

    let public_key = VerifyingKey::from_bytes(
        public_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| OpenKit403Error::InvalidSignature)?,
    )
    .map_err(|_| OpenKit403Error::InvalidSignature)?;

    let signature = Signature::from_bytes(
        signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| OpenKit403Error::InvalidSignature)?,
    );

    public_key
        .verify(message, &signature)
        .map_err(|_| OpenKit403Error::InvalidSignature)?;

    // Check token gate
    if let Some(token_gate) = &config.token_gate {
        let allowed = token_gate
            .check(&params.addr)
            .map_err(|e| OpenKit403Error::Custom(format!("Token gate error: {}", e)))?;

        if !allowed {
            return Err(OpenKit403Error::TokenGateFailed);
        }
    }

    Ok((params.addr, challenge))
}
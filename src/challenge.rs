use crate::errors::Result;
use crate::types::{Challenge, Config};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use std::collections::HashMap;

/// Generate a cryptographically random nonce
pub fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Format timestamp in ISO 8601 format without milliseconds
fn format_timestamp(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Create an OpenKitx403 challenge
pub fn create_challenge(
    method: &str,
    path: &str,
    config: &Config,
    ext: Option<HashMap<String, serde_json::Value>>,
) -> Result<(String, Challenge)> {
    let now = Utc::now();
    let exp = now + Duration::seconds(config.ttl_seconds as i64);

    let challenge = Challenge {
        v: 1,
        alg: "ed25519-solana".to_string(),
        nonce: generate_nonce(),
        ts: format_timestamp(now),
        aud: config.audience.clone(),
        method: method.to_string(),
        path: path.to_string(),
        ua_bind: config.ua_binding,
        origin_bind: config.origin_binding,
        server_id: config.issuer.clone(),
        exp: format_timestamp(exp),
        ext: ext.unwrap_or_default(),
    };

    let challenge_json = serde_json::to_string(&challenge)?;
    let challenge_encoded = URL_SAFE_NO_PAD.encode(challenge_json.as_bytes());

    let header_value = format!(
        r#"OpenKitx403 realm="{}", version="1", challenge="{}""#,
        config.issuer, challenge_encoded
    );

    Ok((header_value, challenge))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_nonce() {
        let nonce1 = generate_nonce();
        let nonce2 = generate_nonce();
        
        assert_ne!(nonce1, nonce2);
        assert!(!nonce1.is_empty());
    }

    #[test]
    fn test_create_challenge() {
        let config = Config::new(
            "https://api.example.com".to_string(),
            "test-server".to_string(),
        );

        let result = create_challenge("GET", "/api/test", &config, None);
        assert!(result.is_ok());

        let (header, challenge) = result.unwrap();
        assert!(header.starts_with("OpenKitx403"));
        assert_eq!(challenge.method, "GET");
        assert_eq!(challenge.path, "/api/test");
    }
}
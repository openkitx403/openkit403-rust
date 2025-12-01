use crate::errors::{OpenKit403Error, Result};
use crate::types::AuthorizationParams;
use regex::Regex;

/// Parse OpenKitx403 authorization header
pub fn parse_authorization_header(header: &str) -> Result<AuthorizationParams> {
    if !header.starts_with("OpenKitx403 ") {
        return Err(OpenKit403Error::InvalidAuthHeader);
    }

    let re = Regex::new(r#"(\w+)="([^"]*)""#).unwrap();
    let mut params = std::collections::HashMap::new();

    for cap in re.captures_iter(header) {
        let key = cap.get(1).unwrap().as_str();
        let value = cap.get(2).unwrap().as_str();
        params.insert(key.to_string(), value.to_string());
    }

    let required = ["addr", "sig", "challenge", "ts", "nonce"];
    for key in &required {
        if !params.contains_key(*key) {
            return Err(OpenKit403Error::InvalidAuthHeader);
        }
    }

    Ok(AuthorizationParams {
        addr: params["addr"].clone(),
        sig: params["sig"].clone(),
        challenge: params["challenge"].clone(),
        ts: params["ts"].clone(),
        nonce: params["nonce"].clone(),
        bind: params.get("bind").cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_header() {
        let header = r#"OpenKitx403 addr="7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU", sig="5VERv8NMvZiYGE", challenge="eyJ2IjoxfQ", ts="2024-01-01T00:00:00Z", nonce="abc123""#;
        let result = parse_authorization_header(header);
        assert!(result.is_ok());
        
        let params = result.unwrap();
        assert_eq!(params.addr, "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU");
        assert_eq!(params.nonce, "abc123");
    }

    #[test]
    fn test_parse_invalid_header() {
        let header = "Bearer token123";
        let result = parse_authorization_header(header);
        assert!(result.is_err());
    }
}
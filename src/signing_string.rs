use crate::types::Challenge;
use serde_json::Value;
use std::collections::BTreeMap;

/// Build canonical signing string from challenge
/// This MUST match the Python implementation byte-for-byte
pub fn build_signing_string(challenge: &Challenge) -> Result<String, serde_json::Error> {
    let payload = canonical_json(challenge)?;

    let lines = vec![
        "OpenKitx403 Challenge".to_string(),
        String::new(),
        format!("domain: {}", challenge.aud),
        format!("server: {}", challenge.server_id),
        format!("nonce: {}", challenge.nonce),
        format!("ts: {}", challenge.ts),
        format!("method: {}", challenge.method),
        format!("path: {}", challenge.path),
        String::new(),
        format!("payload: {}", payload),
    ];

    Ok(lines.join("\n"))
}

/// Create deterministic JSON with sorted keys and no whitespace
fn canonical_json(challenge: &Challenge) -> Result<String, serde_json::Error> {
    // Create ordered map
    let mut map = BTreeMap::new();
    
    map.insert("alg", Value::String(challenge.alg.clone()));
    map.insert("aud", Value::String(challenge.aud.clone()));
    map.insert("exp", Value::String(challenge.exp.clone()));
    
    // Convert ext HashMap to BTreeMap for sorted keys
    let ext_map: BTreeMap<String, Value> = challenge.ext.iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    map.insert("ext", Value::Object(ext_map.into_iter().collect()));
    
    map.insert("method", Value::String(challenge.method.clone()));
    map.insert("nonce", Value::String(challenge.nonce.clone()));
    map.insert("originBind", Value::Bool(challenge.origin_bind));
    map.insert("path", Value::String(challenge.path.clone()));
    map.insert("serverId", Value::String(challenge.server_id.clone()));
    map.insert("ts", Value::String(challenge.ts.clone()));
    map.insert("uaBind", Value::Bool(challenge.ua_bind));
    map.insert("v", Value::Number(challenge.v.into()));

    // Serialize without whitespace
    serde_json::to_string(&map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn test_build_signing_string() {
        let challenge = Challenge {
            v: 1,
            alg: "ed25519-solana".to_string(),
            nonce: "test123".to_string(),
            ts: "2024-01-01T00:00:00Z".to_string(),
            aud: "https://api.example.com".to_string(),
            method: "GET".to_string(),
            path: "/api/test".to_string(),
            ua_bind: false,
            origin_bind: false,
            server_id: "test-server".to_string(),
            exp: "2024-01-01T00:01:00Z".to_string(),
            ext: HashMap::new(),
        };

        let result = build_signing_string(&challenge);
        assert!(result.is_ok());
        
        let signing_string = result.unwrap();
        assert!(signing_string.starts_with("OpenKitx403 Challenge"));
        assert!(signing_string.contains("domain: https://api.example.com"));
    }
}
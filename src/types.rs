use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// OpenKitx403 authentication challenge
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    pub v: u32,
    pub alg: String,
    pub nonce: String,
    pub ts: String,
    pub aud: String,
    pub method: String,
    pub path: String,
    #[serde(rename = "uaBind")]
    pub ua_bind: bool,
    #[serde(rename = "originBind")]
    pub origin_bind: bool,
    #[serde(rename = "serverId")]
    pub server_id: String,
    pub exp: String,
    #[serde(default)]
    pub ext: HashMap<String, serde_json::Value>,
}

/// Parsed authorization header parameters
#[derive(Debug, Clone)]
pub struct AuthorizationParams {
    pub addr: String,
    pub sig: String,
    pub challenge: String,
    pub ts: String,
    pub nonce: String,
    pub bind: Option<String>,
}

/// Verification result
#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub ok: bool,
    pub address: Option<String>,
    pub challenge: Option<Challenge>,
    pub error: Option<String>,
}

impl VerifyResult {
    pub fn success(address: String, challenge: Challenge) -> Self {
        Self {
            ok: true,
            address: Some(address),
            challenge: Some(challenge),
            error: None,
        }
    }

    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            address: None,
            challenge: None,
            error: Some(error.into()),
        }
    }
}

/// Configuration for OpenKitx403
#[derive(Clone)]
pub struct Config {
    pub audience: String,
    pub issuer: String,
    pub ttl_seconds: u64,
    pub clock_skew_seconds: u64,
    pub bind_method_path: bool,
    pub origin_binding: bool,
    pub ua_binding: bool,
    pub replay_store: Option<Box<dyn ReplayStore>>,
    pub token_gate: Option<Box<dyn TokenGate>>,
}

impl Config {
    pub fn new(audience: String, issuer: String) -> Self {
        Self {
            audience,
            issuer,
            ttl_seconds: 60,
            clock_skew_seconds: 120,
            bind_method_path: false,
            origin_binding: false,
            ua_binding: false,
            replay_store: None,
            token_gate: None,
        }
    }
}

/// Trait for replay attack prevention
pub trait ReplayStore: Send + Sync {
    fn check(&self, key: &str, ttl_seconds: u64) -> Result<bool, Box<dyn std::error::Error>>;
    fn store(&self, key: &str, ttl_seconds: u64) -> Result<(), Box<dyn std::error::Error>>;
}

/// Trait for token-gated access control
pub trait TokenGate: Send + Sync {
    fn check(&self, address: &str) -> Result<bool, Box<dyn std::error::Error>>;
}
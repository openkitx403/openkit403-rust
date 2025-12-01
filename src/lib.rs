//! OpenKitx403 - HTTP-native wallet authentication for Solana
//!
//! This crate provides server-side authentication for Solana wallets using
//! HTTP headers and Ed25519 signatures.
//!
//! # Examples
//!
//! ## Axum
//!
//! ```no_run
//! use axum::{Router, routing::get};
//! use openkit403::{Config, InMemoryReplayStore};
//!
//! #[tokio::main]
//! async fn main() {
//!     let config = Config::new(
//!         "https://api.example.com".to_string(),
//!         "my-server".to_string(),
//!     );
//!     
//!     let app = Router::new()
//!         .route("/protected", get(handler));
//!     
//!     // Start server
//! }
//! 
//! async fn handler() -> &'static str {
//!     "Protected resource"
//! }
//! ```

pub mod challenge;
pub mod errors;
pub mod header;
pub mod replay;
pub mod signing_string;
pub mod types;
pub mod verify;

// Re-exports
pub use challenge::{create_challenge, generate_nonce};
pub use errors::{OpenKit403Error, Result};
pub use header::parse_authorization_header;
pub use replay::InMemoryReplayStore;
pub use signing_string::build_signing_string;
pub use types::{
    AuthorizationParams, Challenge, Config, ReplayStore, TokenGate, VerifyResult,
};
pub use verify::verify_authorization;

// Framework integrations
#[cfg(feature = "axum")]
pub mod axum_middleware;

#[cfg(feature = "actix")]
pub mod actix_middleware;
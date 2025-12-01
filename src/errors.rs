use thiserror::Error;

#[derive(Error, Debug)]
pub enum OpenKit403Error {
    #[error("Invalid authorization header")]
    InvalidAuthHeader,

    #[error("Invalid challenge format: {0}")]
    InvalidChallengeFormat(String),

    #[error("Unsupported protocol version")]
    UnsupportedVersion,

    #[error("Unsupported algorithm")]
    UnsupportedAlgorithm,

    #[error("Challenge expired")]
    ChallengeExpired,

    #[error("Invalid audience")]
    InvalidAudience,

    #[error("Invalid server ID")]
    InvalidServerId,

    #[error("Timestamp outside allowed skew")]
    TimestampSkew,

    #[error("Bind parameter mismatch")]
    BindMismatch,

    #[error("Origin binding required but not provided")]
    OriginRequired,

    #[error("Origin binding mismatch")]
    OriginMismatch,

    #[error("User-Agent binding required but not provided")]
    UARequired,

    #[error("Nonce already used (replay detected)")]
    ReplayDetected,

    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Token gate check failed")]
    TokenGateFailed,

    #[error("Signature verification failed: {0}")]
    SignatureVerification(String),

    #[error("Base64 decode error: {0}")]
    Base64Error(#[from] base64::DecodeError),

    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),

    #[error("Time parse error: {0}")]
    TimeParseError(String),

    #[error("{0}")]
    Custom(String),
}

pub type Result<T> = std::result::Result<T, OpenKit403Error>;
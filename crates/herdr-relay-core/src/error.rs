use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AuthFailed,
    CodeInvalid,
    CodeExpired,
    RateLimited,
    ClientRevoked,
    HostOffline,
    StreamTimeout,
    VersionMismatch,
    LimitExceeded,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthFailed => "auth_failed",
            Self::CodeInvalid => "code_invalid",
            Self::CodeExpired => "code_expired",
            Self::RateLimited => "rate_limited",
            Self::ClientRevoked => "client_revoked",
            Self::HostOffline => "host_offline",
            Self::StreamTimeout => "stream_timeout",
            Self::VersionMismatch => "version_mismatch",
            Self::LimitExceeded => "limit_exceeded",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("version mismatch: expected {expected}, got {actual}")]
    VersionMismatch { expected: u32, actual: u32 },

    #[error("payload too large: {size} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge { size: usize, max: usize },

    #[error("protocol error ({code}): {message}")]
    Protocol { code: ErrorCode, message: String },

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("noise error: {0}")]
    Noise(#[from] snow::Error),

    #[error("tls error: {0}")]
    Tls(String),

    #[error("websocket error: {0}")]
    WebSocket(#[from] Box<tokio_tungstenite::tungstenite::Error>),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("operation timed out: {0}")]
    Timeout(&'static str),

    #[error("connection closed: {0}")]
    Closed(&'static str),

    #[error("connection closed (code {code}): {reason}")]
    ClosedWithCode { code: u16, reason: String },

    #[error("invalid frame: {0}")]
    InvalidFrame(String),

    #[error("not found: {0}")]
    NotFound(String),
}

impl CoreError {
    pub fn protocol(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Protocol {
            code,
            message: message.into(),
        }
    }
}

use herdr_relay_core::error::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("invalid server configuration: {0}")]
    InvalidConfig(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("tls error: {0}")]
    Tls(String),

    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(String),

    #[error("service error: {0}")]
    Service(String),

    #[error("server state lock poisoned")]
    StatePoisoned,
}

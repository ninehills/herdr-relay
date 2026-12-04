use herdr_relay_core::error::CoreError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HostError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("host daemon error: {0}")]
    Daemon(String),

    #[error("protocol error ({code}): {message}")]
    Protocol { code: String, message: String },

    #[error(
        "untrusted relay certificate for '{relay_url}' (TLS SPKI SHA-256: {fingerprint}); interactive confirmation required"
    )]
    UntrustedCertificate {
        relay_url: String,
        fingerprint: String,
    },

    #[error("operation aborted: {0}")]
    UserAborted(String),

    #[error("missing access token: {0}")]
    MissingToken(String),

    #[error("relay not connected: {0}")]
    RelayNotConnected(String),

    #[error("pairing failed: {0}")]
    PairingFailed(String),

    #[error("session failed: {0}")]
    SessionFailed(String),

    #[error("not found: {0}")]
    NotFound(String),
}

impl HostError {
    pub fn from_daemon_error(code: String, message: String) -> Self {
        Self::Protocol { code, message }
    }

    pub fn error_code(&self) -> String {
        match self {
            Self::Core(CoreError::Protocol { code, .. }) => code.as_str().to_owned(),
            Self::Core(CoreError::Tls(_)) => "tls_error".to_owned(),
            Self::Core(CoreError::Timeout(_)) => "timeout".to_owned(),
            Self::Core(CoreError::InvalidInput(_)) | Self::InvalidConfig(_) => {
                "invalid_input".to_owned()
            }
            Self::Core(CoreError::NotFound(_)) | Self::NotFound(_) => "not_found".to_owned(),
            Self::Core(_) => "core_error".to_owned(),
            Self::Io(_) => "io_error".to_owned(),
            Self::Daemon(_) => "daemon_error".to_owned(),
            Self::Protocol { code, .. } => code.clone(),
            Self::UntrustedCertificate { .. } => "untrusted_certificate".to_owned(),
            Self::UserAborted(_) => "user_aborted".to_owned(),
            Self::MissingToken(_) => "missing_token".to_owned(),
            Self::RelayNotConnected(_) => "relay_not_connected".to_owned(),
            Self::PairingFailed(_) => "pairing_failed".to_owned(),
            Self::SessionFailed(_) => "session_failed".to_owned(),
        }
    }
}

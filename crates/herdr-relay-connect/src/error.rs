use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::types::BindingId;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConnectError {
    #[error(transparent)]
    Core(#[from] CoreError),

    #[error(
        "invalid machine name '{0}': must be 1..=32 lowercase [a-z0-9._-], start with [a-z0-9], and not match terminal ID shape"
    )]
    InvalidMachineName(String),

    #[error(
        "machine '{name}' is already bound (binding {binding_id}); use --replace to overwrite or --name to choose another name"
    )]
    MachineAlreadyBound { name: String, binding_id: BindingId },

    #[error("no binding or hc machine found for '{0}'")]
    BindingNotFound(String),

    #[error("remote error ({code}): {message}")]
    Remote { code: ErrorCode, message: String },

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("hc command failed ({command}): {message}")]
    HcCommand { command: String, message: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl ConnectError {
    pub fn remote(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Remote {
            code,
            message: message.into(),
        }
    }

    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Remote { code, .. } | Self::Core(CoreError::Protocol { code, .. }) => Some(*code),
            Self::Core(CoreError::VersionMismatch { .. }) => Some(ErrorCode::VersionMismatch),
            Self::AuthFailed(_) => Some(ErrorCode::AuthFailed),
            Self::Core(_)
            | Self::InvalidMachineName(_)
            | Self::MachineAlreadyBound { .. }
            | Self::BindingNotFound(_)
            | Self::HcCommand { .. }
            | Self::Io(_)
            | Self::Json(_) => None,
        }
    }

    pub fn is_auth_failure(&self) -> bool {
        matches!(
            self.error_code(),
            Some(ErrorCode::ClientRevoked | ErrorCode::AuthFailed)
        )
    }
}

pub(crate) fn parse_error_code(raw: &str) -> Option<ErrorCode> {
    match raw {
        "auth_failed" => Some(ErrorCode::AuthFailed),
        "code_invalid" => Some(ErrorCode::CodeInvalid),
        "code_expired" => Some(ErrorCode::CodeExpired),
        "rate_limited" => Some(ErrorCode::RateLimited),
        "client_revoked" => Some(ErrorCode::ClientRevoked),
        "host_offline" => Some(ErrorCode::HostOffline),
        "stream_timeout" => Some(ErrorCode::StreamTimeout),
        "version_mismatch" => Some(ErrorCode::VersionMismatch),
        "limit_exceeded" => Some(ErrorCode::LimitExceeded),
        _ => None,
    }
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use herdr_relay_core::logging::LogConfig;
use herdr_relay_core::types::SecretString;
use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits};

use crate::error::ServerError;

pub const DEFAULT_CODE_TTL_SECS: u64 = 600;
pub const DEFAULT_UNCOMMITTED_PAIR_TTL_SECS: u64 = 30;
pub const DEFAULT_STREAM_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_PING_INTERVAL_SECS: u64 = 25;
pub const DEFAULT_PONG_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 128 * 1024;
pub const DEFAULT_STREAM_BUFFER_BYTES: usize = 512 * 1024;
pub const DEFAULT_MAX_PENDING_CODES_PER_HOST: usize = 10;
pub const DEFAULT_PAIR_PER_IP_PER_MIN: u32 = 10;
pub const DEFAULT_PAIR_FAILURES_PER_HOST_PER_MIN: u32 = 20;
pub const DEFAULT_PAIR_FAILURES_GLOBAL_PER_MIN: u32 = 60;
pub const DEFAULT_REGISTER_FAILURES_PER_IP_PER_MIN: u32 = 10;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const DEFAULT_CERT_RENEW_BEFORE_SECS: i64 = 30 * 86_400;
pub const DEFAULT_CERT_VALIDITY_DAYS: u32 = 3650;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayTlsMode {
    Auto,
    Custom {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    NoTls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub pair_per_ip_per_min: u32,
    pub pair_failures_per_host_per_min: u32,
    pub pair_failures_global_per_min: u32,
    pub register_failures_per_ip_per_min: u32,
    pub window: Duration,
}

impl RateLimitConfig {
    pub fn validate(&self) -> Result<(), ServerError> {
        if self.window.is_zero() {
            return Err(ServerError::InvalidConfig(
                "rate limit window must be greater than zero".to_owned(),
            ));
        }
        if self.pair_per_ip_per_min == 0
            || self.pair_failures_per_host_per_min == 0
            || self.pair_failures_global_per_min == 0
            || self.register_failures_per_ip_per_min == 0
        {
            return Err(ServerError::InvalidConfig(
                "rate limits must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub listen_addr: SocketAddr,
    pub state_dir: PathBuf,
    pub access_token_override: Option<SecretString>,
    pub tls_mode: RelayTlsMode,
    pub code_ttl: Duration,
    pub uncommitted_pair_ttl: Duration,
    pub stream_timeout: Duration,
    pub heartbeat: WsHeartbeatConfig,
    pub max_ws_frame_bytes: usize,
    pub stream_buffer_bytes: usize,
    pub max_pending_codes_per_host: usize,
    pub rate_limits: RateLimitConfig,
    pub cert_renew_before_secs: i64,
    pub log: LogConfig,
}

impl RelayConfig {
    pub fn ws_limits(&self) -> WsLimits {
        WsLimits::new(self.max_ws_frame_bytes, self.max_ws_frame_bytes)
    }

    pub fn validate(&self) -> Result<(), ServerError> {
        if matches!(self.tls_mode, RelayTlsMode::NoTls) && !self.listen_addr.ip().is_loopback() {
            return Err(ServerError::InvalidConfig(format!(
                "--no-tls requires a loopback listen address, got {}",
                self.listen_addr
            )));
        }
        if let Some(token) = &self.access_token_override
            && token.is_empty()
        {
            return Err(ServerError::InvalidConfig(
                "access token override must not be empty".to_owned(),
            ));
        }
        self.validate_durations()?;
        self.validate_bounds()?;
        self.rate_limits.validate()
    }

    fn validate_durations(&self) -> Result<(), ServerError> {
        if self.code_ttl.is_zero()
            || self.uncommitted_pair_ttl.is_zero()
            || self.stream_timeout.is_zero()
            || self.heartbeat.ping_interval.is_zero()
            || self.heartbeat.pong_timeout.is_zero()
        {
            return Err(ServerError::InvalidConfig(
                "all timeout and TTL durations must be greater than zero".to_owned(),
            ));
        }
        if self.cert_renew_before_secs < 0 {
            return Err(ServerError::InvalidConfig(
                "cert_renew_before_secs must be non-negative".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_bounds(&self) -> Result<(), ServerError> {
        if self.max_ws_frame_bytes == 0 {
            return Err(ServerError::InvalidConfig(
                "max_ws_frame_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.stream_buffer_bytes == 0 {
            return Err(ServerError::InvalidConfig(
                "stream_buffer_bytes must be greater than zero".to_owned(),
            ));
        }
        if self.max_pending_codes_per_host == 0 {
            return Err(ServerError::InvalidConfig(
                "max_pending_codes_per_host must be greater than zero".to_owned(),
            ));
        }
        if self.log.max_bytes == 0 {
            return Err(ServerError::InvalidConfig(
                "log max_bytes must be greater than zero".to_owned(),
            ));
        }
        Ok(())
    }
}

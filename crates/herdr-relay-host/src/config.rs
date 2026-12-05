use std::path::PathBuf;
use std::time::Duration;

use herdr_relay_core::error::CoreError;
use herdr_relay_core::logging::LogConfig;
use herdr_relay_core::types::{
    SecretString, SpkiFingerprint, is_valid_machine_name, normalize_machine_name,
};
use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits};

use crate::error::HostError;

#[derive(Debug, Clone)]
pub struct HostDaemonConfig {
    pub config_dir: PathBuf,
    pub socket_path: PathBuf,
    pub log: LogConfig,
    pub connect_timeout: Duration,
    pub heartbeat: WsHeartbeatConfig,
    pub reconnect_initial: Duration,
    pub reconnect_max: Duration,
    pub ws_limits: WsLimits,
    pub pair_handshake_timeout: Duration,
    pub pair_commit_timeout: Duration,
    pub hc_bin: PathBuf,
}

impl HostDaemonConfig {
    pub fn validate(&self) -> Result<(), HostError> {
        if self.log.max_bytes == 0 {
            return Err(HostError::InvalidConfig(
                "log max_bytes must be non-zero".to_owned(),
            ));
        }
        if self.connect_timeout.is_zero() {
            return Err(HostError::InvalidConfig(
                "connect_timeout must be non-zero".to_owned(),
            ));
        }
        if self.heartbeat.ping_interval.is_zero() || self.heartbeat.pong_timeout.is_zero() {
            return Err(HostError::InvalidConfig(
                "heartbeat intervals must be non-zero".to_owned(),
            ));
        }
        if self.reconnect_initial.is_zero() || self.reconnect_max < self.reconnect_initial {
            return Err(HostError::InvalidConfig(
                "reconnect backoff bounds are invalid".to_owned(),
            ));
        }
        if self.pair_handshake_timeout.is_zero() || self.pair_commit_timeout.is_zero() {
            return Err(HostError::InvalidConfig(
                "pairing timeouts must be non-zero".to_owned(),
            ));
        }
        if self.ws_limits.max_message_size == 0 || self.ws_limits.max_frame_size == 0 {
            return Err(HostError::InvalidConfig(
                "ws_limits must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct HostCliConfig {
    pub config_dir: PathBuf,
    pub socket_path: PathBuf,
    pub log_path: PathBuf,
    pub connect_timeout: Duration,
    pub ipc_timeout: Duration,
    pub daemon_start_timeout: Duration,
    pub self_exe: PathBuf,
}

impl HostCliConfig {
    pub fn validate(&self) -> Result<(), HostError> {
        if self.connect_timeout.is_zero()
            || self.ipc_timeout.is_zero()
            || self.daemon_start_timeout.is_zero()
        {
            return Err(HostError::InvalidConfig(
                "cli timeouts must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct HostLoginArgs {
    pub relay_url: String,
    pub access_token: Option<SecretString>,
    pub name: Option<String>,
    pub trust_fp: Option<SpkiFingerprint>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct HostRenameArgs {
    pub name: String,
    pub json: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct HostStatusArgs {
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct HostRevokeArgs {
    pub client_id: Option<String>,
    pub relay_url: Option<String>,
    pub codes: bool,
    pub all: bool,
}

pub fn local_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|raw| raw.into_string().ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .map_or_else(|| "host".to_owned(), |name| normalize_machine_name(&name))
}

pub(crate) fn validate_host_name(name: &str) -> Result<(), HostError> {
    if !is_valid_machine_name(name) {
        return Err(HostError::Core(CoreError::InvalidInput(format!(
            "invalid host name '{name}': expected 1..=32 lowercase alphanumeric, '.', '_', or '-' characters starting with [a-z0-9]"
        ))));
    }
    Ok(())
}

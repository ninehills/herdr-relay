use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use herdr_relay_core::logging::{LogConfig, Logger};
use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits};

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_PONG_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_MAX_WS_FRAME_BYTES: usize = 128 * 1024;
pub const DEFAULT_PAIR_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_UNBIND_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct ConnectConfig {
    pub config_dir: PathBuf,
    pub hc_bin: PathBuf,
    pub self_exe: PathBuf,
    pub connect_timeout: Duration,
    pub heartbeat: WsHeartbeatConfig,
    pub ws_limits: WsLimits,
    pub pair_timeout: Duration,
    pub unbind_timeout: Duration,
    pub log: LogConfig,
}

impl ConnectConfig {
    pub(crate) fn open_logger(&self) -> Option<Logger> {
        // Connect commands must never mirror logs to stderr so hc stdio stays clean.
        let mut cfg = self.log.clone();
        cfg.mirror_stderr = false;
        Logger::open(cfg).ok()
    }
}

pub(crate) fn log_info(
    logger: Option<&Logger>,
    target: &str,
    event: &str,
    fields: &[(&str, &dyn fmt::Display)],
) {
    if let Some(log) = logger {
        log.info(target, event, fields);
    }
}

pub(crate) fn log_warn(
    logger: Option<&Logger>,
    target: &str,
    event: &str,
    fields: &[(&str, &dyn fmt::Display)],
) {
    if let Some(log) = logger {
        log.warn(target, event, fields);
    }
}

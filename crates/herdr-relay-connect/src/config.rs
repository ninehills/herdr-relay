use std::path::PathBuf;
use std::time::Duration;

use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits};

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(25);
pub const DEFAULT_PONG_TIMEOUT: Duration = Duration::from_secs(15);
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
}

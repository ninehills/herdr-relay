use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use herdr_relay_core::error::CoreError;
use herdr_relay_core::ipc::{HostDaemonRequest, HostDaemonResponse, send_daemon_request};
use tokio::time::Instant;

use crate::config::HostCliConfig;
use crate::error::HostError;

const PING_POLL_INTERVAL: Duration = Duration::from_millis(50);
const QUICK_PING_TIMEOUT: Duration = Duration::from_millis(400);

pub async fn send_request(
    socket_path: &Path,
    request: &HostDaemonRequest,
    timeout: Duration,
) -> Result<HostDaemonResponse, HostError> {
    let response = send_daemon_request(socket_path, request, timeout).await?;
    Ok(response)
}

pub async fn ping_daemon(socket_path: &Path, timeout: Duration) -> bool {
    matches!(
        send_daemon_request(socket_path, &HostDaemonRequest::Ping, timeout).await,
        Ok(HostDaemonResponse::Pong)
    )
}

pub fn is_daemon_unreachable(err: &HostError) -> bool {
    match err {
        HostError::Core(CoreError::Io(io_err)) | HostError::Io(io_err) => matches!(
            io_err.kind(),
            ErrorKind::NotFound
                | ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

pub async fn ensure_daemon_running(config: &HostCliConfig) -> Result<(), HostError> {
    let quick = config.ipc_timeout.min(QUICK_PING_TIMEOUT);
    if ping_daemon(&config.socket_path, quick).await {
        return Ok(());
    }

    spawn_detached_daemon(&config.self_exe)?;

    let deadline = Instant::now() + config.daemon_start_timeout;
    while Instant::now() < deadline {
        if ping_daemon(&config.socket_path, quick).await {
            return Ok(());
        }
        tokio::time::sleep(PING_POLL_INTERVAL).await;
    }

    Err(HostError::Daemon(format!(
        "host daemon did not become ready within {}ms at {}",
        config.daemon_start_timeout.as_millis(),
        config.socket_path.display()
    )))
}

fn spawn_detached_daemon(self_exe: &Path) -> Result<(), HostError> {
    let mut cmd = Command::new(self_exe);
    cmd.args(["host", "daemon"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure_detached(&mut cmd);
    let _child = cmd.spawn().map_err(|err| {
        HostError::Daemon(format!(
            "failed to spawn host daemon '{}': {err}",
            self_exe.display()
        ))
    })?;
    Ok(())
}

#[cfg(unix)]
fn configure_detached(cmd: &mut Command) {
    use std::os::unix::process::CommandExt as _;
    cmd.process_group(0);
}

#[cfg(windows)]
fn configure_detached(cmd: &mut Command) {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
}

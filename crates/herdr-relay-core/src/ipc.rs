use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::error::CoreError;
use crate::types::{
    ClientId, HostId, RelayUrl, SecretString, SpkiFingerprint, opt_spki_fingerprint,
};

pub const MAX_IPC_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatusView {
    pub relay_url: RelayUrl,
    pub state: String,
    #[serde(with = "opt_spki_fingerprint")]
    pub relay_fp: Option<SpkiFingerprint>,
    pub pending_codes: usize,
    pub next_code_exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub reconnect_attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientStatusView {
    pub client_id: ClientId,
    pub client_name: String,
    pub relay_url: RelayUrl,
    pub state: String,
    pub active_streams: usize,
    pub connected_since: Option<i64>,
    pub last_seen: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostDaemonRequest {
    Ping,
    GetRelay {
        relay_url: RelayUrl,
    },
    Login {
        relay_url: RelayUrl,
        #[serde(with = "opt_spki_fingerprint")]
        relay_fp: Option<SpkiFingerprint>,
        access_token: Option<SecretString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_name: Option<String>,
    },
    Rename {
        host_name: String,
    },
    Status,
    RevokeClient {
        client_id: ClientId,
    },
    RevokeRelay {
        relay_url: RelayUrl,
    },
    RevokeCodes {
        relay_url: Option<RelayUrl>,
    },
    RevokeAll,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostDaemonResponse {
    Pong,
    RelayInfo {
        exists: bool,
        #[serde(with = "opt_spki_fingerprint")]
        relay_fp: Option<SpkiFingerprint>,
    },
    LoginOk {
        pairing_string: SecretString,
        exp: i64,
        host_id: HostId,
        fingerprint_saved: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_name: Option<String>,
    },
    StatusOk {
        host_id: HostId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        log_file: Option<PathBuf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        relays: Vec<RelayStatusView>,
        clients: Vec<ClientStatusView>,
    },
    RenameOk {
        host_name: String,
        previous_name: String,
        synced_relays: usize,
    },
    RevokeOk {
        revoked_clients: usize,
        revoked_relays: usize,
        revoked_codes: usize,
    },
    ShutdownOk,
    Error {
        code: String,
        message: String,
    },
}

pub async fn write_ipc_frame<W, T>(writer: &mut W, msg: &T) -> Result<(), CoreError>
where
    W: AsyncWrite + Unpin,
    T: Serialize + Sync,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| CoreError::PayloadTooLarge {
        size: payload.len(),
        max: MAX_IPC_FRAME_BYTES,
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_ipc_frame<R, T>(reader: &mut R) -> Result<T, CoreError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0_u8; 4];
    reader.read_exact(&mut header).await?;
    let len = usize::try_from(u32::from_be_bytes(header))
        .map_err(|_| CoreError::InvalidFrame("ipc frame length overflow".to_owned()))?;
    if len == 0 {
        return Err(CoreError::InvalidFrame("empty ipc frame".to_owned()));
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::PayloadTooLarge {
            size: len,
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf).await?;
    let parsed = serde_json::from_slice::<T>(&buf)?;
    Ok(parsed)
}

#[derive(Debug)]
pub struct DaemonLock {
    _file: std::fs::File,
}

#[cfg(unix)]
pub fn acquire_daemon_lock(sock_path: &Path) -> Result<DaemonLock, CoreError> {
    use std::fs::{OpenOptions, TryLockError};
    use std::io;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if let Some(parent) = sock_path.parent() {
        crate::storage::ensure_dir_0700(parent)?;
    }
    let lock_path = daemon_lock_path(sock_path);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).mode(0o600);
    let file = opts.open(&lock_path)?;
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600))?;
    match file.try_lock() {
        Ok(()) => Ok(DaemonLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(CoreError::Io(io::Error::new(
            io::ErrorKind::AddrInUse,
            "host daemon lock is already held",
        ))),
        Err(TryLockError::Error(err)) => Err(CoreError::Io(err)),
    }
}

#[cfg(unix)]
fn daemon_lock_path(sock_path: &Path) -> PathBuf {
    sock_path.parent().map_or_else(
        || PathBuf::from("daemon.lock"),
        |parent| parent.join("daemon.lock"),
    )
}

/// Bind the daemon Unix domain socket. Callers should hold a [`DaemonLock`] from
/// [`acquire_daemon_lock`] before invoking this so concurrent startups cannot race
/// over stale socket cleanup.
#[cfg(unix)]
pub fn bind_daemon_listener(sock_path: &Path) -> Result<tokio::net::UnixListener, CoreError> {
    use std::fs;
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream as StdUnixStream;

    if let Some(parent) = sock_path.parent() {
        crate::storage::ensure_dir_0700(parent)?;
    }
    if sock_path.exists() {
        if StdUnixStream::connect(sock_path).is_ok() {
            return Err(CoreError::Io(io::Error::new(
                io::ErrorKind::AddrInUse,
                "host daemon socket is already active",
            )));
        }
        fs::remove_file(sock_path)?;
    }

    let listener = tokio::net::UnixListener::bind(sock_path)?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

#[cfg(unix)]
pub async fn send_daemon_request(
    sock_path: &Path,
    request: &HostDaemonRequest,
    timeout: Duration,
) -> Result<HostDaemonResponse, CoreError> {
    let fut = async {
        let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
        write_ipc_frame(&mut stream, request).await?;
        let response: HostDaemonResponse = read_ipc_frame(&mut stream).await?;
        Ok::<HostDaemonResponse, CoreError>(response)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| CoreError::Timeout("host daemon ipc request"))?
}

#[cfg(not(unix))]
pub fn acquire_daemon_lock(_sock_path: &Path) -> Result<DaemonLock, CoreError> {
    Err(CoreError::InvalidInput(
        "daemon lock is unsupported on this platform".to_owned(),
    ))
}

#[cfg(not(unix))]
pub async fn send_daemon_request(
    _sock_path: &Path,
    _request: &HostDaemonRequest,
    _timeout: Duration,
) -> Result<HostDaemonResponse, CoreError> {
    tokio::task::yield_now().await;
    Err(CoreError::InvalidInput(
        "unix domain socket ipc is unsupported on this platform".to_owned(),
    ))
}

use std::fmt;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use herdr_relay_core::ipc::{
    DaemonLock, HostDaemonRequest, HostDaemonResponse, acquire_daemon_lock, read_ipc_frame,
    write_ipc_frame,
};
#[cfg(unix)]
use herdr_relay_core::logging::Logger;
#[cfg(unix)]
use herdr_relay_core::storage::{HostIdentityFile, RelaysFile, ensure_dir_0700};
#[cfg(unix)]
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::HostId;
#[cfg(unix)]
use tokio::sync::watch;
#[cfg(unix)]
use tokio::task::JoinHandle;

use crate::config::HostDaemonConfig;
use crate::error::HostError;
#[cfg(unix)]
use crate::pool::{ActiveStreams, HostIdentityStore, RelayPool, RelayStore};

#[cfg(unix)]
const ACCEPT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

pub struct RunningHostDaemon {
    host_id: HostId,
    socket_path: PathBuf,
    #[cfg(unix)]
    pool: Arc<RelayPool>,
    #[cfg(unix)]
    shutdown_tx: watch::Sender<bool>,
    #[cfg(unix)]
    accept_task: JoinHandle<()>,
    #[cfg(unix)]
    _lock: DaemonLock,
}

impl fmt::Debug for RunningHostDaemon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningHostDaemon")
            .field("host_id", &self.host_id)
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl RunningHostDaemon {
    pub fn host_id(&self) -> &HostId {
        &self.host_id
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[cfg(unix)]
    pub async fn shutdown(self) {
        self.pool.logger().info(
            "host.daemon",
            "shutdown_started",
            &[("host_id", &self.host_id)],
        );
        let _sent = self.shutdown_tx.send(true);
        drop(tokio::time::timeout(ACCEPT_SHUTDOWN_TIMEOUT, self.accept_task).await);
        self.pool.shutdown_all().await;
        drop(std::fs::remove_file(&self.socket_path));
        self.pool.logger().info(
            "host.daemon",
            "shutdown_complete",
            &[("host_id", &self.host_id)],
        );
    }

    #[cfg(not(unix))]
    pub async fn shutdown(self) {
        tokio::task::yield_now().await;
        drop(self);
    }
}

#[cfg(unix)]
pub async fn start_daemon(config: HostDaemonConfig) -> Result<RunningHostDaemon, HostError> {
    install_crypto_provider();
    config.validate()?;
    let logger = Logger::open(config.log.clone())?;
    ensure_dir_0700(&config.config_dir)?;

    let lock = acquire_daemon_lock(&config.socket_path)?;
    let identity_file = HostIdentityFile::load_or_create(&config.config_dir)?;
    let host_id = identity_file.host_id.clone();
    let relays_file = RelaysFile::load_or_empty(&config.config_dir)?;
    let listener = herdr_relay_core::ipc::bind_daemon_listener(&config.socket_path)?;

    let identity = Arc::new(HostIdentityStore::new(
        config.config_dir.clone(),
        identity_file,
    ));
    let store = Arc::new(RelayStore::new(config.config_dir.clone(), relays_file));
    let pool = Arc::new(RelayPool::new(
        config.clone(),
        Arc::clone(&identity),
        store,
        Arc::new(ActiveStreams::new()),
        logger.clone(),
    ));
    let restored_relays = pool.restore_from_store().await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept_task = spawn_accept_task(
        listener,
        &pool,
        config.connect_timeout,
        &shutdown_tx,
        shutdown_rx,
    );

    log_daemon_started(
        &logger,
        &host_id,
        &identity.current_host_name(),
        &config.socket_path,
        restored_relays,
    );

    Ok(RunningHostDaemon {
        host_id,
        socket_path: config.socket_path,
        pool,
        shutdown_tx,
        accept_task,
        _lock: lock,
    })
}

#[cfg(unix)]
fn spawn_accept_task(
    listener: tokio::net::UnixListener,
    pool: &Arc<RelayPool>,
    request_timeout: Duration,
    shutdown_tx: &watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let pool_clone = Arc::clone(pool);
    let accept_shutdown_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        run_ipc_accept_loop(
            listener,
            pool_clone,
            request_timeout,
            accept_shutdown_tx,
            shutdown_rx,
        )
        .await;
    })
}

#[cfg(unix)]
fn log_daemon_started(
    logger: &Logger,
    host_id: &HostId,
    host_name: &str,
    socket_path: &Path,
    restored_relays: usize,
) {
    let socket_display = socket_path.display().to_string();
    let log_file_display = logger.path().display().to_string();
    logger.info(
        "host.daemon",
        "started",
        &[
            ("host_id", host_id),
            ("host_name", &host_name),
            ("socket", &socket_display),
            ("restored_relays", &restored_relays),
            ("log_file", &log_file_display),
        ],
    );
}

#[cfg(not(unix))]
pub async fn start_daemon(_config: HostDaemonConfig) -> Result<RunningHostDaemon, HostError> {
    tokio::task::yield_now().await;
    Err(HostError::InvalidConfig(
        "host daemon unix socket ipc is unsupported on this platform".to_owned(),
    ))
}

pub async fn run_daemon_until_signal(config: HostDaemonConfig) -> Result<(), HostError> {
    let running = start_daemon(config).await?;
    let mut shutdown_rx = running.shutdown_tx.subscribe();
    wait_for_shutdown(&mut shutdown_rx).await?;
    running.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) -> Result<(), HostError> {
    use tokio::signal::unix::{SignalKind, signal};

    if *shutdown_rx.borrow() {
        return Ok(());
    }
    let mut sighup = signal(SignalKind::hangup())?;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    loop {
        tokio::select! {
            _ = sighup.recv() => {}
            _ = sigterm.recv() => return Ok(()),
            _ = sigint.recv() => return Ok(()),
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown(_shutdown_rx: &mut watch::Receiver<bool>) -> Result<(), HostError> {
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(unix)]
async fn run_ipc_accept_loop(
    listener: tokio::net::UnixListener,
    pool: Arc<RelayPool>,
    io_timeout: Duration,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let pool_ref = Arc::clone(&pool);
                let stop_tx = shutdown_tx.clone();
                tokio::spawn(async move {
                    handle_ipc_connection(stream, pool_ref, io_timeout, stop_tx).await;
                });
            }
        }
    }
}

#[cfg(unix)]
async fn handle_ipc_connection(
    mut stream: tokio::net::UnixStream,
    pool: Arc<RelayPool>,
    io_timeout: Duration,
    shutdown_tx: watch::Sender<bool>,
) {
    let req_res = tokio::time::timeout(
        io_timeout,
        read_ipc_frame::<_, HostDaemonRequest>(&mut stream),
    )
    .await;
    let Ok(Ok(request)) = req_res else {
        return;
    };
    let response = dispatch_request(&pool, &shutdown_tx, request).await;
    drop(tokio::time::timeout(io_timeout, write_ipc_frame(&mut stream, &response)).await);
}

#[cfg(unix)]
async fn dispatch_request(
    pool: &Arc<RelayPool>,
    shutdown_tx: &watch::Sender<bool>,
    request: HostDaemonRequest,
) -> HostDaemonResponse {
    let (op, is_mutating) = ipc_request_meta(&request);
    let response = execute_ipc_request(pool, shutdown_tx, request).await;
    log_ipc_outcome(pool, op, is_mutating, &response);
    response
}

#[cfg(unix)]
fn ipc_request_meta(request: &HostDaemonRequest) -> (&'static str, bool) {
    match request {
        HostDaemonRequest::Ping => ("ping", false),
        HostDaemonRequest::GetRelay { .. } => ("get_relay", false),
        HostDaemonRequest::Login { .. } => ("login", true),
        HostDaemonRequest::Rename { .. } => ("rename", true),
        HostDaemonRequest::Status => ("status", false),
        HostDaemonRequest::RevokeClient { .. } => ("revoke_client", true),
        HostDaemonRequest::RevokeRelay { .. } => ("revoke_relay", true),
        HostDaemonRequest::RevokeCodes { .. } => ("revoke_codes", true),
        HostDaemonRequest::RevokeAll => ("revoke_all", true),
        HostDaemonRequest::Shutdown => ("shutdown", true),
    }
}

#[cfg(unix)]
fn log_ipc_outcome(
    pool: &RelayPool,
    op: &'static str,
    is_mutating: bool,
    response: &HostDaemonResponse,
) {
    if let HostDaemonResponse::Error { code, message } = response {
        pool.logger().warn(
            "host.daemon",
            "ipc_request",
            &[
                ("op", &op),
                ("ok", &false),
                ("code", code),
                ("err", message),
            ],
        );
        return;
    }
    if is_mutating {
        pool.logger()
            .info("host.daemon", "ipc_request", &[("op", &op), ("ok", &true)]);
    }
}

#[cfg(unix)]
async fn execute_ipc_request(
    pool: &Arc<RelayPool>,
    shutdown_tx: &watch::Sender<bool>,
    request: HostDaemonRequest,
) -> HostDaemonResponse {
    match request {
        HostDaemonRequest::Ping => HostDaemonResponse::Pong,
        HostDaemonRequest::GetRelay { relay_url } => handle_get_relay(pool, &relay_url),
        HostDaemonRequest::Login {
            relay_url,
            relay_fp,
            access_token,
            host_name,
        } => match pool
            .login(relay_url, relay_fp, access_token, host_name)
            .await
        {
            Ok(out) => HostDaemonResponse::LoginOk {
                pairing_string: out.pairing_string,
                exp: out.exp,
                host_id: out.host_id,
                fingerprint_saved: out.fingerprint_saved,
                host_name: Some(out.host_name),
            },
            Err(err) => error_response(&err),
        },
        HostDaemonRequest::Rename { host_name } => match pool.rename(host_name).await {
            Ok(out) => HostDaemonResponse::RenameOk {
                host_name: out.host_name,
                previous_name: out.previous_name,
                synced_relays: out.synced_relays,
            },
            Err(err) => error_response(&err),
        },
        HostDaemonRequest::Status => match pool.status() {
            Ok(snapshot) => HostDaemonResponse::StatusOk {
                host_id: snapshot.host_id,
                host_name: Some(snapshot.host_name),
                log_file: Some(snapshot.log_file),
                pid: Some(std::process::id()),
                relays: snapshot.relays,
                clients: snapshot.clients,
            },
            Err(err) => error_response(&err),
        },
        HostDaemonRequest::RevokeClient { client_id } => {
            revoke_response(pool.revoke_client_fast(&client_id))
        }
        HostDaemonRequest::RevokeRelay { relay_url } => {
            revoke_response(pool.revoke_relay(&relay_url).await)
        }
        HostDaemonRequest::RevokeCodes { relay_url } => {
            revoke_response(pool.revoke_codes(relay_url.as_ref()))
        }
        HostDaemonRequest::RevokeAll => revoke_response(pool.revoke_all().await),
        HostDaemonRequest::Shutdown => {
            let _sent = shutdown_tx.send(true);
            HostDaemonResponse::ShutdownOk
        }
    }
}

#[cfg(unix)]
fn handle_get_relay(
    pool: &Arc<RelayPool>,
    relay_url: &herdr_relay_core::types::RelayUrl,
) -> HostDaemonResponse {
    match pool.store().get_relay(relay_url) {
        Ok(Some(entry)) => HostDaemonResponse::RelayInfo {
            exists: true,
            relay_fp: entry.relay_fp,
        },
        Ok(None) => HostDaemonResponse::RelayInfo {
            exists: false,
            relay_fp: None,
        },
        Err(err) => error_response(&err),
    }
}

#[cfg(unix)]
fn revoke_response(result: Result<crate::pool::RevokeSummary, HostError>) -> HostDaemonResponse {
    match result {
        Ok(summary) => HostDaemonResponse::RevokeOk {
            revoked_clients: summary.clients,
            revoked_relays: summary.relays,
            revoked_codes: summary.codes,
        },
        Err(err) => error_response(&err),
    }
}

#[cfg(unix)]
fn error_response(err: &HostError) -> HostDaemonResponse {
    HostDaemonResponse::Error {
        code: err.error_code(),
        message: err.to_string(),
    }
}

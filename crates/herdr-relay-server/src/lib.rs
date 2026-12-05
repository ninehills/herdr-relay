pub mod config;
pub mod control;
pub mod error;
pub mod pair;
pub mod rate_limit;
pub mod service;
pub mod state;
pub mod stream;
pub mod tls_mgr;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use herdr_relay_core::logging::Logger;
use herdr_relay_core::protocol::{
    PATH_CLIENT_STREAM, PATH_HOST_CONTROL, PATH_HOST_STREAM_PREFIX, PATH_PAIR,
};
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::{RelayUrl, SecretString, SpkiFingerprint};
use herdr_relay_core::ws::{WsStream, WsTransport};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderMap, StatusCode};

pub use crate::config::{RateLimitConfig, RelayConfig, RelayTlsMode};
pub use crate::error::ServerError;
pub use crate::service::{
    LAUNCHD_DEFAULT_LABEL, PreparedRelayService, RelayServiceConfig, RelayServiceStatus,
    RelayServiceTarget, SYSTEMD_SERVICE_NAME, ServiceScope, default_service_config,
    default_service_target, disable_relay_service, enable_relay_service, format_disable_output,
    format_enable_output, format_service_status, prepare_relay_service_state,
    query_relay_service_status,
};
use crate::state::RelayState;
pub use crate::tls_mgr::{AccessTokenSource, format_startup_banner};

const MAX_LOGGED_PATH_LEN: usize = 128;
const MAX_LOGGED_STREAM_ID_LEN: usize = 64;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Default)]
struct ActiveConnTracker {
    count: AtomicUsize,
    idle: Notify,
}

impl ActiveConnTracker {
    fn enter(self: &Arc<Self>) -> ActiveConnGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        ActiveConnGuard(Arc::clone(self))
    }

    async fn wait_idle(&self, timeout: Duration) {
        if self.count.load(Ordering::Acquire) == 0 {
            return;
        }
        drop(tokio::time::timeout(timeout, self.idle.notified()).await);
    }
}

struct ActiveConnGuard(Arc<ActiveConnTracker>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

#[derive(Debug)]
enum Route {
    HostControl,
    Pair,
    ClientStream,
    HostStream(String),
}

#[derive(Debug)]
pub struct RunningRelay {
    local_addr: SocketAddr,
    spki_fp: Option<SpkiFingerprint>,
    access_token: SecretString,
    token_source: AccessTokenSource,
    tls_enabled: bool,
    log_path: PathBuf,
    logger: Logger,
    active_conns: Arc<ActiveConnTracker>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    gc_task: Option<JoinHandle<()>>,
}

impl RunningRelay {
    pub async fn start(config: RelayConfig) -> Result<Self, ServerError> {
        install_crypto_provider();
        // Open rotating log early so startup failures under systemd/launchd are recorded in relay.log.
        let logger = Logger::open(config.log.clone())?;
        match Self::start_with_logger(config, logger.clone()).await {
            Ok(relay) => Ok(relay),
            Err(err) => {
                logger.error("relay.server", "startup_failed", &[("err", &err)]);
                Err(err)
            }
        }
    }

    async fn start_with_logger(config: RelayConfig, logger: Logger) -> Result<Self, ServerError> {
        config.validate()?;

        let loaded_tls = tls_mgr::prepare_tls(
            &config.tls_mode,
            &config.state_dir,
            config.listen_addr,
            config.cert_renew_before_secs,
            Some(&logger),
        )?;
        let (access_token, token_source) = tls_mgr::load_or_create_access_token(
            &config.state_dir,
            config.access_token_override.clone(),
        )?;

        let listen_addr = config.listen_addr;
        let log_path = config.log.path.clone();
        let gc_interval = (config.uncommitted_pair_ttl / 2)
            .clamp(Duration::from_millis(50), Duration::from_secs(5));
        let tls_enabled = loaded_tls.acceptor.is_some();
        let spki_fp = loaded_tls.spki_fp;

        let state = RelayState::load(config, access_token.clone(), logger.clone())?;
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;

        let active_conns = Arc::new(ActiveConnTracker::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let gc_task = tokio::spawn(run_gc_loop(
            Arc::clone(&state),
            gc_interval,
            shutdown_rx.clone(),
        ));
        let accept_task = tokio::spawn(run_accept_loop(
            listener,
            loaded_tls.acceptor,
            state,
            Arc::clone(&active_conns),
            shutdown_rx,
        ));

        log_server_started(
            &logger,
            local_addr,
            tls_enabled,
            spki_fp.as_ref(),
            &token_source,
            &log_path,
        );

        Ok(Self {
            local_addr,
            spki_fp,
            access_token,
            token_source,
            tls_enabled,
            log_path,
            logger,
            active_conns,
            shutdown_tx,
            accept_task: Some(accept_task),
            gc_task: Some(gc_task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn spki_fingerprint(&self) -> Option<SpkiFingerprint> {
        self.spki_fp
    }

    pub fn access_token(&self) -> &SecretString {
        &self.access_token
    }

    pub fn token_source(&self) -> &AccessTokenSource {
        &self.token_source
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_enabled
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn ws_url_string(&self) -> String {
        let scheme = if self.tls_enabled { "wss" } else { "ws" };
        format!("{scheme}://{}", self.local_addr)
    }

    pub fn relay_url(&self) -> Result<RelayUrl, ServerError> {
        if !self.tls_enabled {
            return Err(ServerError::InvalidConfig(
                "cannot construct wss:// RelayUrl when --no-tls is enabled".to_owned(),
            ));
        }
        Ok(RelayUrl::parse(&self.ws_url_string())?)
    }

    pub fn startup_banner(&self) -> String {
        format_startup_banner(
            self.local_addr,
            self.spki_fp.as_ref(),
            &self.token_source,
            &self.log_path,
        )
    }

    pub async fn shutdown(mut self) {
        self.logger.info("relay.server", "shutdown_started", &[]);
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(handle) = self.accept_task.take() {
            drop(handle.await);
        }
        if let Some(handle) = self.gc_task.take() {
            drop(handle.await);
        }
        self.active_conns.wait_idle(SHUTDOWN_DRAIN_TIMEOUT).await;
        self.logger.info("relay.server", "shutdown_complete", &[]);
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
        if let Some(handle) = self.gc_task.take() {
            handle.abort();
        }
    }
}

fn log_server_started(
    logger: &Logger,
    listen: SocketAddr,
    tls: bool,
    spki_fp: Option<&SpkiFingerprint>,
    token_source: &AccessTokenSource,
    log_path: &Path,
) {
    let spki_str = spki_fp.map_or_else(|| "none".to_owned(), ToString::to_string);
    let source_str = match token_source {
        AccessTokenSource::ConfiguredFlagOrEnv => "flag_or_env",
        AccessTokenSource::SavedFile(_) => "saved_file",
    };
    let log_disp = log_path.display();
    logger.info(
        "relay.server",
        "started",
        &[
            ("listen", &listen),
            ("tls", &tls),
            ("spki_fp", &spki_str),
            ("token_source", &source_str),
            ("log_file", &log_disp),
        ],
    );
}

pub async fn run_serve(config: RelayConfig) -> Result<(), ServerError> {
    let relay = RunningRelay::start(config).await?;
    println!("{}", relay.startup_banner());
    wait_for_shutdown_signal().await;
    relay.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = async {
            if let Some(ref mut stream) = sigterm {
                stream.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown_signal() {
    drop(tokio::signal::ctrl_c().await);
}

async fn run_gc_loop(
    state: Arc<RelayState>,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = ticker.tick() => {
                state.gc_expired();
            }
        }
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    acceptor: Option<TlsAcceptor>,
    state: Arc<RelayState>,
    active_conns: Arc<ActiveConnTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = listener.accept() => res,
        };
        let (tcp, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                state
                    .logger()
                    .warn("relay.server", "tcp_accept_error", &[("err", &err)]);
                continue;
            }
        };
        let conn_acceptor = acceptor.clone();
        let conn_state = Arc::clone(&state);
        let conn_shutdown = shutdown_rx.clone();
        let conn_guard = active_conns.enter();
        tokio::spawn(async move {
            let _guard = conn_guard;
            handle_connection(
                tcp,
                peer_addr.ip(),
                conn_acceptor,
                conn_state,
                conn_shutdown,
            )
            .await;
        });
    }
}

fn truncate_chars(raw: &str, max_chars: usize) -> String {
    raw.chars().take(max_chars).collect()
}

async fn accept_tls_if_enabled(
    tcp: TcpStream,
    peer_ip: IpAddr,
    acceptor: Option<TlsAcceptor>,
    state: &RelayState,
) -> Option<WsTransport> {
    let Some(tls) = acceptor else {
        return Some(WsTransport::Plain(tcp));
    };
    let timeout = state.config().stream_timeout;
    match tokio::time::timeout(timeout, tls.accept(tcp)).await {
        Ok(Ok(tls_stream)) => Some(WsTransport::ServerTls(Box::new(tls_stream))),
        Ok(Err(err)) => {
            state.logger().warn(
                "relay.server",
                "tls_handshake_failed",
                &[("peer", &peer_ip), ("reason", &err)],
            );
            None
        }
        Err(_) => {
            state.logger().warn(
                "relay.server",
                "tls_handshake_failed",
                &[("peer", &peer_ip), ("reason", &"timeout")],
            );
            None
        }
    }
}

async fn upgrade_ws_connection(
    transport: WsTransport,
    peer_ip: IpAddr,
    state: &RelayState,
) -> Option<(WsStream, Route, IpAddr)> {
    let trust_forwarded_for = matches!(state.config().tls_mode, RelayTlsMode::NoTls);
    let timeout = state.config().stream_timeout;
    let ws_cfg = state.config().ws_limits().to_tungstenite_config();

    let mut matched_route = None;
    let mut rejected_path = None;
    let mut client_ip = peer_ip;

    let upgrade = tokio_tungstenite::accept_hdr_async_with_config(
        transport,
        |req: &Request, response: Response| {
            let path = req.uri().path();
            if trust_forwarded_for && let Some(forwarded) = extract_forwarded_ip(req.headers()) {
                client_ip = forwarded;
            }
            let Some(route) = parse_route(path) else {
                rejected_path = Some(truncate_chars(path, MAX_LOGGED_PATH_LEN));
                let mut resp = ErrorResponse::new(Some("not found".to_owned()));
                *resp.status_mut() = StatusCode::NOT_FOUND;
                return Err(resp);
            };
            matched_route = Some(route);
            Ok(response)
        },
        Some(ws_cfg),
    );

    match tokio::time::timeout(timeout, upgrade).await {
        Ok(Ok(ws)) => matched_route.map(|route| (ws, route, client_ip)),
        Ok(Err(err)) => {
            if let Some(path) = rejected_path {
                state.logger().warn(
                    "relay.server",
                    "ws_upgrade_rejected",
                    &[("peer", &client_ip), ("path", &path), ("status", &404_u16)],
                );
            } else {
                state.logger().warn(
                    "relay.server",
                    "ws_upgrade_failed",
                    &[("peer", &client_ip), ("reason", &err)],
                );
            }
            None
        }
        Err(_) => {
            state.logger().warn(
                "relay.server",
                "ws_upgrade_failed",
                &[("peer", &client_ip), ("reason", &"timeout")],
            );
            None
        }
    }
}

fn log_ws_connected(state: &RelayState, peer: IpAddr, route: &Route) {
    match route {
        Route::HostControl => {
            state.logger().info(
                "relay.server",
                "ws_connected",
                &[("peer", &peer), ("route", &"host_control")],
            );
        }
        Route::Pair => {
            state.logger().info(
                "relay.server",
                "ws_connected",
                &[("peer", &peer), ("route", &"pair")],
            );
        }
        Route::ClientStream => {
            state.logger().info(
                "relay.server",
                "ws_connected",
                &[("peer", &peer), ("route", &"client_stream")],
            );
        }
        Route::HostStream(raw_id) => {
            let sid = truncate_chars(raw_id, MAX_LOGGED_STREAM_ID_LEN);
            state.logger().info(
                "relay.server",
                "ws_connected",
                &[
                    ("peer", &peer),
                    ("route", &"host_stream"),
                    ("stream_id", &sid),
                ],
            );
        }
    }
}

async fn handle_connection(
    tcp: TcpStream,
    peer_ip: IpAddr,
    acceptor: Option<TlsAcceptor>,
    state: Arc<RelayState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    drop(tcp.set_nodelay(true));
    let Some(transport) = accept_tls_if_enabled(tcp, peer_ip, acceptor, &state).await else {
        return;
    };
    let Some((ws, route, client_ip)) = upgrade_ws_connection(transport, peer_ip, &state).await
    else {
        return;
    };
    log_ws_connected(&state, client_ip, &route);

    match route {
        Route::HostControl => {
            Box::pin(control::handle_host_control(
                ws,
                state,
                client_ip,
                shutdown_rx,
            ))
            .await;
        }
        Route::Pair => {
            Box::pin(pair::handle_pair(ws, state, client_ip, shutdown_rx)).await;
        }
        Route::ClientStream => {
            Box::pin(stream::handle_client_stream(
                ws,
                state,
                client_ip,
                shutdown_rx,
            ))
            .await;
        }
        Route::HostStream(stream_id) => {
            Box::pin(stream::handle_host_stream(ws, state, client_ip, stream_id)).await;
        }
    }
}

fn parse_route(path: &str) -> Option<Route> {
    if path == PATH_HOST_CONTROL {
        return Some(Route::HostControl);
    }
    if path == PATH_PAIR {
        return Some(Route::Pair);
    }
    if path == PATH_CLIENT_STREAM {
        return Some(Route::ClientStream);
    }
    if let Some(rest) = path.strip_prefix(PATH_HOST_STREAM_PREFIX)
        && !rest.is_empty()
        && !rest.contains('/')
    {
        return Some(Route::HostStream(rest.to_owned()));
    }
    None
}

fn extract_forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .find_map(|part| part.trim().parse::<IpAddr>().ok())
}

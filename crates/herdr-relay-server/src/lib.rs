pub mod config;
pub mod control;
pub mod error;
pub mod pair;
pub mod rate_limit;
pub mod state;
pub mod stream;
pub mod tls_mgr;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use herdr_relay_core::protocol::{
    PATH_CLIENT_STREAM, PATH_HOST_CONTROL, PATH_HOST_STREAM_PREFIX, PATH_PAIR,
};
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::{RelayUrl, SecretString, SpkiFingerprint};
use herdr_relay_core::ws::WsTransport;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::{HeaderMap, StatusCode};

pub use crate::config::{RateLimitConfig, RelayConfig, RelayTlsMode};
pub use crate::error::ServerError;
use crate::state::RelayState;
pub use crate::tls_mgr::{AccessTokenSource, format_startup_banner};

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
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    gc_task: Option<JoinHandle<()>>,
}

impl RunningRelay {
    pub async fn start(config: RelayConfig) -> Result<Self, ServerError> {
        install_crypto_provider();
        config.validate()?;

        let loaded_tls = tls_mgr::prepare_tls(
            &config.tls_mode,
            &config.state_dir,
            config.listen_addr,
            config.cert_renew_before_secs,
        )?;
        let (access_token, token_source) = tls_mgr::load_or_create_access_token(
            &config.state_dir,
            config.access_token_override.clone(),
        )?;

        let listen_addr = config.listen_addr;
        let gc_interval = (config.uncommitted_pair_ttl / 2)
            .clamp(Duration::from_millis(50), Duration::from_secs(5));
        let tls_enabled = loaded_tls.acceptor.is_some();
        let spki_fp = loaded_tls.spki_fp;
        let trust_forwarded_for = matches!(config.tls_mode, RelayTlsMode::NoTls);

        let state = RelayState::load(config, access_token.clone())?;
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;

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
            trust_forwarded_for,
            shutdown_rx,
        ));

        Ok(Self {
            local_addr,
            spki_fp,
            access_token,
            token_source,
            tls_enabled,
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
        format_startup_banner(self.local_addr, self.spki_fp.as_ref(), &self.token_source)
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send_replace(true);
        if let Some(handle) = self.accept_task.take() {
            drop(handle.await);
        }
        if let Some(handle) = self.gc_task.take() {
            drop(handle.await);
        }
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
    trust_forwarded_for: bool,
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
        let Ok((tcp, peer_addr)) = accepted else {
            continue;
        };
        let conn_acceptor = acceptor.clone();
        let conn_state = Arc::clone(&state);
        let conn_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            handle_connection(
                tcp,
                peer_addr.ip(),
                conn_acceptor,
                conn_state,
                trust_forwarded_for,
                conn_shutdown,
            )
            .await;
        });
    }
}

async fn handle_connection(
    tcp: TcpStream,
    peer_ip: IpAddr,
    acceptor: Option<TlsAcceptor>,
    state: Arc<RelayState>,
    trust_forwarded_for: bool,
    shutdown_rx: watch::Receiver<bool>,
) {
    drop(tcp.set_nodelay(true));
    let timeout = state.config().stream_timeout;

    let transport = match acceptor {
        Some(tls) => {
            let Ok(Ok(tls_stream)) = tokio::time::timeout(timeout, tls.accept(tcp)).await else {
                return;
            };
            WsTransport::ServerTls(Box::new(tls_stream))
        }
        None => WsTransport::Plain(tcp),
    };

    let mut matched_route = None;
    let mut client_ip = peer_ip;
    let ws_cfg = state.config().ws_limits().to_tungstenite_config();

    let upgrade = tokio_tungstenite::accept_hdr_async_with_config(
        transport,
        |req: &Request, response: Response| {
            let Some(route) = parse_route(req.uri().path()) else {
                let mut resp = ErrorResponse::new(Some("not found".to_owned()));
                *resp.status_mut() = StatusCode::NOT_FOUND;
                return Err(resp);
            };
            if trust_forwarded_for && let Some(forwarded) = extract_forwarded_ip(req.headers()) {
                client_ip = forwarded;
            }
            matched_route = Some(route);
            Ok(response)
        },
        Some(ws_cfg),
    );

    let Ok(Ok(ws)) = tokio::time::timeout(timeout, upgrade).await else {
        return;
    };
    let Some(route) = matched_route else {
        return;
    };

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
            Box::pin(stream::handle_client_stream(ws, state, shutdown_rx)).await;
        }
        Route::HostStream(stream_id) => {
            Box::pin(stream::handle_host_stream(ws, state, stream_id)).await;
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

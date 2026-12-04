#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::base62::decode_pairing;
use herdr_relay_core::crypto::{
    DataInitiator, PairInitiator, PairMsg1, b64url_decode_64, generate_noise_keypair,
    random_b64url, random_bytes, sha256_hex, verify_host_challenge,
};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::ipc::{HostDaemonRequest, HostDaemonResponse};
use herdr_relay_core::protocol::{
    HostControlMsg, HostStreamMsg, HostStreamServerMsg, PATH_HOST_CONTROL, PATH_HOST_STREAM_PREFIX,
    ServerControlMsg, StreamKind, SubFrame, chunk_subframes,
};
use herdr_relay_core::storage::{RelaysFile, host_identity_path, now_unix, relays_path};
use herdr_relay_core::tls::{
    build_server_tls_config, generate_self_signed_cert, install_crypto_provider,
};
use herdr_relay_core::types::{
    ClientId, KeyBytes32, RelayUrl, SecretBytes32, SecretString, SpkiFingerprint, StreamId,
};
use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits, WsStream, WsTransport};
use herdr_relay_host::cli::{
    HostLoginIo, run_host_login_with_io, run_host_revoke_to, run_host_status_to,
};
use herdr_relay_host::config::{
    HostCliConfig, HostDaemonConfig, HostLoginArgs, HostRevokeArgs, HostStatusArgs,
};
use herdr_relay_host::daemon::{RunningHostDaemon, start_daemon};
use herdr_relay_host::error::HostError;
use herdr_relay_host::ipc_client::send_request;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if !cond {
        return Err(msg.into().into());
    }
    Ok(())
}

fn ensure_eq<T>(lhs: &T, rhs: &T, label: &str) -> TestResult
where
    T: PartialEq + std::fmt::Debug + ?Sized,
{
    if lhs != rhs {
        return Err(format!("{label}: left={lhs:?}, right={rhs:?}").into());
    }
    Ok(())
}

struct TestSandbox {
    dir: PathBuf,
}

impl TestSandbox {
    fn new(tag: &str) -> TestResult<Self> {
        let suffix = random_b64url(6)?;
        let dir = PathBuf::from(format!("/tmp/hr-host-{tag}-{suffix}"));
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    fn config_dir(&self) -> PathBuf {
        self.dir.join("cfg")
    }

    fn socket_path(&self) -> PathBuf {
        self.dir.join("d.sock")
    }

    fn daemon_config(&self, hc_bin: PathBuf) -> HostDaemonConfig {
        HostDaemonConfig {
            config_dir: self.config_dir(),
            socket_path: self.socket_path(),
            connect_timeout: Duration::from_secs(5),
            heartbeat: WsHeartbeatConfig::new(Duration::from_secs(25), Duration::from_secs(15)),
            reconnect_initial: Duration::from_millis(80),
            reconnect_max: Duration::from_millis(400),
            ws_limits: WsLimits::new(128 * 1024, 128 * 1024),
            pair_handshake_timeout: Duration::from_secs(5),
            pair_commit_timeout: Duration::from_secs(5),
            hc_bin,
        }
    }

    fn cli_config(&self) -> HostCliConfig {
        HostCliConfig {
            config_dir: self.config_dir(),
            socket_path: self.socket_path(),
            connect_timeout: Duration::from_secs(5),
            ipc_timeout: Duration::from_secs(5),
            daemon_start_timeout: Duration::from_secs(5),
            self_exe: PathBuf::from("/bin/false"),
        }
    }
}

impl Drop for TestSandbox {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.dir));
    }
}

struct RelayEvents {
    reconciles: Vec<Vec<ClientId>>,
    pair_commits: Vec<ClientId>,
    revoked_clients: Vec<ClientId>,
    revoke_all_codes_count: usize,
    fail_pair_commit: bool,
}

impl RelayEvents {
    fn empty() -> Self {
        Self {
            reconciles: Vec::new(),
            pair_commits: Vec::new(),
            revoked_clients: Vec::new(),
            revoke_all_codes_count: 0,
            fail_pair_commit: false,
        }
    }
}

struct RelayHarnessState {
    expected_token: String,
    control_tx: Mutex<Option<mpsc::UnboundedSender<ServerControlMsg>>>,
    stream_waiters: Mutex<BTreeMap<StreamId, oneshot::Sender<WsStream>>>,
    events: Mutex<RelayEvents>,
}

struct TestRelay {
    addr: SocketAddr,
    url: RelayUrl,
    spki_fp: SpkiFingerprint,
    state: Arc<RelayHarnessState>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl TestRelay {
    async fn start(expected_token: &str) -> TestResult<Self> {
        Self::start_on("127.0.0.1:0", expected_token).await
    }

    async fn start_on(bind_addr: &str, expected_token: &str) -> TestResult<Self> {
        install_crypto_provider();
        let cert = generate_self_signed_cert(&["127.0.0.1".to_owned()], 10)?;
        Self::start_with_cert(bind_addr, expected_token, cert).await
    }

    async fn start_with_cert(
        bind_addr: &str,
        expected_token: &str,
        cert: herdr_relay_core::tls::GeneratedCert,
    ) -> TestResult<Self> {
        install_crypto_provider();
        let tls_cfg =
            build_server_tls_config(cert.cert_pem.as_bytes(), cert.key_pem.expose().as_bytes())?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let url = RelayUrl::parse(&format!("wss://127.0.0.1:{}", addr.port()))?;
        let state = Arc::new(RelayHarnessState {
            expected_token: expected_token.to_owned(),
            control_tx: Mutex::new(None),
            stream_waiters: Mutex::new(BTreeMap::new()),
            events: Mutex::new(RelayEvents::empty()),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state_ref = Arc::clone(&state);
        let task = tokio::spawn(run_relay_accept(listener, acceptor, state_ref, shutdown_rx));
        Ok(Self {
            addr,
            url,
            spki_fp: cert.spki_fp,
            state,
            shutdown_tx,
            task,
        })
    }

    async fn open_host_stream(
        &self,
        kind: StreamKind,
        client_id: ClientId,
        code_hash: Option<String>,
    ) -> TestResult<WsStream> {
        let stream_id = StreamId::generate()?;
        let token = SecretString::new(random_b64url(16)?);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut waiters) = self.state.stream_waiters.lock() {
            waiters.insert(stream_id.clone(), tx);
        }
        let msg = ServerControlMsg::OpenStream {
            stream_id,
            host_stream_token: token,
            kind,
            client_id,
            code_hash,
        };
        let sender = self
            .state
            .control_tx
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .ok_or("host control ws is not connected")?;
        sender.send(msg)?;
        let ws = tokio::time::timeout(Duration::from_secs(5), rx).await??;
        Ok(ws)
    }

    fn snapshot_events(&self) -> TestResult<RelayEventsSnapshot> {
        let guard = self
            .state
            .events
            .lock()
            .map_err(|_| "relay events poisoned")?;
        Ok(RelayEventsSnapshot {
            reconciles: guard.reconciles.clone(),
            pair_commits: guard.pair_commits.clone(),
            revoked_clients: guard.revoked_clients.clone(),
            revoke_all_codes_count: guard.revoke_all_codes_count,
        })
    }

    async fn wait_for_reconcile_count(&self, target: usize) -> TestResult<Vec<Vec<ClientId>>> {
        wait_until("reconcile", || {
            let snap = self.snapshot_events()?;
            Ok((snap.reconciles.len() >= target).then_some(snap.reconciles))
        })
        .await
    }

    async fn wait_for_revoked_client(&self, target: &ClientId) -> TestResult {
        wait_until("revoke_client", || {
            let snap = self.snapshot_events()?;
            Ok(snap.revoked_clients.contains(target).then_some(()))
        })
        .await
    }

    async fn wait_for_revoke_codes(&self, min_count: usize) -> TestResult {
        wait_until("revoke_all_codes", || {
            let snap = self.snapshot_events()?;
            Ok((snap.revoke_all_codes_count >= min_count).then_some(()))
        })
        .await
    }

    async fn stop(self) {
        let _sent = self.shutdown_tx.send(true);
        self.task.abort();
        drop(self.task.await);
    }
}

struct RelayEventsSnapshot {
    reconciles: Vec<Vec<ClientId>>,
    pair_commits: Vec<ClientId>,
    revoked_clients: Vec<ClientId>,
    revoke_all_codes_count: usize,
}

async fn wait_until<T>(
    label: &str,
    mut check: impl FnMut() -> TestResult<Option<T>>,
) -> TestResult<T> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(value) = check()? {
            return Ok(value);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(format!("timed out waiting for {label}").into())
}

async fn run_relay_accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<RelayHarnessState>,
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
                let Ok((tcp, _)) = accepted else {
                    continue;
                };
                let acc = acceptor.clone();
                let st = Arc::clone(&state);
                let stop_rx = shutdown_rx.clone();
                tokio::spawn(async move {
                    drop(handle_relay_conn(tcp, acc, st, stop_rx).await);
                });
            }
        }
    }
}

async fn handle_relay_conn(
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<RelayHarnessState>,
    shutdown_rx: watch::Receiver<bool>,
) -> TestResult {
    let tls = acceptor.accept(tcp).await?;
    let transport = WsTransport::ServerTls(Box::new(tls));
    let path_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let path_capture = Arc::clone(&path_holder);
    let ws =
        tokio_tungstenite::accept_hdr_async(transport, move |req: &Request, resp: Response| {
            if let Ok(mut guard) = path_capture.lock() {
                req.uri().path().clone_into(&mut guard);
            }
            Ok(resp)
        })
        .await?;
    let path = path_holder
        .lock()
        .map_or_else(|_| String::new(), |guard| guard.clone());
    if path == PATH_HOST_CONTROL {
        return handle_relay_control(ws, state, shutdown_rx).await;
    }
    if let Some(raw_id) = path.strip_prefix(PATH_HOST_STREAM_PREFIX) {
        let stream_id = StreamId::parse(raw_id)?;
        return handle_relay_host_stream(ws, stream_id, state).await;
    }
    Ok(())
}

async fn handle_relay_control(
    mut ws: WsStream,
    state: Arc<RelayHarnessState>,
    shutdown_rx: watch::Receiver<bool>,
) -> TestResult {
    let nonce_bytes = random_bytes::<32>()?;
    let nonce = herdr_relay_core::crypto::b64url_encode(&nonce_bytes);
    send_ctrl(&mut ws, &ServerControlMsg::Challenge { nonce }).await?;

    let reg = recv_ctrl(&mut ws).await?;
    let HostControlMsg::Register {
        access_token,
        host_id,
        host_auth_pk,
        sig,
    } = reg
    else {
        return Ok(());
    };
    if access_token.expose() != state.expected_token {
        send_ctrl(
            &mut ws,
            &ServerControlMsg::Error {
                code: ErrorCode::AuthFailed,
                message: "invalid access token".to_owned(),
            },
        )
        .await?;
        return Ok(());
    }
    let sig_bytes = b64url_decode_64(&sig)?;
    verify_host_challenge(&host_auth_pk, &nonce_bytes, &host_id, &sig_bytes)?;
    send_ctrl(&mut ws, &ServerControlMsg::Registered).await?;

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<ServerControlMsg>();
    if let Ok(mut guard) = state.control_tx.lock() {
        *guard = Some(out_tx);
    }

    relay_control_loop(&mut ws, &mut out_rx, &state, shutdown_rx).await;
    Ok(())
}

async fn relay_control_loop(
    ws: &mut WsStream,
    out_rx: &mut mpsc::UnboundedReceiver<ServerControlMsg>,
    state: &Arc<RelayHarnessState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    drop(ws.close(None).await);
                    break;
                }
            }
            outgoing = out_rx.recv() => {
                let Some(msg) = outgoing else {
                    break;
                };
                if send_ctrl(ws, &msg).await.is_err() {
                    break;
                }
            }
            incoming = ws.next() => {
                if !handle_relay_control_frame(ws, state, incoming).await {
                    break;
                }
            }
        }
    }
}

async fn handle_relay_control_frame(
    ws: &mut WsStream,
    state: &Arc<RelayHarnessState>,
    frame: Option<Result<Message, tokio_tungstenite::tungstenite::Error>>,
) -> bool {
    let Some(Ok(msg)) = frame else {
        return false;
    };
    match msg {
        Message::Text(text) => handle_relay_host_msg(ws, state, text.as_str()).await,
        Message::Ping(data) => ws.send(Message::Pong(data)).await.is_ok(),
        Message::Pong(_) => true,
        Message::Close(_) | Message::Binary(_) | Message::Frame(_) => false,
    }
}

async fn handle_relay_host_msg(
    ws: &mut WsStream,
    state: &Arc<RelayHarnessState>,
    raw: &str,
) -> bool {
    let Ok(msg) = serde_json::from_str::<HostControlMsg>(raw) else {
        return false;
    };
    match msg {
        HostControlMsg::Reconcile { active_client_ids } => {
            if let Ok(mut guard) = state.events.lock() {
                guard.reconciles.push(active_client_ids);
            }
            true
        }
        HostControlMsg::IssueCode => issue_test_code(ws).await,
        HostControlMsg::PairCommit { client_id } => {
            let should_fail = state
                .events
                .lock()
                .is_ok_and(|guard| guard.fail_pair_commit);
            if should_fail {
                return send_ctrl(
                    ws,
                    &ServerControlMsg::Error {
                        code: ErrorCode::ClientRevoked,
                        message: "pair commit rejected by relay".to_owned(),
                    },
                )
                .await
                .is_ok();
            }
            if let Ok(mut guard) = state.events.lock() {
                guard.pair_commits.push(client_id.clone());
            }
            send_ctrl(ws, &ServerControlMsg::PairCommitted { client_id })
                .await
                .is_ok()
        }
        HostControlMsg::RevokeClient { client_id } => {
            if let Ok(mut guard) = state.events.lock() {
                guard.revoked_clients.push(client_id);
            }
            true
        }
        HostControlMsg::RevokeAllCodes => {
            if let Ok(mut guard) = state.events.lock() {
                guard.revoke_all_codes_count += 1;
            }
            true
        }
        HostControlMsg::Register { .. } => true,
    }
}

async fn issue_test_code(ws: &mut WsStream) -> bool {
    let Ok(code_raw) = random_b64url(16) else {
        return false;
    };
    let code_hash = sha256_hex(code_raw.as_bytes());
    let exp = now_unix() + 600;
    send_ctrl(
        ws,
        &ServerControlMsg::CodeIssued {
            code: SecretString::new(code_raw),
            code_hash,
            exp,
        },
    )
    .await
    .is_ok()
}

async fn handle_relay_host_stream(
    mut ws: WsStream,
    stream_id: StreamId,
    state: Arc<RelayHarnessState>,
) -> TestResult {
    let Some(Ok(Message::Text(text))) = ws.next().await else {
        return Ok(());
    };
    let HostStreamMsg::HostStreamAuth { .. } = serde_json::from_str(text.as_str())?;
    let ready = serde_json::to_string(&HostStreamServerMsg::Ready)?;
    ws.send(Message::Text(ready.into())).await?;
    let waiter = state
        .stream_waiters
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&stream_id));
    if let Some(tx) = waiter {
        drop(tx.send(ws));
    }
    Ok(())
}

async fn send_ctrl(ws: &mut WsStream, msg: &ServerControlMsg) -> TestResult {
    let text = serde_json::to_string(msg)?;
    ws.send(Message::Text(text.into())).await?;
    Ok(())
}

async fn recv_ctrl(ws: &mut WsStream) -> TestResult<HostControlMsg> {
    let Some(frame) = ws.next().await else {
        return Err("control ws closed".into());
    };
    let Message::Text(text) = frame? else {
        return Err("expected text control frame".into());
    };
    Ok(serde_json::from_str(text.as_str())?)
}

async fn login_ipc(
    sandbox: &TestSandbox,
    relay: &TestRelay,
    token: &str,
) -> TestResult<herdr_relay_core::types::PairingPayload> {
    let resp = send_request(
        &sandbox.socket_path(),
        &HostDaemonRequest::Login {
            relay_url: relay.url.clone(),
            relay_fp: Some(relay.spki_fp),
            access_token: Some(SecretString::new(token.to_owned())),
        },
        Duration::from_secs(5),
    )
    .await?;
    let HostDaemonResponse::LoginOk { pairing_string, .. } = resp else {
        return Err(format!("unexpected login response: {resp:?}").into());
    };
    Ok(decode_pairing(pairing_string.expose())?)
}

struct PairedClient {
    client_id: ClientId,
    csk: SecretBytes32,
    hpk: KeyBytes32,
}

async fn pair_client_over_relay(
    relay: &TestRelay,
    pairing: &herdr_relay_core::types::PairingPayload,
    client_name: &str,
) -> TestResult<PairedClient> {
    let client_id = ClientId::generate()?;
    let (csk, _cpk) = generate_noise_keypair()?;
    let code_hash = sha256_hex(pairing.code.expose().as_bytes());
    let mut ws = relay
        .open_host_stream(StreamKind::Pair, client_id.clone(), Some(code_hash))
        .await?;

    let msg1 = PairMsg1 {
        client_id: client_id.clone(),
        client_name: client_name.to_owned(),
    };
    let (initiator, msg1_bytes) = PairInitiator::start(&csk, &pairing.hpk, &pairing.psk, &msg1)?;
    ws.send(Message::Binary(Bytes::from(msg1_bytes))).await?;

    let msg2_bytes = recv_bin_test(&mut ws).await?;
    let (mut noise, msg2) = initiator.finish(&msg2_bytes)?;
    ensure(!msg2.host_name.is_empty(), "host_name must not be empty")?;

    let ack_plain = SubFrame::PairAck.encode()?;
    let ack_cipher = noise.encrypt(&ack_plain)?;
    ws.send(Message::Binary(Bytes::from(ack_cipher))).await?;

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if relay.snapshot_events()?.pair_commits.contains(&client_id) {
            return Ok(PairedClient {
                client_id,
                csk,
                hpk: pairing.hpk,
            });
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    Err("timed out waiting for pair_commit".into())
}

async fn open_data_session(
    relay: &TestRelay,
    client: &PairedClient,
) -> TestResult<(WsStream, herdr_relay_core::crypto::NoiseSession)> {
    let mut ws = relay
        .open_host_stream(StreamKind::Data, client.client_id.clone(), None)
        .await?;
    let (initiator, msg1) = DataInitiator::start(&client.csk, &client.hpk)?;
    ws.send(Message::Binary(Bytes::from(msg1))).await?;
    let msg2 = recv_bin_test(&mut ws).await?;
    let noise = initiator.finish(&msg2)?;
    Ok((ws, noise))
}

async fn send_subframe(
    ws: &mut WsStream,
    noise: &mut herdr_relay_core::crypto::NoiseSession,
    frame: &SubFrame,
) -> TestResult {
    let cipher = noise.encrypt(&frame.encode()?)?;
    ws.send(Message::Binary(Bytes::from(cipher))).await?;
    Ok(())
}

async fn recv_bin_inner(ws: &mut WsStream) -> TestResult<Bytes> {
    while let Some(frame) = ws.next().await {
        match frame? {
            Message::Binary(data) => return Ok(data),
            Message::Ping(p) => ws.send(Message::Pong(p)).await?,
            Message::Pong(_) => {}
            Message::Close(_) => return Err("peer closed ws".into()),
            Message::Text(_) | Message::Frame(_) => return Err("unexpected ws frame".into()),
        }
    }
    Err("ws ended".into())
}

async fn recv_bin_test(ws: &mut WsStream) -> TestResult<Bytes> {
    tokio::time::timeout(Duration::from_secs(5), recv_bin_inner(ws)).await?
}

async fn recv_subframe(
    ws: &mut WsStream,
    noise: &mut herdr_relay_core::crypto::NoiseSession,
) -> TestResult<SubFrame> {
    let cipher = recv_bin_test(ws).await?;
    let plain = noise.decrypt(&cipher)?;
    Ok(SubFrame::decode(&plain)?)
}

fn check_mode(path: &Path, expected_mode: u32) -> TestResult {
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    ensure_eq(&mode, &expected_mode, "file permission mode")
}

async fn start_test_daemon(
    sandbox: &TestSandbox,
    hc_bin: PathBuf,
) -> TestResult<RunningHostDaemon> {
    Ok(start_daemon(sandbox.daemon_config(hc_bin)).await?)
}

#[tokio::test]
async fn host_login_tofu_prompt_and_non_interactive_refusal() -> TestResult {
    let sandbox = TestSandbox::new("tofu")?;
    let relay = TestRelay::start("secret-tok-1").await?;
    let daemon = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let cli_cfg = sandbox.cli_config();

    verify_tofu_rejections(&sandbox, &cli_cfg, &relay).await?;

    let (out_text, err_text) = run_cli_login(
        &cli_cfg,
        &relay.url,
        Some("secret-tok-1"),
        true,
        "y\n",
        false,
    )
    .await?;
    ensure(
        err_text.contains(&format!(
            "The authenticity of relay '{}' can't be established.",
            relay.url
        )),
        "missing TOFU authenticity line",
    )?;
    ensure(
        err_text.contains(&format!("TLS SPKI SHA-256 fingerprint: {}", relay.spki_fp)),
        "missing TOFU fingerprint line",
    )?;
    ensure(
        err_text.contains("Trust this certificate and save fingerprint? [y/N] "),
        "missing TOFU confirm prompt",
    )?;
    ensure(
        out_text.contains(&format!("Connected to {} (fingerprint saved)", relay.url)),
        "missing connected output",
    )?;
    ensure(
        out_text.contains("herdr-relay connect add "),
        "missing controller hint",
    )?;

    check_mode(&sandbox.config_dir(), 0o700)?;
    check_mode(&host_identity_path(&sandbox.config_dir()), 0o600)?;
    check_mode(&relays_path(&sandbox.config_dir()), 0o600)?;
    check_mode(&sandbox.socket_path(), 0o600)?;

    verify_second_login_json(&cli_cfg, &relay, daemon.host_id().as_str()).await?;

    daemon.shutdown().await;
    relay.stop().await;
    Ok(())
}

async fn verify_tofu_rejections(
    sandbox: &TestSandbox,
    cli_cfg: &HostCliConfig,
    relay: &TestRelay,
) -> TestResult {
    let err_non_tty = run_cli_login(cli_cfg, &relay.url, Some("secret-tok-1"), false, "", false)
        .await
        .err()
        .ok_or("expected non-tty untrusted cert error")?;
    ensure(
        matches!(err_non_tty, HostError::UntrustedCertificate { .. }),
        "expected UntrustedCertificate",
    )?;
    ensure(
        !relays_path(&sandbox.config_dir()).exists(),
        "relays.json must not exist after non-tty refusal",
    )?;

    let err_abort = run_cli_login(cli_cfg, &relay.url, Some("secret-tok-1"), true, "\n", false)
        .await
        .err()
        .ok_or("expected user abort on empty enter")?;
    ensure(
        matches!(err_abort, HostError::UserAborted(_)),
        "expected UserAborted",
    )?;
    ensure(
        !relays_path(&sandbox.config_dir()).exists(),
        "relays.json must not exist after abort",
    )?;

    let err_bad_tok = run_cli_login(cli_cfg, &relay.url, Some("wrong-tok"), true, "y\n", false)
        .await
        .err()
        .ok_or("expected auth_failed on wrong token")?;
    ensure_eq(
        &err_bad_tok.error_code(),
        &"auth_failed".to_owned(),
        "bad token code",
    )?;
    ensure(
        !relays_path(&sandbox.config_dir()).exists(),
        "relays.json must not exist after auth_failed",
    )?;
    Ok(())
}

async fn verify_second_login_json(
    cli_cfg: &HostCliConfig,
    relay: &TestRelay,
    expected_host_id: &str,
) -> TestResult {
    let (json_out, json_err) = run_cli_login(cli_cfg, &relay.url, None, false, "", true).await?;
    ensure(json_err.is_empty(), "second login must not prompt stderr")?;
    let parsed: serde_json::Value = serde_json::from_str(&json_out)?;
    let pairing_str = parsed
        .get("pairing_string")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing pairing_string")?;
    let payload = decode_pairing(pairing_str)?;
    ensure_eq(&payload.url, &relay.url, "pairing url")?;
    ensure_eq(&payload.fp, &Some(relay.spki_fp), "pairing fp")?;
    ensure_eq(
        &parsed.get("host_id").and_then(serde_json::Value::as_str),
        &Some(expected_host_id),
        "json host_id",
    )?;
    Ok(())
}

async fn run_cli_login(
    cli_cfg: &HostCliConfig,
    relay_url: &RelayUrl,
    token: Option<&str>,
    is_tty: bool,
    stdin_text: &str,
    json: bool,
) -> Result<(String, String), HostError> {
    let mut input = Cursor::new(stdin_text.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let login_io = HostLoginIo {
        is_tty,
        prompt_in: &mut input,
        stdout: &mut stdout,
        stderr: &mut stderr,
        prompt_password: || {
            Err(HostError::MissingToken(
                "unexpected password prompt".to_owned(),
            ))
        },
    };
    let args = HostLoginArgs {
        relay_url: relay_url.to_string(),
        access_token: token.map(|val| SecretString::new(val.to_owned())),
        json,
    };
    run_host_login_with_io(cli_cfg, args, login_io).await?;
    let out_str = String::from_utf8_lossy(&stdout).into_owned();
    let err_str = String::from_utf8_lossy(&stderr).into_owned();
    Ok((out_str, err_str))
}

#[tokio::test]
async fn host_rejects_relay_cert_change_never_retofu() -> TestResult {
    let sandbox = TestSandbox::new("certchg")?;
    let relay1 = TestRelay::start("tok-cert").await?;
    let bind_addr = relay1.addr.to_string();
    let relay_url = relay1.url.clone();
    let daemon = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let cli_cfg = sandbox.cli_config();

    let _ = run_cli_login(&cli_cfg, &relay_url, Some("tok-cert"), true, "y\n", false).await?;
    relay1.stop().await;

    let relay2 = TestRelay::start_on(&bind_addr, "tok-cert").await?;
    tokio::time::sleep(Duration::from_millis(120)).await;

    let err = run_cli_login(&cli_cfg, &relay_url, None, true, "y\n", false)
        .await
        .err()
        .ok_or("expected strict TLS SPKI mismatch after cert change")?;
    ensure_eq(
        &err.error_code(),
        &"tls_error".to_owned(),
        "cert change error code",
    )?;
    ensure(err.to_string().contains("tls"), "expected tls error text")?;

    daemon.shutdown().await;
    relay2.stop().await;
    Ok(())
}

#[tokio::test]
async fn pairing_data_session_stdio_stderr_exit_large_stream_and_empty_cmd() -> TestResult {
    let sandbox = TestSandbox::new("session")?;
    let fake_hc = sandbox.dir.join("fake-hc.sh");
    std::fs::write(&fake_hc, "#!/bin/sh\necho \"arg:$1\"\ncat\n")?;
    std::fs::set_permissions(&fake_hc, std::fs::Permissions::from_mode(0o755))?;

    let relay = TestRelay::start("tok-sess").await?;
    let daemon = start_test_daemon(&sandbox, fake_hc).await?;

    let pairing = login_ipc(&sandbox, &relay, "tok-sess").await?;
    let client = pair_client_over_relay(&relay, &pairing, "macbook").await?;

    verify_shell_stdio_stderr_exit(&relay, &client).await?;
    verify_signal_exit_minus_one(&relay, &client).await?;
    verify_large_chunked_cat(&relay, &client).await?;
    verify_empty_cmd_invokes_hc_connect(&relay, &client).await?;

    daemon.shutdown().await;
    relay.stop().await;
    Ok(())
}

async fn verify_shell_stdio_stderr_exit(relay: &TestRelay, client: &PairedClient) -> TestResult {
    let (mut ws, mut noise) = open_data_session(relay, client).await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Open {
            cmd: "printf 'out-1\\n'; printf 'err-1\\n' >&2; cat; exit 7".to_owned(),
        },
    )
    .await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Stdin(Bytes::from_static(b"from-stdin\n")),
    )
    .await?;
    send_subframe(&mut ws, &mut noise, &SubFrame::EofStdin).await?;

    let (stdout, stderr, exit_code) = drain_session_output(&mut ws, &mut noise).await?;
    ensure_eq(
        stdout.as_slice(),
        b"out-1\nfrom-stdin\n".as_slice(),
        "shell stdout",
    )?;
    ensure_eq(stderr.as_slice(), b"err-1\n".as_slice(), "shell stderr")?;
    ensure_eq(&exit_code, &7, "shell exit code")?;
    Ok(())
}

async fn verify_signal_exit_minus_one(relay: &TestRelay, client: &PairedClient) -> TestResult {
    let (mut ws, mut noise) = open_data_session(relay, client).await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Open {
            cmd: "kill -9 $$".to_owned(),
        },
    )
    .await?;
    let (_, _, exit_code) = drain_session_output(&mut ws, &mut noise).await?;
    ensure_eq(&exit_code, &-1, "signal exit code")?;
    Ok(())
}

async fn verify_large_chunked_cat(relay: &TestRelay, client: &PairedClient) -> TestResult {
    let (mut ws, mut noise) = open_data_session(relay, client).await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Open {
            cmd: "cat".to_owned(),
        },
    )
    .await?;

    let payload: Vec<u8> = (0..200_000_usize)
        .map(|idx| u8::try_from(idx % 251).unwrap_or(0))
        .collect();
    for frame in chunk_subframes(&payload, SubFrame::Stdin) {
        send_subframe(&mut ws, &mut noise, &frame).await?;
    }
    send_subframe(&mut ws, &mut noise, &SubFrame::EofStdin).await?;

    let (stdout, stderr, exit_code) = drain_session_output(&mut ws, &mut noise).await?;
    ensure(stderr.is_empty(), "large cat stderr must be empty")?;
    ensure_eq(&exit_code, &0, "large cat exit code")?;
    ensure_eq(&stdout, &payload, "large cat payload")?;
    Ok(())
}

async fn verify_empty_cmd_invokes_hc_connect(
    relay: &TestRelay,
    client: &PairedClient,
) -> TestResult {
    let (mut ws, mut noise) = open_data_session(relay, client).await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Open {
            cmd: "   ".to_owned(),
        },
    )
    .await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Stdin(Bytes::from_static(b"ping-hc\n")),
    )
    .await?;
    send_subframe(&mut ws, &mut noise, &SubFrame::EofStdin).await?;

    let (stdout, stderr, exit_code) = drain_session_output(&mut ws, &mut noise).await?;
    ensure(stderr.is_empty(), "empty cmd stderr must be empty")?;
    ensure_eq(&exit_code, &0, "empty cmd exit code")?;
    ensure_eq(
        stdout.as_slice(),
        b"arg:connect\nping-hc\n".as_slice(),
        "empty cmd stdout",
    )?;
    Ok(())
}

async fn drain_session_output(
    ws: &mut WsStream,
    noise: &mut herdr_relay_core::crypto::NoiseSession,
) -> TestResult<(Vec<u8>, Vec<u8>, i32)> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        match recv_subframe(ws, noise).await? {
            SubFrame::Stdout(chunk) => stdout.extend_from_slice(&chunk),
            SubFrame::Stderr(chunk) => stderr.extend_from_slice(&chunk),
            SubFrame::Exit(code) => return Ok((stdout, stderr, code)),
            other => return Err(format!("unexpected subframe: {other:?}").into()),
        }
    }
}

#[tokio::test]
async fn malicious_relay_wrong_psk_and_unauthorized_data_anti_replay() -> TestResult {
    let sandbox = TestSandbox::new("sec")?;
    let relay = TestRelay::start("tok-sec").await?;
    let daemon = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;

    verify_wrong_psk_destroys_code(&sandbox, &relay).await?;

    let pairing = login_ipc(&sandbox, &relay, "tok-sec").await?;
    let legit = pair_client_over_relay(&relay, &pairing, "legit").await?;

    verify_wrong_client_key_rejected(&relay, &legit).await?;
    verify_anti_replay_no_spawn_without_open(&sandbox, &relay, &legit).await?;

    daemon.shutdown().await;
    relay.stop().await;
    Ok(())
}

async fn verify_wrong_psk_destroys_code(sandbox: &TestSandbox, relay: &TestRelay) -> TestResult {
    let pairing = login_ipc(sandbox, relay, "tok-sec").await?;
    let attacker_id = ClientId::generate()?;
    let (attacker_sk, _) = generate_noise_keypair()?;
    let wrong_psk = SecretBytes32::generate()?;
    let code_hash = sha256_hex(pairing.code.expose().as_bytes());

    let mut ws = relay
        .open_host_stream(
            StreamKind::Pair,
            attacker_id.clone(),
            Some(code_hash.clone()),
        )
        .await?;
    let msg1 = PairMsg1 {
        client_id: attacker_id.clone(),
        client_name: "evil".to_owned(),
    };
    let (_, bad_msg1) = PairInitiator::start(&attacker_sk, &pairing.hpk, &wrong_psk, &msg1)?;
    ws.send(Message::Binary(Bytes::from(bad_msg1))).await?;
    relay.wait_for_revoked_client(&attacker_id).await?;

    let second_id = ClientId::generate()?;
    let result = tokio::time::timeout(
        Duration::from_millis(500),
        relay.open_host_stream(StreamKind::Pair, second_id.clone(), Some(code_hash)),
    )
    .await;
    ensure(
        result.is_err(),
        "second pair attempt with consumed code must fail",
    )?;
    relay.wait_for_revoked_client(&second_id).await?;

    let stored = RelaysFile::load_or_empty(&sandbox.config_dir())?;
    let entry = stored.relays.get(&relay.url).ok_or("relay entry missing")?;
    ensure(
        entry.clients.is_empty(),
        "no client may be stored on wrong psk",
    )?;
    Ok(())
}

async fn verify_wrong_client_key_rejected(relay: &TestRelay, legit: &PairedClient) -> TestResult {
    let (wrong_sk, _) = generate_noise_keypair()?;
    let mut ws = relay
        .open_host_stream(StreamKind::Data, legit.client_id.clone(), None)
        .await?;
    let (_, msg1) = DataInitiator::start(&wrong_sk, &legit.hpk)?;
    ws.send(Message::Binary(Bytes::from(msg1))).await?;
    let reply = recv_bin_test(&mut ws).await;
    ensure(reply.is_err(), "wrong client static key must be rejected")?;
    Ok(())
}

async fn verify_anti_replay_no_spawn_without_open(
    sandbox: &TestSandbox,
    relay: &TestRelay,
    legit: &PairedClient,
) -> TestResult {
    let (mut ws, _noise) = open_data_session(relay, legit).await?;
    drop(ws.close(None).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let resp = send_request(
        &sandbox.socket_path(),
        &HostDaemonRequest::Status,
        Duration::from_secs(5),
    )
    .await?;
    let HostDaemonResponse::StatusOk { clients, .. } = resp else {
        return Err("expected StatusOk".into());
    };
    let client_view = clients.first().ok_or("missing client status")?;
    ensure_eq(
        &client_view.active_streams,
        &0,
        "anti-replay active streams",
    )?;
    Ok(())
}

async fn open_ready_sleep_session(
    relay: &TestRelay,
    client: &PairedClient,
) -> TestResult<(WsStream, herdr_relay_core::crypto::NoiseSession)> {
    let (mut ws, mut noise) = open_data_session(relay, client).await?;
    send_subframe(
        &mut ws,
        &mut noise,
        &SubFrame::Open {
            cmd: "echo ready; sleep 30".to_owned(),
        },
    )
    .await?;
    let first = recv_subframe(&mut ws, &mut noise).await?;
    ensure_eq(
        &first,
        &SubFrame::Stdout(Bytes::from_static(b"ready\n")),
        "sleep session ready stdout",
    )?;
    Ok((ws, noise))
}

#[tokio::test]
async fn fast_local_revoke_kills_active_session_and_multi_relay_status() -> TestResult {
    let sandbox = TestSandbox::new("revoke")?;
    let relay_a = TestRelay::start("tok-a").await?;
    let relay_b = TestRelay::start("tok-b").await?;
    let daemon = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let cli_cfg = sandbox.cli_config();

    let pair_a = login_ipc(&sandbox, &relay_a, "tok-a").await?;
    let pair_b = login_ipc(&sandbox, &relay_b, "tok-b").await?;
    let client_a = pair_client_over_relay(&relay_a, &pair_a, "laptop-a").await?;
    let client_b = pair_client_over_relay(&relay_b, &pair_b, "laptop-b").await?;

    let (mut ws_a, _noise_a) = open_ready_sleep_session(&relay_a, &client_a).await?;
    let (mut ws_b, mut noise_b) = open_ready_sleep_session(&relay_b, &client_b).await?;

    verify_multi_relay_status_output(&cli_cfg, &relay_a, &relay_b, &client_a, &client_b).await?;

    let start = Instant::now();
    let mut revoke_out = Vec::new();
    run_host_revoke_to(
        &cli_cfg,
        HostRevokeArgs {
            client_id: Some(client_a.client_id.to_string()),
            relay_url: None,
            codes: false,
            all: false,
        },
        &mut revoke_out,
    )
    .await?;
    let closed_res = recv_bin_test(&mut ws_a).await;
    let elapsed = start.elapsed();
    ensure(closed_res.is_err(), "revoked client stream must close")?;
    ensure(
        elapsed < Duration::from_millis(100),
        format!("fast revoke took {}ms (limit 100ms)", elapsed.as_millis()),
    )?;
    relay_a.wait_for_revoked_client(&client_a.client_id).await?;

    send_subframe(&mut ws_b, &mut noise_b, &SubFrame::Unbind).await?;
    relay_b.wait_for_revoked_client(&client_b.client_id).await?;

    daemon.shutdown().await;
    relay_a.stop().await;
    relay_b.stop().await;
    Ok(())
}

async fn verify_multi_relay_status_output(
    cli_cfg: &HostCliConfig,
    relay_a: &TestRelay,
    relay_b: &TestRelay,
    client_a: &PairedClient,
    client_b: &PairedClient,
) -> TestResult {
    let mut text_buf = Vec::new();
    run_host_status_to(cli_cfg, HostStatusArgs { json: false }, &mut text_buf).await?;
    let text = String::from_utf8(text_buf)?;
    ensure(text.contains("RELAYS"), "missing RELAYS table")?;
    ensure(text.contains("CLIENTS"), "missing CLIENTS table")?;
    ensure(
        text.contains(&relay_a.spki_fp.abbreviated()),
        "missing relay A pin",
    )?;
    ensure(
        text.contains(&relay_b.spki_fp.abbreviated()),
        "missing relay B pin",
    )?;
    ensure(
        text.contains(client_a.client_id.as_str()),
        "missing client A",
    )?;
    ensure(
        text.contains(client_b.client_id.as_str()),
        "missing client B",
    )?;

    let mut json_buf = Vec::new();
    run_host_status_to(cli_cfg, HostStatusArgs { json: true }, &mut json_buf).await?;
    let val: serde_json::Value = serde_json::from_slice(&json_buf)?;
    let clients = val
        .get("clients")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing clients array")?;
    ensure_eq(&clients.len(), &2, "status client count")?;
    for item in clients {
        ensure_eq(
            &item.get("state").and_then(serde_json::Value::as_str),
            &Some("connected"),
            "client connected state",
        )?;
        ensure_eq(
            &item
                .get("active_streams")
                .and_then(serde_json::Value::as_u64),
            &Some(1),
            "client active stream count",
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn daemon_restart_offline_revoke_reconcile_and_revoke_codes_all() -> TestResult {
    let sandbox = TestSandbox::new("recon")?;
    let relay = TestRelay::start("tok-rec").await?;
    let cli_cfg = sandbox.cli_config();

    let daemon1 = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let pair1 = login_ipc(&sandbox, &relay, "tok-rec").await?;
    let client1 = pair_client_over_relay(&relay, &pair1, "c1").await?;
    let pair2 = login_ipc(&sandbox, &relay, "tok-rec").await?;
    let client2 = pair_client_over_relay(&relay, &pair2, "c2").await?;
    daemon1.shutdown().await;

    verify_offline_status_and_revoke(&cli_cfg, &client1.client_id).await?;

    let daemon2 = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let reconciles = relay.wait_for_reconcile_count(2).await?;
    let latest = reconciles.last().ok_or("missing latest reconcile")?;
    ensure_eq(
        latest.as_slice(),
        std::slice::from_ref(&client2.client_id),
        "reconcile active_client_ids after offline revoke",
    )?;

    let _pending = login_ipc(&sandbox, &relay, "tok-rec").await?;
    let mut revoke_codes_out = Vec::new();
    run_host_revoke_to(
        &cli_cfg,
        HostRevokeArgs {
            client_id: None,
            relay_url: Some(relay.url.to_string()),
            codes: true,
            all: false,
        },
        &mut revoke_codes_out,
    )
    .await?;
    relay.wait_for_revoke_codes(1).await?;

    let mut revoke_all_out = Vec::new();
    run_host_revoke_to(
        &cli_cfg,
        HostRevokeArgs {
            client_id: None,
            relay_url: None,
            codes: false,
            all: true,
        },
        &mut revoke_all_out,
    )
    .await?;
    relay.wait_for_revoked_client(&client2.client_id).await?;
    let stored = RelaysFile::load_or_empty(&sandbox.config_dir())?;
    ensure(
        stored.relays.is_empty(),
        "relays.json must be empty after revoke --all",
    )?;
    ensure(
        host_identity_path(&sandbox.config_dir()).exists(),
        "host.json must be kept after revoke --all",
    )?;

    daemon2.shutdown().await;
    relay.stop().await;
    Ok(())
}

async fn verify_offline_status_and_revoke(
    cli_cfg: &HostCliConfig,
    client_to_revoke: &ClientId,
) -> TestResult {
    let mut status_buf = Vec::new();
    run_host_status_to(cli_cfg, HostStatusArgs { json: true }, &mut status_buf).await?;
    let status_val: serde_json::Value = serde_json::from_slice(&status_buf)?;
    ensure_eq(
        &status_val
            .get("daemon_running")
            .and_then(serde_json::Value::as_bool),
        &Some(false),
        "offline daemon_running",
    )?;

    let mut revoke_buf = Vec::new();
    run_host_revoke_to(
        cli_cfg,
        HostRevokeArgs {
            client_id: Some(client_to_revoke.to_string()),
            relay_url: None,
            codes: false,
            all: false,
        },
        &mut revoke_buf,
    )
    .await?;
    let out = String::from_utf8(revoke_buf)?;
    ensure(
        out.contains("Revoked offline"),
        "expected offline revoke message",
    )?;
    Ok(())
}

#[tokio::test]
async fn host_auto_reconnects_after_relay_restart_and_revoke_single_relay() -> TestResult {
    let sandbox = TestSandbox::new("reconn")?;
    let cert = generate_self_signed_cert(&["127.0.0.1".to_owned()], 10)?;
    let relay1 = TestRelay::start_with_cert("127.0.0.1:0", "tok-r1", cert.clone()).await?;
    let relay_other = TestRelay::start("tok-r2").await?;
    let bind_addr = relay1.addr.to_string();
    let daemon = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let cli_cfg = sandbox.cli_config();

    let pair1 = login_ipc(&sandbox, &relay1, "tok-r1").await?;
    let client1 = pair_client_over_relay(&relay1, &pair1, "c-reconn").await?;
    let _pair2 = login_ipc(&sandbox, &relay_other, "tok-r2").await?;

    relay1.stop().await;
    tokio::time::sleep(Duration::from_millis(60)).await;

    let relay1_restarted = TestRelay::start_with_cert(&bind_addr, "tok-r1", cert).await?;
    let reconciles = relay1_restarted.wait_for_reconcile_count(1).await?;
    ensure_eq(
        &reconciles.first().map(Vec::as_slice),
        &Some(std::slice::from_ref(&client1.client_id)),
        "reconnected reconcile must include existing client",
    )?;

    let mut out = Vec::new();
    run_host_revoke_to(
        &cli_cfg,
        HostRevokeArgs {
            client_id: None,
            relay_url: Some(relay1_restarted.url.to_string()),
            codes: false,
            all: false,
        },
        &mut out,
    )
    .await?;
    relay1_restarted
        .wait_for_revoked_client(&client1.client_id)
        .await?;
    relay1_restarted.wait_for_revoke_codes(1).await?;

    let stored = RelaysFile::load_or_empty(&sandbox.config_dir())?;
    ensure(
        !stored.relays.contains_key(&relay1_restarted.url),
        "revoked relay must be removed",
    )?;
    ensure(
        stored.relays.contains_key(&relay_other.url),
        "other relay must remain intact",
    )?;

    daemon.shutdown().await;
    relay1_restarted.stop().await;
    relay_other.stop().await;
    Ok(())
}

#[tokio::test]
async fn failed_pair_commit_rolls_back_client_and_notifies_controller() -> TestResult {
    let sandbox = TestSandbox::new("pcommit")?;
    let relay = TestRelay::start("tok-pc").await?;
    if let Ok(mut guard) = relay.state.events.lock() {
        guard.fail_pair_commit = true;
    }
    let daemon = start_test_daemon(&sandbox, PathBuf::from("/bin/cat")).await?;
    let pairing = login_ipc(&sandbox, &relay, "tok-pc").await?;

    let client_id = ClientId::generate()?;
    let (csk, _) = generate_noise_keypair()?;
    let code_hash = sha256_hex(pairing.code.expose().as_bytes());
    let mut ws = relay
        .open_host_stream(StreamKind::Pair, client_id.clone(), Some(code_hash))
        .await?;
    let msg1 = PairMsg1 {
        client_id: client_id.clone(),
        client_name: "rollback-client".to_owned(),
    };
    let (initiator, msg1_bytes) = PairInitiator::start(&csk, &pairing.hpk, &pairing.psk, &msg1)?;
    ws.send(Message::Binary(Bytes::from(msg1_bytes))).await?;
    let msg2_bytes = recv_bin_test(&mut ws).await?;
    let (mut noise, _) = initiator.finish(&msg2_bytes)?;
    send_subframe(&mut ws, &mut noise, &SubFrame::PairAck).await?;

    let err_frame = recv_subframe(&mut ws, &mut noise).await?;
    ensure(
        matches!(err_frame, SubFrame::Error { ref code, .. } if code == "client_revoked"),
        format!("expected client_revoked SubFrame::Error, got {err_frame:?}"),
    )?;

    let stored = RelaysFile::load_or_empty(&sandbox.config_dir())?;
    let entry = stored.relays.get(&relay.url).ok_or("relay entry missing")?;
    ensure(
        !entry.clients.contains_key(&client_id),
        "failed pair_commit must roll back client from relays.json",
    )?;

    daemon.shutdown().await;
    relay.stop().await;
    Ok(())
}

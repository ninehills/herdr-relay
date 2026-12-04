use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use herdr_relay_connect::ConnectError;
use herdr_relay_core::base62::{decode as decode_base62, decode_pairing, encode_pairing};
use herdr_relay_core::crypto::{
    DataInitiator, PairInitiator, PairMsg1, generate_noise_keypair, random_b64url, random_bytes,
    sha256_hex,
};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::protocol::{
    HostControlMsg, HostStreamMsg, HostStreamServerMsg, PATH_HOST_CONTROL, PATH_HOST_STREAM_PREFIX,
    ServerControlMsg, StreamKind,
};
use herdr_relay_core::storage::{RelaysFile, now_unix};
use herdr_relay_core::tls::{build_server_tls_config, generate_self_signed_cert};
use herdr_relay_core::types::{ClientId, SecretBytes32, SecretString, SpkiFingerprint, StreamId};
use herdr_relay_core::ws::{WsStream, WsTransport, recv_json, send_binary, send_json};
use herdr_relay_server::RelayTlsMode;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::{
    TestResult, check, dial_command, extract_pairing_string, host_login_json, loopback_ephemeral,
    make_connect_config, make_host_cli_config, pair_with_name, short_temp_dir, start_host_daemon,
    start_in_process_relay, write_hc_shim,
};

type CapturedFrames = Arc<Mutex<Vec<Vec<u8>>>>;
type StreamWaiters = Arc<Mutex<HashMap<String, oneshot::Sender<WsStream>>>>;

struct WireTapProxy {
    addr: SocketAddr,
    spki_fp: SpkiFingerprint,
    captured_binary: CapturedFrames,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl WireTapProxy {
    async fn start(upstream_addr: SocketAddr) -> TestResult<Self> {
        let listener = TcpListener::bind(loopback_ephemeral()).await?;
        let addr = listener.local_addr()?;
        let cert = generate_self_signed_cert(&[addr.ip().to_string()], 30)?;
        let tls_cfg =
            build_server_tls_config(cert.cert_pem.as_bytes(), cert.key_pem.expose().as_bytes())?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let captured_binary = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(run_proxy_accept_loop(
            listener,
            acceptor,
            upstream_addr,
            Arc::clone(&captured_binary),
            shutdown_rx,
        ));

        Ok(Self {
            addr,
            spki_fp: cert.spki_fp,
            captured_binary,
            shutdown_tx,
            task,
        })
    }

    async fn shutdown(self) {
        let _sent = self.shutdown_tx.send_replace(true);
        self.task.abort();
        drop(self.task.await);
    }
}

async fn run_proxy_accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    upstream_addr: SocketAddr,
    captured: CapturedFrames,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = listener.accept() => res,
        };
        let Ok((tcp, _)) = accepted else {
            continue;
        };
        let acc = acceptor.clone();
        let tap = Arc::clone(&captured);
        tokio::spawn(async move {
            drop(proxy_ws_connection(tcp, acc, upstream_addr, tap).await);
        });
    }
}

async fn forward_and_tap<R, W>(mut rx: R, mut tx: W, captured: CapturedFrames)
where
    R: Stream<Item = Result<Message, WsError>> + Unpin,
    W: Sink<Message, Error = WsError> + Unpin,
{
    while let Some(Ok(msg)) = rx.next().await {
        if let Message::Binary(ref data) = msg {
            captured.lock().await.push(data.to_vec());
        }
        if tx.send(msg).await.is_err() {
            break;
        }
    }
}

async fn proxy_ws_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    upstream_addr: SocketAddr,
    captured: CapturedFrames,
) -> TestResult {
    let tls_stream = acceptor.accept(tcp).await?;
    let mut path = String::new();
    let client_ws = tokio_tungstenite::accept_hdr_async(
        WsTransport::ServerTls(Box::new(tls_stream)),
        |req: &Request, resp: Response| {
            req.uri().path().clone_into(&mut path);
            Ok(resp)
        },
    )
    .await?;

    let upstream_tcp = TcpStream::connect(upstream_addr).await?;
    let uri = format!("ws://{upstream_addr}{path}");
    let (upstream_ws, _) =
        tokio_tungstenite::client_async(uri, WsTransport::Plain(upstream_tcp)).await?;

    let (c_sink, c_stream) = client_ws.split();
    let (u_sink, u_stream) = upstream_ws.split();

    tokio::select! {
        () = forward_and_tap(c_stream, u_sink, Arc::clone(&captured)) => {}
        () = forward_and_tap(u_stream, c_sink, captured) => {}
    }
    Ok(())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_frames_leak_nothing(frames: &[Vec<u8>], forbidden: &[&[u8]]) -> TestResult {
    for frame in frames {
        let leaked = forbidden
            .iter()
            .any(|needle| contains_subslice(frame, needle));
        check(!leaked, "plaintext secret leaked in relayed binary frame")?;
    }
    Ok(())
}

#[tokio::test]
async fn ac3_e2ee_wire_confidentiality_through_proxy_tap() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac3w-")?;
    let token = "tok_ac3_wire_tap";
    let relay = start_in_process_relay(
        tmp.path().join("relay"),
        RelayTlsMode::NoTls,
        Some(SecretString::new(token.to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let proxy = WireTapProxy::start(relay.local_addr()).await?;
    let proxy_url = format!("wss://{}", proxy.addr);
    let hc_bin = write_hc_shim(tmp.path())?;

    let daemon = start_host_daemon(
        tmp.path().join("host"),
        hc_bin.clone(),
        Duration::from_millis(150),
    )
    .await?;
    let host_cli = make_host_cli_config(tmp.path().join("host"));
    let ctrl_cfg = make_connect_config(tmp.path().join("ctrl"), hc_bin);

    let (login_json, _) = host_login_json(
        &host_cli,
        &proxy_url,
        Some(SecretString::new(token.to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pairing_str = extract_pairing_string(&login_json)?;
    let decoded = decode_pairing(&pairing_str)?;
    check(
        decoded.fp == Some(proxy.spki_fp),
        "pairing fp must match TLS proxy SPKI",
    )?;
    let pair_res = pair_with_name(&ctrl_cfg, &pairing_str, Some("e2ee-box"), false).await?;

    let secret_cmd = "printf 'SECRET_STDOUT_9981\\n'; printf 'SECRET_STDERR_7742\\n' >&2; cat";
    let secret_in = b"SECRET_STDIN_FILE_CONTENT_551234567890\n";
    let (code, stdout, stderr) =
        dial_command(&ctrl_cfg, &pair_res.binding_id, secret_cmd, secret_in).await;
    check(
        code == 0
            && stdout == b"SECRET_STDOUT_9981\nSECRET_STDIN_FILE_CONTENT_551234567890\n"
            && stderr == b"SECRET_STDERR_7742\n",
        "decrypted dial output mismatch over wire-tap proxy",
    )?;

    let frames = proxy.captured_binary.lock().await.clone();
    check(!frames.is_empty(), "proxy must have captured binary frames")?;
    assert_frames_leak_nothing(
        &frames,
        &[
            b"SECRET_STDOUT_9981",
            b"SECRET_STDERR_7742",
            b"SECRET_STDIN_FILE_CONTENT_551234567890",
            b"printf",
        ],
    )?;

    daemon.shutdown().await;
    proxy.shutdown().await;
    relay.shutdown().await;
    Ok(())
}

#[derive(Clone)]
struct MaliciousShared {
    acceptor: TlsAcceptor,
    ctrl_rx_slot: Arc<Mutex<Option<mpsc::Receiver<ServerControlMsg>>>>,
    revokes_tx: mpsc::Sender<ClientId>,
    waiters: StreamWaiters,
    code_slot: Arc<Mutex<Option<String>>>,
}

struct MaliciousRelay {
    addr: SocketAddr,
    host_ctrl_tx: mpsc::Sender<ServerControlMsg>,
    host_revokes_rx: mpsc::Receiver<ClientId>,
    stream_waiters: StreamWaiters,
    issued_code_hash: Arc<Mutex<Option<String>>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MaliciousRelay {
    async fn start() -> TestResult<Self> {
        let listener = TcpListener::bind(loopback_ephemeral()).await?;
        let addr = listener.local_addr()?;
        let cert = generate_self_signed_cert(&[addr.ip().to_string()], 30)?;
        let tls_cfg =
            build_server_tls_config(cert.cert_pem.as_bytes(), cert.key_pem.expose().as_bytes())?;
        let (host_ctrl_tx, host_ctrl_rx) = mpsc::channel(16);
        let (revokes_tx, host_revokes_rx) = mpsc::channel(16);
        let stream_waiters: StreamWaiters = Arc::new(Mutex::new(HashMap::new()));
        let issued_code_hash = Arc::new(Mutex::new(None));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let shared = MaliciousShared {
            acceptor: TlsAcceptor::from(tls_cfg),
            ctrl_rx_slot: Arc::new(Mutex::new(Some(host_ctrl_rx))),
            revokes_tx,
            waiters: Arc::clone(&stream_waiters),
            code_slot: Arc::clone(&issued_code_hash),
        };
        let task = tokio::spawn(run_malicious_accept_loop(listener, shared, shutdown_rx));

        Ok(Self {
            addr,
            host_ctrl_tx,
            host_revokes_rx,
            stream_waiters,
            issued_code_hash,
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
        let (tx, rx) = oneshot::channel();
        self.stream_waiters
            .lock()
            .await
            .insert(stream_id.to_string(), tx);
        self.host_ctrl_tx
            .send(ServerControlMsg::OpenStream {
                stream_id,
                host_stream_token: SecretString::new(random_b64url(16)?),
                kind,
                client_id,
                code_hash,
            })
            .await?;
        Ok(tokio::time::timeout(Duration::from_secs(3), rx).await??)
    }

    async fn shutdown(self) {
        let _sent = self.shutdown_tx.send_replace(true);
        self.task.abort();
        drop(self.task.await);
    }
}

async fn run_malicious_accept_loop(
    listener: TcpListener,
    shared: MaliciousShared,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = listener.accept() => res,
        };
        let Ok((tcp, _)) = accepted else {
            continue;
        };
        let state = shared.clone();
        tokio::spawn(async move {
            drop(serve_malicious_conn(tcp, state).await);
        });
    }
}

async fn serve_malicious_conn(tcp: TcpStream, shared: MaliciousShared) -> TestResult {
    let tls = shared.acceptor.accept(tcp).await?;
    let mut path = String::new();
    let mut ws = tokio_tungstenite::accept_hdr_async(
        WsTransport::ServerTls(Box::new(tls)),
        |req: &Request, resp: Response| {
            req.uri().path().clone_into(&mut path);
            Ok(resp)
        },
    )
    .await?;

    if path == PATH_HOST_CONTROL {
        let Some(ctrl_rx) = shared.ctrl_rx_slot.lock().await.take() else {
            return Ok(());
        };
        return run_malicious_control(ws, ctrl_rx, shared.revokes_tx, shared.code_slot).await;
    }
    if let Some(stream_id) = path.strip_prefix(PATH_HOST_STREAM_PREFIX) {
        let _: HostStreamMsg = recv_json(&mut ws, Duration::from_secs(3)).await?;
        send_json(&mut ws, &HostStreamServerMsg::Ready).await?;
        let waiter = shared.waiters.lock().await.remove(stream_id);
        if let Some(tx) = waiter {
            drop(tx.send(ws));
        }
    }
    Ok(())
}

async fn run_malicious_control(
    mut ws: WsStream,
    mut ctrl_rx: mpsc::Receiver<ServerControlMsg>,
    revokes_tx: mpsc::Sender<ClientId>,
    code_slot: Arc<Mutex<Option<String>>>,
) -> TestResult {
    send_json(
        &mut ws,
        &ServerControlMsg::Challenge {
            nonce: random_b64url(32)?,
        },
    )
    .await?;
    let _: HostControlMsg = recv_json(&mut ws, Duration::from_secs(3)).await?;
    send_json(&mut ws, &ServerControlMsg::Registered).await?;

    loop {
        tokio::select! {
            outbound = ctrl_rx.recv() => {
                let Some(msg) = outbound else { break };
                send_json(&mut ws, &msg).await?;
            }
            inbound = ws.next() => {
                let Some(Ok(Message::Text(text))) = inbound else { break };
                let parsed: HostControlMsg = serde_json::from_str(&text)?;
                handle_malicious_host_msg(&mut ws, parsed, &revokes_tx, &code_slot).await?;
            }
        }
    }
    Ok(())
}

async fn handle_malicious_host_msg(
    ws: &mut WsStream,
    msg: HostControlMsg,
    revokes_tx: &mpsc::Sender<ClientId>,
    code_slot: &Arc<Mutex<Option<String>>>,
) -> TestResult {
    match msg {
        HostControlMsg::IssueCode => {
            let code = random_b64url(16)?;
            let code_hash = sha256_hex(code.as_bytes());
            *code_slot.lock().await = Some(code_hash.clone());
            send_json(
                ws,
                &ServerControlMsg::CodeIssued {
                    code: SecretString::new(code),
                    code_hash,
                    exp: now_unix() + 600,
                },
            )
            .await?;
        }
        HostControlMsg::RevokeClient { client_id } => {
            drop(revokes_tx.send(client_id).await);
        }
        HostControlMsg::PairCommit { client_id } => {
            send_json(ws, &ServerControlMsg::PairCommitted { client_id }).await?;
        }
        _ => {}
    }
    Ok(())
}

#[tokio::test]
async fn ac3_malicious_relay_pair_hijack_and_stolen_reconnect_token() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac3m-")?;
    let mut evil = MaliciousRelay::start().await?;
    let relay_url = format!("wss://{}", evil.addr);
    let host_dir = tmp.path().join("host");
    let hc_bin = write_hc_shim(tmp.path())?;

    let daemon = start_host_daemon(host_dir.clone(), hc_bin, Duration::from_millis(150)).await?;
    let host_cli = make_host_cli_config(host_dir.clone());

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay_url,
        Some(SecretString::new("evil-tok".to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pairing = decode_pairing(&extract_pairing_string(&login_json)?)?;
    let code_hash = evil
        .issued_code_hash
        .lock()
        .await
        .clone()
        .ok_or("missing issued code_hash")?;

    let evil_client = ClientId::parse("c_deadbeef11223344")?;
    run_pair_hijack_and_verify_psk_burned(&mut evil, &pairing, &evil_client, &code_hash, &host_dir)
        .await?;

    let authorized_cid =
        pair_legit_client_via_malicious_relay(&host_cli, &relay_url, &evil).await?;
    run_forged_data_stream_attack(&evil, &pairing.hpk, authorized_cid, tmp.path()).await?;

    daemon.shutdown().await;
    evil.shutdown().await;
    Ok(())
}

async fn pair_legit_client_via_malicious_relay(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    relay_url: &str,
    evil: &MaliciousRelay,
) -> TestResult<ClientId> {
    let (login_json, _) = host_login_json(host_cli, relay_url, None, false, "").await?;
    let pairing = decode_pairing(&extract_pairing_string(&login_json)?)?;
    let code_hash = evil
        .issued_code_hash
        .lock()
        .await
        .clone()
        .ok_or("missing second code_hash")?;
    let legit_cid = ClientId::parse("c_cafe000011223344")?;
    let mut ws = evil
        .open_host_stream(StreamKind::Pair, legit_cid.clone(), Some(code_hash))
        .await?;
    let (legit_sk, _) = generate_noise_keypair()?;
    let (initiator, msg1) = PairInitiator::start(
        &legit_sk,
        &pairing.hpk,
        &pairing.psk,
        &PairMsg1 {
            client_id: legit_cid.clone(),
            client_name: "legit-ctrl".to_owned(),
        },
    )?;
    send_binary(&mut ws, msg1).await?;
    let msg2 = herdr_relay_core::ws::recv_binary(&mut ws, Duration::from_secs(3)).await?;
    let (mut noise, _) = initiator.finish(&msg2)?;
    let ack = noise.encrypt(&herdr_relay_core::protocol::SubFrame::PairAck.encode()?)?;
    send_binary(&mut ws, ack).await?;
    tokio::time::sleep(Duration::from_millis(120)).await;
    Ok(legit_cid)
}

async fn run_pair_hijack_and_verify_psk_burned(
    evil: &mut MaliciousRelay,
    pairing: &herdr_relay_core::types::PairingPayload,
    evil_client: &ClientId,
    code_hash: &str,
    host_dir: &Path,
) -> TestResult {
    let mut pair_ws = evil
        .open_host_stream(
            StreamKind::Pair,
            evil_client.clone(),
            Some(code_hash.to_owned()),
        )
        .await?;
    let (evil_sk, _) = generate_noise_keypair()?;
    let wrong_psk = SecretBytes32::new(random_bytes::<32>()?);
    let (_, forged_msg1) = PairInitiator::start(
        &evil_sk,
        &pairing.hpk,
        &wrong_psk,
        &PairMsg1 {
            client_id: evil_client.clone(),
            client_name: "attacker".to_owned(),
        },
    )?;
    send_binary(&mut pair_ws, forged_msg1).await?;

    let revoked = tokio::time::timeout(Duration::from_secs(3), evil.host_revokes_rx.recv())
        .await?
        .ok_or("expected host to send RevokeClient after failed pair")?;
    check(
        revoked == *evil_client,
        "host must revoke hijacked pair client_id",
    )?;
    verify_host_has_zero_clients(host_dir)?;

    let burned_cid = ClientId::parse("c_badd000011223344")?;
    evil.host_ctrl_tx
        .send(ServerControlMsg::OpenStream {
            stream_id: StreamId::generate()?,
            host_stream_token: SecretString::new(random_b64url(16)?),
            kind: StreamKind::Pair,
            client_id: burned_cid.clone(),
            code_hash: Some(code_hash.to_owned()),
        })
        .await?;
    let burned_revoked = tokio::time::timeout(Duration::from_secs(3), evil.host_revokes_rx.recv())
        .await?
        .ok_or("expected host to immediately revoke second attempt on burned psk")?;
    check(
        burned_revoked == burned_cid,
        "second pair attempt on burned psk must be immediately rejected",
    )?;
    verify_host_has_zero_clients(host_dir)
}

async fn run_forged_data_stream_attack(
    evil: &MaliciousRelay,
    hpk: &herdr_relay_core::types::KeyBytes32,
    client_id: ClientId,
    root: &Path,
) -> TestResult {
    let sentinel = root.join("must-not-exist");
    let mut data_ws = evil
        .open_host_stream(StreamKind::Data, client_id, None)
        .await?;
    let (attacker_sk, _) = generate_noise_keypair()?;
    let (_, forged_data_msg1) = DataInitiator::start(&attacker_sk, hpk)?;
    send_binary(&mut data_ws, forged_data_msg1).await?;
    let reply = tokio::time::timeout(Duration::from_secs(3), data_ws.next()).await?;
    let closed_or_rejected = !matches!(reply, Some(Ok(Message::Binary(_))));
    check(
        closed_or_rejected,
        "host must close stream without sending Noise_IK Msg2 to wrong csk",
    )?;
    check(
        !sentinel.exists(),
        "forged Noise_IK without csk must spawn zero local processes",
    )
}

fn verify_host_has_zero_clients(host_dir: &Path) -> TestResult {
    let relays = RelaysFile::load_or_empty(host_dir)?;
    let total: usize = relays.relays.values().map(|e| e.clients.len()).sum();
    check(
        total == 0,
        "malicious pair must leave zero authorized clients",
    )
}

#[tokio::test]
async fn ac4_base62_one_time_race_and_expiry() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac4-")?;
    let token = "tok_ac4_race";
    let relay = start_in_process_relay(
        tmp.path().join("relay1"),
        RelayTlsMode::Auto,
        Some(SecretString::new(token.to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let hc_bin = write_hc_shim(tmp.path())?;
    let daemon = start_host_daemon(
        tmp.path().join("host"),
        hc_bin.clone(),
        Duration::from_millis(150),
    )
    .await?;
    let host_cli = make_host_cli_config(tmp.path().join("host"));

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay.ws_url_string(),
        Some(SecretString::new(token.to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pairing_str = extract_pairing_string(&login_json)?;
    verify_base62_json_shape(&pairing_str)?;

    let ctrl_a = make_connect_config(tmp.path().join("ctrl-a"), hc_bin.clone());
    let ctrl_b = make_connect_config(tmp.path().join("ctrl-b"), hc_bin.clone());
    let (res_a, res_b) = tokio::join!(
        pair_with_name(&ctrl_a, &pairing_str, Some("race-a"), false),
        pair_with_name(&ctrl_b, &pairing_str, Some("race-b"), false),
    );
    let (ok_count, invalid_err) = match (res_a, res_b) {
        (Ok(_), Err(err)) | (Err(err), Ok(_)) => (1_usize, Some(err)),
        (Ok(_), Ok(_)) => (2, None),
        (Err(e1), Err(e2)) => {
            return Err(format!("both concurrent pairs failed: {e1} | {e2}").into());
        }
    };
    check(ok_count == 1, "strictly 1 concurrent pair must succeed")?;
    let loser = invalid_err.ok_or("missing losing pair error")?;
    check(
        loser.error_code() == Some(ErrorCode::CodeInvalid),
        &format!("concurrent loser must get code_invalid, got {loser}"),
    )?;

    verify_code_expiry(&host_cli, tmp.path(), &hc_bin).await?;

    daemon.shutdown().await;
    relay.shutdown().await;
    Ok(())
}

fn verify_base62_json_shape(pairing_str: &str) -> TestResult {
    let raw = decode_base62(pairing_str)?;
    let parsed: Value = serde_json::from_slice(&raw)?;
    check(parsed.get("v").and_then(Value::as_u64) == Some(1), "v == 1")?;
    for key in ["url", "fp", "code", "hpk", "psk", "host", "exp"] {
        check(
            parsed.get(key).is_some(),
            &format!("decoded Base62 JSON missing '{key}'"),
        )?;
    }
    let fp = parsed.get("fp").and_then(Value::as_str).unwrap_or("");
    check(fp.len() == 64, "decoded fp must be 64-hex")?;
    Ok(())
}

async fn verify_code_expiry(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    root: &Path,
    hc_bin: &Path,
) -> TestResult {
    let short_relay = start_in_process_relay(
        root.join("relay-exp"),
        RelayTlsMode::Auto,
        Some(SecretString::new("tok_exp".to_owned())),
        Duration::from_secs(1),
    )
    .await?;
    let relay_url = short_relay.ws_url_string();
    let (login_one, _) = host_login_json(
        host_cli,
        &relay_url,
        Some(SecretString::new("tok_exp".to_owned())),
        true,
        "y\n",
    )
    .await?;
    let (login_two, _) = host_login_json(host_cli, &relay_url, None, false, "").await?;
    let expired_str = extract_pairing_string(&login_one)?;
    let mut bumped_payload = decode_pairing(&extract_pairing_string(&login_two)?)?;
    tokio::time::sleep(Duration::from_millis(1250)).await;

    let ctrl_exp = make_connect_config(root.join("ctrl-exp"), hc_bin.to_path_buf());
    let local_exp = pair_with_name(&ctrl_exp, &expired_str, Some("exp-local"), false).await;
    check(
        local_exp.as_ref().err().and_then(ConnectError::error_code) == Some(ErrorCode::CodeExpired),
        &format!("expired pairing must fail with code_expired, got {local_exp:?}"),
    )?;

    bumped_payload.exp = now_unix() + 600;
    let bumped = encode_pairing(&bumped_payload)?;
    let server_exp = pair_with_name(&ctrl_exp, &bumped, Some("exp-srv"), false).await;
    check(
        server_exp.as_ref().err().and_then(ConnectError::error_code)
            == Some(ErrorCode::CodeExpired),
        &format!("server must return code_expired, got {server_exp:?}"),
    )?;

    short_relay.shutdown().await;
    Ok(())
}

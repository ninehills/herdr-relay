use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_connect::{
    ConnectConfig, ConnectError, ConnectStatusReport, PairOptions, PairResult, build_via_target,
    collect_connect_status, dial_with_io, extract_binding_id_from_via_target, format_pair_result,
    format_status_report, hc_machine_login, hc_machine_ls, hc_machine_rename, hc_machine_rm,
    pair_machine, run_connect_rename, run_connect_rm,
};
use herdr_relay_core::base62::encode_pairing;
use herdr_relay_core::crypto::{
    DataResponder, PairMsg2, PairResponder, generate_noise_keypair, random_b64url, random_bytes,
};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::logging::LogConfig;
use herdr_relay_core::protocol::{
    ClientStreamMsg, ClientStreamServerMsg, PATH_CLIENT_STREAM, PATH_PAIR, PairClientMsg,
    PairServerMsg, SubFrame, WS_CLOSE_AUTH_FAILED, chunk_subframes,
};
use herdr_relay_core::storage::{
    BindingFile, STORAGE_VERSION, binding_path, bindings_dir, list_bindings, now_unix,
};
use herdr_relay_core::tls::{
    build_server_tls_config, generate_self_signed_cert, install_crypto_provider,
};
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, KeyBytes32, PAIRING_VERSION, PairingPayload, RelayUrl,
    SecretBytes32, SecretString, SpkiFingerprint,
};
use herdr_relay_core::ws::{
    WsHeartbeatConfig, WsLimits, WsStream, WsTransport, close_frame, recv_binary, recv_json,
    send_binary, send_json,
};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn check(cond: bool, msg: &str) -> TestResult {
    if !cond {
        return Err(msg.to_owned().into());
    }
    Ok(())
}

fn test_limits() -> WsLimits {
    WsLimits::new(128 * 1024, 128 * 1024)
}

fn test_heartbeat() -> WsHeartbeatConfig {
    WsHeartbeatConfig::new(Duration::from_secs(25), Duration::from_secs(15))
}

fn make_config(config_dir: PathBuf, hc_bin: PathBuf, self_exe: PathBuf) -> ConnectConfig {
    let log_path = config_dir.join("logs").join("connect.log");
    ConnectConfig {
        config_dir,
        hc_bin,
        self_exe,
        connect_timeout: Duration::from_secs(5),
        heartbeat: test_heartbeat(),
        ws_limits: test_limits(),
        pair_timeout: Duration::from_secs(5),
        unbind_timeout: Duration::from_secs(2),
        log: LogConfig {
            path: log_path,
            max_bytes: 1024 * 1024,
            max_files: 3,
            mirror_stderr: false,
        },
    }
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(unix)]
fn write_hc_harness(
    dir: &Path,
    log_path: &Path,
    state_file: &Path,
    login_state: &str,
) -> TestResult<PathBuf> {
    let hc_path = dir.join("hc-harness.sh");
    let script = format!(
        "#!/bin/sh\n\
         echo \"$*\" >> '{}'\n\
         STATE_FILE='{}'\n\
         STATE_DIR=\"${{STATE_FILE}}.d\"\n\
         LOGIN_STATE='{}'\n\
         FAIL_ADD=\"${{STATE_FILE}}.fail_add\"\n\
         mkdir -p \"$STATE_DIR\"\n\
         sync_file() {{\n\
           printf '{{\"machines\":[' > \"$STATE_FILE\"\n\
           first=1\n\
           for f in \"$STATE_DIR\"/*.json; do\n\
             [ -f \"$f\" ] || continue\n\
             if [ \"$first\" = 0 ]; then printf ',' >> \"$STATE_FILE\"; fi\n\
             first=0\n\
             cat \"$f\" >> \"$STATE_FILE\"\n\
           done\n\
           printf ']}}\\n' >> \"$STATE_FILE\"\n\
         }}\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"ls\" ]; then\n\
           if [ -f \"$STATE_FILE\" ]; then\n\
             cat \"$STATE_FILE\"\n\
           else\n\
             echo '{{\"machines\":[]}}'\n\
           fi\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"add\" ]; then\n\
           if [ -f \"$FAIL_ADD\" ]; then\n\
             echo '{{\"kind\":\"add_failed\",\"message\":\"injected add failure\"}}' >&2\n\
             exit 1\n\
           fi\n\
           NAME=\"$4\"\n\
           VIA=\"$6\"\n\
           printf '{{\"name\":\"%s\",\"state\":\"connected\",\"via\":true,\"target\":\"%s\",\"id\":\"0123456789abcdef0123456789abcdef\",\"host\":\"devbox\",\"version\":\"0.1.23\"}}' \"$NAME\" \"$VIA\" > \"$STATE_DIR/$NAME.json\"\n\
           sync_file\n\
           printf '{{\"name\":\"%s\",\"via\":true,\"target\":\"%s\",\"id\":\"0123456789abcdef0123456789abcdef\",\"host\":\"devbox\",\"version\":\"0.1.23\"}}\\n' \"$NAME\" \"$VIA\"\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"rename\" ]; then\n\
           OLD=\"$3\"\n\
           NEW=\"$4\"\n\
           if [ -f \"$STATE_DIR/$OLD.json\" ]; then\n\
             sed \"s/\\\"name\\\":\\\"$OLD\\\"/\\\"name\\\":\\\"$NEW\\\"/\" \"$STATE_DIR/$OLD.json\" > \"$STATE_DIR/$NEW.json\"\n\
             rm -f \"$STATE_DIR/$OLD.json\"\n\
             sync_file\n\
             printf '{{\"name\":\"%s\"}}\\n' \"$NEW\"\n\
             exit 0\n\
           fi\n\
           echo '{{\"kind\":\"machine_unknown\",\"message\":\"unknown machine\"}}' >&2\n\
           exit 4\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"rm\" ]; then\n\
           NAME=\"$3\"\n\
           if [ -f \"$STATE_DIR/$NAME.json\" ]; then\n\
             rm -f \"$STATE_DIR/$NAME.json\"\n\
             sync_file\n\
             printf '{{\"removed\":\"%s\"}}\\n' \"$NAME\"\n\
             exit 0\n\
           fi\n\
           if [ -f \"$STATE_FILE\" ] && grep -q \"\\\"name\\\":\\\"$NAME\\\"\" \"$STATE_FILE\"; then\n\
             echo '{{\"machines\":[]}}' > \"$STATE_FILE\"\n\
             printf '{{\"removed\":\"%s\"}}\\n' \"$NAME\"\n\
             exit 0\n\
           fi\n\
           echo '{{\"kind\":\"machine_unknown\",\"message\":\"unknown machine\"}}' >&2\n\
           exit 4\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"login\" ]; then\n\
           NAME=\"$3\"\n\
           printf '{{\"name\":\"%s\",\"state\":\"%s\",\"via\":true,\"target\":\"via\",\"id\":\"0123456789abcdef0123456789abcdef\",\"host\":\"devbox\",\"version\":\"0.1.23\"}}\\n' \"$NAME\" \"$LOGIN_STATE\"\n\
           exit 0\n\
         fi\n\
         echo 'unsupported args' >&2\n\
         exit 1\n",
        log_path.display(),
        state_file.display(),
        login_state,
    );
    write_executable_script(&hc_path, &script)?;
    Ok(hc_path)
}

#[derive(Clone)]
enum StreamBehavior {
    Echo { exit_code: i32, stderr_text: String },
    ImmediateOutputExit { stdout_text: String, exit_code: i32 },
    RelayError(ErrorCode),
    RejectNoiseBeforeMsg2,
    CloseCleanBeforeMsg2,
    DropSocketBeforeMsg2,
    ObserveUnbind,
    OfflineThenRevokeSelf,
    DropPongs,
    SendHostMetaThenEcho { new_host_name: String },
}

struct TestRelayState {
    host_id: HostId,
    host_noise_sk: SecretBytes32,
    host_noise_pk: KeyBytes32,
    expected_code: String,
    expected_psk: SecretBytes32,
    host_name: String,
    pair_hits: AtomicUsize,
    pair_error: Option<ErrorCode>,
    drop_before_pair_committed: AtomicBool,
    paired_cpk: Mutex<Option<KeyBytes32>>,
    paired_client_id: Mutex<Option<ClientId>>,
    stream_behavior: Mutex<StreamBehavior>,
    observed_open_cmd: Mutex<Option<String>>,
    observed_unbind: AtomicUsize,
    observed_revoke_self: AtomicUsize,
    observed_client_pong: AtomicUsize,
}

impl TestRelayState {
    fn new(stream_behavior: StreamBehavior) -> Result<Arc<Self>, CoreError> {
        let (noise_secret, noise_public) = generate_noise_keypair()?;
        let host_id = HostId::from_hash_prefix(&random_bytes::<16>()?);
        let expected_code = random_b64url(16)?;
        let expected_psk = SecretBytes32::generate()?;
        Ok(Arc::new(Self {
            host_id,
            host_noise_sk: noise_secret,
            host_noise_pk: noise_public,
            expected_code,
            expected_psk,
            host_name: "remote-devbox".to_owned(),
            pair_hits: AtomicUsize::new(0),
            pair_error: None,
            drop_before_pair_committed: AtomicBool::new(false),
            paired_cpk: Mutex::new(None),
            paired_client_id: Mutex::new(None),
            stream_behavior: Mutex::new(stream_behavior),
            observed_open_cmd: Mutex::new(None),
            observed_unbind: AtomicUsize::new(0),
            observed_revoke_self: AtomicUsize::new(0),
            observed_client_pong: AtomicUsize::new(0),
        }))
    }
}

struct TestRelayServer {
    addr: SocketAddr,
    spki_fp: SpkiFingerprint,
    state: Arc<TestRelayState>,
    task: tokio::task::JoinHandle<()>,
}

impl TestRelayServer {
    fn relay_url(&self) -> Result<RelayUrl, CoreError> {
        RelayUrl::parse(&format!("wss://127.0.0.1:{}", self.addr.port()))
    }

    fn pairing_string(
        &self,
        fp: Option<SpkiFingerprint>,
        host: &str,
        exp: i64,
    ) -> Result<String, CoreError> {
        let payload = PairingPayload {
            v: PAIRING_VERSION,
            url: self.relay_url()?,
            fp,
            code: SecretString::new(self.state.expected_code.clone()),
            hpk: self.state.host_noise_pk,
            psk: self.state.expected_psk.clone(),
            host: host.to_owned(),
            exp,
        };
        encode_pairing(&payload)
    }

    fn stop(self) {
        self.task.abort();
    }
}

async fn accept_ws_with_path(
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
) -> Result<(WsStream, String), Box<dyn std::error::Error + Send + Sync>> {
    let tls = acceptor.accept(tcp).await?;
    let transport = WsTransport::ServerTls(Box::new(tls));
    let mut captured_path = String::new();
    let ws = tokio_tungstenite::accept_hdr_async_with_config(
        transport,
        |req: &Request, resp: Response| {
            req.uri().path().clone_into(&mut captured_path);
            Ok(resp)
        },
        Some(test_limits().to_tungstenite_config()),
    )
    .await?;
    Ok((ws, captured_path))
}

async fn handle_pair_ws(mut ws: WsStream, state: Arc<TestRelayState>) -> TestResult {
    state.pair_hits.fetch_add(1, Ordering::SeqCst);
    let PairClientMsg::Pair { code } = recv_json(&mut ws, Duration::from_secs(5)).await?;
    if let Some(err_code) = state.pair_error {
        let msg = PairServerMsg::Error {
            code: err_code,
            message: "injected pair error".to_owned(),
        };
        send_json(&mut ws, &msg).await?;
        drop(ws.close(None).await);
        return Ok(());
    }
    if code.expose() != state.expected_code {
        let msg = PairServerMsg::Error {
            code: ErrorCode::CodeInvalid,
            message: "invalid code".to_owned(),
        };
        send_json(&mut ws, &msg).await?;
        drop(ws.close(None).await);
        return Ok(());
    }

    let client_id = ClientId::generate()?;
    let reconnect_token = SecretString::new(random_b64url(24)?);
    let ready = PairServerMsg::PairReady {
        host_id: state.host_id.clone(),
        client_id: client_id.clone(),
        reconnect_token,
    };
    send_json(&mut ws, &ready).await?;

    let msg1_bytes = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    let (responder, cpk, msg1) =
        PairResponder::read_msg1(&state.host_noise_sk, &state.expected_psk, &msg1_bytes)?;
    check(msg1.client_id == client_id, "pair msg1 client_id mismatch")?;

    let msg2 = PairMsg2 {
        host_name: state.host_name.clone(),
    };
    let (mut noise, msg2_bytes) = responder.write_msg2(&msg2)?;
    send_binary(&mut ws, msg2_bytes).await?;

    let ack_ct = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    let ack_plain = noise.decrypt(&ack_ct)?;
    check(
        SubFrame::decode(&ack_plain)? == SubFrame::PairAck,
        "expected PairAck",
    )?;
    if state.drop_before_pair_committed.load(Ordering::SeqCst) {
        drop(ws.close(None).await);
        return Ok(());
    }
    *state.paired_cpk.lock().await = Some(cpk);
    *state.paired_client_id.lock().await = Some(client_id);
    let committed_ct = noise.encrypt(&SubFrame::PairCommitted.encode()?)?;
    send_binary(&mut ws, committed_ct).await?;
    drop(ws.close(None).await);
    Ok(())
}

async fn run_echo_session(
    mut ws: WsStream,
    mut noise: herdr_relay_core::crypto::NoiseSession,
    state: Arc<TestRelayState>,
    exit_code: i32,
    stderr_text: String,
) -> TestResult {
    let open_ct = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    let open_frame = SubFrame::decode(&noise.decrypt(&open_ct)?)?;
    let SubFrame::Open { cmd } = open_frame else {
        return Err("expected Open subframe".into());
    };
    *state.observed_open_cmd.lock().await = Some(cmd);

    send_json_or_ping(&mut ws).await?;

    let mut received = Vec::new();
    while let Some(Ok(frame)) = ws.next().await {
        match frame {
            Message::Binary(ct) => match SubFrame::decode(&noise.decrypt(&ct)?)? {
                SubFrame::Stdin(data) => received.extend_from_slice(&data),
                SubFrame::EofStdin => break,
                _ => {}
            },
            Message::Pong(_) => {
                state.observed_client_pong.fetch_add(1, Ordering::SeqCst);
            }
            Message::Ping(data) => ws.send(Message::Pong(data)).await?,
            Message::Close(_) => break,
            Message::Text(_) | Message::Frame(_) => {}
        }
    }

    if !stderr_text.is_empty() {
        let ct = noise.encrypt(&SubFrame::Stderr(Bytes::from(stderr_text)).encode()?)?;
        send_binary(&mut ws, ct).await?;
    }
    for chunk in chunk_subframes(&received, SubFrame::Stdout) {
        let ct = noise.encrypt(&chunk.encode()?)?;
        send_binary(&mut ws, ct).await?;
    }
    let exit_ct = noise.encrypt(&SubFrame::Exit(exit_code).encode()?)?;
    send_binary(&mut ws, exit_ct).await?;
    drop(ws.close(None).await);
    Ok(())
}

async fn send_json_or_ping(ws: &mut WsStream) -> TestResult {
    ws.send(Message::Ping(Bytes::from_static(b"hb"))).await?;
    Ok(())
}

async fn run_unbind_session(
    mut ws: WsStream,
    mut noise: herdr_relay_core::crypto::NoiseSession,
    state: Arc<TestRelayState>,
) -> TestResult {
    let ct = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    if SubFrame::decode(&noise.decrypt(&ct)?)? == SubFrame::Unbind {
        state.observed_unbind.fetch_add(1, Ordering::SeqCst);
    }
    drop(ws.close(None).await);
    Ok(())
}

async fn run_drop_pongs_session(
    mut ws: WsStream,
    mut noise: herdr_relay_core::crypto::NoiseSession,
) -> TestResult {
    let open_ct = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    let _ = SubFrame::decode(&noise.decrypt(&open_ct)?)?;
    // Hold the socket open without polling tungstenite so no Pong is sent.
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(ws);
    Ok(())
}

async fn send_stream_error(ws: &mut WsStream, code: ErrorCode, msg: &str) -> TestResult {
    let err = ClientStreamServerMsg::Error {
        code,
        message: msg.to_owned(),
    };
    send_json(ws, &err).await?;
    drop(ws.close(None).await);
    Ok(())
}

async fn run_immediate_exit_session(
    mut ws: WsStream,
    mut noise: herdr_relay_core::crypto::NoiseSession,
    stdout_text: String,
    exit_code: i32,
) -> TestResult {
    let open_ct = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    let _ = SubFrame::decode(&noise.decrypt(&open_ct)?)?;
    if !stdout_text.is_empty() {
        let ct = noise.encrypt(&SubFrame::Stdout(Bytes::from(stdout_text)).encode()?)?;
        send_binary(&mut ws, ct).await?;
    }
    let exit_ct = noise.encrypt(&SubFrame::Exit(exit_code).encode()?)?;
    send_binary(&mut ws, exit_ct).await?;
    drop(ws.close(None).await);
    Ok(())
}

async fn run_post_handshake_behavior(
    mut ws: WsStream,
    mut noise: herdr_relay_core::crypto::NoiseSession,
    state: Arc<TestRelayState>,
    behavior: StreamBehavior,
) -> TestResult {
    match behavior {
        StreamBehavior::Echo {
            exit_code,
            stderr_text,
        } => run_echo_session(ws, noise, state, exit_code, stderr_text).await,
        StreamBehavior::ImmediateOutputExit {
            stdout_text,
            exit_code,
        } => run_immediate_exit_session(ws, noise, stdout_text, exit_code).await,
        StreamBehavior::ObserveUnbind => run_unbind_session(ws, noise, state).await,
        StreamBehavior::DropPongs => run_drop_pongs_session(ws, noise).await,
        StreamBehavior::SendHostMetaThenEcho { new_host_name } => {
            let ct = noise.encrypt(
                &SubFrame::HostMeta {
                    host_name: new_host_name,
                }
                .encode()?,
            )?;
            send_binary(&mut ws, ct).await?;
            run_echo_session(ws, noise, state, 0, String::new()).await
        }
        StreamBehavior::RelayError(_)
        | StreamBehavior::RejectNoiseBeforeMsg2
        | StreamBehavior::CloseCleanBeforeMsg2
        | StreamBehavior::DropSocketBeforeMsg2
        | StreamBehavior::OfflineThenRevokeSelf => Ok(()),
    }
}

async fn handle_pre_handshake_behavior(
    ws: &mut WsStream,
    behavior: &StreamBehavior,
) -> Option<TestResult> {
    match behavior {
        StreamBehavior::RelayError(code) => {
            Some(send_stream_error(ws, *code, &format!("simulated {code}")).await)
        }
        StreamBehavior::OfflineThenRevokeSelf => {
            Some(send_stream_error(ws, ErrorCode::HostOffline, "host offline").await)
        }
        StreamBehavior::Echo { .. }
        | StreamBehavior::ImmediateOutputExit { .. }
        | StreamBehavior::RejectNoiseBeforeMsg2
        | StreamBehavior::CloseCleanBeforeMsg2
        | StreamBehavior::DropSocketBeforeMsg2
        | StreamBehavior::ObserveUnbind
        | StreamBehavior::DropPongs
        | StreamBehavior::SendHostMetaThenEcho { .. } => None,
    }
}

async fn handle_msg1_behavior(ws: &mut WsStream, behavior: &StreamBehavior) -> bool {
    match behavior {
        StreamBehavior::RejectNoiseBeforeMsg2 => {
            drop(
                ws.send(close_frame(WS_CLOSE_AUTH_FAILED, "auth_failed"))
                    .await,
            );
            true
        }
        StreamBehavior::CloseCleanBeforeMsg2 => {
            drop(ws.close(None).await);
            true
        }
        StreamBehavior::DropSocketBeforeMsg2 => true,
        _ => false,
    }
}

async fn handle_client_stream_ws(mut ws: WsStream, state: Arc<TestRelayState>) -> TestResult {
    let msg: ClientStreamMsg = recv_json(&mut ws, Duration::from_secs(5)).await?;
    if matches!(msg, ClientStreamMsg::RevokeSelf { .. }) {
        state.observed_revoke_self.fetch_add(1, Ordering::SeqCst);
        send_json(&mut ws, &ClientStreamServerMsg::Ready).await?;
        drop(ws.close(None).await);
        return Ok(());
    }

    let behavior = state.stream_behavior.lock().await.clone();
    if let Some(res) = handle_pre_handshake_behavior(&mut ws, &behavior).await {
        return res;
    }

    send_json(&mut ws, &ClientStreamServerMsg::Ready).await?;
    let msg1 = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    if handle_msg1_behavior(&mut ws, &behavior).await {
        return Ok(());
    }

    let cpk = state
        .paired_cpk
        .lock()
        .await
        .ok_or("missing paired cpk in test state")?;
    let (noise, msg2) = DataResponder::accept(&state.host_noise_sk, &cpk, &msg1)?;
    send_binary(&mut ws, msg2).await?;
    run_post_handshake_behavior(ws, noise, state, behavior).await
}

async fn handle_test_connection(
    tcp: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
    state: Arc<TestRelayState>,
) {
    let Ok((ws, path)) = accept_ws_with_path(tcp, acceptor).await else {
        return;
    };
    if path == PATH_PAIR {
        drop(handle_pair_ws(ws, state).await);
    } else if path == PATH_CLIENT_STREAM {
        drop(handle_client_stream_ws(ws, state).await);
    }
}

async fn start_test_relay(state: Arc<TestRelayState>) -> TestResult<TestRelayServer> {
    install_crypto_provider();
    let cert = generate_self_signed_cert(&["127.0.0.1".to_owned()], 7)?;
    let tls_cfg =
        build_server_tls_config(cert.cert_pem.as_bytes(), cert.key_pem.expose().as_bytes())?;
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let server_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(handle_test_connection(
                tcp,
                acceptor.clone(),
                Arc::clone(&server_state),
            ));
        }
    });

    Ok(TestRelayServer {
        addr,
        spki_fp: cert.spki_fp,
        state,
        task,
    })
}

async fn make_saved_binding(
    config_dir: &Path,
    relay: &TestRelayServer,
    machine_name: &str,
    fp: Option<SpkiFingerprint>,
) -> TestResult<BindingFile> {
    let (csk, cpk) = generate_noise_keypair()?;
    let client_id = ClientId::generate()?;
    *relay.state.paired_cpk.lock().await = Some(cpk);
    *relay.state.paired_client_id.lock().await = Some(client_id.clone());

    let binding = BindingFile {
        v: STORAGE_VERSION,
        binding_id: BindingId::generate()?,
        machine_name: machine_name.to_owned(),
        host_name: relay.state.host_name.clone(),
        relay_url: relay.relay_url()?,
        relay_fp: fp,
        host_id: relay.state.host_id.clone(),
        hpk: relay.state.host_noise_pk,
        client_id,
        csk,
        reconnect_token: SecretString::new(random_b64url(24)?),
        created_at: now_unix(),
    };
    binding.save(config_dir)?;
    Ok(binding)
}

#[cfg(unix)]
#[tokio::test]
async fn via_target_posix_quoting_executes_cleanly_under_sh() -> TestResult {
    let tmp = TempDir::new()?;
    let tricky_dir = tmp.path().join("o'reilly dir");
    let exe_path = tricky_dir.join("herdr-relay");
    write_executable_script(
        &exe_path,
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n",
    )?;

    let binding_id = BindingId::generate()?;
    let via = build_via_target(&exe_path, &binding_id);
    check(
        via.contains(binding_id.as_str()),
        "via must include binding_id",
    )?;

    let remote_cmd = "sh -c 'exec \"$p\" connect'";
    let shell_cmd = format!("{via} \"$1\"");
    let output = tokio::process::Command::new("/bin/sh")
        .args(["-c", &shell_cmd, "_", remote_cmd])
        .output()
        .await?;
    check(output.status.success(), "sh -c via invocation must succeed")?;
    let stdout = String::from_utf8(output.stdout)?;
    let lines: Vec<&str> = stdout.lines().collect();
    check(
        lines == vec!["connect", "dial", binding_id.as_str(), remote_cmd],
        &format!("unexpected argv lines: {lines:?}"),
    )?;
    Ok(())
}

fn plain_pair_opts(name: Option<&str>, replace: bool, is_tty: bool) -> PairOptions {
    PairOptions {
        name: name.map(str::to_owned),
        replace,
        is_tty,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn pair_prechecks_and_code_invalid() -> TestResult {
    let tmp = TempDir::new()?;
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &tmp.path().join("hc-state.json"),
        "connected",
    )?;
    let config = make_config(
        tmp.path().join("cfg"),
        hc_bin,
        PathBuf::from("/opt/herdr-relay"),
    );
    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;

    let expired = server.pairing_string(Some(server.spki_fp), "Dev Box!", now_unix() - 10)?;
    let exp_err = pair_machine(&config, &expired, &plain_pair_opts(None, false, false)).await;
    check(
        matches!(exp_err, Err(ref e) if e.error_code() == Some(ErrorCode::CodeExpired)),
        "expired pairing string must fail with CodeExpired",
    )?;

    let valid = server.pairing_string(Some(server.spki_fp), "Dev Box!", now_unix() + 600)?;
    let name_err = pair_machine(&config, &valid, &plain_pair_opts(Some("t1"), false, false)).await;
    check(
        matches!(name_err, Err(ConnectError::InvalidMachineName(_))),
        "invalid --name must be rejected",
    )?;
    check(
        state.pair_hits.load(Ordering::SeqCst) == 0,
        "prechecks must not hit relay",
    )?;

    let bad_code = encode_pairing(&PairingPayload {
        v: PAIRING_VERSION,
        url: server.relay_url()?,
        fp: Some(server.spki_fp),
        code: SecretString::new("wrong-code".to_owned()),
        hpk: state.host_noise_pk,
        psk: state.expected_psk.clone(),
        host: "devbox".to_owned(),
        exp: now_unix() + 600,
    })?;
    let code_err = pair_machine(&config, &bad_code, &plain_pair_opts(None, false, false)).await;
    check(
        matches!(code_err, Err(ref e) if e.error_code() == Some(ErrorCode::CodeInvalid)),
        "relay code_invalid must propagate",
    )?;

    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pair_strict_tls_spki_pinning_and_webpki_rejection() -> TestResult {
    let tmp = TempDir::new()?;
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &tmp.path().join("hc-state.json"),
        "connected",
    )?;
    let config = make_config(
        tmp.path().join("cfg"),
        hc_bin,
        PathBuf::from("/opt/herdr-relay"),
    );
    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;

    let wrong_fp = SpkiFingerprint::from_bytes(random_bytes::<32>()?);
    let wrong_str = server.pairing_string(Some(wrong_fp), "devbox", now_unix() + 600)?;
    let wrong_err = pair_machine(&config, &wrong_str, &plain_pair_opts(None, false, false)).await;
    check(
        matches!(wrong_err, Err(ConnectError::Core(CoreError::Tls(_)))),
        "SPKI mismatch must fail at TLS layer",
    )?;

    let webpki_str = server.pairing_string(None, "devbox", now_unix() + 600)?;
    let webpki_err = pair_machine(&config, &webpki_str, &plain_pair_opts(None, false, false)).await;
    check(
        matches!(webpki_err, Err(ConnectError::Core(CoreError::Tls(_)))),
        "WebPKI mode must reject self-signed cert",
    )?;

    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pair_happy_path_permissions_json_and_duplicate_guard() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &tmp.path().join("hc-state.json"),
        "connected",
    )?;
    let config = make_config(cfg_dir.clone(), hc_bin, PathBuf::from("/opt/herdr-relay"));

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let valid_str = server.pairing_string(Some(server.spki_fp), "Dev Box!", now_unix() + 600)?;

    let result = pair_machine(&config, &valid_str, &plain_pair_opts(None, false, false)).await?;
    check(
        result.machine_name == "dev-box-",
        "host name should be normalized",
    )?;
    check(
        result.host_name == "remote-devbox",
        "host_name should come from Noise Msg2",
    )?;
    check(
        result.relay_fp == Some(server.spki_fp),
        "relay_fp must match",
    )?;

    let dir_mode = fs::metadata(bindings_dir(&cfg_dir))?.permissions().mode() & 0o777;
    let file_mode = fs::metadata(binding_path(&cfg_dir, &result.binding_id))?
        .permissions()
        .mode()
        & 0o777;
    check(dir_mode == 0o700, "bindings dir must be 0700")?;
    check(file_mode == 0o600, "binding file must be 0600")?;

    let json_text = format_pair_result(&result, true)?;
    let parsed_json: PairResult = serde_json::from_str(&json_text)?;
    check(parsed_json == result, "json pair output must roundtrip")?;
    check(
        !json_text.contains("reconnect_token") && !json_text.contains("csk"),
        "no secrets in json",
    )?;

    let dup_err = pair_machine(&config, &valid_str, &plain_pair_opts(None, false, false)).await;
    check(
        matches!(dup_err, Err(ConnectError::MachineAlreadyBound { .. })),
        "duplicate machine without --replace must fail locally",
    )?;
    check(
        state.pair_hits.load(Ordering::SeqCst) == 1,
        "duplicate check must not consume code",
    )?;

    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pair_replace_tty_login_and_needs_login_fallback() -> TestResult {
    let tmp = TempDir::new()?;
    let log_path = tmp.path().join("hc.log");
    let state_path = tmp.path().join("hc-state.json");
    let hc_ok = write_hc_harness(tmp.path(), &log_path, &state_path, "connected")?;
    let mut config = make_config(
        tmp.path().join("cfg"),
        hc_ok,
        PathBuf::from("/opt/herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let pairing = server.pairing_string(Some(server.spki_fp), "devbox", now_unix() + 600)?;

    let first = pair_machine(&config, &pairing, &plain_pair_opts(None, false, false)).await?;
    let second = pair_machine(&config, &pairing, &plain_pair_opts(None, true, true)).await?;
    check(
        second.binding_id == first.binding_id,
        "replace must preserve binding_id",
    )?;
    check(
        second.client_id != first.client_id,
        "replace must write new client_id",
    )?;
    let log_tty = fs::read_to_string(&log_path)?;
    check(
        log_tty.contains("machine login devbox --json"),
        "TTY replace must call machine login",
    )?;
    check(
        !log_tty.contains("machine rm devbox"),
        "connected login must not call machine rm",
    )?;

    let hc_nl = write_hc_harness(
        &tmp.path().join("hc-nl"),
        &log_path,
        &state_path,
        "needs_login",
    )?;
    config.hc_bin = hc_nl;
    let third = pair_machine(&config, &pairing, &plain_pair_opts(None, true, true)).await?;
    check(
        third.binding_id == first.binding_id,
        "fallback replace must keep binding_id",
    )?;
    check(
        fs::read_to_string(&log_path)?.contains("machine rm devbox --json"),
        "needs_login fallback must invoke machine rm + add",
    )?;

    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pair_replace_non_tty_uses_rm_then_add() -> TestResult {
    let tmp = TempDir::new()?;
    let log_path = tmp.path().join("hc.log");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(tmp.path(), &log_path, &state_path, "connected")?;
    let config = make_config(
        tmp.path().join("cfg"),
        hc_bin,
        PathBuf::from("/opt/herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let pairing = server.pairing_string(Some(server.spki_fp), "devbox", now_unix() + 600)?;

    let first = pair_machine(&config, &pairing, &plain_pair_opts(None, false, false)).await?;
    fs::write(&log_path, "")?;
    let replaced = pair_machine(&config, &pairing, &plain_pair_opts(None, true, false)).await?;
    check(
        replaced.binding_id == first.binding_id,
        "non-TTY replace must keep binding_id",
    )?;
    let log_non_tty = fs::read_to_string(&log_path)?;
    check(
        !log_non_tty.contains("machine login"),
        "non-TTY replace must skip machine login",
    )?;
    check(
        log_non_tty.contains("machine rm devbox --json"),
        "non-TTY replace must call rm",
    )?;
    check(
        log_non_tty.contains("machine add --name devbox"),
        "non-TTY replace must call add",
    )?;

    server.stop();
    Ok(())
}

#[tokio::test]
async fn dial_full_duplex_chunking_and_stderr_isolation() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let config = make_config(
        cfg_dir.clone(),
        PathBuf::from("hc"),
        PathBuf::from("herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::Echo {
        exit_code: 0,
        stderr_text: "remote diagnostic\n".to_owned(),
    })?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let binding = make_saved_binding(&cfg_dir, &server, "devbox", Some(server.spki_fp)).await?;

    let payload: Vec<u8> = (0..131_081_usize)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(64 * 1024);
    let payload_clone = payload.clone();
    let feed = tokio::spawn(async move {
        drop(stdin_writer.write_all(&payload_clone).await);
        drop(stdin_writer.shutdown().await);
    });

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let exit_code = dial_with_io(
        &config,
        &binding.binding_id,
        Some("hc connect".to_owned()),
        stdin_reader,
        &mut stdout_buf,
        &mut stderr_buf,
    )
    .await;
    feed.await?;

    check(exit_code == 0, "expected exit code 0")?;
    check(
        stdout_buf == payload,
        "128 KiB+ chunked payload must echo losslessly",
    )?;
    check(
        String::from_utf8(stderr_buf)? == "remote diagnostic\n",
        "stderr must be isolated",
    )?;
    check(
        state.observed_open_cmd.lock().await.as_deref() == Some("hc connect"),
        "OPEN cmd must match",
    )?;
    check(
        state.observed_client_pong.load(Ordering::SeqCst) >= 1,
        "client must reply Pong to server Ping",
    )?;

    server.stop();
    Ok(())
}

#[tokio::test]
async fn dial_exit_code_mapping_and_signal_exit() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let config = make_config(
        cfg_dir.clone(),
        PathBuf::from("hc"),
        PathBuf::from("herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::Echo {
        exit_code: 42,
        stderr_text: String::new(),
    })?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let binding = make_saved_binding(&cfg_dir, &server, "devbox", Some(server.spki_fp)).await?;

    let mut err_42 = Vec::new();
    let code_42 = dial_with_io(
        &config,
        &binding.binding_id,
        None,
        tokio::io::empty(),
        &mut Vec::new(),
        &mut err_42,
    )
    .await;
    check(code_42 == 42, "expected exit code 42")?;
    check(
        !String::from_utf8(err_42)?.contains("Permission denied"),
        "no auth error on exit 42",
    )?;

    *state.stream_behavior.lock().await = StreamBehavior::Echo {
        exit_code: -1,
        stderr_text: String::new(),
    };
    let mut err_sig = Vec::new();
    let code_sig = dial_with_io(
        &config,
        &binding.binding_id,
        None,
        tokio::io::empty(),
        &mut Vec::new(),
        &mut err_sig,
    )
    .await;
    check(code_sig == 255, "signal exit -1 must map to 255")?;
    check(
        !String::from_utf8(err_sig)?.contains("Permission denied"),
        "no auth error on signal exit",
    )?;

    server.stop();
    Ok(())
}

async fn dial_empty_stdin(
    config: &ConnectConfig,
    binding_id: &BindingId,
) -> TestResult<(u8, String)> {
    let mut err = Vec::new();
    let code = dial_with_io(
        config,
        binding_id,
        None,
        tokio::io::empty(),
        &mut Vec::new(),
        &mut err,
    )
    .await;
    Ok((code, String::from_utf8(err)?))
}

async fn assert_dial_error_case(
    config: &ConnectConfig,
    binding_id: &BindingId,
    expect_auth: bool,
    desc: &str,
) -> TestResult {
    let (code, err) = dial_empty_stdin(config, binding_id).await?;
    let ok = code == 255 && (err.contains("Permission denied (publickey)") == expect_auth);
    check(ok, desc)
}

async fn verify_error_case(
    config: &ConnectConfig,
    state: &TestRelayState,
    behavior: StreamBehavior,
    binding_id: &BindingId,
    expect_auth: bool,
    desc: &str,
) -> TestResult {
    *state.stream_behavior.lock().await = behavior;
    assert_dial_error_case(config, binding_id, expect_auth, desc).await
}

async fn verify_all_error_cases(
    config: &ConnectConfig,
    state: &TestRelayState,
    good_id: &BindingId,
    bad_tls_id: &BindingId,
) -> TestResult {
    let cases = [
        (
            StreamBehavior::RelayError(ErrorCode::ClientRevoked),
            true,
            "client_revoked -> needs_login",
        ),
        (
            StreamBehavior::RejectNoiseBeforeMsg2,
            true,
            "4001 -> needs_login",
        ),
        (
            StreamBehavior::CloseCleanBeforeMsg2,
            false,
            "Close(None) != needs_login",
        ),
        (
            StreamBehavior::DropSocketBeforeMsg2,
            false,
            "drop != needs_login",
        ),
        (
            StreamBehavior::RelayError(ErrorCode::HostOffline),
            false,
            "offline != needs_login",
        ),
    ];
    for (behavior, expect_auth, desc) in cases {
        verify_error_case(config, state, behavior, good_id, expect_auth, desc).await?;
    }
    assert_dial_error_case(config, bad_tls_id, false, "TLS mismatch != needs_login").await
}

#[tokio::test]
async fn dial_auth_vs_transport_errors_and_heartbeat_timeout() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let mut config = make_config(
        cfg_dir.clone(),
        PathBuf::from("hc"),
        PathBuf::from("herdr-relay"),
    );
    let state = TestRelayState::new(StreamBehavior::RelayError(ErrorCode::ClientRevoked))?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let wrong_fp = SpkiFingerprint::from_bytes(random_bytes::<32>()?);
    let bad_tls_binding = make_saved_binding(&cfg_dir, &server, "bad-tls", Some(wrong_fp)).await?;
    let binding = make_saved_binding(&cfg_dir, &server, "devbox", Some(server.spki_fp)).await?;

    verify_all_error_cases(
        &config,
        &state,
        &binding.binding_id,
        &bad_tls_binding.binding_id,
    )
    .await?;

    *state.stream_behavior.lock().await = StreamBehavior::DropPongs;
    config.heartbeat = WsHeartbeatConfig::new(Duration::from_millis(80), Duration::from_millis(80));
    let (_keep_open, stdin_rx) = tokio::io::duplex(64);
    let mut err_hb = Vec::new();
    let code_hb = dial_with_io(
        &config,
        &binding.binding_id,
        None,
        stdin_rx,
        &mut Vec::new(),
        &mut err_hb,
    )
    .await;
    check(
        code_hb == 255 && String::from_utf8(err_hb)?.contains("heartbeat timed out"),
        "heartbeat timeout must exit 255",
    )?;
    server.stop();
    Ok(())
}

fn assert_status_formatting(
    report: &ConnectStatusReport,
    config: &ConnectConfig,
    spki_fp: SpkiFingerprint,
    b1: &BindingId,
    b2: &BindingId,
) -> TestResult {
    let table = format_status_report(report, false)?;
    check(
        table.contains("NAME") && table.contains("TLS PIN") && table.contains("BINDING"),
        "headers required",
    )?;
    check(
        table.contains(&spki_fp.abbreviated()) && table.contains("webpki"),
        "pin formats required",
    )?;
    check(
        table.contains(b1.as_str()) && table.contains(b2.as_str()),
        "binding IDs required",
    )?;
    check(
        table.contains(&format!("Log file: {}", config.log.path.display())),
        "status text must display log_file footer",
    )?;

    let json_text = format_status_report(report, true)?;
    let parsed: ConnectStatusReport = serde_json::from_str(&json_text)?;
    check(
        parsed == *report && json_text.contains(&spki_fp.to_hex()),
        "json must hold full 64-hex SPKI",
    )?;
    check(
        parsed.log_file.as_ref() == Some(&config.log.path),
        "status json must hold log_file",
    )?;
    check(
        !json_text.contains("reconnect_token") && !json_text.contains("csk"),
        "no secrets in status json",
    )?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn connect_status_table_json_and_detached_state() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &state_path,
        "connected",
    )?;
    let config = make_config(
        cfg_dir.clone(),
        hc_bin.clone(),
        PathBuf::from("/opt/herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let b1 = make_saved_binding(&cfg_dir, &server, "devbox", Some(server.spki_fp)).await?;
    let b2 = make_saved_binding(&cfg_dir, &server, "gpu-server", None).await?;

    let hc_json = r#"{"machines":[{"name":"devbox","state":"connected","via":true,"target":"t","id":"1","host":"h","version":"0.1.23"}]}"#;
    fs::write(&state_path, hc_json)?;

    let report = collect_connect_status(&config).await?;
    check(report.machines.len() == 2, "expected 2 status entries")?;
    let m1 = report.machines.first().ok_or("missing first machine")?;
    let m2 = report.machines.get(1).ok_or("missing second machine")?;
    check(
        m1.name == "devbox" && m1.state == "connected",
        "devbox should be connected",
    )?;
    check(
        m2.name == "gpu-server" && m2.state == "detached",
        "gpu-server should be detached",
    )?;
    assert_status_formatting(
        &report,
        &config,
        server.spki_fp,
        &b1.binding_id,
        &b2.binding_id,
    )?;

    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn hc_cli_bridge_ls_login_state_check_and_rm_unknown() -> TestResult {
    let tmp = TempDir::new()?;
    let log_path = tmp.path().join("hc.log");
    let state_path = tmp.path().join("hc-state.json");
    let hc_ok = write_hc_harness(tmp.path(), &log_path, &state_path, "connected")?;
    let hc_nl = write_hc_harness(
        &tmp.path().join("nl"),
        &log_path,
        &state_path,
        "needs_login",
    )?;

    let hc_json = r#"{"machines":[{"name":"devbox","state":"connected","via":true,"target":"t","id":"1","host":"h","version":"0.1.23"}]}"#;
    fs::write(&state_path, hc_json)?;

    check(
        hc_machine_ls(&hc_ok).await?.len() == 1,
        "hc_machine_ls must parse machine list",
    )?;
    check(
        hc_machine_login(&hc_ok, "devbox").await?.state == "connected",
        "hc_machine_login must succeed when state is connected",
    )?;
    check(
        hc_machine_login(&hc_nl, "devbox").await.is_err(),
        "hc_machine_login must fail when exit 0 returns needs_login",
    )?;
    check(
        !hc_machine_rm(&hc_ok, "nonexistent").await?,
        "hc_machine_rm must ignore exit code 4",
    )?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn connect_rm_online_unbind_offline_revoke_self_and_unreachable_relay() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let log_path = tmp.path().join("hc.log");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(tmp.path(), &log_path, &state_path, "connected")?;
    let config = make_config(cfg_dir.clone(), hc_bin, PathBuf::from("/opt/herdr-relay"));

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;

    let b_online =
        make_saved_binding(&cfg_dir, &server, "online-box", Some(server.spki_fp)).await?;
    let res_online = run_connect_rm(&config, "online-box").await?;
    check(
        res_online.remote_notified,
        "online rm should notify host via SubFrame::Unbind",
    )?;
    check(
        state.observed_unbind.load(Ordering::SeqCst) == 1,
        "host must receive SubFrame::Unbind",
    )?;
    check(
        !binding_path(&cfg_dir, &b_online.binding_id).exists(),
        "binding file must be deleted",
    )?;

    *state.stream_behavior.lock().await = StreamBehavior::OfflineThenRevokeSelf;
    let b_offline_host =
        make_saved_binding(&cfg_dir, &server, "offline-host", Some(server.spki_fp)).await?;
    let res_offline = run_connect_rm(&config, "offline-host").await?;
    check(
        res_offline.remote_notified,
        "offline-host rm should fall back to RevokeSelf",
    )?;
    check(
        state.observed_revoke_self.load(Ordering::SeqCst) == 1,
        "relay must receive RevokeSelf",
    )?;
    check(
        !binding_path(&cfg_dir, &b_offline_host.binding_id).exists(),
        "binding file must be deleted",
    )?;

    let b_dead_relay =
        make_saved_binding(&cfg_dir, &server, "dead-relay", Some(server.spki_fp)).await?;
    server.stop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let res_dead = run_connect_rm(&config, "dead-relay").await?;
    check(
        !res_dead.remote_notified,
        "stopped relay cannot be notified",
    )?;
    check(
        !binding_path(&cfg_dir, &b_dead_relay.binding_id).exists(),
        "local cleanup must still succeed offline",
    )?;

    let missing_err = run_connect_rm(&config, "never-existed").await;
    check(
        matches!(missing_err, Err(ConnectError::BindingNotFound(_))),
        "unknown machine must return BindingNotFound",
    )?;
    Ok(())
}

#[tokio::test]
async fn dial_exits_promptly_when_stdin_stays_open() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let config = make_config(
        cfg_dir.clone(),
        PathBuf::from("hc"),
        PathBuf::from("herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::ImmediateOutputExit {
        stdout_text: "open-stdin-ok\n".to_owned(),
        exit_code: 0,
    })?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let binding = make_saved_binding(&cfg_dir, &server, "devbox", Some(server.spki_fp)).await?;

    let (_open_writer, open_stdin) = tokio::io::duplex(64);
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let exit_code = tokio::time::timeout(
        Duration::from_secs(3),
        dial_with_io(
            &config,
            &binding.binding_id,
            Some("echo open-stdin-ok".to_owned()),
            open_stdin,
            &mut stdout_buf,
            &mut stderr_buf,
        ),
    )
    .await?;

    check(exit_code == 0, "expected exit code 0 with open stdin")?;
    check(
        String::from_utf8(stdout_buf)? == "open-stdin-ok\n",
        "expected stdout before exit",
    )?;
    server.stop();
    Ok(())
}

#[test]
fn extract_binding_id_from_via_target_parses_unix_windows_and_rejects_invalid() -> TestResult {
    let bid = BindingId::parse("b_0123456789abcdef")?;
    let unix_simple = format!("'/opt/herdr-relay' connect dial {bid}");
    let unix_spaces_quotes = format!("'/tmp/o'\\''reilly dir/herdr-relay' connect dial {bid}");
    let unix_nested_marker = format!("'/tmp/my connect dial dir/herdr-relay' connect dial {bid}\n");
    let windows_quoted =
        format!("\"C:\\Program Files\\herdr-relay\\herdr-relay.exe\" connect dial {bid}");

    check(
        extract_binding_id_from_via_target(&unix_simple) == Some(bid.clone()),
        "simple unix target must parse",
    )?;
    check(
        extract_binding_id_from_via_target(&unix_spaces_quotes) == Some(bid.clone()),
        "unix target with spaces and single quotes must parse",
    )?;
    check(
        extract_binding_id_from_via_target(&unix_nested_marker) == Some(bid.clone()),
        "unix target containing marker in path must parse tail",
    )?;
    check(
        extract_binding_id_from_via_target(&windows_quoted) == Some(bid.clone()),
        "windows double-quoted target must parse",
    )?;
    let built = build_via_target(Path::new("/tmp/o'reilly dir/herdr-relay"), &bid);
    check(
        extract_binding_id_from_via_target(&built) == Some(bid),
        "build_via_target output must roundtrip",
    )?;

    for bad in [
        "",
        "user@example.com",
        "'/opt/herdr-relay' connect dial not_a_binding",
        "'/opt/herdr-relay' connect dial b_0123456789abcdef extra",
        "'/opt/herdr-relay' connect dial B_0123456789ABCDEF",
    ] {
        check(
            extract_binding_id_from_via_target(bad).is_none(),
            &format!("invalid target must return None: {bad}"),
        )?;
    }
    Ok(())
}

fn write_renamed_hc_state(state_path: &Path, name: &str, state: &str, target: &str) -> TestResult {
    let payload = serde_json::json!({
        "machines": [{
            "name": name,
            "state": state,
            "via": true,
            "target": target,
            "id": "0123456789abcdef0123456789abcdef",
            "host": "remote-devbox",
            "version": "0.1.23"
        }]
    });
    fs::write(state_path, serde_json::to_string(&payload)?)?;
    Ok(())
}

fn assert_log_contains_all(log_text: &str, needles: &[&str]) -> TestResult {
    for needle in needles {
        check(
            log_text.contains(needle),
            &format!("expected connect.log to contain '{needle}'"),
        )?;
    }
    Ok(())
}

fn assert_log_contains_none(log_text: &str, forbidden: &[&str]) -> TestResult {
    for secret in forbidden {
        check(
            !secret.is_empty() && !log_text.contains(secret),
            "secret leaked into connect.log",
        )?;
    }
    Ok(())
}

async fn run_dial_logging_scenarios(
    config: &ConnectConfig,
    state: &TestRelayState,
    binding_id: &BindingId,
    secret_cmd: &str,
    secret_stdin: &[u8],
) -> TestResult {
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let code = dial_with_io(
        config,
        binding_id,
        Some(secret_cmd.to_owned()),
        secret_stdin,
        &mut stdout_buf,
        &mut stderr_buf,
    )
    .await;
    check(code == 0, "dial echo must exit 0")?;
    check(
        stdout_buf == secret_stdin,
        "dial stdout must contain only payload",
    )?;
    check(
        String::from_utf8(stderr_buf)? == "remote-err\n",
        "dial stderr must never contain log lines",
    )?;

    *state.stream_behavior.lock().await = StreamBehavior::RelayError(ErrorCode::ClientRevoked);
    let (rev_code, rev_stderr) = dial_empty_stdin(config, binding_id).await?;
    check(
        rev_code == 255
            && rev_stderr.contains("Permission denied (publickey)")
            && !rev_stderr.contains("event="),
        "auth failure stderr must stay free of structured logs",
    )?;

    let missing_id = BindingId::generate()?;
    let (missing_code, _) = dial_empty_stdin(config, &missing_id).await?;
    check(missing_code == 255, "missing binding must exit 255")?;
    Ok(())
}

fn assert_connect_log_contents(
    log_path: &Path,
    binding_id: &BindingId,
    forbidden: &[&str],
) -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let log_mode = fs::metadata(log_path)?.permissions().mode() & 0o777;
        check(log_mode == 0o600, "connect.log must be mode 0600")?;
    }
    let log_text = fs::read_to_string(log_path)?;
    assert_log_contains_all(
        &log_text,
        &[
            "connect.pair event=pair_started",
            "connect.pair event=pair_failed",
            "connect.pair event=pair_succeeded",
            "connect.dial event=dial_started",
            "has_remote_cmd=true",
            "connect.dial event=dial_connected",
            "handshake_ms=",
            "connect.dial event=dial_closed",
            "bytes_tx=26",
            "bytes_rx=37",
            "reason=remote_exit",
            "connect.dial event=dial_auth_failed",
            "stage=relay_auth",
            "reason=client_revoked",
            "connect.dial event=dial_transport_failed",
            "connect.rm event=machine_removed",
            &format!("binding_id={binding_id}"),
        ],
    )?;
    assert_log_contains_none(&log_text, forbidden)
}

fn build_bad_pairing(
    server: &TestRelayServer,
    state: &TestRelayState,
) -> Result<String, CoreError> {
    encode_pairing(&PairingPayload {
        v: PAIRING_VERSION,
        url: server.relay_url()?,
        fp: Some(server.spki_fp),
        code: SecretString::new("bad-secret-code-xyz".to_owned()),
        hpk: state.host_noise_pk,
        psk: state.expected_psk.clone(),
        host: "devbox".to_owned(),
        exp: now_unix() + 600,
    })
}

#[cfg(unix)]
#[tokio::test]
async fn connect_logging_events_zero_secrets_and_dial_stdio_isolation() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &tmp.path().join("hc-state.json"),
        "connected",
    )?;
    let mut config = make_config(cfg_dir.clone(), hc_bin, PathBuf::from("/opt/herdr-relay"));
    config.log.mirror_stderr = true;

    let state = TestRelayState::new(StreamBehavior::Echo {
        exit_code: 0,
        stderr_text: "remote-err\n".to_owned(),
    })?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let valid_pairing = server.pairing_string(Some(server.spki_fp), "devbox", now_unix() + 600)?;
    let bad_pairing = build_bad_pairing(&server, &state)?;
    check(
        pair_machine(&config, &bad_pairing, &plain_pair_opts(None, false, false))
            .await
            .is_err(),
        "bad pairing code must fail",
    )?;

    let paired = pair_machine(
        &config,
        &valid_pairing,
        &plain_pair_opts(None, false, false),
    )
    .await?;
    let binding = BindingFile::load(&cfg_dir, &paired.binding_id)?;
    let secret_cmd = "SECRET_CMD_TOKEN_12345";
    let secret_stdin = b"SECRET_STDIN_PAYLOAD_98765";
    run_dial_logging_scenarios(
        &config,
        &state,
        &paired.binding_id,
        secret_cmd,
        secret_stdin,
    )
    .await?;

    *state.stream_behavior.lock().await = StreamBehavior::ObserveUnbind;
    let rm_res = run_connect_rm(&config, "devbox").await?;
    check(
        rm_res.removed_binding == Some(paired.binding_id.clone()),
        "rm must remove binding",
    )?;

    let forbidden = [
        valid_pairing.as_str(),
        bad_pairing.as_str(),
        state.expected_code.as_str(),
        "bad-secret-code-xyz",
        binding.reconnect_token.expose(),
        secret_cmd,
        "SECRET_STDIN_PAYLOAD_98765",
    ];
    assert_connect_log_contents(&config.log.path, &paired.binding_id, &forbidden)?;
    server.stop();
    Ok(())
}

async fn assert_renamed_status_readonly(
    config: &ConnectConfig,
    binding_id: &BindingId,
    expected_live_name: &str,
    expected_disk_name: &str,
) -> TestResult {
    let report = collect_connect_status(config).await?;
    check(report.machines.len() == 1, "expected 1 status entry")?;
    let entry = report.machines.first().ok_or("missing status entry")?;
    check(
        entry.name == expected_live_name && entry.state == "connected",
        "renamed machine must show live hc name and state, not detached",
    )?;
    check(
        BindingFile::load(&config.config_dir, binding_id)?.machine_name == expected_disk_name,
        "connect status must remain read-only",
    )?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn hc_machine_rename_status_replace_and_rm() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &state_path,
        "connected",
    )?;
    let config = make_config(
        cfg_dir.clone(),
        hc_bin.clone(),
        PathBuf::from("/opt/herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let pairing = server.pairing_string(Some(server.spki_fp), "devbox", now_unix() + 600)?;

    let first = pair_machine(&config, &pairing, &plain_pair_opts(None, false, false)).await?;
    let original_via = build_via_target(&config.self_exe, &first.binding_id);

    write_renamed_hc_state(&state_path, "prodbox", "connected", &original_via)?;
    assert_renamed_status_readonly(&config, &first.binding_id, "prodbox", "devbox").await?;

    let replaced = pair_machine(
        &config,
        &pairing,
        &plain_pair_opts(Some("prodbox"), true, false),
    )
    .await?;
    check(
        replaced.binding_id == first.binding_id && list_bindings(&cfg_dir)?.len() == 1,
        "replace on renamed machine must reuse binding_id without orphaning",
    )?;
    check(
        BindingFile::load(&cfg_dir, &first.binding_id)?.machine_name == "prodbox",
        "replace must update stored machine_name in place",
    )?;

    write_renamed_hc_state(&state_path, "finalbox", "connected", &original_via)?;
    let rm_res = run_connect_rm(&config, "finalbox").await?;
    check(
        rm_res.removed_binding == Some(first.binding_id.clone())
            && rm_res.removed_hc_machine
            && rm_res.remote_notified
            && !binding_path(&cfg_dir, &first.binding_id).exists()
            && hc_machine_ls(&hc_bin).await?.is_empty(),
        "connect rm <new_name> must delete binding, notify remote, and remove hc entry",
    )?;

    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn hc_machine_rename_safe_reuse_and_rm() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &state_path,
        "connected",
    )?;
    let config = make_config(
        cfg_dir.clone(),
        hc_bin.clone(),
        PathBuf::from("/opt/herdr-relay"),
    );

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let pairing = server.pairing_string(Some(server.spki_fp), "oldbox", now_unix() + 600)?;

    let first = pair_machine(&config, &pairing, &plain_pair_opts(None, false, false)).await?;
    hc_machine_rename(&hc_bin, "oldbox", "newbox").await?;

    let stale_rm = run_connect_rm(&config, "oldbox").await;
    check(
        matches!(stale_rm, Err(ConnectError::BindingNotFound(ref msg)) if msg.contains("newbox")),
        "connect rm <old_name> must refuse to remove live renamed machine",
    )?;

    let state2 = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server2 = start_test_relay(Arc::clone(&state2)).await?;
    let pairing2 = server2.pairing_string(Some(server2.spki_fp), "oldbox", now_unix() + 600)?;
    let second = pair_machine(&config, &pairing2, &plain_pair_opts(None, false, false)).await?;
    check(
        second.binding_id != first.binding_id && second.machine_name == "oldbox",
        "reusing old name for a new host must create a distinct binding",
    )?;

    let rm_new = run_connect_rm(&config, "newbox").await?;
    check(
        rm_new.removed_binding == Some(first.binding_id.clone())
            && !binding_path(&cfg_dir, &first.binding_id).exists()
            && binding_path(&cfg_dir, &second.binding_id).exists()
            && hc_machine_ls(&hc_bin).await?.len() == 1,
        "connect rm <new_name> must remove only the renamed binding",
    )?;

    server2.stop();
    server.stop();
    Ok(())
}

async fn assert_host_meta_silent_update(
    config: &ConnectConfig,
    cfg_dir: &Path,
    binding_id: &BindingId,
) -> TestResult {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = dial_with_io(
        config,
        binding_id,
        Some("echo hi".to_owned()),
        b"ping".as_slice(),
        &mut out,
        &mut err,
    )
    .await;
    check(
        exit == 0 && out == b"ping" && err.is_empty(),
        "HostMeta must not pollute stdio",
    )?;
    check(
        BindingFile::load(cfg_dir, binding_id)?.host_name == "renamed-host",
        "HostMeta must silently update BindingFile.host_name",
    )
}

#[cfg(unix)]
#[tokio::test]
async fn pair_drop_before_commit_host_meta_connect_rename_and_hc_unavailable() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &state_path,
        "connected",
    )?;
    let mut config = make_config(cfg_dir.clone(), hc_bin, PathBuf::from("/opt/herdr-relay"));

    let state = TestRelayState::new(StreamBehavior::SendHostMetaThenEcho {
        new_host_name: "renamed-host".to_owned(),
    })?;
    state
        .drop_before_pair_committed
        .store(true, Ordering::SeqCst);
    let server = start_test_relay(Arc::clone(&state)).await?;
    let pairing = server.pairing_string(Some(server.spki_fp), "alpha", now_unix() + 600)?;
    check(
        pair_machine(&config, &pairing, &plain_pair_opts(None, false, false))
            .await
            .is_err()
            && list_bindings(&cfg_dir)?.is_empty(),
        "pair closed before PairCommitted must fail without saving binding",
    )?;

    state
        .drop_before_pair_committed
        .store(false, Ordering::SeqCst);
    let paired = pair_machine(&config, &pairing, &plain_pair_opts(None, false, false)).await?;
    assert_host_meta_silent_update(&config, &cfg_dir, &paired.binding_id).await?;

    let renamed = run_connect_rename(&config, "alpha", "beta", true).await?;
    check(
        renamed.contains("beta")
            && BindingFile::load(&cfg_dir, &paired.binding_id)?.machine_name == "beta",
        "connect rename must update binding and hc",
    )?;

    config.hc_bin = tmp.path().join("nonexistent-hc");
    let unavail = collect_connect_status(&config).await?;
    check(
        !unavail.hc_available
            && unavail
                .machines
                .first()
                .is_some_and(|m| m.state == "hc_unavailable"),
        "missing hc binary must report hc_unavailable",
    )?;
    server.stop();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn pair_same_hpk_guard_alias_preservation_and_add_rollback() -> TestResult {
    let tmp = TempDir::new()?;
    let cfg_dir = tmp.path().join("cfg");
    let state_path = tmp.path().join("hc-state.json");
    let hc_bin = write_hc_harness(
        tmp.path(),
        &tmp.path().join("hc.log"),
        &state_path,
        "connected",
    )?;
    let config = make_config(cfg_dir.clone(), hc_bin, PathBuf::from("/opt/herdr-relay"));

    let state = TestRelayState::new(StreamBehavior::ObserveUnbind)?;
    let server = start_test_relay(Arc::clone(&state)).await?;
    let p_initial = server.pairing_string(Some(server.spki_fp), "host-one", now_unix() + 600)?;
    let first = pair_machine(
        &config,
        &p_initial,
        &plain_pair_opts(Some("my-alias"), false, false),
    )
    .await?;

    let p_renamed = server.pairing_string(Some(server.spki_fp), "host-two", now_unix() + 600)?;
    let dup = pair_machine(&config, &p_renamed, &plain_pair_opts(None, false, false)).await;
    check(
        matches!(dup, Err(ConnectError::MachineAlreadyBound { ref name, .. }) if name == "my-alias"),
        "same hpk without --replace/--name must block locally",
    )?;

    let replaced = pair_machine(&config, &p_renamed, &plain_pair_opts(None, true, false)).await?;
    check(
        replaced.binding_id == first.binding_id && replaced.machine_name == "my-alias",
        "bare --replace after host rename must preserve local alias",
    )?;

    fs::write(format!("{}.fail_add", state_path.display()), b"1")?;
    let rollback_err = pair_machine(
        &config,
        &p_renamed,
        &plain_pair_opts(Some("other-box"), false, false),
    )
    .await;
    check(
        rollback_err.is_err() && list_bindings(&cfg_dir)?.len() == 1,
        "failed hc machine add must roll back newly saved binding",
    )?;

    server.stop();
    Ok(())
}

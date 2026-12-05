use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt as _, StreamExt as _};
use herdr_relay_core::crypto::{
    b64url_decode_32, b64url_encode, derive_host_id, generate_ed25519_keypair, sign_host_challenge,
};
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::logging::LogConfig;
use herdr_relay_core::protocol::{
    ClientStreamMsg, ClientStreamServerMsg, HostControlMsg, HostStreamMsg, HostStreamServerMsg,
    PATH_CLIENT_STREAM, PATH_HOST_CONTROL, PATH_PAIR, PairClientMsg, PairServerMsg,
    ServerControlMsg, StreamKind, WS_CLOSE_CLIENT_REVOKED, host_stream_path,
};
use herdr_relay_core::storage::{
    relay_access_token_path, relay_log_path, relay_state_path, relay_tls_dir,
};
use herdr_relay_core::tls::{build_client_tls_config, generate_self_signed_cert, probe_relay_tls};
use herdr_relay_core::types::{
    ClientId, HostId, KeyBytes32, SecretBytes32, SecretString, SpkiFingerprint, StreamId,
};
use herdr_relay_core::ws::{
    WsHeartbeatConfig, WsLimits, WsStream, WsTransport, close_frame, connect_wss, recv_binary,
    recv_json, send_binary, send_json,
};
use herdr_relay_server::config::{
    DEFAULT_CERT_RENEW_BEFORE_SECS, DEFAULT_MAX_PENDING_CODES_PER_HOST, DEFAULT_MAX_WS_FRAME_BYTES,
    DEFAULT_STREAM_BUFFER_BYTES,
};
use herdr_relay_server::{RateLimitConfig, RelayConfig, RelayTlsMode, RunningRelay};
use tempfile::TempDir;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn test_err(msg: impl Into<String>) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(msg.into()))
}

fn ensure(cond: bool, msg: &str) -> TestResult {
    if cond { Ok(()) } else { Err(test_err(msg)) }
}

fn test_rate_limits() -> RateLimitConfig {
    RateLimitConfig {
        pair_per_ip_per_min: 10,
        pair_failures_per_host_per_min: 20,
        pair_failures_global_per_min: 60,
        register_failures_per_ip_per_min: 10,
        window: Duration::from_secs(60),
    }
}

fn test_config(state_dir: &Path, tls_mode: RelayTlsMode) -> RelayConfig {
    RelayConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        state_dir: state_dir.to_path_buf(),
        access_token_override: None,
        tls_mode,
        code_ttl: Duration::from_secs(60),
        uncommitted_pair_ttl: Duration::from_secs(30),
        stream_timeout: Duration::from_secs(3),
        heartbeat: WsHeartbeatConfig::new(Duration::from_secs(25), Duration::from_secs(15)),
        max_ws_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
        stream_buffer_bytes: DEFAULT_STREAM_BUFFER_BYTES,
        max_pending_codes_per_host: DEFAULT_MAX_PENDING_CODES_PER_HOST,
        rate_limits: test_rate_limits(),
        cert_renew_before_secs: DEFAULT_CERT_RENEW_BEFORE_SECS,
        log: LogConfig {
            path: relay_log_path(state_dir),
            max_bytes: 1024 * 1024,
            max_files: 3,
            mirror_stderr: false,
        },
    }
}

fn test_ws_limits() -> WsLimits {
    WsLimits::new(DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_MAX_WS_FRAME_BYTES)
}

struct TestHostIdentity {
    host_id: HostId,
    signing_key: SecretBytes32,
    verifying_key: KeyBytes32,
}

impl TestHostIdentity {
    fn generate() -> TestResult<Self> {
        let (signing_key, verifying_key) = generate_ed25519_keypair()?;
        let host_id = derive_host_id(&verifying_key);
        Ok(Self {
            host_id,
            signing_key,
            verifying_key,
        })
    }
}

async fn connect_endpoint(relay: &RunningRelay, path: &str) -> TestResult<WsStream> {
    let url = relay.relay_url()?;
    let fp = relay.spki_fingerprint();
    let ws = connect_wss(&url, path, fp.as_ref(), test_ws_limits(), TEST_TIMEOUT).await?;
    Ok(ws)
}

async fn register_host(relay: &RunningRelay, identity: &TestHostIdentity) -> TestResult<WsStream> {
    let mut ws = connect_endpoint(relay, PATH_HOST_CONTROL).await?;
    let challenge: ServerControlMsg = recv_json(&mut ws, TEST_TIMEOUT).await?;
    let ServerControlMsg::Challenge { nonce } = challenge else {
        return Err(test_err("expected challenge message"));
    };
    let nonce_32 = b64url_decode_32(&nonce)?;
    let sig = sign_host_challenge(&identity.signing_key, &nonce_32, &identity.host_id);
    let register = HostControlMsg::Register {
        access_token: relay.access_token().clone(),
        host_id: identity.host_id.clone(),
        host_auth_pk: identity.verifying_key,
        sig: b64url_encode(&sig),
        host_name: None,
    };
    send_json(&mut ws, &register).await?;
    let resp: ServerControlMsg = recv_json(&mut ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(resp, ServerControlMsg::Registered),
        "expected registered response",
    )?;
    Ok(ws)
}

async fn issue_code_via_control(control_ws: &mut WsStream) -> TestResult<(SecretString, String)> {
    send_json(control_ws, &HostControlMsg::IssueCode).await?;
    let msg: ServerControlMsg = recv_json(control_ws, TEST_TIMEOUT).await?;
    match msg {
        ServerControlMsg::CodeIssued {
            code, code_hash, ..
        } => Ok((code, code_hash)),
        other => Err(test_err(format!("expected code_issued, got {other:?}"))),
    }
}

async fn accept_open_stream(
    relay: &RunningRelay,
    control_ws: &mut WsStream,
    expected_kind: StreamKind,
) -> TestResult<(WsStream, ClientId)> {
    let msg: ServerControlMsg = recv_json(control_ws, TEST_TIMEOUT).await?;
    let ServerControlMsg::OpenStream {
        stream_id,
        host_stream_token,
        kind,
        client_id,
        ..
    } = msg
    else {
        return Err(test_err(format!("expected open_stream, got {msg:?}")));
    };
    ensure(kind == expected_kind, "unexpected stream kind")?;
    let host_ws = connect_host_stream(relay, &stream_id, &host_stream_token).await?;
    Ok((host_ws, client_id))
}

async fn connect_host_stream(
    relay: &RunningRelay,
    stream_id: &StreamId,
    token: &SecretString,
) -> TestResult<WsStream> {
    let mut host_ws = connect_endpoint(relay, &host_stream_path(stream_id)).await?;
    send_json(
        &mut host_ws,
        &HostStreamMsg::HostStreamAuth {
            host_stream_token: token.clone(),
        },
    )
    .await?;
    let ready: HostStreamServerMsg = recv_json(&mut host_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(ready, HostStreamServerMsg::Ready),
        "expected host stream ready",
    )?;
    Ok(host_ws)
}

async fn connect_plain_ws_with_xff(
    addr: SocketAddr,
    path: &str,
    xff: Option<&str>,
) -> TestResult<WsStream> {
    let tcp = TcpStream::connect(addr).await?;
    let uri = format!("ws://{addr}{path}");
    let mut req = uri.into_client_request()?;
    if let Some(hdr) = xff {
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_str(hdr)?);
    }
    let cfg = test_ws_limits().to_tungstenite_config();
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(req, WsTransport::Plain(tcp), Some(cfg))
            .await?;
    Ok(ws)
}

async fn connect_tls_ws_with_xff(
    relay: &RunningRelay,
    path: &str,
    xff: &str,
) -> TestResult<WsStream> {
    let url = relay.relay_url()?;
    let fp = relay.spki_fingerprint();
    let tls_cfg = build_client_tls_config(fp.as_ref())?;
    let tcp = TcpStream::connect(relay.local_addr()).await?;
    let tls = TlsConnector::from(tls_cfg)
        .connect(url.server_name()?, tcp)
        .await?;
    let uri = url.endpoint_uri(path)?;
    let mut req = uri.into_client_request()?;
    req.headers_mut()
        .insert("x-forwarded-for", HeaderValue::from_str(xff)?);
    let cfg = test_ws_limits().to_tungstenite_config();
    let (ws, _) = tokio_tungstenite::client_async_with_config(
        req,
        WsTransport::ClientTls(Box::new(tls)),
        Some(cfg),
    )
    .await?;
    Ok(ws)
}

struct PairedClient {
    host_id: HostId,
    client_id: ClientId,
    reconnect_token: SecretString,
}

async fn pair_client(
    relay: &RunningRelay,
    control_ws: &mut WsStream,
    commit: bool,
) -> TestResult<(PairedClient, WsStream, WsStream)> {
    let (code, _) = issue_code_via_control(control_ws).await?;
    let mut client_ws = connect_endpoint(relay, PATH_PAIR).await?;
    send_json(&mut client_ws, &PairClientMsg::Pair { code }).await?;

    let (host_ws, _) = accept_open_stream(relay, control_ws, StreamKind::Pair).await?;
    let ready: PairServerMsg = recv_json(&mut client_ws, TEST_TIMEOUT).await?;
    let PairServerMsg::PairReady {
        host_id,
        client_id,
        reconnect_token,
    } = ready
    else {
        return Err(test_err(format!("expected pair_ready, got {ready:?}")));
    };

    if commit {
        send_json(
            control_ws,
            &HostControlMsg::PairCommit {
                client_id: client_id.clone(),
            },
        )
        .await?;
        let committed: ServerControlMsg = recv_json(control_ws, TEST_TIMEOUT).await?;
        ensure(
            matches!(committed, ServerControlMsg::PairCommitted { client_id: ref cid } if cid == &client_id),
            "expected pair_committed",
        )?;
    }

    Ok((
        PairedClient {
            host_id,
            client_id,
            reconnect_token,
        },
        client_ws,
        host_ws,
    ))
}

async fn open_data_stream(
    relay: &RunningRelay,
    control_ws: &mut WsStream,
    client: &PairedClient,
) -> TestResult<(WsStream, WsStream)> {
    let mut client_ws = connect_endpoint(relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut client_ws,
        &ClientStreamMsg::Auth {
            host_id: client.host_id.clone(),
            client_id: client.client_id.clone(),
            reconnect_token: client.reconnect_token.clone(),
        },
    )
    .await?;
    let (host_ws, _) = accept_open_stream(relay, control_ws, StreamKind::Data).await?;
    let ready: ClientStreamServerMsg = recv_json(&mut client_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(ready, ClientStreamServerMsg::Ready),
        "expected client stream ready",
    )?;
    Ok((client_ws, host_ws))
}

#[cfg(unix)]
fn check_unix_mode(path: &Path, expected: u32) -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    ensure(
        mode == expected,
        &format!(
            "expected mode {:o} on {}, got {:o}",
            expected,
            path.display(),
            mode
        ),
    )
}

fn verify_auto_tls_banner_and_perms(
    relay: &RunningRelay,
    state_dir: &Path,
    fp: SpkiFingerprint,
) -> TestResult {
    let banner = relay.startup_banner();
    ensure(
        banner.contains(&format!("TLS SPKI SHA-256: {fp}")),
        "banner missing SPKI fingerprint",
    )?;
    ensure(
        banner.contains("Host AccessToken: <saved at "),
        "banner missing saved access token path",
    )?;
    ensure(
        !banner.contains(relay.access_token().expose()),
        "banner must never contain plaintext access token",
    )?;
    let log_pos = banner
        .find("Log file: ")
        .ok_or_else(|| test_err("banner missing Log file line"))?;
    let listen_pos = banner
        .find("Listening on wss://")
        .ok_or_else(|| test_err("banner missing wss listener"))?;
    ensure(
        log_pos < listen_pos,
        "banner Log file line must appear before Listening on line",
    )?;
    #[cfg(unix)]
    {
        check_unix_mode(state_dir, 0o700)?;
        check_unix_mode(&relay_tls_dir(state_dir), 0o700)?;
        check_unix_mode(&relay_tls_dir(state_dir).join("key.pem"), 0o600)?;
        check_unix_mode(&relay_access_token_path(state_dir), 0o600)?;
    }
    Ok(())
}

#[tokio::test]
async fn auto_tls_gen_permissions_and_same_key_renewal() -> TestResult {
    let tmp = TempDir::new()?;
    let state_dir = tmp.path();

    let relay1 = RunningRelay::start(test_config(state_dir, RelayTlsMode::Auto)).await?;
    let fp1 = relay1
        .spki_fingerprint()
        .ok_or_else(|| test_err("auto tls must produce SPKI fingerprint"))?;
    verify_auto_tls_banner_and_perms(&relay1, state_dir, fp1)?;

    let probe = probe_relay_tls(&relay1.relay_url()?, TEST_TIMEOUT).await?;
    ensure(probe.spki_fp == fp1, "probed SPKI mismatch")?;

    let wrong_fp = SpkiFingerprint::from_bytes([0xab; 32]);
    let bad_pin = connect_wss(
        &relay1.relay_url()?,
        PATH_PAIR,
        Some(&wrong_fp),
        test_ws_limits(),
        TEST_TIMEOUT,
    )
    .await;
    ensure(bad_pin.is_err(), "wrong SPKI pin must fail TLS handshake")?;

    let not_found = connect_wss(
        &relay1.relay_url()?,
        "/v1/unknown",
        Some(&fp1),
        test_ws_limits(),
        TEST_TIMEOUT,
    )
    .await;
    ensure(not_found.is_err(), "unknown endpoint must return HTTP 404")?;

    let cert_before = fs::read_to_string(relay_tls_dir(state_dir).join("cert.pem"))?;
    let token_before = relay1.access_token().expose().to_owned();
    relay1.shutdown().await;

    let mut renew_cfg = test_config(state_dir, RelayTlsMode::Auto);
    renew_cfg.cert_renew_before_secs = 11 * 365 * 86_400;
    let relay2 = RunningRelay::start(renew_cfg).await?;
    let fp2 = relay2
        .spki_fingerprint()
        .ok_or_else(|| test_err("renewed relay missing SPKI"))?;
    let cert_after = fs::read_to_string(relay_tls_dir(state_dir).join("cert.pem"))?;

    ensure(cert_before != cert_after, "certificate should have renewed")?;
    ensure(fp1 == fp2, "same-key renewal must preserve SPKI SHA-256")?;
    ensure(
        relay2.access_token().expose() == token_before,
        "persisted access token must survive restart",
    )?;
    let probe2 = probe_relay_tls(&relay2.relay_url()?, TEST_TIMEOUT).await?;
    ensure(
        probe2.spki_fp == fp1,
        "pinned client must accept renewed cert",
    )?;
    relay2.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn custom_tls_mode_loads_user_certificate() -> TestResult {
    let tmp = TempDir::new()?;
    let generated = generate_self_signed_cert(&["127.0.0.1".to_owned()], 365)?;
    let cert_path = tmp.path().join("custom_cert.pem");
    let key_path = tmp.path().join("custom_key.pem");
    fs::write(&cert_path, generated.cert_pem.as_bytes())?;
    fs::write(&key_path, generated.key_pem.expose().as_bytes())?;

    let mut cfg = test_config(
        &tmp.path().join("state"),
        RelayTlsMode::Custom {
            cert_path,
            key_path,
        },
    );
    cfg.access_token_override = Some(SecretString::new("override-secret-token".to_owned()));
    let relay = RunningRelay::start(cfg).await?;
    ensure(
        relay.spki_fingerprint() == Some(generated.spki_fp),
        "custom cert SPKI mismatch",
    )?;
    let banner = relay.startup_banner();
    ensure(
        banner.contains("Host AccessToken: <configured via flag/env>"),
        "override banner mismatch",
    )?;
    ensure(
        !banner.contains("override-secret-token"),
        "banner leaked override token",
    )?;
    relay.shutdown().await;
    Ok(())
}

async fn send_pair_and_expect_error(
    ws: &mut WsStream,
    code: &str,
    expected: ErrorCode,
) -> TestResult {
    send_json(
        ws,
        &PairClientMsg::Pair {
            code: SecretString::new(code.to_owned()),
        },
    )
    .await?;
    let resp: PairServerMsg = recv_json(ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(resp, PairServerMsg::Error { code: actual, .. } if actual == expected),
        &format!("expected {expected}, got {resp:?}"),
    )
}

#[tokio::test]
async fn no_tls_rejects_non_loopback_and_trusts_xff() -> TestResult {
    let tmp = TempDir::new()?;
    let mut bad_cfg = test_config(tmp.path(), RelayTlsMode::NoTls);
    bad_cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    ensure(
        RunningRelay::start(bad_cfg).await.is_err(),
        "--no-tls must reject 0.0.0.0",
    )?;

    let mut cfg = test_config(tmp.path(), RelayTlsMode::NoTls);
    cfg.rate_limits.pair_per_ip_per_min = 2;
    let relay = RunningRelay::start(cfg).await?;
    ensure(
        relay
            .startup_banner()
            .contains("Listening on ws://127.0.0.1:"),
        "no-tls banner must show ws://",
    )?;
    ensure(
        !relay.startup_banner().contains("TLS SPKI"),
        "no-tls banner must not include SPKI",
    )?;

    let expected_codes = [
        ErrorCode::CodeInvalid,
        ErrorCode::CodeInvalid,
        ErrorCode::RateLimited,
    ];
    for expected in expected_codes {
        let mut ws = connect_plain_ws_with_xff(
            relay.local_addr(),
            PATH_PAIR,
            Some("203.0.113.10, 10.0.0.1"),
        )
        .await?;
        send_pair_and_expect_error(&mut ws, "nonexistent", expected).await?;
    }

    let mut other_ip_ws =
        connect_plain_ws_with_xff(relay.local_addr(), PATH_PAIR, Some("198.51.100.7")).await?;
    send_pair_and_expect_error(&mut other_ip_ws, "nonexistent", ErrorCode::CodeInvalid).await?;
    relay.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn tls_mode_ignores_spoofed_xff_for_rate_limit() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.rate_limits.pair_per_ip_per_min = 2;
    let relay = RunningRelay::start(cfg).await?;

    let attempts = [
        ("203.0.113.1", ErrorCode::CodeInvalid),
        ("203.0.113.2", ErrorCode::CodeInvalid),
        ("203.0.113.3", ErrorCode::RateLimited),
    ];
    for (fake_ip, expected) in attempts {
        let mut ws = connect_tls_ws_with_xff(&relay, PATH_PAIR, fake_ip).await?;
        send_pair_and_expect_error(&mut ws, "bad", expected).await?;
    }
    relay.shutdown().await;
    Ok(())
}

async fn attempt_bad_register(
    relay: &RunningRelay,
    host: &TestHostIdentity,
    expected: ErrorCode,
) -> TestResult {
    let mut ws = connect_endpoint(relay, PATH_HOST_CONTROL).await?;
    let ServerControlMsg::Challenge { nonce } = recv_json(&mut ws, TEST_TIMEOUT).await? else {
        return Err(test_err("expected challenge"));
    };
    let nonce_32 = b64url_decode_32(&nonce)?;
    let sig = sign_host_challenge(&host.signing_key, &nonce_32, &host.host_id);
    send_json(
        &mut ws,
        &HostControlMsg::Register {
            access_token: SecretString::new("wrong-token".to_owned()),
            host_id: host.host_id.clone(),
            host_auth_pk: host.verifying_key,
            sig: b64url_encode(&sig),
            host_name: None,
        },
    )
    .await?;
    let resp: ServerControlMsg = recv_json(&mut ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(resp, ServerControlMsg::Error { code, .. } if code == expected),
        &format!("expected {expected}, got {resp:?}"),
    )
}

#[tokio::test]
async fn host_auth_challenge_bad_token_and_rate_limit() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.rate_limits.register_failures_per_ip_per_min = 2;
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;

    let expected_codes = [
        ErrorCode::AuthFailed,
        ErrorCode::AuthFailed,
        ErrorCode::RateLimited,
    ];
    for expected in expected_codes {
        attempt_bad_register(&relay, &host, expected).await?;
    }
    relay.shutdown().await;

    let relay_ok = RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto)).await?;
    let mut control_ws = register_host(&relay_ok, &host).await?;
    #[cfg(unix)]
    check_unix_mode(&relay_state_path(tmp.path()), 0o600)?;
    drop(control_ws.send(Message::Close(None)).await);
    relay_ok.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn concurrent_pair_race_expiry_and_pending_code_limit() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.code_ttl = Duration::from_millis(180);
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;

    for _ in 0..DEFAULT_MAX_PENDING_CODES_PER_HOST {
        let _ = issue_code_via_control(&mut control_ws).await?;
    }
    send_json(&mut control_ws, &HostControlMsg::IssueCode).await?;
    let over_limit: ServerControlMsg = recv_json(&mut control_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            over_limit,
            ServerControlMsg::Error {
                code: ErrorCode::LimitExceeded,
                ..
            }
        ),
        "11th pending code must return limit_exceeded",
    )?;

    send_json(&mut control_ws, &HostControlMsg::RevokeAllCodes).await?;
    let (expiring_code, _) = issue_code_via_control(&mut control_ws).await?;
    tokio::time::sleep(Duration::from_millis(240)).await;
    let mut exp_ws = connect_endpoint(&relay, PATH_PAIR).await?;
    send_json(
        &mut exp_ws,
        &PairClientMsg::Pair {
            code: expiring_code,
        },
    )
    .await?;
    let exp_resp: PairServerMsg = recv_json(&mut exp_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            exp_resp,
            PairServerMsg::Error {
                code: ErrorCode::CodeExpired,
                ..
            }
        ),
        &format!("expected code_expired, got {exp_resp:?}"),
    )?;

    relay.shutdown().await;
    run_concurrent_pair_race_check(tmp.path()).await
}

async fn run_concurrent_pair_race_check(state_dir: &Path) -> TestResult {
    let relay = RunningRelay::start(test_config(state_dir, RelayTlsMode::Auto)).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;
    let (code, _) = issue_code_via_control(&mut control_ws).await?;

    let mut ws1 = connect_endpoint(&relay, PATH_PAIR).await?;
    let mut ws2 = connect_endpoint(&relay, PATH_PAIR).await?;
    let code1 = code.clone();
    let code2 = code;

    let c1 = tokio::spawn(async move {
        send_json(&mut ws1, &PairClientMsg::Pair { code: code1 }).await?;
        recv_json::<WsStream, PairServerMsg>(&mut ws1, TEST_TIMEOUT).await
    });
    let c2 = tokio::spawn(async move {
        send_json(&mut ws2, &PairClientMsg::Pair { code: code2 }).await?;
        recv_json::<WsStream, PairServerMsg>(&mut ws2, TEST_TIMEOUT).await
    });

    let (_host_ws, _) = accept_open_stream(&relay, &mut control_ws, StreamKind::Pair).await?;
    let (r1, r2) = (c1.await??, c2.await??);
    let ready_count = usize::from(matches!(r1, PairServerMsg::PairReady { .. }))
        + usize::from(matches!(r2, PairServerMsg::PairReady { .. }));
    let invalid_count = usize::from(matches!(
        r1,
        PairServerMsg::Error {
            code: ErrorCode::CodeInvalid,
            ..
        }
    )) + usize::from(matches!(
        r2,
        PairServerMsg::Error {
            code: ErrorCode::CodeInvalid,
            ..
        }
    ));
    ensure(
        ready_count == 1 && invalid_count == 1,
        &format!("expected 1 pair_ready and 1 code_invalid, got {r1:?} and {r2:?}"),
    )?;
    relay.shutdown().await;
    Ok(())
}

async fn verify_committed_stream_and_revoke_self(
    relay: &RunningRelay,
    control_ws: &mut WsStream,
    committed: &PairedClient,
) -> TestResult {
    let (mut data_c, mut data_h) = open_data_stream(relay, control_ws, committed).await?;
    send_binary(&mut data_c, b"c2h-encrypted".to_vec()).await?;
    ensure(
        recv_binary(&mut data_h, TEST_TIMEOUT).await?.as_ref() == b"c2h-encrypted",
        "c2h data stream mismatch",
    )?;
    send_binary(&mut data_h, b"h2c-encrypted".to_vec()).await?;
    ensure(
        recv_binary(&mut data_c, TEST_TIMEOUT).await?.as_ref() == b"h2c-encrypted",
        "h2c data stream mismatch",
    )?;

    let mut revoke_ws = connect_endpoint(relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut revoke_ws,
        &ClientStreamMsg::RevokeSelf {
            host_id: committed.host_id.clone(),
            client_id: committed.client_id.clone(),
            reconnect_token: committed.reconnect_token.clone(),
        },
    )
    .await?;
    let revoked_ready: ClientStreamServerMsg = recv_json(&mut revoke_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(revoked_ready, ClientStreamServerMsg::Ready),
        "revoke_self must return ready",
    )?;
    verify_client_auth_revoked(relay, committed).await
}

#[tokio::test]
async fn uncommitted_pair_rejected_gc_and_commit_enables_data_stream() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.uncommitted_pair_ttl = Duration::from_millis(200);
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;

    let (uncommitted, mut pair_c, mut pair_h) = pair_client(&relay, &mut control_ws, false).await?;
    send_binary(&mut pair_c, b"noise-msg1".to_vec()).await?;
    ensure(
        recv_binary(&mut pair_h, TEST_TIMEOUT).await?.as_ref() == b"noise-msg1",
        "pair stream must bridge binary frames",
    )?;
    verify_client_auth_revoked(&relay, &uncommitted).await?;

    tokio::time::sleep(Duration::from_millis(320)).await;
    send_json(
        &mut control_ws,
        &HostControlMsg::PairCommit {
            client_id: uncommitted.client_id,
        },
    )
    .await?;
    let gc_resp: ServerControlMsg = recv_json(&mut control_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            gc_resp,
            ServerControlMsg::Error {
                code: ErrorCode::ClientRevoked,
                ..
            }
        ),
        "expired uncommitted pair must be GC'd",
    )?;

    let (committed, _pc2, _ph2) = pair_client(&relay, &mut control_ws, true).await?;
    verify_committed_stream_and_revoke_self(&relay, &mut control_ws, &committed).await?;
    relay.shutdown().await;
    Ok(())
}

async fn expect_ws_closed(ws: &mut WsStream, timeout: Duration, label: &str) -> TestResult {
    let next = tokio::time::timeout(timeout, ws.next()).await?;
    ensure(
        matches!(next, None | Some(Ok(Message::Close(_)) | Err(_))),
        label,
    )
}

async fn assert_stream_roundtrip(
    sender: &mut WsStream,
    receiver: &mut WsStream,
    payload: &[u8],
    label: &str,
) -> TestResult {
    send_binary(sender, payload.to_vec()).await?;
    ensure(
        recv_binary(receiver, TEST_TIMEOUT).await?.as_ref() == payload,
        label,
    )
}

#[tokio::test]
async fn control_replacement_keeps_stream_and_revoke_reconcile_drop_streams() -> TestResult {
    let tmp = TempDir::new()?;
    let relay = RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto)).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_old = register_host(&relay, &host).await?;

    let (first_client, _pa_c, _pa_h) = pair_client(&relay, &mut control_old, true).await?;
    let (second_client, _pb_c, _pb_h) = pair_client(&relay, &mut control_old, true).await?;
    let (mut first_client_ws, mut first_host_ws) =
        open_data_stream(&relay, &mut control_old, &first_client).await?;
    let (mut second_client_ws, mut second_host_ws) =
        open_data_stream(&relay, &mut control_old, &second_client).await?;

    let mut control_new = register_host(&relay, &host).await?;
    expect_ws_closed(
        &mut control_old,
        TEST_TIMEOUT,
        "replaced control WS must close",
    )
    .await?;
    assert_stream_roundtrip(
        &mut first_client_ws,
        &mut first_host_ws,
        b"still-alive-after-replace",
        "active data stream must survive control WS replacement",
    )
    .await?;

    send_json(
        &mut control_new,
        &HostControlMsg::RevokeClient {
            client_id: first_client.client_id.clone(),
        },
    )
    .await?;
    expect_ws_closed(
        &mut first_client_ws,
        Duration::from_millis(500),
        "revoke_client must immediately tear down active stream",
    )
    .await?;
    assert_stream_roundtrip(
        &mut second_client_ws,
        &mut second_host_ws,
        b"b-unaffected",
        "other client stream must remain alive",
    )
    .await?;

    send_json(
        &mut control_new,
        &HostControlMsg::Reconcile {
            active_client_ids: Vec::new(),
        },
    )
    .await?;
    expect_ws_closed(
        &mut second_client_ws,
        Duration::from_millis(500),
        "reconcile must immediately drop removed client streams",
    )
    .await?;
    verify_client_auth_revoked(&relay, &second_client).await?;
    relay.shutdown().await;
    Ok(())
}

async fn verify_client_auth_revoked(relay: &RunningRelay, client: &PairedClient) -> TestResult {
    let mut retry = connect_endpoint(relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut retry,
        &ClientStreamMsg::Auth {
            host_id: client.host_id.clone(),
            client_id: client.client_id.clone(),
            reconnect_token: client.reconnect_token.clone(),
        },
    )
    .await?;
    let resp: ClientStreamServerMsg = recv_json(&mut retry, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            resp,
            ClientStreamServerMsg::Error {
                code: ErrorCode::ClientRevoked,
                ..
            }
        ),
        "revoked client must be rejected on reconnect",
    )
}

async fn send_numbered_chunks(mut ws: WsStream, chunks: u8) -> TestResult {
    for idx in 0..chunks {
        send_binary(&mut ws, vec![idx; 32 * 1024]).await?;
    }
    ws.send(Message::Close(None)).await?;
    Ok(())
}

async fn verify_numbered_chunks(ws: &mut WsStream, chunks: u8) -> TestResult {
    for idx in 0..chunks {
        let received: Bytes = recv_binary(ws, TEST_TIMEOUT).await?;
        ensure(received.len() == 32 * 1024, "chunk length mismatch")?;
        ensure(
            received.iter().all(|&b| b == idx),
            "chunk contents mismatch under backpressure",
        )?;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Ok(())
}

#[tokio::test]
async fn stream_timeout_and_backpressure_transfer() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.stream_timeout = Duration::from_millis(250);
    cfg.stream_buffer_bytes = 64 * 1024;
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;
    let (client, _pc, _ph) = pair_client(&relay, &mut control_ws, true).await?;

    let mut timeout_ws = connect_endpoint(&relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut timeout_ws,
        &ClientStreamMsg::Auth {
            host_id: client.host_id.clone(),
            client_id: client.client_id.clone(),
            reconnect_token: client.reconnect_token.clone(),
        },
    )
    .await?;
    let _open = recv_json::<WsStream, ServerControlMsg>(&mut control_ws, TEST_TIMEOUT).await?;
    let timeout_resp: ClientStreamServerMsg = recv_json(&mut timeout_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            timeout_resp,
            ClientStreamServerMsg::Error {
                code: ErrorCode::StreamTimeout,
                ..
            }
        ),
        "missing host callback must trigger stream_timeout",
    )?;

    let (mut data_c, data_h) = open_data_stream(&relay, &mut control_ws, &client).await?;
    let chunks: u8 = 64;
    let sender = tokio::spawn(send_numbered_chunks(data_h, chunks));
    verify_numbered_chunks(&mut data_c, chunks).await?;
    sender.await??;
    relay.shutdown().await;
    Ok(())
}

async fn send_client_auth_expect_error(
    relay: &RunningRelay,
    host_id: &HostId,
    client_id: &ClientId,
    token: &SecretString,
    expected: ErrorCode,
) -> TestResult {
    let mut ws = connect_endpoint(relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut ws,
        &ClientStreamMsg::Auth {
            host_id: host_id.clone(),
            client_id: client_id.clone(),
            reconnect_token: token.clone(),
        },
    )
    .await?;
    let resp: ClientStreamServerMsg = recv_json(&mut ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(resp, ClientStreamServerMsg::Error { code, .. } if code == expected),
        &format!("expected {expected}, got {resp:?}"),
    )
}

#[tokio::test]
async fn state_persists_across_restart_and_checks_token_and_offline() -> TestResult {
    let tmp = TempDir::new()?;
    let relay1 = RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto)).await?;
    let host = TestHostIdentity::generate()?;
    let mut control1 = register_host(&relay1, &host).await?;
    let (client, _pc, _ph) = pair_client(&relay1, &mut control1, true).await?;
    drop(control1);
    relay1.shutdown().await;

    let relay2 = RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto)).await?;
    send_client_auth_expect_error(
        &relay2,
        &client.host_id,
        &client.client_id,
        &client.reconnect_token,
        ErrorCode::HostOffline,
    )
    .await?;
    let wrong_tok = SecretString::new("wrong-reconnect-token".to_owned());
    send_client_auth_expect_error(
        &relay2,
        &client.host_id,
        &client.client_id,
        &wrong_tok,
        ErrorCode::AuthFailed,
    )
    .await?;

    let mut control2 = register_host(&relay2, &host).await?;
    let (mut data_c, mut data_h) = open_data_stream(&relay2, &mut control2, &client).await?;
    assert_stream_roundtrip(
        &mut data_c,
        &mut data_h,
        b"after-relay-restart",
        "committed client must work after relay restart without re-pairing",
    )
    .await?;
    relay2.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn heartbeat_pong_timeout_closes_stalled_control_ws() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.heartbeat = WsHeartbeatConfig::new(Duration::from_millis(80), Duration::from_millis(120));
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;

    // Stall without polling so tungstenite does not auto-reply Pong to the server's Ping.
    tokio::time::sleep(Duration::from_millis(320)).await;
    let first = tokio::time::timeout(Duration::from_millis(200), control_ws.next()).await?;
    ensure(
        matches!(first, Some(Ok(Message::Ping(_)))),
        "server must send WS Ping before closing",
    )?;
    expect_ws_closed(
        &mut control_ws,
        Duration::from_millis(200),
        "control WS must close when pong times out",
    )
    .await?;
    relay.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn bridge_forwards_custom_close_code_from_host_to_client() -> TestResult {
    let tmp = TempDir::new()?;
    let relay = RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto)).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;
    let (client, _pc, _ph) = pair_client(&relay, &mut control_ws, true).await?;

    let (mut data_c, mut data_h) = open_data_stream(&relay, &mut control_ws, &client).await?;
    data_h
        .send(close_frame(WS_CLOSE_CLIENT_REVOKED, "client_revoked"))
        .await?;

    let err = recv_binary(&mut data_c, TEST_TIMEOUT).await;
    ensure(
        matches!(
            err,
            Err(herdr_relay_core::error::CoreError::ClosedWithCode {
                code: WS_CLOSE_CLIENT_REVOKED,
                ..
            })
        ),
        &format!("expected ClosedWithCode(4003), got {err:?}"),
    )?;
    relay.shutdown().await;
    Ok(())
}

async fn send_backpressure_chunks(
    mut data_h: WsStream,
    chunk_count: usize,
    done_rx: tokio::sync::oneshot::Receiver<()>,
) -> TestResult {
    for idx in 0..chunk_count {
        let byte = u8::try_from(idx % 251).unwrap_or(0);
        if send_binary(&mut data_h, vec![byte; 32 * 1024])
            .await
            .is_err()
        {
            return Err(test_err("host send failed under backpressure"));
        }
    }
    drop(done_rx.await);
    drop(data_h.close(None).await);
    Ok(())
}

#[tokio::test]
async fn backpressure_pauses_sender_heartbeat_without_timeout() -> TestResult {
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.stream_buffer_bytes = 32 * 1024;
    cfg.heartbeat = WsHeartbeatConfig::new(Duration::from_millis(60), Duration::from_millis(120));
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;
    let (client, _pc, _ph) = pair_client(&relay, &mut control_ws, true).await?;

    let (mut data_c, data_h) = open_data_stream(&relay, &mut control_ws, &client).await?;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let chunk_count = 256_usize;
    let sender = tokio::spawn(send_backpressure_chunks(data_h, chunk_count, done_rx));

    // Read across >250ms (> ping_interval + pong_timeout) while keeping client queue drain < pong_timeout.
    for idx in 0..chunk_count {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let received = recv_binary(&mut data_c, TEST_TIMEOUT).await?;
        let expected = u8::try_from(idx % 251).unwrap_or(0);
        ensure(
            received.len() == 32 * 1024 && received.iter().all(|&b| b == expected),
            "backpressured chunk corrupted or dropped",
        )?;
    }
    let _sent = done_tx.send(());
    sender.await??;
    relay.shutdown().await;
    Ok(())
}

async fn assert_reconcile_reports_missing(
    control_ws: &mut WsStream,
    active_client_ids: Vec<ClientId>,
    expected_missing: &[ClientId],
) -> TestResult {
    send_json(control_ws, &HostControlMsg::Reconcile { active_client_ids }).await?;
    let rec_msg: ServerControlMsg = recv_json(control_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            rec_msg,
            ServerControlMsg::Reconciled { ref missing_client_ids }
                if missing_client_ids.as_slice() == expected_missing
        ),
        &format!("expected Reconciled with missing clients, got {rec_msg:?}"),
    )
}

#[tokio::test]
async fn stream_timeout_triggers_control_liveness_probe_and_reconcile_reports_missing() -> TestResult
{
    let tmp = TempDir::new()?;
    let mut cfg = test_config(tmp.path(), RelayTlsMode::Auto);
    cfg.stream_timeout = Duration::from_millis(120);
    cfg.heartbeat = WsHeartbeatConfig::new(Duration::from_secs(30), Duration::from_millis(150));
    let relay = RunningRelay::start(cfg).await?;
    let host = TestHostIdentity::generate()?;
    let mut control_ws = register_host(&relay, &host).await?;
    let (client, _pc, _ph) = pair_client(&relay, &mut control_ws, true).await?;

    let ghost_cid = ClientId::generate()?;
    assert_reconcile_reports_missing(
        &mut control_ws,
        vec![client.client_id.clone(), ghost_cid.clone()],
        &[ghost_cid],
    )
    .await?;

    let mut client_ws = connect_endpoint(&relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut client_ws,
        &ClientStreamMsg::Auth {
            host_id: client.host_id.clone(),
            client_id: client.client_id.clone(),
            reconnect_token: client.reconnect_token.clone(),
        },
    )
    .await?;
    let open_msg: ServerControlMsg = recv_json(&mut control_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(open_msg, ServerControlMsg::OpenStream { .. }),
        "expected OpenStream",
    )?;
    // Do not poll control_ws while StreamTimeout triggers ProbeLiveness and its Pong times out.
    let timeout_resp: ClientStreamServerMsg = recv_json(&mut client_ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(
            timeout_resp,
            ClientStreamServerMsg::Error {
                code: ErrorCode::StreamTimeout,
                ..
            }
        ),
        "expected stream_timeout",
    )?;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let probe_ping = tokio::time::timeout(Duration::from_millis(200), control_ws.next()).await?;
    ensure(
        matches!(probe_ping, Some(Ok(Message::Ping(_)))),
        "StreamTimeout must trigger immediate ProbeLiveness Ping on control_ws",
    )?;
    expect_ws_closed(
        &mut control_ws,
        Duration::from_millis(200),
        "unresponsive control_ws must close after liveness probe timeout",
    )
    .await?;
    relay.shutdown().await;
    Ok(())
}

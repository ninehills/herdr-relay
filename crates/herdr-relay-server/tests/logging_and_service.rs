use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::SinkExt as _;
use herdr_relay_core::crypto::{
    b64url_decode_32, b64url_encode, derive_host_id, generate_ed25519_keypair, sign_host_challenge,
};
use herdr_relay_core::logging::LogConfig;
use herdr_relay_core::protocol::{
    ClientStreamMsg, ClientStreamServerMsg, HostControlMsg, HostStreamMsg, HostStreamServerMsg,
    PATH_CLIENT_STREAM, PATH_HOST_CONTROL, PATH_PAIR, PairClientMsg, PairServerMsg,
    ServerControlMsg, StreamKind, host_stream_path,
};
use herdr_relay_core::storage::{RelayStateFile, relay_log_path, relay_tls_dir};
use herdr_relay_core::tls::generate_self_signed_cert;
use herdr_relay_core::types::{
    ClientId, HostId, KeyBytes32, SecretBytes32, SecretString, SpkiFingerprint, StreamId,
};
use herdr_relay_core::ws::{
    WsHeartbeatConfig, WsLimits, WsStream, connect_wss, recv_binary, recv_json, send_binary,
    send_json,
};
use herdr_relay_server::config::{
    DEFAULT_CERT_RENEW_BEFORE_SECS, DEFAULT_MAX_PENDING_CODES_PER_HOST, DEFAULT_MAX_WS_FRAME_BYTES,
    DEFAULT_STREAM_BUFFER_BYTES,
};
use herdr_relay_server::service::launchd::{
    parse_launchctl_print, plist_file_path, render_launchd_plist,
};
use herdr_relay_server::service::systemd::{
    parse_systemctl_show, render_systemd_unit, unit_file_path,
};
use herdr_relay_server::{
    RateLimitConfig, RelayConfig, RelayServiceConfig, RelayServiceStatus, RelayTlsMode,
    RunningRelay, ServiceScope, format_disable_output, format_enable_output, format_service_status,
    prepare_relay_service_state,
};
use tempfile::TempDir;
use tokio_tungstenite::tungstenite::Message;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn test_err(msg: impl Into<String>) -> Box<dyn Error + Send + Sync> {
    Box::new(std::io::Error::other(msg.into()))
}

fn ensure(cond: bool, msg: &str) -> TestResult {
    if cond { Ok(()) } else { Err(test_err(msg)) }
}

fn test_config(state_dir: &Path, tls_mode: RelayTlsMode, max_log_bytes: u64) -> RelayConfig {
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
        rate_limits: RateLimitConfig {
            pair_per_ip_per_min: 20,
            pair_failures_per_host_per_min: 20,
            pair_failures_global_per_min: 60,
            register_failures_per_ip_per_min: 20,
            window: Duration::from_secs(60),
        },
        cert_renew_before_secs: DEFAULT_CERT_RENEW_BEFORE_SECS,
        log: LogConfig {
            path: relay_log_path(state_dir),
            max_bytes: max_log_bytes,
            max_files: 3,
            mirror_stderr: false,
        },
    }
}

fn ws_limits() -> WsLimits {
    WsLimits::new(DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_MAX_WS_FRAME_BYTES)
}

struct HostCreds {
    host_id: HostId,
    signing_key: SecretBytes32,
    verifying_key: KeyBytes32,
}

impl HostCreds {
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

async fn connect_ws(relay: &RunningRelay, path: &str) -> TestResult<WsStream> {
    let url = relay.relay_url()?;
    let fp = relay.spki_fingerprint();
    Ok(connect_wss(&url, path, fp.as_ref(), ws_limits(), TEST_TIMEOUT).await?)
}

async fn register_host_named(
    relay: &RunningRelay,
    creds: &HostCreds,
    host_name: Option<&str>,
) -> TestResult<(WsStream, String)> {
    let mut ws = connect_ws(relay, PATH_HOST_CONTROL).await?;
    let ServerControlMsg::Challenge { nonce } = recv_json(&mut ws, TEST_TIMEOUT).await? else {
        return Err(test_err("expected challenge"));
    };
    let nonce_32 = b64url_decode_32(&nonce)?;
    let sig = sign_host_challenge(&creds.signing_key, &nonce_32, &creds.host_id);
    let sig_b64 = b64url_encode(&sig);
    let register = HostControlMsg::Register {
        access_token: relay.access_token().clone(),
        host_id: creds.host_id.clone(),
        host_auth_pk: creds.verifying_key,
        sig: sig_b64.clone(),
        host_name: host_name.map(str::to_owned),
    };
    send_json(&mut ws, &register).await?;
    let resp: ServerControlMsg = recv_json(&mut ws, TEST_TIMEOUT).await?;
    ensure(
        matches!(resp, ServerControlMsg::Registered),
        "expected registered",
    )?;
    Ok((ws, sig_b64))
}

async fn attach_host_stream(
    relay: &RunningRelay,
    stream_id: &StreamId,
    host_stream_token: SecretString,
) -> TestResult<WsStream> {
    let mut host_ws = connect_ws(relay, &host_stream_path(stream_id)).await?;
    send_json(
        &mut host_ws,
        &HostStreamMsg::HostStreamAuth { host_stream_token },
    )
    .await?;
    let _: HostStreamServerMsg = recv_json(&mut host_ws, TEST_TIMEOUT).await?;
    Ok(host_ws)
}

async fn roundtrip_secret_payloads(
    client_ws: &mut WsStream,
    host_ws: &mut WsStream,
    c2h: &str,
    h2c: &str,
    secrets: &mut CapturedSecrets,
) -> TestResult {
    send_binary(client_ws, c2h.as_bytes().to_vec()).await?;
    let _ = recv_binary(host_ws, TEST_TIMEOUT).await?;
    send_binary(host_ws, h2c.as_bytes().to_vec()).await?;
    let _ = recv_binary(client_ws, TEST_TIMEOUT).await?;
    secrets.payload_sentinels.push(c2h.to_owned());
    secrets.payload_sentinels.push(h2c.to_owned());
    Ok(())
}

fn read_all_logs(base: &Path, max_files: usize) -> TestResult<String> {
    let mut combined = String::new();
    for idx in (1..=max_files).rev() {
        let mut os = base.as_os_str().to_os_string();
        os.push(format!(".{idx}"));
        let path = PathBuf::from(os);
        if path.exists() {
            combined.push_str(&fs::read_to_string(path)?);
        }
    }
    if base.exists() {
        combined.push_str(&fs::read_to_string(base)?);
    }
    Ok(combined)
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

struct CapturedSecrets {
    access_token: String,
    register_sig: String,
    pair_code: String,
    reconnect_token: String,
    host_stream_tokens: Vec<String>,
    payload_sentinels: Vec<String>,
}

async fn commit_pair_on_control(control_ws: &mut WsStream, client_id: &ClientId) -> TestResult {
    send_json(
        control_ws,
        &HostControlMsg::PairCommit {
            client_id: client_id.clone(),
        },
    )
    .await?;
    let _: ServerControlMsg = recv_json(control_ws, TEST_TIMEOUT).await?;
    Ok(())
}

async fn run_pair_and_data_exchange(
    relay: &RunningRelay,
    control_ws: &mut WsStream,
    secrets: &mut CapturedSecrets,
) -> TestResult {
    send_json(control_ws, &HostControlMsg::IssueCode).await?;
    let ServerControlMsg::CodeIssued { code, .. } = recv_json(control_ws, TEST_TIMEOUT).await?
    else {
        return Err(test_err("expected code_issued"));
    };
    code.expose().clone_into(&mut secrets.pair_code);

    let mut pair_c = connect_ws(relay, PATH_PAIR).await?;
    send_json(&mut pair_c, &PairClientMsg::Pair { code }).await?;
    let ServerControlMsg::OpenStream {
        stream_id,
        host_stream_token,
        kind: StreamKind::Pair,
        client_id,
        ..
    } = recv_json(control_ws, TEST_TIMEOUT).await?
    else {
        return Err(test_err("expected open_stream pair"));
    };
    secrets
        .host_stream_tokens
        .push(host_stream_token.expose().to_owned());

    let mut pair_h = attach_host_stream(relay, &stream_id, host_stream_token).await?;
    let PairServerMsg::PairReady {
        host_id,
        reconnect_token,
        ..
    } = recv_json(&mut pair_c, TEST_TIMEOUT).await?
    else {
        return Err(test_err("expected pair_ready"));
    };
    reconnect_token
        .expose()
        .clone_into(&mut secrets.reconnect_token);

    roundtrip_secret_payloads(
        &mut pair_c,
        &mut pair_h,
        "SECRET_PAIR_C2H_PAYLOAD",
        "SECRET_PAIR_H2C_PAYLOAD",
        secrets,
    )
    .await?;

    commit_pair_on_control(control_ws, &client_id).await?;
    drop(pair_c.send(Message::Close(None)).await);
    drop(pair_h.send(Message::Close(None)).await);

    run_data_stream_exchange(
        relay,
        control_ws,
        &host_id,
        &client_id,
        &reconnect_token,
        secrets,
    )
    .await
}

async fn run_data_stream_exchange(
    relay: &RunningRelay,
    control_ws: &mut WsStream,
    host_id: &HostId,
    client_id: &ClientId,
    reconnect_token: &SecretString,
    secrets: &mut CapturedSecrets,
) -> TestResult {
    let mut data_c = connect_ws(relay, PATH_CLIENT_STREAM).await?;
    send_json(
        &mut data_c,
        &ClientStreamMsg::Auth {
            host_id: host_id.clone(),
            client_id: client_id.clone(),
            reconnect_token: reconnect_token.clone(),
        },
    )
    .await?;
    let ServerControlMsg::OpenStream {
        stream_id,
        host_stream_token,
        kind: StreamKind::Data,
        ..
    } = recv_json(control_ws, TEST_TIMEOUT).await?
    else {
        return Err(test_err("expected open_stream data"));
    };
    secrets
        .host_stream_tokens
        .push(host_stream_token.expose().to_owned());

    let mut data_h = attach_host_stream(relay, &stream_id, host_stream_token).await?;
    let _: ClientStreamServerMsg = recv_json(&mut data_c, TEST_TIMEOUT).await?;

    roundtrip_secret_payloads(
        &mut data_c,
        &mut data_h,
        "SECRET_DATA_C2H_12345",
        "SECRET_DATA_H2C_67890",
        secrets,
    )
    .await?;

    drop(data_c.send(Message::Close(None)).await);
    drop(data_h.send(Message::Close(None)).await);
    tokio::time::sleep(Duration::from_millis(80)).await;
    Ok(())
}

fn assert_no_secrets_in_logs(logs: &str, secrets: &CapturedSecrets) -> TestResult {
    ensure(
        !logs.contains(&secrets.access_token),
        "access_token leaked into relay logs",
    )?;
    ensure(
        !logs.contains(&secrets.register_sig),
        "register signature leaked into relay logs",
    )?;
    ensure(
        !logs.contains(&secrets.pair_code),
        "pairing code leaked into relay logs",
    )?;
    ensure(
        !logs.contains(&secrets.reconnect_token),
        "reconnect_token leaked into relay logs",
    )?;
    ensure(
        !logs.contains("PRIVATE KEY"),
        "TLS private key leaked into relay logs",
    )?;
    for token in &secrets.host_stream_tokens {
        ensure(
            !logs.contains(token),
            "host_stream_token leaked into relay logs",
        )?;
    }
    for payload in &secrets.payload_sentinels {
        ensure(
            !logs.contains(payload),
            "binary payload leaked into relay logs",
        )?;
    }
    Ok(())
}

fn assert_expected_relay_log_events(logs: &str) -> TestResult {
    ensure(
        !logs.contains("secret_query"),
        "query string must not be logged on ws_upgrade_rejected",
    )?;
    for expected_event in [
        "relay.tls event=cert_generated",
        "relay.server event=started",
        "relay.server event=ws_connected",
        "relay.server event=ws_upgrade_rejected",
        "path=/v1/nope status=404",
        "relay.control event=host_registered",
        "relay.control event=code_issued",
        "relay.control event=open_stream_dispatched",
        "relay.control event=pair_committed",
        "relay.control event=codes_revoked_all",
        "relay.control event=reconcile",
        "relay.control event=host_disconnected",
        "relay.pair event=pair_attempt",
        "relay.pair event=pair_ready",
        "relay.pair event=bridge_started",
        "relay.pair event=bridge_closed",
        "relay.stream event=host_stream_attached",
        "relay.stream event=client_stream_ready",
        "relay.stream event=bridge_started",
        "relay.stream event=bridge_closed",
        "bytes_c2h=21",
        "bytes_h2c=21",
        "relay.server event=shutdown_started",
        "relay.server event=shutdown_complete",
    ] {
        ensure(
            logs.contains(expected_event),
            &format!("expected '{expected_event}' in relay logs:\n{logs}"),
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn relay_logging_covers_lifecycle_and_zero_secrets() -> TestResult {
    let tmp = TempDir::new()?;

    let mut bad_cfg = test_config(tmp.path(), RelayTlsMode::NoTls, 1024 * 1024);
    bad_cfg.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    ensure(
        RunningRelay::start(bad_cfg).await.is_err(),
        "invalid config must fail",
    )?;
    let startup_err_log = fs::read_to_string(relay_log_path(tmp.path()))?;
    ensure(
        startup_err_log.contains("relay.server event=startup_failed"),
        "startup failure must be logged into relay.log",
    )?;

    let run_dir = tmp.path().join("lifecycle");
    let relay = RunningRelay::start(test_config(&run_dir, RelayTlsMode::Auto, 1024 * 1024)).await?;
    let creds = HostCreds::generate()?;
    let (mut control_ws, sig) = register_host_named(&relay, &creds, Some("alpha-host")).await?;

    let mut secrets = CapturedSecrets {
        access_token: relay.access_token().expose().to_owned(),
        register_sig: sig,
        pair_code: String::new(),
        reconnect_token: String::new(),
        host_stream_tokens: Vec::new(),
        payload_sentinels: Vec::new(),
    };

    ensure(
        connect_ws(&relay, "/v1/nope?secret_query=leaked")
            .await
            .is_err(),
        "unknown path must return 404",
    )?;
    run_pair_and_data_exchange(&relay, &mut control_ws, &mut secrets).await?;
    send_json(&mut control_ws, &HostControlMsg::RevokeAllCodes).await?;
    send_json(
        &mut control_ws,
        &HostControlMsg::Reconcile {
            active_client_ids: Vec::new(),
        },
    )
    .await?;
    drop(control_ws.send(Message::Close(None)).await);
    tokio::time::sleep(Duration::from_millis(80)).await;
    relay.shutdown().await;

    let base_log = relay_log_path(&run_dir);
    #[cfg(unix)]
    check_unix_mode(&base_log, 0o600)?;

    let logs = fs::read_to_string(&base_log)?;
    assert_expected_relay_log_events(&logs)?;
    assert_no_secrets_in_logs(&logs, &secrets)
}

#[tokio::test]
async fn relay_logging_rotates_on_size_and_keeps_0600_and_zero_secrets() -> TestResult {
    let tmp = TempDir::new()?;
    let relay = RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto, 512)).await?;
    let creds = HostCreds::generate()?;
    let (mut control_ws, sig) = register_host_named(&relay, &creds, Some("rot-host")).await?;

    let mut secrets = CapturedSecrets {
        access_token: relay.access_token().expose().to_owned(),
        register_sig: sig,
        pair_code: String::new(),
        reconnect_token: String::new(),
        host_stream_tokens: Vec::new(),
        payload_sentinels: Vec::new(),
    };

    run_pair_and_data_exchange(&relay, &mut control_ws, &mut secrets).await?;
    drop(control_ws.send(Message::Close(None)).await);
    tokio::time::sleep(Duration::from_millis(80)).await;
    relay.shutdown().await;

    let base_log = relay_log_path(tmp.path());
    let rot1 = PathBuf::from(format!("{}.1", base_log.display()));
    let rot3 = PathBuf::from(format!("{}.3", base_log.display()));
    let rot4 = PathBuf::from(format!("{}.4", base_log.display()));
    ensure(
        rot1.exists() && rot3.exists(),
        "expected .1 and .3 rotated logs",
    )?;
    ensure(!rot4.exists(), "must not keep files beyond max_files=3")?;
    #[cfg(unix)]
    {
        check_unix_mode(&base_log, 0o600)?;
        check_unix_mode(&rot1, 0o600)?;
        check_unix_mode(&rot3, 0o600)?;
    }

    let all_logs = read_all_logs(&base_log, 3)?;
    ensure(
        all_logs.contains("relay.server event=shutdown_complete"),
        "newest event must be present in active log",
    )?;
    assert_no_secrets_in_logs(&all_logs, &secrets)
}

fn assert_stored_host_name(
    state_dir: &Path,
    host_id: &HostId,
    expected: Option<&str>,
) -> TestResult {
    let persisted = RelayStateFile::load_or_empty(state_dir)?;
    let actual = persisted
        .hosts
        .get(host_id)
        .and_then(|rec| rec.host_name.as_deref());
    ensure(
        actual == expected,
        &format!("expected stored host_name {expected:?}, got {actual:?}"),
    )
}

#[tokio::test]
async fn host_name_register_rename_validation_and_restart_persistence() -> TestResult {
    let tmp = TempDir::new()?;
    let relay1 =
        RunningRelay::start(test_config(tmp.path(), RelayTlsMode::Auto, 1024 * 1024)).await?;
    let creds = HostCreds::generate()?;

    let (mut ws1, _) = register_host_named(&relay1, &creds, Some("dev-box-1")).await?;
    assert_stored_host_name(tmp.path(), &creds.host_id, Some("dev-box-1"))?;

    let (mut ws2, _) = register_host_named(&relay1, &creds, None).await?;
    drop(ws1.send(Message::Close(None)).await);
    assert_stored_host_name(tmp.path(), &creds.host_id, Some("dev-box-1"))?;

    send_json(
        &mut ws2,
        &HostControlMsg::RenameHost {
            host_name: "prod-box-2".to_owned(),
        },
    )
    .await?;
    let ack1: ServerControlMsg = recv_json(&mut ws2, TEST_TIMEOUT).await?;
    ensure(
        matches!(ack1, ServerControlMsg::HostRenamed { ref host_name } if host_name == "prod-box-2"),
        &format!("expected HostRenamed ack, got {ack1:?}"),
    )?;

    send_json(
        &mut ws2,
        &HostControlMsg::RenameHost {
            host_name: "invalid\nname".to_owned(),
        },
    )
    .await?;
    let err1: ServerControlMsg = recv_json(&mut ws2, TEST_TIMEOUT).await?;
    ensure(
        matches!(err1, ServerControlMsg::Error { .. }),
        &format!("expected Error for invalid host_name, got {err1:?}"),
    )?;

    send_json(
        &mut ws2,
        &HostControlMsg::RenameHost {
            host_name: String::new(),
        },
    )
    .await?;
    let err2: ServerControlMsg = recv_json(&mut ws2, TEST_TIMEOUT).await?;
    ensure(
        matches!(err2, ServerControlMsg::Error { .. }),
        &format!("expected Error for empty host_name, got {err2:?}"),
    )?;

    send_json(&mut ws2, &HostControlMsg::IssueCode).await?;
    let resp: ServerControlMsg = recv_json(&mut ws2, TEST_TIMEOUT).await?;
    ensure(
        matches!(resp, ServerControlMsg::CodeIssued { .. }),
        "Control WS must stay alive after invalid RenameHost",
    )?;
    assert_stored_host_name(tmp.path(), &creds.host_id, Some("prod-box-2"))?;
    drop(ws2.send(Message::Close(None)).await);
    relay1.shutdown().await;

    verify_host_name_across_restart(tmp.path(), &creds).await
}

async fn verify_host_name_across_restart(state_dir: &Path, creds: &HostCreds) -> TestResult {
    let relay2 =
        RunningRelay::start(test_config(state_dir, RelayTlsMode::Auto, 1024 * 1024)).await?;
    assert_stored_host_name(state_dir, &creds.host_id, Some("prod-box-2"))?;

    let (mut ws3, _) = register_host_named(&relay2, creds, Some("stage-box-3")).await?;
    assert_stored_host_name(state_dir, &creds.host_id, Some("stage-box-3"))?;
    drop(ws3.send(Message::Close(None)).await);
    relay2.shutdown().await;

    let logs = fs::read_to_string(relay_log_path(state_dir))?;
    ensure(
        logs.contains("relay.control event=host_renamed") && logs.contains("host_name=prod-box-2"),
        "host_renamed event missing from relay.log",
    )?;
    ensure(
        logs.contains("relay.control event=host_rename_rejected"),
        "host_rename_rejected warning missing from relay.log",
    )?;
    Ok(())
}

#[test]
fn prepare_service_state_and_render_systemd_and_launchd() -> TestResult {
    let tmp = TempDir::new()?;
    let exe_dir = tmp.path().join("bin dir & 100%");
    fs::create_dir_all(&exe_dir)?;
    let fake_exe = exe_dir.join("herdr-relay");
    fs::write(&fake_exe, b"#!/bin/sh\n")?;

    let state_dir = tmp.path().join("state dir");
    let secret_token = "super-secret-relay-token-98765";
    let base_cfg = RelayServiceConfig {
        scope: ServiceScope::User,
        label: "dev.herdr.relay.test".to_owned(),
        unit_dir: tmp.path().join("units"),
        state_dir: state_dir.clone(),
        exe_path: fake_exe.clone(),
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787),
        tls_mode: RelayTlsMode::Auto,
        access_token_override: Some(SecretString::new(secret_token.to_owned())),
        cert_renew_before_secs: DEFAULT_CERT_RENEW_BEFORE_SECS,
        launchd_domain: None,
    };

    let prepared = prepare_relay_service_state(&base_cfg)?;
    ensure(prepared.spki_fp.is_some(), "auto TLS must generate SPKI")?;
    let saved_token = fs::read_to_string(&prepared.access_token_file)?;
    ensure(
        saved_token.trim() == secret_token,
        "access token override must be written to access_token file",
    )?;
    #[cfg(unix)]
    {
        check_unix_mode(&prepared.access_token_file, 0o600)?;
        check_unix_mode(&relay_tls_dir(&prepared.state_dir).join("key.pem"), 0o600)?;
    }

    let systemd_unit = render_systemd_unit(&base_cfg, &prepared)?;
    ensure(
        !systemd_unit.contains(secret_token) && !systemd_unit.contains("--token"),
        "systemd unit must never contain access token",
    )?;
    ensure(
        systemd_unit.contains("100%%")
            && systemd_unit.contains("Environment=\"HERDR_RELAY_STATE_DIR=")
            && systemd_unit.contains("Environment=\"HERDR_RELAY_LOG_NO_STDERR=1\"")
            && systemd_unit.contains("WantedBy=default.target"),
        &format!("unexpected systemd unit:\n{systemd_unit}"),
    )?;

    let plist = render_launchd_plist(&base_cfg, &prepared)?;
    ensure(
        !plist.contains(secret_token) && !plist.contains("--token"),
        "launchd plist must never contain access token",
    )?;
    ensure(
        plist.contains("&amp;")
            && plist.contains("<key>HERDR_RELAY_STATE_DIR</key>")
            && plist.contains("<key>HERDR_RELAY_LOG_NO_STDERR</key>")
            && plist.contains("<string>/dev/null</string>"),
        &format!("unexpected launchd plist:\n{plist}"),
    )?;
    #[cfg(target_os = "macos")]
    verify_plutil_lint(&plist)?;

    verify_custom_tls_rendering(tmp.path(), &fake_exe, &state_dir)?;
    verify_notls_rendering(tmp.path(), &fake_exe, &state_dir)
}

fn verify_custom_tls_rendering(root: &Path, fake_exe: &Path, state_dir: &Path) -> TestResult {
    let generated = generate_self_signed_cert(&["127.0.0.1".to_owned()], 365)?;
    let cert_path = root.join("custom.crt");
    let key_path = root.join("custom.key");
    fs::write(&cert_path, generated.cert_pem.as_bytes())?;
    fs::write(&key_path, generated.key_pem.expose().as_bytes())?;

    let custom_cfg = RelayServiceConfig {
        scope: ServiceScope::System,
        label: "herdr-relay".to_owned(),
        unit_dir: root.join("sys-units"),
        state_dir: state_dir.to_path_buf(),
        exe_path: fake_exe.to_path_buf(),
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787),
        tls_mode: RelayTlsMode::Custom {
            cert_path,
            key_path,
        },
        access_token_override: None,
        cert_renew_before_secs: DEFAULT_CERT_RENEW_BEFORE_SECS,
        launchd_domain: Some("system".to_owned()),
    };
    let custom_prep = prepare_relay_service_state(&custom_cfg)?;
    ensure(
        custom_prep.spki_fp == Some(generated.spki_fp),
        "custom TLS SPKI mismatch",
    )?;
    let sys_unit = render_systemd_unit(&custom_cfg, &custom_prep)?;
    ensure(
        sys_unit.contains("--tls-cert")
            && sys_unit.contains("--tls-key")
            && sys_unit.contains("WantedBy=multi-user.target")
            && sys_unit.contains("Wants=network-online.target"),
        "system custom TLS systemd unit mismatch",
    )
}

fn verify_notls_rendering(root: &Path, fake_exe: &Path, state_dir: &Path) -> TestResult {
    let bad_notls = RelayServiceConfig {
        scope: ServiceScope::System,
        label: "herdr-relay".to_owned(),
        unit_dir: root.join("sys-units"),
        state_dir: state_dir.to_path_buf(),
        exe_path: fake_exe.to_path_buf(),
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787),
        tls_mode: RelayTlsMode::NoTls,
        access_token_override: None,
        cert_renew_before_secs: DEFAULT_CERT_RENEW_BEFORE_SECS,
        launchd_domain: Some("system".to_owned()),
    };
    ensure(
        prepare_relay_service_state(&bad_notls).is_err(),
        "--no-tls on 0.0.0.0 must be rejected",
    )?;

    let mut ok_notls = bad_notls;
    ok_notls.listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);
    let notls_prep = prepare_relay_service_state(&ok_notls)?;
    ensure(notls_prep.spki_fp.is_none(), "no-tls must have no SPKI")?;
    let notls_plist = render_launchd_plist(&ok_notls, &notls_prep)?;
    ensure(
        notls_plist.contains("<string>--no-tls</string>"),
        "no-tls plist missing --no-tls",
    )?;
    #[cfg(target_os = "macos")]
    verify_plutil_lint(&notls_plist)?;

    ensure(
        unit_file_path(root, "herdr-relay").ends_with("herdr-relay.service")
            && unit_file_path(root, "herdr-relay.service").ends_with("herdr-relay.service"),
        "unit_file_path normalization failed",
    )?;
    ensure(
        plist_file_path(root, "dev.herdr.relay").ends_with("dev.herdr.relay.plist"),
        "plist_file_path failed",
    )
}

#[cfg(target_os = "macos")]
fn verify_plutil_lint(plist: &str) -> TestResult {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut child = Command::new("/usr/bin/plutil")
        .args(["-lint", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(plist.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    ensure(
        output.status.success(),
        &format!(
            "plutil -lint failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

#[test]
fn parse_systemctl_show_and_launchctl_print() -> TestResult {
    let sys_out = "\
LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
MainPID=4242
ExecMainStatus=0
";
    let parsed_sys = parse_systemctl_show(sys_out);
    ensure(
        parsed_sys.is_loaded()
            && parsed_sys.is_running()
            && parsed_sys.is_enabled()
            && parsed_sys.main_pid == Some(4242)
            && parsed_sys.exec_main_status == Some(0),
        "parse_systemctl_show active mismatch",
    )?;

    let launch_out = "\
gui/501/dev.herdr.relay = {
\tactive count = 1
\tstate = running
\tevent triggers = {
\t\tstate = nested_ignored
\t}
\tpid = 1337
\tlast exit code = (never exited)
}
";
    let parsed_launch = parse_launchctl_print(launch_out);
    ensure(
        parsed_launch.is_running()
            && parsed_launch.state.as_deref() == Some("running")
            && parsed_launch.pid == Some(1337)
            && parsed_launch.last_exit_code.as_deref() == Some("(never exited)"),
        "parse_launchctl_print active mismatch",
    )
}

#[test]
fn format_service_outputs_include_required_fields() -> TestResult {
    let status = RelayServiceStatus {
        platform: "systemd".to_owned(),
        scope: ServiceScope::User,
        service_name: "herdr-relay.service".to_owned(),
        unit_path: PathBuf::from("/tmp/herdr-relay.service"),
        installed: true,
        enabled: true,
        running: true,
        state: "active (running)".to_owned(),
        pid: Some(4242),
        state_dir: PathBuf::from("/tmp/state"),
        log_file: PathBuf::from("/tmp/state/logs/relay.log"),
        access_token_file: PathBuf::from("/tmp/state/access_token"),
        spki_fp: Some(SpkiFingerprint::from_bytes([0x11; 32])),
        linger_hint: Some("sudo loginctl enable-linger alice".to_owned()),
    };

    let en_out = format_enable_output(&status);
    let st_out = format_service_status(&status);
    let dis_out = format_disable_output(&status);
    for text in [&en_out, &st_out] {
        ensure(
            text.contains("Log file: /tmp/state/logs/relay.log")
                && text.contains("TLS SPKI SHA-256: ")
                && text.contains("Unit file: /tmp/herdr-relay.service")
                && text.contains("enable-linger alice"),
            &format!("formatter output missing expected lines:\n{text}"),
        )?;
    }
    ensure(
        dis_out.contains("Disabled and removed relay service"),
        "disable output mismatch",
    )
}

#[cfg(target_os = "macos")]
#[test]
fn macos_status_and_disable_idempotent_for_uninstalled_label() -> TestResult {
    let tmp = TempDir::new()?;
    let mut target = herdr_relay_server::default_service_target(tmp.path().to_path_buf())?;
    target.label = format!("dev.herdr.relay.uninstalled.{}", std::process::id());
    target.unit_dir = tmp.path().join("agents");

    let st = herdr_relay_server::query_relay_service_status(&target)?;
    ensure(
        !st.installed && !st.enabled && !st.running && st.state == "not_installed",
        &format!("expected not_installed, got {st:?}"),
    )?;

    let dis = herdr_relay_server::disable_relay_service(&target)?;
    ensure(
        dis.state == "not_installed" && !dis.installed,
        &format!("expected idempotent not_installed on disable, got {dis:?}"),
    )?;
    ensure(
        format_disable_output(&dis).contains("is not installed"),
        "disable formatter should report not installed",
    )
}

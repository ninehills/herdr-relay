use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use bytes::Bytes;
use herdr_relay_core::base62::{MAX_PAIRING_STRING_BYTES, decode_pairing, encode, encode_pairing};
use herdr_relay_core::crypto::{
    DataInitiator, DataResponder, PairInitiator, PairMsg1, PairMsg2, PairResponder,
    ct_eq_secret_str, derive_host_id, generate_ed25519_keypair, generate_noise_keypair,
    random_b64url, random_bytes, sha256_hex, sign_host_challenge, verify_host_challenge,
};
use herdr_relay_core::error::{CoreError, ErrorCode};
use herdr_relay_core::ipc::{
    ClientStatusView, HostDaemonRequest, HostDaemonResponse, RelayStatusView, acquire_daemon_lock,
    bind_daemon_listener, read_ipc_frame, send_daemon_request, write_ipc_frame,
};
use herdr_relay_core::logging::{LogConfig, LogLevel, Logger, env_flag_true};
use herdr_relay_core::protocol::{
    HostControlMsg, PATH_HOST_CONTROL, ServerControlMsg, SubFrame, chunk_subframes,
    is_valid_wire_host_name,
};
use herdr_relay_core::storage::{
    AuthorizedClient, BindingFile, HostIdentityFile, RelayClientRecord, RelayEntry,
    RelayHostRecord, RelayStateFile, RelaysFile, STORAGE_VERSION, bindings_dir, connect_log_path,
    find_binding_by_name, host_identity_path, host_log_path, list_bindings, logs_dir, now_unix,
    relay_log_path, relay_state_path, relays_path, write_atomic_0644, write_json_atomic_0600,
};
use herdr_relay_core::tls::{
    build_server_tls_config, cert_not_after_unix, generate_self_signed_cert,
    install_crypto_provider, probe_relay_tls, renew_self_signed_cert,
};
use herdr_relay_core::types::{
    BindingId, ClientId, HostId, PAIRING_VERSION, PairingPayload, RelayUrl, SecretBytes32,
    SecretString, SpkiFingerprint, is_valid_machine_name, normalize_machine_name,
};
use herdr_relay_core::ws::{
    WsLimits, WsTransport, connect_wss, recv_binary, recv_json, send_binary, send_json,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

fn check(condition: bool, msg: &str) -> Result<(), CoreError> {
    if !condition {
        return Err(CoreError::InvalidInput(format!("assertion failed: {msg}")));
    }
    Ok(())
}

#[test]
fn base62_pairing_roundtrip() -> Result<(), CoreError> {
    let (_, host_noise_pub) = generate_noise_keypair()?;
    let psk = SecretBytes32::generate()?;
    let fp = SpkiFingerprint::from_bytes(random_bytes::<32>()?);
    let url = RelayUrl::parse("wss://203.0.113.10:8787/")?;
    check(
        url.as_str() == "wss://203.0.113.10:8787",
        "trailing slash should be stripped",
    )?;

    let payload = PairingPayload {
        v: PAIRING_VERSION,
        url: url.clone(),
        fp: Some(fp),
        code: SecretString::new(random_b64url(16)?),
        hpk: host_noise_pub,
        psk,
        host: "devbox".to_owned(),
        exp: now_unix() + 600,
    };

    let encoded = encode_pairing(&payload)?;
    check(
        encoded.bytes().all(|b| b.is_ascii_alphanumeric()),
        "base62 must only contain ASCII alphanumerics",
    )?;

    let decoded = decode_pairing(&encoded)?;
    check(decoded.v == PAIRING_VERSION, "version mismatch")?;
    check(decoded.url == url, "relay url mismatch")?;
    check(decoded.fp == Some(fp), "fp mismatch")?;
    check(
        decoded.code.expose() == payload.code.expose(),
        "code mismatch",
    )?;
    check(decoded.hpk == payload.hpk, "hpk mismatch")?;
    check(decoded.psk == payload.psk, "psk mismatch")?;
    check(decoded.host == "devbox", "host mismatch")?;
    check(decoded.exp == payload.exp, "exp mismatch")?;

    let webpki_payload = PairingPayload {
        fp: None,
        ..payload
    };
    let webpki_decoded = decode_pairing(&encode_pairing(&webpki_payload)?)?;
    check(
        webpki_decoded.fp.is_none(),
        "empty fp should decode to None",
    )?;
    Ok(())
}

#[test]
fn base62_pairing_rejections_and_urls() -> Result<(), CoreError> {
    let v2_encoded = encode(br#"{"v":2,"url":"wss://example.com"}"#)?;
    let v2_err = decode_pairing(&v2_encoded);
    check(
        matches!(
            v2_err,
            Err(CoreError::VersionMismatch {
                expected: 1,
                actual: 2
            })
        ),
        "v2 must return VersionMismatch",
    )?;

    check(decode_pairing("").is_err(), "empty string must fail")?;
    check(decode_pairing("abc!def").is_err(), "non-base62 must fail")?;
    let oversized = "a".repeat(MAX_PAIRING_STRING_BYTES + 1);
    check(
        matches!(
            decode_pairing(&oversized),
            Err(CoreError::PayloadTooLarge { .. })
        ),
        "oversized pairing string must fail",
    )?;

    check(
        RelayUrl::parse("ws://127.0.0.1:8787").is_err(),
        "ws:// must be rejected",
    )?;
    check(
        RelayUrl::parse("wss://127.0.0.1:8787#frag").is_err(),
        "fragment must be rejected",
    )?;
    let ipv6_url = RelayUrl::parse("wss://[::1]:8787")?;
    check(
        ipv6_url.server_name().is_ok(),
        "bare ipv6 server_name should succeed",
    )?;
    let (ipv6_host, ipv6_port) = ipv6_url.tcp_target()?;
    check(ipv6_host == "::1" && ipv6_port == 8787, "ipv6 tcp target")?;
    Ok(())
}

#[test]
fn machine_name_rules_and_normalization() -> Result<(), CoreError> {
    for invalid in [
        "", "-abc", ".abc", "_abc", "UPPER", "t1", "t9", "t10", "t1b", "t1z",
    ] {
        check(
            !is_valid_machine_name(invalid),
            &format!("expected invalid machine name: {invalid}"),
        )?;
    }
    for valid in ["devbox", "t", "t0", "t01", "t1a", "t1aa", "t1-a", "a_b.c-1"] {
        check(
            is_valid_machine_name(valid),
            &format!("expected valid machine name: {valid}"),
        )?;
    }
    for raw in ["My Dev Box!", "---", "t12", "t9z", &"a".repeat(64)] {
        let normalized = normalize_machine_name(raw);
        check(
            is_valid_machine_name(&normalized),
            &format!("normalized '{raw}' -> '{normalized}' must be valid"),
        )?;
    }
    Ok(())
}

#[test]
fn ed25519_host_identity_and_challenge() -> Result<(), CoreError> {
    let (secret, public) = generate_ed25519_keypair()?;
    let host_id = derive_host_id(&public);
    check(host_id.as_str().starts_with("h_"), "host_id prefix")?;
    check(host_id.as_str().len() == 34, "host_id length")?;

    let nonce = random_bytes::<32>()?;
    let sig = sign_host_challenge(&secret, &nonce, &host_id);
    verify_host_challenge(&public, &nonce, &host_id, &sig)?;

    let mut wrong_nonce = nonce;
    if let Some(first) = wrong_nonce.first_mut() {
        *first ^= 0xff;
    }
    check(
        verify_host_challenge(&public, &wrong_nonce, &host_id, &sig).is_err(),
        "wrong nonce must fail verification",
    )?;

    let other_host_id = HostId::parse(format!("h_{}", "0".repeat(32)))?;
    check(
        verify_host_challenge(&public, &nonce, &other_host_id, &sig).is_err(),
        "wrong host_id must fail verification",
    )?;

    let mut bad_sig = sig;
    if let Some(last) = bad_sig.last_mut() {
        *last ^= 0x01;
    }
    check(
        verify_host_challenge(&public, &nonce, &host_id, &bad_sig).is_err(),
        "tampered sig must fail verification",
    )?;

    check(ct_eq_secret_str("token-abc", "token-abc"), "equal secrets")?;
    check(
        !ct_eq_secret_str("token-abc", "token-abcd"),
        "different length secrets",
    )?;
    Ok(())
}

#[test]
fn noise_ikpsk1_pairing_handshake() -> Result<(), CoreError> {
    let (host_secret, host_public) = generate_noise_keypair()?;
    let (client_secret, client_public) = generate_noise_keypair()?;
    let psk = SecretBytes32::generate()?;
    let wrong_psk = SecretBytes32::generate()?;
    let client_id = ClientId::generate()?;

    let msg1 = PairMsg1 {
        client_id,
        client_name: "macbook-pro".to_owned(),
    };
    let (initiator, msg1_bytes) = PairInitiator::start(&client_secret, &host_public, &psk, &msg1)?;

    check(
        PairResponder::read_msg1(&host_secret, &wrong_psk, &msg1_bytes).is_err(),
        "wrong PSK must fail Noise_IKpsk1 msg1",
    )?;

    let (responder, remote_public, decoded_msg1) =
        PairResponder::read_msg1(&host_secret, &psk, &msg1_bytes)?;
    check(
        remote_public == client_public,
        "remote static key must match cpk",
    )?;
    check(decoded_msg1 == msg1, "pair msg1 payload mismatch")?;

    let msg2 = PairMsg2 {
        host_name: "devbox".to_owned(),
    };
    let (mut host_pair_sess, msg2_bytes) = responder.write_msg2(&msg2)?;
    let (mut client_pair_sess, decoded_msg2) = initiator.finish(&msg2_bytes)?;
    check(decoded_msg2 == msg2, "pair msg2 payload mismatch")?;

    let encrypted_ack = client_pair_sess.encrypt(&SubFrame::PairAck.encode()?)?;
    let decrypted_ack = host_pair_sess.decrypt(&encrypted_ack)?;
    check(
        SubFrame::decode(&decrypted_ack)? == SubFrame::PairAck,
        "PairAck roundtrip failed",
    )?;
    Ok(())
}

#[test]
fn noise_ik_data_and_16mib_subframe_roundtrip() -> Result<(), CoreError> {
    let (host_secret, host_public) = generate_noise_keypair()?;
    let (client_secret, client_public) = generate_noise_keypair()?;
    let (data_init, data_msg1) = DataInitiator::start(&client_secret, &host_public)?;
    let (_, other_public) = generate_noise_keypair()?;

    check(
        DataResponder::accept(&host_secret, &other_public, &data_msg1).is_err(),
        "unauthorized cpk must be rejected",
    )?;

    let (mut host_data, data_msg2) =
        DataResponder::accept(&host_secret, &client_public, &data_msg1)?;
    let mut client_data = data_init.finish(&data_msg2)?;

    let total_len = 16 * 1024 * 1024 + 9;
    let payload: Vec<u8> = (0..total_len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let chunks = chunk_subframes(&payload, SubFrame::Stdin);
    let mut reassembled = Vec::with_capacity(total_len);
    for frame in chunks {
        let encrypted = client_data.encrypt(&frame.encode()?)?;
        let decrypted = host_data.decrypt(&encrypted)?;
        match SubFrame::decode(&decrypted)? {
            SubFrame::Stdin(chunk) => reassembled.extend_from_slice(&chunk),
            _ => return Err(CoreError::InvalidFrame("expected Stdin frame".to_owned())),
        }
    }
    check(
        reassembled == payload,
        "16 MiB + 9 B payload must reassemble losslessly",
    )?;

    let all_frames = [
        SubFrame::Open {
            cmd: "hc connect".to_owned(),
        },
        SubFrame::Stdout(Bytes::from_static(b"out")),
        SubFrame::Stderr(Bytes::from_static(b"err")),
        SubFrame::EofStdin,
        SubFrame::Exit(-1),
        SubFrame::Error {
            code: ErrorCode::ClientRevoked.as_str().to_owned(),
            message: "revoked".to_owned(),
        },
        SubFrame::Unbind,
    ];
    for frame in all_frames {
        check(
            SubFrame::decode(&frame.encode()?)? == frame,
            "subframe roundtrip mismatch",
        )?;
    }
    Ok(())
}

async fn handle_test_tls_ws(acceptor: &TlsAcceptor, tcp: TcpStream) -> Result<(), CoreError> {
    let Ok(tls) = acceptor.accept(tcp).await else {
        return Ok(());
    };
    let transport = WsTransport::ServerTls(Box::new(tls));
    let Ok(mut ws) = tokio_tungstenite::accept_async(transport).await else {
        return Ok(());
    };
    let challenge = ServerControlMsg::Challenge {
        nonce: random_b64url(32)?,
    };
    send_json(&mut ws, &challenge).await?;
    let _msg: HostControlMsg = recv_json(&mut ws, Duration::from_secs(5)).await?;
    let bin = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    send_binary(&mut ws, bin.to_vec()).await
}

async fn spawn_tls_ws_server(
    cert_pem: &[u8],
    key_pem: &[u8],
    accept_count: usize,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<(), CoreError>>), CoreError> {
    let server_cfg = build_server_tls_config(cert_pem, key_pem)?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        for _ in 0..accept_count {
            let (tcp, _) = listener.accept().await?;
            handle_test_tls_ws(&acceptor, tcp).await?;
        }
        Ok(())
    });
    Ok((addr, handle))
}

async fn verify_pinned_ws_exchange(
    relay_url: &RelayUrl,
    fp: &SpkiFingerprint,
    payload: &[u8],
) -> Result<(), CoreError> {
    let limits = WsLimits::new(128 * 1024, 128 * 1024);
    let mut ws = connect_wss(
        relay_url,
        PATH_HOST_CONTROL,
        Some(fp),
        limits,
        Duration::from_secs(5),
    )
    .await?;
    let first: ServerControlMsg = recv_json(&mut ws, Duration::from_secs(5)).await?;
    check(
        matches!(first, ServerControlMsg::Challenge { .. }),
        "expected Challenge frame",
    )?;
    send_json(&mut ws, &HostControlMsg::IssueCode).await?;
    send_binary(&mut ws, payload.to_vec()).await?;
    let echoed = recv_binary(&mut ws, Duration::from_secs(5)).await?;
    check(echoed.as_ref() == payload, "binary echo mismatch")
}

#[tokio::test]
async fn tls13_probe_pinning_and_same_key_renewal() -> Result<(), CoreError> {
    install_crypto_provider();
    let sans = vec!["127.0.0.1".to_owned(), "localhost".to_owned()];
    let cert = generate_self_signed_cert(&sans, 3650)?;
    let not_after = cert_not_after_unix(cert.cert_pem.as_bytes())?;
    check(
        not_after > now_unix() + 86_400 * 3600,
        "10-year cert validity",
    )?;

    let (addr, server_task) = spawn_tls_ws_server(
        cert.cert_pem.as_bytes(),
        cert.key_pem.expose().as_bytes(),
        3,
    )
    .await?;
    let relay_url = RelayUrl::parse(&format!("wss://{addr}"))?;

    let probe = probe_relay_tls(&relay_url, Duration::from_secs(5)).await?;
    check(!probe.webpki_ok, "self-signed cert must not pass WebPKI")?;
    check(probe.spki_fp == cert.spki_fp, "probe SPKI mismatch")?;

    let wrong_fp = SpkiFingerprint::from_bytes([0xaa_u8; 32]);
    let limits = WsLimits::new(128 * 1024, 128 * 1024);
    let wrong_res = connect_wss(
        &relay_url,
        PATH_HOST_CONTROL,
        Some(&wrong_fp),
        limits,
        Duration::from_secs(5),
    )
    .await;
    check(wrong_res.is_err(), "mismatched SPKI pin must fail")?;

    verify_pinned_ws_exchange(&relay_url, &cert.spki_fp, b"encrypted-payload").await?;
    server_task
        .await
        .map_err(|err| CoreError::InvalidInput(format!("server task join failed: {err}")))??;

    let renewed = renew_self_signed_cert(cert.key_pem.expose(), &sans, 3650)?;
    check(
        renewed.spki_fp == cert.spki_fp,
        "same-key renewal must keep identical SPKI SHA-256",
    )?;
    let (addr2, server_task2) = spawn_tls_ws_server(
        renewed.cert_pem.as_bytes(),
        renewed.key_pem.expose().as_bytes(),
        1,
    )
    .await?;
    let relay_url2 = RelayUrl::parse(&format!("wss://{addr2}"))?;
    verify_pinned_ws_exchange(&relay_url2, &cert.spki_fp, b"renewed").await?;
    server_task2
        .await
        .map_err(|err| CoreError::InvalidInput(format!("server task2 join failed: {err}")))??;
    Ok(())
}

#[cfg(unix)]
fn assert_mode(path: &std::path::Path, expected_mode: u32) -> Result<(), CoreError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    check(
        mode == expected_mode,
        &format!(
            "expected mode {:o} on {}, got {:o}",
            expected_mode,
            path.display(),
            mode
        ),
    )
}

#[test]
fn storage_host_identity_and_tamper_detection() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");

    let id1 = HostIdentityFile::load_or_create(&cfg_dir)?;
    let id2 = HostIdentityFile::load_or_create(&cfg_dir)?;
    check(id1.host_id == id2.host_id, "host identity must persist")?;
    check(id1.host_auth_pk == id2.host_auth_pk, "auth pk must persist")?;
    check(
        id1.host_noise_pk == id2.host_noise_pk,
        "noise pk must persist",
    )?;

    #[cfg(unix)]
    {
        assert_mode(&cfg_dir, 0o700)?;
        assert_mode(&host_identity_path(&cfg_dir), 0o600)?;
    }

    let mut tampered = id1;
    tampered.host_id = HostId::parse(format!("h_{}", "f".repeat(32)))?;
    write_json_atomic_0600(&host_identity_path(&cfg_dir), &tampered)?;
    check(
        HostIdentityFile::load_or_create(&cfg_dir).is_err(),
        "tampered host_id must be rejected on load",
    )?;
    Ok(())
}

#[test]
fn storage_relays_roundtrip() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let relay_url = RelayUrl::parse("wss://127.0.0.1:8787")?;
    let fp = SpkiFingerprint::from_bytes(random_bytes::<32>()?);
    let client_id = ClientId::generate()?;
    let (_, client_public) = generate_noise_keypair()?;

    let mut relays = RelaysFile::load_or_empty(&cfg_dir)?;
    let mut clients = BTreeMap::new();
    clients.insert(
        client_id.clone(),
        AuthorizedClient {
            client_id,
            client_name: "laptop".to_owned(),
            cpk: client_public,
            paired_at: now_unix(),
            last_seen: None,
        },
    );
    relays.relays.insert(
        relay_url.clone(),
        RelayEntry {
            relay_url: relay_url.clone(),
            relay_fp: Some(fp),
            access_token: SecretString::new("secret-token".to_owned()),
            added_at: now_unix(),
            clients,
        },
    );
    relays.save(&cfg_dir)?;
    #[cfg(unix)]
    assert_mode(&relays_path(&cfg_dir), 0o600)?;
    check(
        RelaysFile::load_or_empty(&cfg_dir)?
            .relays
            .contains_key(&relay_url),
        "relays.json entry must persist",
    )?;
    Ok(())
}

#[test]
fn storage_relay_state_roundtrip() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let state_dir = dir.path().join("state");
    let identity = HostIdentityFile::load_or_create(&cfg_dir)?;
    let client_id = ClientId::generate()?;

    let mut relay_state = RelayStateFile::load_or_empty(&state_dir)?;
    let mut host_clients = BTreeMap::new();
    host_clients.insert(
        client_id,
        RelayClientRecord {
            token_hash: sha256_hex(b"reconnect-secret"),
            created_at: now_unix(),
        },
    );
    relay_state.hosts.insert(
        identity.host_id.clone(),
        RelayHostRecord {
            host_auth_pk: identity.host_auth_pk,
            host_name: Some("devbox".to_owned()),
            clients: host_clients,
        },
    );
    relay_state.save(&state_dir)?;
    check(
        RelayStateFile::load_or_empty(&state_dir)?
            .hosts
            .contains_key(&identity.host_id),
        "state.json must persist host",
    )?;
    Ok(())
}

#[test]
fn storage_bindings_crud_roundtrip() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");
    let identity = HostIdentityFile::load_or_create(&cfg_dir)?;
    let relay_url = RelayUrl::parse("wss://127.0.0.1:8787")?;
    let fp = SpkiFingerprint::from_bytes(random_bytes::<32>()?);
    let client_id = ClientId::generate()?;
    let (client_secret, _) = generate_noise_keypair()?;
    let binding_id = BindingId::generate()?;

    let binding = BindingFile {
        v: STORAGE_VERSION,
        binding_id: binding_id.clone(),
        machine_name: "devbox".to_owned(),
        host_name: "devbox".to_owned(),
        relay_url,
        relay_fp: Some(fp),
        host_id: identity.host_id,
        hpk: identity.host_noise_pk,
        client_id,
        csk: client_secret,
        reconnect_token: SecretString::new("reconnect-secret".to_owned()),
        created_at: now_unix(),
    };
    binding.save(&cfg_dir)?;
    #[cfg(unix)]
    assert_mode(&bindings_dir(&cfg_dir), 0o700)?;
    check(
        BindingFile::load(&cfg_dir, &binding_id)?.machine_name == "devbox",
        "binding roundtrip mismatch",
    )?;
    check(list_bindings(&cfg_dir)?.len() == 1, "expected 1 binding")?;
    check(
        find_binding_by_name(&cfg_dir, "devbox")?.is_some(),
        "expected binding by name",
    )?;
    check(
        BindingFile::delete(&cfg_dir, &binding_id)?,
        "delete should return true",
    )?;
    check(
        list_bindings(&cfg_dir)?.is_empty(),
        "bindings should be empty",
    )?;
    Ok(())
}

#[cfg(unix)]
async fn serve_ipc_once(
    listener: &tokio::net::UnixListener,
    host_id: &HostId,
    relay_url: &RelayUrl,
    client_id: &ClientId,
) -> Result<(), CoreError> {
    let (mut stream, _) = listener.accept().await?;
    let req: HostDaemonRequest = read_ipc_frame(&mut stream).await?;
    let resp = match req {
        HostDaemonRequest::Ping => HostDaemonResponse::Pong,
        HostDaemonRequest::Status => HostDaemonResponse::StatusOk {
            host_id: host_id.clone(),
            host_name: Some("devbox".to_owned()),
            log_file: Some(PathBuf::from("/tmp/host.log")),
            pid: Some(42),
            relays: vec![RelayStatusView {
                relay_url: relay_url.clone(),
                state: "connected".to_owned(),
                relay_fp: None,
                pending_codes: 0,
                next_code_exp: None,
                last_error: None,
                reconnect_attempts: 0,
            }],
            clients: vec![ClientStatusView {
                client_id: client_id.clone(),
                client_name: "macbook".to_owned(),
                relay_url: relay_url.clone(),
                state: "offline".to_owned(),
                active_streams: 0,
                connected_since: None,
                last_seen: None,
            }],
        },
        _ => HostDaemonResponse::Error {
            code: "unexpected".to_owned(),
            message: "unexpected request".to_owned(),
        },
    };
    write_ipc_frame(&mut stream, &resp).await
}

#[cfg(unix)]
struct CleanupDir(PathBuf);

#[cfg(unix)]
impl Drop for CleanupDir {
    fn drop(&mut self) {
        drop(fs::remove_dir_all(&self.0));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn unix_ipc_daemon_socket_roundtrip() -> Result<(), CoreError> {
    let suffix = hex::encode(random_bytes::<4>()?);
    let root = PathBuf::from(format!("/tmp/hr-core-{suffix}"));
    let _cleanup = CleanupDir(root.clone());
    let sock_path = root.join("daemon.sock");

    let listener = bind_daemon_listener(&sock_path)?;
    assert_mode(&root, 0o700)?;
    assert_mode(&sock_path, 0o600)?;

    let host_id = HostId::parse(format!("h_{}", "a".repeat(32)))?;
    let relay_url = RelayUrl::parse("wss://127.0.0.1:8787")?;
    let client_id = ClientId::generate()?;
    let expected_host_id = host_id.clone();

    let server_task = tokio::spawn(async move {
        serve_ipc_once(&listener, &expected_host_id, &relay_url, &client_id).await?;
        serve_ipc_once(&listener, &expected_host_id, &relay_url, &client_id).await?;
        Ok::<tokio::net::UnixListener, CoreError>(listener)
    });

    let pong =
        send_daemon_request(&sock_path, &HostDaemonRequest::Ping, Duration::from_secs(5)).await?;
    check(matches!(pong, HostDaemonResponse::Pong), "expected Pong")?;

    let status = send_daemon_request(
        &sock_path,
        &HostDaemonRequest::Status,
        Duration::from_secs(5),
    )
    .await?;
    let ok_status = matches!(
        status,
        HostDaemonResponse::StatusOk {
            host_id: ref got_host,
            host_name: ref got_name,
            log_file: ref got_log,
            pid: _,
            ref relays,
            ref clients,
        } if *got_host == host_id
            && got_name.as_deref() == Some("devbox")
            && got_log.as_deref() == Some(std::path::Path::new("/tmp/host.log"))
            && relays.len() == 1
            && clients.len() == 1
    );
    check(ok_status, "expected StatusOk with 1 relay and 1 client")?;

    let live_listener = server_task
        .await
        .map_err(|err| CoreError::InvalidInput(format!("ipc server task failed: {err}")))??;
    check(
        bind_daemon_listener(&sock_path).is_err(),
        "second listener on live socket must fail",
    )?;
    drop(live_listener);

    // Socket file now has no active listener; binding again must reclaim the stale socket.
    let listener2 = bind_daemon_listener(&sock_path)?;
    drop(listener2);
    Ok(())
}

fn rotated_log_path(base: &std::path::Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

#[test]
fn logging_rotation_permissions_and_escaping() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let log_dir = logs_dir(dir.path());
    let log_path = relay_log_path(dir.path());

    let bad_cfg = LogConfig {
        path: log_path.clone(),
        max_bytes: 0,
        max_files: 3,
        mirror_stderr: false,
    };
    check(Logger::open(bad_cfg).is_err(), "max_bytes=0 must fail")?;

    let logger = Logger::open(LogConfig {
        path: log_path.clone(),
        max_bytes: 512,
        max_files: 3,
        mirror_stderr: false,
    })?;
    check(logger.path() == log_path, "logger.path() mismatch")?;
    #[cfg(unix)]
    {
        assert_mode(&log_dir, 0o700)?;
        assert_mode(&log_path, 0o600)?;
    }

    for seq in 0..45_u32 {
        logger.info(
            "relay.control",
            "host_event",
            &[("seq", &seq), ("pad", &"aaaaaaaaaaaaaaaaaaaa")],
        );
    }

    for idx in 1..=3 {
        let rotated = rotated_log_path(&log_path, idx);
        check(rotated.exists(), &format!("rotated .{idx} must exist"))?;
        #[cfg(unix)]
        assert_mode(&rotated, 0o600)?;
    }
    check(
        !rotated_log_path(&log_path, 4).exists(),
        "rotated .4 must not exist",
    )?;

    let active_content = fs::read_to_string(&log_path)?;
    check(
        active_content.contains("seq=44"),
        "newest event must be in active log",
    )?;
    let mut all_content = active_content;
    for idx in 1..=3 {
        all_content.push_str(&fs::read_to_string(rotated_log_path(&log_path, idx))?);
    }
    check(
        !all_content.contains("seq=0 "),
        "oldest event must be dropped",
    )?;
    Ok(())
}

#[test]
fn logging_injection_escaping_truncate_and_env_flag() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let log_path = host_log_path(dir.path());
    let logger = Logger::open(LogConfig {
        path: log_path.clone(),
        max_bytes: 4096,
        max_files: 0,
        mirror_stderr: false,
    })?;

    let hostile = "ok\n2026-01-01T00:00:00.000Z INFO fake event=injected\r\t\"=\\\x1b\0";
    logger.warn("host.session", "bad_input", &[("val", &hostile)]);
    logger.error("host.session", "empty_val", &[("empty", &"")]);
    logger.log(LogLevel::Info, "host.session", "plain", &[("k", &"simple")]);

    let content = fs::read_to_string(&log_path)?;
    let lines: Vec<&str> = content.lines().collect();
    check(lines.len() == 3, "hostile payload must not inject newlines")?;
    let first = lines.first().copied().unwrap_or("");
    check(
        first.contains(
            r#"val="ok\n2026-01-01T00:00:00.000Z INFO fake event=injected\r\t\"=\\\x1b\x00""#,
        ),
        "escaped hostile value mismatch",
    )?;
    check(
        lines.get(1).copied().unwrap_or("").contains(r#"empty="""#),
        "empty value must be quoted",
    )?;
    check(
        lines.get(2).copied().unwrap_or("").contains("k=simple"),
        "plain value must stay unquoted",
    )?;

    let trunc_path = dir.path().join("logs").join("trunc.log");
    let trunc_logger = Logger::open(LogConfig {
        path: trunc_path.clone(),
        max_bytes: 128,
        max_files: 0,
        mirror_stderr: false,
    })?;
    for seq in 0..10_u32 {
        trunc_logger.info("test", "tick", &[("seq", &seq), ("pad", &"xxxxxxxxxxxx")]);
    }
    check(
        !rotated_log_path(&trunc_path, 1).exists(),
        "max_files=0 must truncate in place without .1",
    )?;
    check(
        fs::read_to_string(&trunc_path)?.contains("seq=9"),
        "truncated active file must hold newest line",
    )?;
    check(
        !env_flag_true("HERDR_RELAY_TEST_NONEXISTENT_FLAG_XYZ"),
        "unset env flag must be false",
    )?;
    check(
        !Logger::env_flag_true("HERDR_RELAY_TEST_NONEXISTENT_FLAG_XYZ"),
        "Logger::env_flag_true unset must be false",
    )?;
    Ok(())
}

async fn emit_concurrent_logs(logger: Logger, task_id: u32) {
    for seq in 0..20_u32 {
        logger.info("connect.dial", "tick", &[("t", &task_id), ("s", &seq)]);
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn logging_concurrent_tasks_and_external_rotation() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let log_path = connect_log_path(dir.path());
    let logger = Logger::open(LogConfig {
        path: log_path.clone(),
        max_bytes: 1024,
        max_files: 3,
        mirror_stderr: false,
    })?;

    let mut handles = Vec::new();
    for task_id in 0..8_u32 {
        handles.push(tokio::spawn(emit_concurrent_logs(logger.clone(), task_id)));
    }
    for handle in handles {
        handle
            .await
            .map_err(|err| CoreError::InvalidInput(format!("log task join failed: {err}")))?;
    }

    let active = fs::read_to_string(&log_path)?;
    check(
        !active.is_empty(),
        "concurrent active log must be non-empty",
    )?;
    for line in active.lines() {
        check(
            line.contains(" INFO connect.dial event=tick "),
            &format!("corrupted concurrent log line: {line}"),
        )?;
    }

    let dual_path = dir.path().join("logs").join("dual.log");
    let logger_a = Logger::open(LogConfig {
        path: dual_path.clone(),
        max_bytes: 200,
        max_files: 2,
        mirror_stderr: false,
    })?;
    let logger_b = Logger::open(LogConfig {
        path: dual_path.clone(),
        max_bytes: 200,
        max_files: 2,
        mirror_stderr: false,
    })?;
    for seq in 0..10_u32 {
        logger_a.info(
            "dual",
            "rotate",
            &[("seq", &seq), ("pad", &"zzzzzzzzzzzzzz")],
        );
    }
    logger_b.info("dual", "after_rotate", &[("from", &"b")]);
    let dual_active = fs::read_to_string(&dual_path)?;
    check(
        dual_active.contains("event=after_rotate from=b"),
        "second logger must reopen active path after inode rotation",
    )?;
    Ok(())
}

#[test]
fn storage_host_name_persistence_and_legacy_compat() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let cfg_dir = dir.path().join("cfg");

    let mut identity = HostIdentityFile::load_or_create(&cfg_dir)?;
    check(identity.host_name.is_none(), "new host_name must be None")?;

    identity.host_name = Some("prod-box-1".to_owned());
    identity.save(&cfg_dir)?;
    let reloaded = HostIdentityFile::load_or_create(&cfg_dir)?;
    check(
        reloaded.host_name.as_deref() == Some("prod-box-1"),
        "persisted host_name must roundtrip",
    )?;

    for bad_name in ["", "BAD_UPPER", "t1", "bad name"] {
        let mut invalid = reloaded.clone();
        invalid.host_name = Some(bad_name.to_owned());
        check(
            invalid.verify().is_err(),
            &format!("invalid host_name '{bad_name}' must fail verify"),
        )?;
        check(
            invalid.save(&cfg_dir).is_err(),
            &format!("invalid host_name '{bad_name}' must fail save"),
        )?;
    }

    let legacy_host_json = serde_json::json!({
        "v": STORAGE_VERSION,
        "host_id": reloaded.host_id,
        "host_auth_sk": reloaded.host_auth_sk,
        "host_auth_pk": reloaded.host_auth_pk,
        "host_noise_sk": reloaded.host_noise_sk,
        "host_noise_pk": reloaded.host_noise_pk,
    });
    write_json_atomic_0600(&host_identity_path(&cfg_dir), &legacy_host_json)?;
    let from_legacy = HostIdentityFile::load_or_create(&cfg_dir)?;
    check(
        from_legacy.host_name.is_none(),
        "legacy host.json without host_name must load as None",
    )?;

    let state_dir = dir.path().join("state");
    let legacy_state = serde_json::json!({
        "v": STORAGE_VERSION,
        "hosts": {
            reloaded.host_id.as_str(): {
                "host_auth_pk": reloaded.host_auth_pk,
                "clients": {}
            }
        }
    });
    write_json_atomic_0600(&relay_state_path(&state_dir), &legacy_state)?;
    let loaded_state = RelayStateFile::load_or_empty(&state_dir)?;
    let host_rec = loaded_state.hosts.get(&reloaded.host_id);
    check(
        host_rec.is_some_and(|rec| rec.host_name.is_none()),
        "legacy state.json without host_name must load as None",
    )?;
    Ok(())
}

#[test]
fn protocol_host_name_and_backward_compat() -> Result<(), CoreError> {
    let (_, auth_pk) = generate_ed25519_keypair()?;
    let host_id = derive_host_id(&auth_pk);

    let reg_none = HostControlMsg::Register {
        access_token: SecretString::new("tok".to_owned()),
        host_id: host_id.clone(),
        host_auth_pk: auth_pk,
        sig: "sig".to_owned(),
        host_name: None,
    };
    let reg_none_json = serde_json::to_string(&reg_none)?;
    check(
        !reg_none_json.contains("host_name"),
        "Register with host_name=None must omit host_name",
    )?;
    let parsed_legacy: HostControlMsg = serde_json::from_str(&reg_none_json)?;
    check(
        matches!(
            parsed_legacy,
            HostControlMsg::Register {
                host_name: None,
                ..
            }
        ),
        "legacy Register JSON must decode host_name=None",
    )?;

    let reg_named = HostControlMsg::Register {
        access_token: SecretString::new("tok".to_owned()),
        host_id,
        host_auth_pk: auth_pk,
        sig: "sig".to_owned(),
        host_name: Some("devbox".to_owned()),
    };
    let reg_named_rt: HostControlMsg = serde_json::from_str(&serde_json::to_string(&reg_named)?)?;
    check(
        matches!(reg_named_rt, HostControlMsg::Register { host_name: Some(ref n), .. } if n == "devbox"),
        "Register with host_name=Some must roundtrip",
    )?;

    let rename_json = serde_json::to_string(&HostControlMsg::RenameHost {
        host_name: "prodbox".to_owned(),
    })?;
    check(
        rename_json == r#"{"type":"rename_host","host_name":"prodbox"}"#,
        &format!("unexpected RenameHost JSON: {rename_json}"),
    )?;
    Ok(())
}

#[test]
fn wire_host_name_validation_rules() -> Result<(), CoreError> {
    check(is_valid_wire_host_name("devbox"), "valid machine name")?;
    check(is_valid_wire_host_name("My-MacBook.local"), "OS hostname")?;
    check(is_valid_wire_host_name(&"a".repeat(128)), "128-char name")?;
    for bad in [
        "",
        &"a".repeat(129),
        "bad\nname",
        "bad\0name",
        "bad\x1bname",
    ] {
        check(
            !is_valid_wire_host_name(bad),
            &format!("expected invalid wire host name: {bad:?}"),
        )?;
    }
    Ok(())
}

#[test]
fn ipc_request_host_name_and_backward_compat() -> Result<(), CoreError> {
    let relay_url = RelayUrl::parse("wss://127.0.0.1:8787")?;
    let legacy_login_req = serde_json::json!({
        "type": "login",
        "relay_url": relay_url,
        "relay_fp": "",
        "access_token": null
    });
    let parsed_login: HostDaemonRequest = serde_json::from_value(legacy_login_req)?;
    check(
        matches!(
            parsed_login,
            HostDaemonRequest::Login {
                host_name: None,
                ..
            }
        ),
        "legacy Login request must decode host_name=None",
    )?;

    let rename_req = HostDaemonRequest::Rename {
        host_name: "prodbox".to_owned(),
    };
    let rename_rt: HostDaemonRequest = serde_json::from_str(&serde_json::to_string(&rename_req)?)?;
    check(
        matches!(rename_rt, HostDaemonRequest::Rename { ref host_name } if host_name == "prodbox"),
        "Rename request roundtrip",
    )?;
    Ok(())
}

#[test]
fn ipc_response_host_name_and_backward_compat() -> Result<(), CoreError> {
    let (_, auth_pk) = generate_ed25519_keypair()?;
    let host_id = derive_host_id(&auth_pk);

    let legacy_login_ok = serde_json::json!({
        "type": "login_ok",
        "pairing_string": "abc123",
        "exp": 1234,
        "host_id": host_id,
        "fingerprint_saved": false
    });
    let parsed_login_ok: HostDaemonResponse = serde_json::from_value(legacy_login_ok)?;
    check(
        matches!(
            parsed_login_ok,
            HostDaemonResponse::LoginOk {
                host_name: None,
                ..
            }
        ),
        "legacy LoginOk must decode host_name=None",
    )?;

    let legacy_status = serde_json::json!({
        "type": "status_ok",
        "host_id": host_id,
        "relays": [],
        "clients": []
    });
    let parsed_status: HostDaemonResponse = serde_json::from_value(legacy_status)?;
    check(
        matches!(
            parsed_status,
            HostDaemonResponse::StatusOk {
                host_name: None,
                log_file: None,
                ..
            }
        ),
        "legacy StatusOk must decode host_name=None and log_file=None",
    )?;

    let rename_ok = HostDaemonResponse::RenameOk {
        host_name: "prodbox".to_owned(),
        previous_name: "devbox".to_owned(),
        synced_relays: 2,
    };
    let rename_rt: HostDaemonResponse = serde_json::from_str(&serde_json::to_string(&rename_ok)?)?;
    check(
        matches!(
            rename_rt,
            HostDaemonResponse::RenameOk {
                ref host_name,
                ref previous_name,
                synced_relays: 2,
            } if host_name == "prodbox" && previous_name == "devbox"
        ),
        "RenameOk roundtrip",
    )?;
    Ok(())
}

#[test]
fn storage_write_atomic_0644_and_log_paths() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let unit_path = dir.path().join("services").join("herdr-relay.service");

    write_atomic_0644(&unit_path, b"[Unit]\nDescription=herdr-relay\n")?;
    check(
        fs::read_to_string(&unit_path)? == "[Unit]\nDescription=herdr-relay\n",
        "write_atomic_0644 content mismatch",
    )?;
    #[cfg(unix)]
    assert_mode(&unit_path, 0o644)?;

    write_atomic_0644(&unit_path, b"[Unit]\nDescription=updated\n")?;
    check(
        fs::read_to_string(&unit_path)? == "[Unit]\nDescription=updated\n",
        "write_atomic_0644 overwrite mismatch",
    )?;
    #[cfg(unix)]
    assert_mode(&unit_path, 0o644)?;

    let state = dir.path().join("state");
    check(logs_dir(&state) == state.join("logs"), "logs_dir path")?;
    check(
        relay_log_path(&state) == state.join("logs").join("relay.log"),
        "relay_log_path",
    )?;
    check(
        host_log_path(&state) == state.join("logs").join("host.log"),
        "host_log_path",
    )?;
    check(
        connect_log_path(&state) == state.join("logs").join("connect.log"),
        "connect_log_path",
    )?;
    Ok(())
}

#[test]
fn subframe_pair_committed_host_meta_and_server_control_roundtrip() -> Result<(), CoreError> {
    let committed = SubFrame::PairCommitted;
    check(
        SubFrame::decode(&committed.encode()?)? == committed,
        "PairCommitted subframe roundtrip",
    )?;
    let meta = SubFrame::HostMeta {
        host_name: "prodbox".to_owned(),
    };
    check(
        SubFrame::decode(&meta.encode()?)? == meta,
        "HostMeta subframe roundtrip",
    )?;

    let cid = ClientId::generate()?;
    let renamed = ServerControlMsg::HostRenamed {
        host_name: "prodbox".to_owned(),
    };
    let renamed_rt: ServerControlMsg = serde_json::from_str(&serde_json::to_string(&renamed)?)?;
    check(
        matches!(renamed_rt, ServerControlMsg::HostRenamed { ref host_name } if host_name == "prodbox"),
        "HostRenamed roundtrip",
    )?;

    let reconciled = ServerControlMsg::Reconciled {
        missing_client_ids: vec![cid.clone()],
    };
    let reconciled_rt: ServerControlMsg =
        serde_json::from_str(&serde_json::to_string(&reconciled)?)?;
    check(
        matches!(reconciled_rt, ServerControlMsg::Reconciled { ref missing_client_ids } if missing_client_ids == &[cid]),
        "Reconciled roundtrip",
    )?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn daemon_lock_is_exclusive_until_dropped() -> Result<(), CoreError> {
    let dir = tempfile::tempdir()?;
    let sock = dir.path().join("daemon.sock");
    let lock = acquire_daemon_lock(&sock)?;
    check(
        acquire_daemon_lock(&sock).is_err(),
        "second daemon lock must fail while first is held",
    )?;
    drop(lock);
    let _relock = acquire_daemon_lock(&sock)?;
    Ok(())
}

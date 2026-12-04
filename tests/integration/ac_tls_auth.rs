use std::fs;
use std::process::Stdio;
use std::time::Duration;

use herdr_relay_connect::ConnectError;
use herdr_relay_core::error::ErrorCode;
use herdr_relay_core::storage::{
    binding_path, relay_access_token_path, relay_tls_dir, relays_path,
};
use herdr_relay_core::tls::generate_self_signed_cert;
use herdr_relay_core::types::SecretString;
use herdr_relay_host::error::HostError;
use herdr_relay_server::RelayTlsMode;
use tokio::process::Command;

use crate::{
    TestResult, bin_path, check, dial_command, extract_pairing_string, file_mode, host_login_json,
    host_status_json, loopback_ephemeral, make_connect_config, make_host_cli_config,
    pair_with_name, short_temp_dir, spawn_relay_process, start_host_daemon, start_in_process_relay,
    write_hc_shim,
};

#[tokio::test]
async fn ac1_auto_tls_tofu_pinning_and_cert_rotation() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac1-")?;
    let xdg_state = tmp.path().join("state");
    let host_dir = tmp.path().join("host");
    let ctrl_dir = tmp.path().join("ctrl");
    let hc_bin = write_hc_shim(tmp.path())?;

    let mut relay = spawn_relay_process(&xdg_state, loopback_ephemeral(), &[]).await?;
    let relay_url = format!("wss://{}", relay.addr);
    let orig_fp = verify_initial_relay_banner(&relay)?;
    let token_raw = fs::read_to_string(relay_access_token_path(&relay.state_dir))?
        .trim()
        .to_owned();

    let daemon =
        start_host_daemon(host_dir.clone(), hc_bin.clone(), Duration::from_millis(120)).await?;
    let host_cli = make_host_cli_config(host_dir);
    let ctrl_cfg = make_connect_config(ctrl_dir, hc_bin);

    verify_tofu_prompt_gates(&host_cli, &relay_url, &token_raw, &orig_fp.to_hex()).await?;
    let (login_json, _) = host_login_json(
        &host_cli,
        &relay_url,
        Some(SecretString::new(token_raw)),
        true,
        "y\n",
    )
    .await?;
    let pair_res = pair_with_name(
        &ctrl_cfg,
        &extract_pairing_string(&login_json)?,
        Some("ac1-box"),
        false,
    )
    .await?;

    let (code, stdout, _) = dial_command(&ctrl_cfg, &pair_res.binding_id, "echo ac1-ok", b"").await;
    check(code == 0 && stdout == b"ac1-ok\n", "initial dial failed")?;

    let (second_login, _) = host_login_json(&host_cli, &relay_url, None, false, "").await?;
    let old_pin_pairing = extract_pairing_string(&second_login)?;

    let port_addr = relay.addr;
    relay.guard.stop_gracefully().await?;
    replace_relay_cert_with_new_key(&relay.state_dir, port_addr)?;
    let mut rotated = spawn_relay_process(&xdg_state, port_addr, &[]).await?;
    let new_fp = rotated
        .spki_fp
        .ok_or("rotated relay did not print SPKI fingerprint")?;
    check(new_fp != orig_fp, "rotated cert must have a different SPKI")?;

    verify_cert_change_breaks_both_sides(
        &host_cli,
        &ctrl_cfg,
        &relay_url,
        &pair_res.binding_id,
        &old_pin_pairing,
    )
    .await?;

    rotated.guard.stop_gracefully().await?;
    daemon.shutdown().await;
    Ok(())
}

fn verify_initial_relay_banner(
    relay: &crate::SpawnedRelay,
) -> TestResult<herdr_relay_core::types::SpkiFingerprint> {
    let orig_fp = relay
        .spki_fp
        .ok_or("auto TLS relay did not print SPKI fingerprint")?;
    let token_raw = fs::read_to_string(relay_access_token_path(&relay.state_dir))?
        .trim()
        .to_owned();
    check(
        relay.banner.contains(&orig_fp.to_hex()),
        "banner must contain full 64-hex SPKI",
    )?;
    check(
        !relay.banner.contains(&token_raw),
        "banner must not print plaintext access_token",
    )?;
    verify_relay_tls_permissions(&relay.state_dir)?;
    Ok(orig_fp)
}

fn verify_relay_tls_permissions(state_dir: &std::path::Path) -> TestResult {
    let tls_dir = relay_tls_dir(state_dir);
    check(file_mode(state_dir)? == 0o700, "state_dir must be 0700")?;
    check(file_mode(&tls_dir)? == 0o700, "tls dir must be 0700")?;
    check(
        file_mode(&tls_dir.join("key.pem"))? == 0o600,
        "key.pem must be 0600",
    )?;
    check(
        file_mode(&relay_access_token_path(state_dir))? == 0o600,
        "access_token must be 0600",
    )?;
    Ok(())
}

async fn verify_tofu_prompt_gates(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    relay_url: &str,
    token_raw: &str,
    expected_fp: &str,
) -> TestResult {
    let non_tty = host_login_json(
        host_cli,
        relay_url,
        Some(SecretString::new(token_raw.to_owned())),
        false,
        "",
    )
    .await;
    match non_tty {
        Err(HostError::UntrustedCertificate { fingerprint, .. }) => {
            check(fingerprint == expected_fp, "non-tty error fp mismatch")?;
        }
        other => return Err(format!("expected UntrustedCertificate, got {other:?}").into()),
    }

    let declined = host_login_json(
        host_cli,
        relay_url,
        Some(SecretString::new(token_raw.to_owned())),
        true,
        "n\n",
    )
    .await;
    check(
        matches!(declined, Err(HostError::UserAborted(_))),
        "declining TOFU prompt must abort",
    )?;
    Ok(())
}

fn replace_relay_cert_with_new_key(
    state_dir: &std::path::Path,
    listen_addr: std::net::SocketAddr,
) -> TestResult {
    let tls_dir = relay_tls_dir(state_dir);
    let generated = generate_self_signed_cert(&[listen_addr.ip().to_string()], 365)?;
    fs::write(tls_dir.join("cert.pem"), generated.cert_pem)?;
    herdr_relay_core::storage::write_atomic_0600(
        &tls_dir.join("key.pem"),
        generated.key_pem.expose().as_bytes(),
    )?;
    Ok(())
}

async fn verify_cert_change_breaks_both_sides(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    ctrl_cfg: &herdr_relay_connect::ConnectConfig,
    relay_url: &str,
    binding_id: &herdr_relay_core::types::BindingId,
    old_pin_pairing: &str,
) -> TestResult {
    tokio::time::sleep(Duration::from_millis(350)).await;
    let status = host_status_json(host_cli).await?;
    let relay_connected = status
        .get("relays")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|entry| {
                entry.get("relay_url").and_then(serde_json::Value::as_str) == Some(relay_url)
                    && entry.get("state").and_then(serde_json::Value::as_str) == Some("connected")
            })
        });
    check(
        !relay_connected,
        "host must not stay connected after relay cert rotation",
    )?;

    let (relogin_err, prompted) =
        match host_login_json(host_cli, relay_url, None, true, "y\n").await {
            Err(err) => (err.to_string(), false),
            Ok((_, stderr)) => (String::new(), stderr.contains("Trust this certificate")),
        };
    check(!prompted, "saved relay must never re-prompt TOFU")?;
    check(
        !relogin_err.is_empty(),
        "re-login after cert rotation must fail",
    )?;

    let (dial_code, _, _) = dial_command(ctrl_cfg, binding_id, "echo nope", b"").await;
    check(dial_code == 255, "controller dial must fail with 255")?;

    let pair_err = pair_with_name(ctrl_cfg, old_pin_pairing, Some("ac1-new"), false).await;
    check(
        matches!(pair_err, Err(ConnectError::Core(_))),
        "controller connect add must fail TLS pin check without prompt/downgrade",
    )?;
    check(
        relays_path(&host_cli.config_dir).exists(),
        "relays.json should remain persisted",
    )?;
    Ok(())
}

#[tokio::test]
async fn ac1_no_tls_loopback_and_cli_help() -> TestResult {
    let tmp = short_temp_dir("hr-int-help-")?;
    let bad = Command::new(bin_path())
        .args(["serve", "--no-tls", "--listen", "0.0.0.0:0"])
        .env("XDG_STATE_HOME", tmp.path().join("bad-state"))
        .env_remove("XDG_RUNTIME_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    check(!bad.status.success(), "--no-tls on 0.0.0.0 must fail")?;
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    check(
        bad_err.contains("loopback"),
        "non-loopback --no-tls error must mention loopback",
    )?;

    let mut plain = spawn_relay_process(
        &tmp.path().join("ok-state"),
        loopback_ephemeral(),
        &["--no-tls"],
    )
    .await?;
    check(
        plain.spki_fp.is_none(),
        "--no-tls must not print SPKI fingerprint",
    )?;
    check(
        plain.banner.contains("Listening on ws://127.0.0.1:"),
        "--no-tls banner must listen on ws:// loopback",
    )?;
    plain.guard.stop_gracefully().await?;

    let connect_help = Command::new(bin_path())
        .args(["connect", "--help"])
        .output()
        .await?;
    check(connect_help.status.success(), "connect --help must exit 0")?;
    let help_text = String::from_utf8_lossy(&connect_help.stdout);
    check(
        !help_text.contains("dial"),
        "connect --help must hide internal dial subcommand",
    )?;

    let dial_help = Command::new(bin_path())
        .args(["connect", "dial", "--help"])
        .output()
        .await?;
    check(
        dial_help.status.success(),
        "connect dial --help must still work",
    )?;
    Ok(())
}

#[tokio::test]
async fn ac2_access_token_minimal_scope() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac2-")?;
    let secret_token = "tok_ac2_super_secret_host_only_987654321";
    let relay = start_in_process_relay(
        tmp.path().join("relay"),
        RelayTlsMode::Auto,
        Some(SecretString::new(secret_token.to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let relay_url = relay.ws_url_string();
    let hc_bin = write_hc_shim(tmp.path())?;
    let host_dir = tmp.path().join("host");
    let ctrl_dir = tmp.path().join("ctrl");

    let daemon =
        start_host_daemon(host_dir.clone(), hc_bin.clone(), Duration::from_millis(150)).await?;
    let host_cli = make_host_cli_config(host_dir);
    let ctrl_cfg = make_connect_config(ctrl_dir.clone(), hc_bin);

    let wrong = host_login_json(
        &host_cli,
        &relay_url,
        Some(SecretString::new("wrong-token".to_owned())),
        true,
        "y\n",
    )
    .await;
    let wrong_err = wrong
        .err()
        .ok_or("wrong access_token unexpectedly succeeded")?;
    check(
        wrong_err.error_code() == ErrorCode::AuthFailed.as_str(),
        &format!("wrong token must yield auth_failed, got {wrong_err}"),
    )?;

    let missing = host_login_json(&host_cli, &relay_url, None, false, "").await;
    check(
        missing.is_err(),
        "missing access_token on first non-interactive login must fail",
    )?;

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay_url,
        Some(SecretString::new(secret_token.to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pairing_str = extract_pairing_string(&login_json)?;

    let pair_res = pair_with_name(&ctrl_cfg, &pairing_str, Some("ac2-box"), false).await?;
    let binding_raw = fs::read_to_string(binding_path(&ctrl_dir, &pair_res.binding_id))?;
    check(
        !binding_raw.contains(secret_token),
        "controller binding file must never contain relay access_token",
    )?;

    let (code, stdout, _) =
        dial_command(&ctrl_cfg, &pair_res.binding_id, "echo zero-tok", b"").await;
    check(code == 0, "controller dial without access_token must work")?;
    check(stdout == b"zero-tok\n", "unexpected dial stdout")?;

    daemon.shutdown().await;
    relay.shutdown().await;
    Ok(())
}

use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use herdr_relay_core::storage::{
    BindingFile, HostIdentityFile, binding_path, bindings_dir, host_identity_path, read_json,
    relay_access_token_path, relay_state_path, relay_tls_dir, relays_path,
};
use herdr_relay_core::types::SecretString;
use herdr_relay_server::RelayTlsMode;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

use crate::{
    ChildGuard, TestResult, bin_path, check, dial_command, extract_pairing_string, file_mode,
    host_login_json, host_revoke_client, loopback_ephemeral, make_connect_config,
    make_host_cli_config, pair_with_name, short_temp_dir, spawn_relay_process, start_host_daemon,
    start_in_process_relay, wait_for_client_streams, wait_for_relay_state, write_hc_shim,
};

#[tokio::test]
async fn ac8_relay_restart_recovery_and_offline_reconcile() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac8-")?;
    let xdg_state = tmp.path().join("state");
    let host_dir = tmp.path().join("host");
    let hc_bin = write_hc_shim(tmp.path())?;

    let mut relay = spawn_relay_process(&xdg_state, loopback_ephemeral(), &[]).await?;
    let relay_addr = relay.addr;
    let relay_url = format!("wss://{relay_addr}");
    let token_raw = fs::read_to_string(relay_access_token_path(&relay.state_dir))?
        .trim()
        .to_owned();

    let daemon =
        start_host_daemon(host_dir.clone(), hc_bin.clone(), Duration::from_millis(120)).await?;
    let host_cli = make_host_cli_config(host_dir.clone());
    let ctrl1 = make_connect_config(tmp.path().join("c1"), hc_bin.clone());
    let ctrl2 = make_connect_config(tmp.path().join("c2"), hc_bin.clone());

    let (l1, _) = host_login_json(
        &host_cli,
        &relay_url,
        Some(SecretString::new(token_raw)),
        true,
        "y\n",
    )
    .await?;
    let (l2, _) = host_login_json(&host_cli, &relay_url, None, false, "").await?;
    let p1 = pair_with_name(&ctrl1, &extract_pairing_string(&l1)?, Some("rec-1"), false).await?;
    let p2 = pair_with_name(&ctrl2, &extract_pairing_string(&l2)?, Some("rec-2"), false).await?;

    relay.guard.stop_gracefully().await?;
    let (down_code, _, _) = dial_command(&ctrl1, &p1.binding_id, "echo down", b"").await;
    check(down_code == 255, "dial while relay stopped must exit 255")?;

    let mut restarted = spawn_relay_process(&xdg_state, relay_addr, &[]).await?;
    wait_for_relay_state(&host_cli, &relay_url, "connected", Duration::from_secs(5)).await?;
    verify_post_restart_dials(&host_cli, (&ctrl1, &p1), (&ctrl2, &p2)).await?;

    daemon.shutdown().await;
    let offline_msg = host_revoke_client(&host_cli, p2.client_id.as_str()).await?;
    check(
        offline_msg.contains("Revoked offline"),
        &format!("expected offline revoke message, got '{offline_msg}'"),
    )?;

    let daemon_restarted = start_host_daemon(host_dir, hc_bin, Duration::from_millis(120)).await?;
    wait_for_relay_state(&host_cli, &relay_url, "connected", Duration::from_secs(5)).await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    verify_offline_reconcile_effect(&ctrl1, &p1.binding_id, &ctrl2, &p2.binding_id).await?;

    daemon_restarted.shutdown().await;
    restarted.guard.stop_gracefully().await?;
    Ok(())
}

async fn verify_post_restart_dials(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    first: (
        &herdr_relay_connect::ConnectConfig,
        &herdr_relay_connect::PairResult,
    ),
    second: (
        &herdr_relay_connect::ConnectConfig,
        &herdr_relay_connect::PairResult,
    ),
) -> TestResult {
    let (c1, out1, _) =
        dial_command(first.0, &first.1.binding_id, "echo after-restart-1", b"").await;
    let (c2, out2, _) =
        dial_command(second.0, &second.1.binding_id, "echo after-restart-2", b"").await;
    check(
        c1 == 0 && out1 == b"after-restart-1\n",
        "c1 dial after relay restart failed",
    )?;
    check(
        c2 == 0 && out2 == b"after-restart-2\n",
        "c2 dial after relay restart failed",
    )?;
    wait_for_client_streams(
        host_cli,
        first.1.client_id.as_str(),
        0,
        Duration::from_secs(3),
    )
    .await?;
    wait_for_client_streams(
        host_cli,
        second.1.client_id.as_str(),
        0,
        Duration::from_secs(3),
    )
    .await
}

async fn verify_offline_reconcile_effect(
    ctrl1: &herdr_relay_connect::ConnectConfig,
    b1: &herdr_relay_core::types::BindingId,
    ctrl2: &herdr_relay_connect::ConnectConfig,
    b2: &herdr_relay_core::types::BindingId,
) -> TestResult {
    let (rev_code, _, rev_err) = dial_command(ctrl2, b2, "echo nope", b"").await;
    let rev_err_str = String::from_utf8_lossy(&rev_err);
    check(rev_code == 255, "offline-revoked client must exit 255")?;
    check(
        rev_err_str.contains("Permission denied (publickey)"),
        &format!("expected Permission denied after reconcile, got '{rev_err_str}'"),
    )?;
    let (ok_code, ok_out, _) = dial_command(ctrl1, b1, "echo still-ok", b"").await;
    check(
        ok_code == 0 && ok_out == b"still-ok\n",
        "non-revoked client must still work after reconcile",
    )
}

#[tokio::test]
async fn ac9_credential_permissions_and_zero_secret_in_argv() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac9-")?;
    let xdg_state = tmp.path().join("state");
    let host_xdg = tmp.path().join("hcfg");
    let ctrl_xdg = tmp.path().join("ccfg");
    let host_dir = host_xdg.join("herdr-relay");
    let ctrl_dir = ctrl_xdg.join("herdr-relay");
    let hc_bin = write_hc_shim(tmp.path())?;

    let mut relay = spawn_relay_process(&xdg_state, loopback_ephemeral(), &[]).await?;
    let relay_url = format!("wss://{}", relay.addr);
    let token_raw = fs::read_to_string(relay_access_token_path(&relay.state_dir))?
        .trim()
        .to_owned();

    let mut daemon_guard = spawn_host_daemon_process(&host_xdg, &hc_bin).await?;
    let host_cli = make_host_cli_config(host_dir.clone());
    let ctrl_cfg = make_connect_config(ctrl_dir.clone(), hc_bin.clone());

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay_url,
        Some(SecretString::new(token_raw.clone())),
        true,
        "y\n",
    )
    .await?;
    let pair_res = pair_with_name(
        &ctrl_cfg,
        &extract_pairing_string(&login_json)?,
        Some("sec-box"),
        false,
    )
    .await?;

    let mut dial_guard =
        spawn_dial_process(&ctrl_xdg, &hc_bin, pair_res.binding_id.as_str(), "sleep 15")?;
    wait_for_client_streams(
        &host_cli,
        pair_res.client_id.as_str(),
        1,
        Duration::from_secs(5),
    )
    .await?;

    verify_all_permissions(&relay.state_dir, &host_dir, &ctrl_dir, &pair_res.binding_id)?;
    verify_zero_secrets_in_argv_and_hc(
        &token_raw,
        &host_dir,
        &ctrl_dir,
        &pair_res.binding_id,
        &hc_bin,
        &[relay.guard.pid()?, daemon_guard.pid()?, dial_guard.pid()?],
    )
    .await?;

    dial_guard.kill_now().await;
    daemon_guard.stop_gracefully().await?;
    relay.guard.stop_gracefully().await?;
    Ok(())
}

fn spawn_dial_child(
    ctrl_xdg: &Path,
    hc_bin: &Path,
    binding_id: &str,
    remote_cmd: &str,
) -> TestResult<tokio::process::Child> {
    Ok(Command::new(bin_path())
        .args(["connect", "dial", binding_id, remote_cmd])
        .env("XDG_CONFIG_HOME", ctrl_xdg)
        .env("HERDR_RELAY_STATE_DIR", ctrl_xdg.join("herdr-relay-state"))
        .env_remove("XDG_RUNTIME_DIR")
        .env("HERDR_RELAY_HC_BIN", hc_bin)
        .env_remove("HERDR_RELAY_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?)
}

fn spawn_dial_process(
    ctrl_xdg: &Path,
    hc_bin: &Path,
    binding_id: &str,
    remote_cmd: &str,
) -> TestResult<ChildGuard> {
    Ok(ChildGuard::new(spawn_dial_child(
        ctrl_xdg, hc_bin, binding_id, remote_cmd,
    )?))
}

async fn spawn_host_daemon_process(xdg_config: &Path, hc_bin: &Path) -> TestResult<ChildGuard> {
    let guard = ChildGuard::new(
        Command::new(bin_path())
            .args(["host", "daemon"])
            .env("XDG_CONFIG_HOME", xdg_config)
            .env(
                "HERDR_RELAY_STATE_DIR",
                xdg_config.join("herdr-relay-state"),
            )
            .env_remove("XDG_RUNTIME_DIR")
            .env("HERDR_RELAY_HC_BIN", hc_bin)
            .env_remove("HERDR_RELAY_TOKEN")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let sock = xdg_config.join("herdr-relay").join("daemon.sock");
    for _ in 0..80 {
        if herdr_relay_host::ipc_client::ping_daemon(&sock, Duration::from_millis(200)).await {
            return Ok(guard);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("spawned host daemon subprocess did not become ready".into())
}

fn verify_all_permissions(
    relay_state_dir: &Path,
    host_dir: &Path,
    ctrl_dir: &Path,
    binding_id: &herdr_relay_core::types::BindingId,
) -> TestResult {
    let dirs_0700 = [
        relay_state_dir.to_path_buf(),
        relay_tls_dir(relay_state_dir),
        host_dir.to_path_buf(),
        ctrl_dir.to_path_buf(),
        bindings_dir(ctrl_dir),
    ];
    for dir in &dirs_0700 {
        check(
            file_mode(dir)? == 0o700,
            &format!("{} must be 0700", dir.display()),
        )?;
    }

    let files_0600 = [
        relay_tls_dir(relay_state_dir).join("key.pem"),
        relay_access_token_path(relay_state_dir),
        relay_state_path(relay_state_dir),
        host_identity_path(host_dir),
        relays_path(host_dir),
        host_dir.join("daemon.sock"),
        binding_path(ctrl_dir, binding_id),
    ];
    for file in &files_0600 {
        check(
            file_mode(file)? == 0o600,
            &format!("{} must be 0600", file.display()),
        )?;
    }
    Ok(())
}

async fn verify_zero_secrets_in_argv_and_hc(
    access_token: &str,
    host_dir: &Path,
    ctrl_dir: &Path,
    binding_id: &herdr_relay_core::types::BindingId,
    hc_bin: &Path,
    pids: &[u32],
) -> TestResult {
    let binding = BindingFile::load(ctrl_dir, binding_id)?;
    let host_id_file: HostIdentityFile = read_json(&host_identity_path(host_dir))?;
    let csk_b64 = herdr_relay_core::crypto::b64url_encode(binding.csk.as_bytes());
    let host_auth_b64 =
        herdr_relay_core::crypto::b64url_encode(host_id_file.host_auth_sk.as_bytes());
    let host_noise_b64 =
        herdr_relay_core::crypto::b64url_encode(host_id_file.host_noise_sk.as_bytes());
    let secrets = [
        access_token,
        binding.reconnect_token.expose(),
        csk_b64.as_str(),
        host_auth_b64.as_str(),
        host_noise_b64.as_str(),
    ];

    for &pid in pids {
        let out = Command::new("ps")
            .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
            .output()
            .await?;
        check(out.status.success(), &format!("ps failed for pid {pid}"))?;
        let argv = String::from_utf8(out.stdout)?;
        for secret in secrets {
            check(
                !argv.contains(secret),
                &format!("secret leaked in process argv (pid {pid}): {argv}"),
            )?;
        }
    }

    let hc_ls = Command::new(hc_bin)
        .args(["machine", "ls", "--json"])
        .output()
        .await?;
    check(hc_ls.status.success(), "hc machine ls failed")?;
    let hc_text = String::from_utf8(hc_ls.stdout)?;
    for secret in secrets {
        check(
            !hc_text.contains(secret),
            "secret leaked in hc machine ls --json output",
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn connect_dial_exits_promptly_with_open_stdin() -> TestResult {
    let tmp = short_temp_dir("hr-int-stdin-")?;
    let token = "tok_open_stdin";
    let relay = start_in_process_relay(
        tmp.path().join("relay"),
        RelayTlsMode::Auto,
        Some(SecretString::new(token.to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let hc_bin = write_hc_shim(tmp.path())?;
    let host_dir = tmp.path().join("host");
    let ctrl_xdg = tmp.path().join("ctrl-xdg");
    let ctrl_dir = ctrl_xdg.join("herdr-relay");

    let daemon =
        start_host_daemon(host_dir.clone(), hc_bin.clone(), Duration::from_millis(120)).await?;
    let host_cli = make_host_cli_config(host_dir);
    let ctrl_cfg = make_connect_config(ctrl_dir, hc_bin.clone());

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay.ws_url_string(),
        Some(SecretString::new(token.to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pair_res = pair_with_name(
        &ctrl_cfg,
        &extract_pairing_string(&login_json)?,
        Some("stdin-box"),
        false,
    )
    .await?;

    let mut child = spawn_dial_child(
        &ctrl_xdg,
        &hc_bin,
        pair_res.binding_id.as_str(),
        "echo open-stdin-ok",
    )?;

    let open_stdin = child.stdin.take().ok_or("missing piped stdin")?;
    let mut child_stdout = child.stdout.take().ok_or("missing piped stdout")?;
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait()).await??;
    drop(open_stdin);

    let mut out = Vec::new();
    child_stdout.read_to_end(&mut out).await?;
    check(
        status.code() == Some(0),
        &format!("connect dial must exit 0 with open stdin, got {status}"),
    )?;
    check(out == b"open-stdin-ok\n", "unexpected open-stdin stdout")?;

    daemon.shutdown().await;
    relay.shutdown().await;
    Ok(())
}

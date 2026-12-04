use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use herdr_relay_core::base62::decode_pairing;
use herdr_relay_core::crypto::b64url_encode;
use herdr_relay_core::storage::{
    BindingFile, HostIdentityFile, RelayStateFile, connect_log_path, host_identity_path,
    host_log_path, read_json, relay_access_token_path, relay_log_path,
};
use herdr_relay_core::types::{BindingId, HostId, SecretString};
use herdr_relay_server::RelayTlsMode;
use serde_json::Value;
use tokio::process::Command;
use tokio::time::Instant;

use crate::{
    ChildGuard, TestResult, bin_path, check, dial_command, extract_pairing_string, file_mode,
    host_login_json, host_login_named_json, host_rename_json, host_revoke_client, host_status_json,
    host_status_text, loopback_ephemeral, make_connect_config, make_connect_config_with_log,
    make_host_cli_config, pair_with_name, short_temp_dir, spawn_relay_process, start_host_daemon,
    start_host_daemon_with_log, start_in_process_relay, start_in_process_relay_with_log,
    test_log_config, write_hc_shim,
};

const RELAY_EXPECTED_EVENTS: &[&str] = &[
    "relay.server event=started",
    "relay.control event=host_registered",
    "relay.control event=code_issued",
    "relay.pair event=pair_ready",
    "relay.pair event=bridge_closed",
    "relay.stream event=bridge_started",
    "relay.stream event=bridge_closed",
    "bytes_c2h=",
    "bytes_h2c=",
    "duration_ms=",
    "relay.control event=client_revoked",
];

const HOST_EXPECTED_EVENTS: &[&str] = &[
    "host.daemon event=started",
    "host.control event=connected",
    "host.control event=code_issued",
    "host.pair event=pair_completed",
    "host.session event=session_started",
    "host.session event=session_closed",
    "bytes_in=",
    "bytes_out=",
    "duration_ms=",
    "host.control event=revoked",
];

const CONNECT_EXPECTED_EVENTS: &[&str] = &[
    "connect.pair event=pair_started",
    "connect.pair event=pair_succeeded",
    "connect.dial event=dial_started",
    "connect.dial event=dial_connected",
    "connect.dial event=dial_closed",
    "bytes_tx=",
    "bytes_rx=",
    "duration_ms=",
];

struct LoggingSecrets {
    items: Vec<String>,
}

impl LoggingSecrets {
    fn collect(
        access_token: &str,
        pairing_str: &str,
        host_dir: &Path,
        ctrl_dir: &Path,
        binding_id: &BindingId,
        extra: &[&str],
    ) -> TestResult<Self> {
        let pairing = decode_pairing(pairing_str)?;
        let binding = BindingFile::load(ctrl_dir, binding_id)?;
        let host_id: HostIdentityFile = read_json(&host_identity_path(host_dir))?;
        let mut items = vec![
            access_token.to_owned(),
            pairing.code.expose().to_owned(),
            b64url_encode(pairing.psk.as_bytes()),
            binding.reconnect_token.expose().to_owned(),
            b64url_encode(binding.csk.as_bytes()),
            b64url_encode(host_id.host_auth_sk.as_bytes()),
            b64url_encode(host_id.host_noise_sk.as_bytes()),
        ];
        items.extend(extra.iter().map(|s| (*s).to_owned()));
        Ok(Self { items })
    }

    fn assert_absent(&self, label: &str, text: &str) -> TestResult {
        for secret in &self.items {
            check(
                !secret.is_empty() && !text.contains(secret),
                &format!("secret leaked into {label}"),
            )?;
        }
        Ok(())
    }
}

async fn spawn_isolated_host_daemon(
    xdg_config: &Path,
    state_dir: &Path,
    hc_bin: &Path,
) -> TestResult<ChildGuard> {
    let guard = ChildGuard::new(
        Command::new(bin_path())
            .args(["host", "daemon"])
            .env("XDG_CONFIG_HOME", xdg_config)
            .env("HERDR_RELAY_STATE_DIR", state_dir)
            .env("HERDR_RELAY_LOG_NO_STDERR", "1")
            .env("HERDR_RELAY_HC_BIN", hc_bin)
            .env_remove("XDG_RUNTIME_DIR")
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
    Err("spawned isolated host daemon did not become ready".into())
}

async fn run_cli_connect_add(
    ctrl_xdg: &Path,
    ctrl_state: &Path,
    hc_bin: &Path,
    pairing_str: &str,
    machine_name: &str,
) -> TestResult<(BindingId, String)> {
    let out = Command::new(bin_path())
        .args([
            "connect",
            "add",
            pairing_str,
            "--name",
            machine_name,
            "--json",
        ])
        .env("XDG_CONFIG_HOME", ctrl_xdg)
        .env("HERDR_RELAY_STATE_DIR", ctrl_state)
        .env("HERDR_RELAY_HC_BIN", hc_bin)
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HERDR_RELAY_TOKEN")
        .output()
        .await?;
    check(
        out.status.success(),
        &format!(
            "connect add CLI failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ),
    )?;
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    let binding_raw = parsed
        .get("binding_id")
        .and_then(Value::as_str)
        .ok_or("missing binding_id in connect add JSON")?;
    let client_id = parsed
        .get("client_id")
        .and_then(Value::as_str)
        .ok_or("missing client_id in connect add JSON")?
        .to_owned();
    Ok((BindingId::parse(binding_raw)?, client_id))
}

async fn run_cli_connect_dial_and_check_stdio(
    ctrl_xdg: &Path,
    ctrl_state: &Path,
    hc_bin: &Path,
    binding_id: &BindingId,
    secret_out: &str,
) -> TestResult<String> {
    let secret_cmd = format!("printf '{secret_out}\\n'");
    let out = Command::new(bin_path())
        .args(["connect", "dial", binding_id.as_str(), &secret_cmd])
        .env("XDG_CONFIG_HOME", ctrl_xdg)
        .env("HERDR_RELAY_STATE_DIR", ctrl_state)
        .env("HERDR_RELAY_HC_BIN", hc_bin)
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HERDR_RELAY_TOKEN")
        .stdin(Stdio::null())
        .output()
        .await?;
    check(out.status.success(), "connect dial CLI must exit 0")?;
    check(
        out.stdout == format!("{secret_out}\n").as_bytes(),
        "connect dial stdout must contain only command output",
    )?;
    check(
        out.stderr.is_empty(),
        &format!(
            "connect dial stderr must contain zero log lines, got: {}",
            String::from_utf8_lossy(&out.stderr)
        ),
    )?;
    Ok(secret_cmd)
}

async fn run_cli_host_revoke(host_xdg: &Path, host_state: &Path, client_id: &str) -> TestResult {
    let out = Command::new(bin_path())
        .args(["host", "revoke", client_id])
        .env("XDG_CONFIG_HOME", host_xdg)
        .env("HERDR_RELAY_STATE_DIR", host_state)
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .await?;
    check(out.status.success(), "host revoke CLI must exit 0")?;
    tokio::time::sleep(Duration::from_millis(120)).await;
    Ok(())
}

fn verify_single_log_tier(
    label: &str,
    path: &Path,
    expected_events: &[&str],
    secrets: &LoggingSecrets,
) -> TestResult {
    check(path.exists(), &format!("{label} must exist"))?;
    check(file_mode(path)? == 0o600, &format!("{label} must be 0600"))?;
    let content = fs::read_to_string(path)?;
    for needle in expected_events {
        check(
            content.contains(needle),
            &format!("{label} missing '{needle}':\n{content}"),
        )?;
    }
    secrets.assert_absent(label, &content)
}

fn read_rotated_bundle(base: &Path, max_files: usize) -> TestResult<String> {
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

fn verify_all_three_log_tiers(
    relay_state: &Path,
    host_state: &Path,
    ctrl_state: &Path,
    secrets: &LoggingSecrets,
) -> TestResult {
    verify_single_log_tier(
        "relay.log",
        &relay_log_path(relay_state),
        RELAY_EXPECTED_EVENTS,
        secrets,
    )?;
    verify_single_log_tier(
        "host.log",
        &host_log_path(host_state),
        HOST_EXPECTED_EVENTS,
        secrets,
    )?;
    verify_single_log_tier(
        "connect.log",
        &connect_log_path(ctrl_state),
        CONNECT_EXPECTED_EVENTS,
        secrets,
    )
}

#[tokio::test]
async fn v2_three_tier_logging_zero_secrets_and_dial_stdio_isolation() -> TestResult {
    let tmp = short_temp_dir("hr-v2-log-")?;
    let relay_xdg = tmp.path().join("r-state");
    let host_xdg = tmp.path().join("h-cfg");
    let host_state = tmp.path().join("h-state");
    let ctrl_xdg = tmp.path().join("c-cfg");
    let ctrl_state = tmp.path().join("c-state");
    let hc_bin = write_hc_shim(tmp.path())?;
    let mut relay = spawn_relay_process(&relay_xdg, loopback_ephemeral(), &[]).await?;
    let token_raw = fs::read_to_string(relay_access_token_path(&relay.state_dir))?
        .trim()
        .to_owned();
    let mut daemon = spawn_isolated_host_daemon(&host_xdg, &host_state, &hc_bin).await?;

    let host_dir = host_xdg.join("herdr-relay");
    let ctrl_dir = ctrl_xdg.join("herdr-relay");
    let host_cli = make_host_cli_config(host_dir.clone());
    let (login_json, _) = host_login_named_json(
        &host_cli,
        &format!("wss://{}", relay.addr),
        Some(SecretString::new(token_raw.clone())),
        Some("log-host"),
        true,
        "y\n",
    )
    .await?;
    let pairing_str = extract_pairing_string(&login_json)?;
    let (binding_id, client_id) =
        run_cli_connect_add(&ctrl_xdg, &ctrl_state, &hc_bin, &pairing_str, "log-box").await?;

    let secret_out = "SECRET_DIAL_OUT_88421";
    let secret_cmd = run_cli_connect_dial_and_check_stdio(
        &ctrl_xdg,
        &ctrl_state,
        &hc_bin,
        &binding_id,
        secret_out,
    )
    .await?;
    run_cli_host_revoke(&host_xdg, &host_state, &client_id).await?;

    let secrets = LoggingSecrets::collect(
        &token_raw,
        &pairing_str,
        &host_dir,
        &ctrl_dir,
        &binding_id,
        &[secret_out, &secret_cmd],
    )?;
    daemon.stop_gracefully().await?;
    relay.guard.stop_gracefully().await?;

    verify_all_three_log_tiers(&relay.state_dir, &host_state, &ctrl_state, &secrets)
}

async fn run_rotation_dials(
    ctrl_cfg: &herdr_relay_connect::ConnectConfig,
    binding_id: &BindingId,
    sentinel: &str,
) -> TestResult {
    let cmd = format!("printf '{sentinel}\\n'");
    let expected = format!("{sentinel}\n");
    for _ in 0..4 {
        let (code, out, err) = dial_command(ctrl_cfg, binding_id, &cmd, b"").await;
        check(
            code == 0 && out == expected.as_bytes() && err.is_empty(),
            "rotation dial failed or leaked stderr",
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn v2_three_tier_log_rotation_0600_and_zero_secrets() -> TestResult {
    let tmp = short_temp_dir("hr-v2-rot-")?;
    let relay_dir = tmp.path().join("relay");
    let host_dir = tmp.path().join("host");
    let ctrl_dir = tmp.path().join("ctrl");
    let hc_bin = write_hc_shim(tmp.path())?;
    let token = "tok_v2_rotation_secret_4411";

    let relay_log = relay_log_path(&relay_dir);
    let host_log = host_log_path(&host_dir);
    let connect_log = connect_log_path(&ctrl_dir);
    let relay = start_in_process_relay_with_log(
        relay_dir,
        RelayTlsMode::Auto,
        Some(SecretString::new(token.to_owned())),
        Duration::from_secs(600),
        test_log_config(relay_log.clone(), 512, 2),
    )
    .await?;
    let daemon = start_host_daemon_with_log(
        host_dir.clone(),
        hc_bin.clone(),
        Duration::from_millis(120),
        test_log_config(host_log.clone(), 512, 2),
    )
    .await?;
    let host_cli = make_host_cli_config(host_dir.clone());
    let ctrl_cfg = make_connect_config_with_log(
        ctrl_dir.clone(),
        hc_bin,
        test_log_config(connect_log.clone(), 512, 2),
    );

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay.ws_url_string(),
        Some(SecretString::new(token.to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pairing_str = extract_pairing_string(&login_json)?;
    let pair_res = pair_with_name(&ctrl_cfg, &pairing_str, Some("rot-box"), false).await?;
    let sentinel = "ROTATION_SECRET_PAYLOAD_771199";
    run_rotation_dials(&ctrl_cfg, &pair_res.binding_id, sentinel).await?;
    let _msg = host_revoke_client(&host_cli, pair_res.client_id.as_str()).await?;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let secrets = LoggingSecrets::collect(
        token,
        &pairing_str,
        &host_dir,
        &ctrl_dir,
        &pair_res.binding_id,
        &[sentinel],
    )?;
    daemon.shutdown().await;
    relay.shutdown().await;
    verify_all_rotated_tiers(&relay_log, &host_log, &connect_log, 2, &secrets)
}

fn verify_all_rotated_tiers(
    relay_log: &Path,
    host_log: &Path,
    connect_log: &Path,
    max_files: usize,
    secrets: &LoggingSecrets,
) -> TestResult {
    verify_rotated_tier("relay.log", relay_log, max_files, secrets)?;
    verify_rotated_tier("host.log", host_log, max_files, secrets)?;
    verify_rotated_tier("connect.log", connect_log, max_files, secrets)
}

fn verify_rotated_tier(
    label: &str,
    base: &Path,
    max_files: usize,
    secrets: &LoggingSecrets,
) -> TestResult {
    let rot1 = PathBuf::from(format!("{}.1", base.display()));
    let overflow = PathBuf::from(format!("{}.{}", base.display(), max_files + 1));
    check(base.exists(), &format!("{label} active file missing"))?;
    check(rot1.exists(), &format!("{label}.1 rotated file missing"))?;
    check(
        !overflow.exists(),
        &format!("{label} exceeded max_files={max_files}"),
    )?;
    check(file_mode(base)? == 0o600, &format!("{label} must be 0600"))?;
    check(
        file_mode(&rot1)? == 0o600,
        &format!("{label}.1 must be 0600"),
    )?;
    let all_text = read_rotated_bundle(base, max_files)?;
    secrets.assert_absent(label, &all_text)
}

async fn wait_for_relay_host_name(
    relay_dir: &Path,
    host_id: &HostId,
    expected: &str,
    timeout: Duration,
) -> TestResult {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let state = RelayStateFile::load_or_empty(relay_dir)?;
        let actual = state
            .hosts
            .get(host_id)
            .and_then(|rec| rec.host_name.as_deref());
        if actual == Some(expected) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    Err(format!("relay state.json did not record host_name '{expected}'").into())
}

async fn verify_rename_and_second_controller(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    relay_dir: &Path,
    relay_url: &str,
    host_id: &HostId,
    ctrl2: &herdr_relay_connect::ConnectConfig,
) -> TestResult<BindingId> {
    let rename_json = host_rename_json(host_cli, "beta-box").await?;
    check(
        rename_json.get("host_name").and_then(Value::as_str) == Some("beta-box")
            && rename_json.get("previous_name").and_then(Value::as_str) == Some("alpha-box")
            && rename_json.get("synced_relays").and_then(Value::as_u64) == Some(1)
            && rename_json.get("online").and_then(Value::as_bool) == Some(true),
        &format!("unexpected rename JSON: {rename_json}"),
    )?;
    wait_for_relay_host_name(relay_dir, host_id, "beta-box", Duration::from_secs(2)).await?;

    let status_after = host_status_json(host_cli).await?;
    check(
        status_after.get("host_name").and_then(Value::as_str) == Some("beta-box"),
        "host status JSON must report beta-box",
    )?;

    let (login2, _) = host_login_json(host_cli, relay_url, None, false, "").await?;
    check(
        login2.get("host_name").and_then(Value::as_str) == Some("beta-box"),
        "login2 JSON must report beta-box",
    )?;
    let pair2 = pair_with_name(ctrl2, &extract_pairing_string(&login2)?, None, false).await?;
    check(
        pair2.machine_name == "beta-box" && pair2.host_name == "beta-box",
        &format!(
            "controller 2 expected beta-box, got machine={} host={}",
            pair2.machine_name, pair2.host_name
        ),
    )?;
    Ok(pair2.binding_id)
}

async fn verify_initial_alpha_login_and_pair(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    relay_dir: &Path,
    relay_url: &str,
    token: &str,
    ctrl1: &herdr_relay_connect::ConnectConfig,
) -> TestResult<(HostId, BindingId)> {
    let (login1, _) = host_login_named_json(
        host_cli,
        relay_url,
        Some(SecretString::new(token.to_owned())),
        Some("alpha-box"),
        true,
        "y\n",
    )
    .await?;
    check(
        login1.get("host_name").and_then(Value::as_str) == Some("alpha-box"),
        "login1 JSON must report host_name alpha-box",
    )?;
    let host_id = HostId::parse(
        login1
            .get("host_id")
            .and_then(Value::as_str)
            .ok_or("missing host_id in login1 JSON")?,
    )?;
    wait_for_relay_host_name(relay_dir, &host_id, "alpha-box", Duration::from_secs(2)).await?;
    check(
        host_status_text(host_cli)
            .await?
            .contains("HOST: alpha-box"),
        "host status must display alpha-box",
    )?;
    let pair1 = pair_with_name(ctrl1, &extract_pairing_string(&login1)?, None, false).await?;
    check(
        pair1.machine_name == "alpha-box" && pair1.host_name == "alpha-box",
        "controller 1 expected alpha-box",
    )?;
    Ok((host_id, pair1.binding_id))
}

#[tokio::test]
async fn v2_host_login_name_and_rename_end_to_end() -> TestResult {
    let tmp = short_temp_dir("hr-v2-name-")?;
    let relay_dir = tmp.path().join("relay");
    let host_dir = tmp.path().join("host");
    let hc_bin = write_hc_shim(tmp.path())?;
    let token = "tok_v2_rename_secret";

    let relay = start_in_process_relay(
        relay_dir.clone(),
        RelayTlsMode::Auto,
        Some(SecretString::new(token.to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let relay_url = relay.ws_url_string();
    let daemon =
        start_host_daemon(host_dir.clone(), hc_bin.clone(), Duration::from_millis(120)).await?;
    let host_cli = make_host_cli_config(host_dir);
    let ctrl1 = make_connect_config(tmp.path().join("ctrl1"), hc_bin.clone());
    let ctrl2 = make_connect_config(tmp.path().join("ctrl2"), hc_bin);

    let (host_id, b1) =
        verify_initial_alpha_login_and_pair(&host_cli, &relay_dir, &relay_url, token, &ctrl1)
            .await?;
    let b2 =
        verify_rename_and_second_controller(&host_cli, &relay_dir, &relay_url, &host_id, &ctrl2)
            .await?;

    let (c1, o1, _) = dial_command(&ctrl1, &b1, "echo c1-ok", b"").await;
    let (c2, o2, _) = dial_command(&ctrl2, &b2, "echo c2-ok", b"").await;
    check(
        c1 == 0 && o1 == b"c1-ok\n",
        "ctrl1 dial failed after rename",
    )?;
    check(
        c2 == 0 && o2 == b"c2-ok\n",
        "ctrl2 dial failed after rename",
    )?;

    daemon.shutdown().await;
    relay.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn v2_cli_help_exposes_relay_and_host_rename() -> TestResult {
    let relay_help = Command::new(bin_path())
        .args(["relay", "--help"])
        .output()
        .await?;
    check(relay_help.status.success(), "relay --help must exit 0")?;
    let relay_txt = String::from_utf8_lossy(&relay_help.stdout);
    for sub in ["enable", "disable", "status"] {
        check(
            relay_txt.contains(sub),
            &format!("relay --help missing '{sub}'"),
        )?;
    }

    let host_help = Command::new(bin_path())
        .args(["host", "--help"])
        .output()
        .await?;
    check(host_help.status.success(), "host --help must exit 0")?;
    check(
        String::from_utf8_lossy(&host_help.stdout).contains("rename"),
        "host --help missing 'rename'",
    )?;

    let login_help = Command::new(bin_path())
        .args(["host", "login", "--help"])
        .output()
        .await?;
    check(login_help.status.success(), "host login --help must exit 0")?;
    check(
        String::from_utf8_lossy(&login_help.stdout).contains("--name"),
        "host login --help missing '--name'",
    )
}

#[cfg(target_os = "macos")]
struct LaunchdCleanupGuard {
    target: herdr_relay_server::RelayServiceTarget,
    disarmed: bool,
}

#[cfg(target_os = "macos")]
impl Drop for LaunchdCleanupGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            drop(herdr_relay_server::disable_relay_service(&self.target));
        }
    }
}

#[cfg(target_os = "macos")]
async fn wait_for_live_service_tls(
    relay_url: &herdr_relay_core::types::RelayUrl,
    expected_fp: herdr_relay_core::types::SpkiFingerprint,
    timeout: Duration,
) -> TestResult {
    let deadline = Instant::now() + timeout;
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match herdr_relay_core::tls::probe_relay_tls(relay_url, Duration::from_secs(1)).await {
            Ok(probe) if probe.spki_fp == expected_fp => return Ok(()),
            Ok(probe) => {
                last_err = format!("spki mismatch: {} != {expected_fp}", probe.spki_fp);
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("launchd relay did not answer TLS with expected SPKI: {last_err}").into())
}

#[cfg(target_os = "macos")]
fn reserve_free_loopback_addr() -> TestResult<std::net::SocketAddr> {
    let listener = std::net::TcpListener::bind(loopback_ephemeral())?;
    Ok(listener.local_addr()?)
}

#[cfg(target_os = "macos")]
fn verify_launchd_files(plist_path: &Path, token_path: &Path, secret_token: &str) -> TestResult {
    check(file_mode(plist_path)? == 0o644, "plist must be 0644")?;
    let plist_txt = fs::read_to_string(plist_path)?;
    check(
        !plist_txt.contains(secret_token) && !plist_txt.contains("--token"),
        "plist must never contain access_token",
    )?;
    check(
        file_mode(token_path)? == 0o600,
        "access_token file must be 0600",
    )?;
    check(
        fs::read_to_string(token_path)?.trim() == secret_token,
        "access_token file contents mismatch",
    )
}

#[cfg(target_os = "macos")]
async fn verify_running_launchd_service(
    target: &herdr_relay_server::RelayServiceTarget,
    listen_addr: std::net::SocketAddr,
    expected_spki: herdr_relay_core::types::SpkiFingerprint,
    secret_token: &str,
) -> TestResult {
    let relay_url = herdr_relay_core::types::RelayUrl::parse(&format!("wss://{listen_addr}"))?;
    wait_for_live_service_tls(&relay_url, expected_spki, Duration::from_secs(10)).await?;

    let relay_log = relay_log_path(&target.state_dir);
    check(file_mode(&relay_log)? == 0o600, "relay.log must be 0600")?;
    let log_txt = fs::read_to_string(&relay_log)?;
    check(
        log_txt.contains("relay.server event=started") && !log_txt.contains(secret_token),
        &format!("unexpected launchd relay.log:\n{log_txt}"),
    )?;

    let status = herdr_relay_server::query_relay_service_status(target)?;
    check(
        status.installed
            && status.enabled
            && status.running
            && status.pid.is_some()
            && status.spki_fp == Some(expected_spki),
        &format!("expected running launchd service, got {status:?}"),
    )
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_relay_service_enable_status_disable() -> TestResult {
    use herdr_relay_server::service::launchd::plist_file_path;
    use herdr_relay_server::{
        RelayServiceConfig, default_service_target, disable_relay_service, enable_relay_service,
        query_relay_service_status,
    };

    let tmp = short_temp_dir("hr-svc-")?;
    let state_dir = tmp.path().join("state");
    let unit_dir = tmp.path().join("units");
    fs::create_dir_all(&unit_dir)?;

    let listen_addr = reserve_free_loopback_addr()?;
    let label = format!("dev.herdr.relay.int.{}", std::process::id());
    let secret_token = "tok_launchd_int_secret_987654321";

    let mut target = default_service_target(state_dir.clone())?;
    target.label.clone_from(&label);
    target.unit_dir.clone_from(&unit_dir);
    let mut guard = LaunchdCleanupGuard {
        target: target.clone(),
        disarmed: false,
    };

    let cfg = RelayServiceConfig {
        scope: target.scope,
        label: label.clone(),
        unit_dir: unit_dir.clone(),
        state_dir,
        exe_path: bin_path(),
        listen_addr,
        tls_mode: RelayTlsMode::Auto,
        access_token_override: Some(SecretString::new(secret_token.to_owned())),
        cert_renew_before_secs: 30 * 86_400,
        launchd_domain: target.launchd_domain.clone(),
    };
    let enabled = enable_relay_service(&cfg)?;
    let expected_spki = enabled
        .spki_fp
        .ok_or("enabled launchd service did not report SPKI")?;
    let plist_path = plist_file_path(&unit_dir, &label);
    verify_launchd_files(&plist_path, &enabled.access_token_file, secret_token)?;
    verify_running_launchd_service(&target, listen_addr, expected_spki, secret_token).await?;

    let disabled = disable_relay_service(&target)?;
    check(
        !disabled.running && !disabled.enabled && !disabled.installed && !plist_path.exists(),
        &format!("disable must stop service and remove plist, got {disabled:?}"),
    )?;
    let after = query_relay_service_status(&target)?;
    check(
        !after.running && !after.installed && after.state == "not_installed",
        &format!("expected not_installed after disable, got {after:?}"),
    )?;
    guard.disarmed = true;
    Ok(())
}

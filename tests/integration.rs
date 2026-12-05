#![cfg(unix)]

#[path = "integration/ac_concurrency.rs"]
mod ac_concurrency;
#[path = "integration/ac_e2ee.rs"]
mod ac_e2ee;
#[path = "integration/ac_recovery_security.rs"]
mod ac_recovery_security;
#[path = "integration/ac_scale_revoke.rs"]
mod ac_scale_revoke;
#[path = "integration/ac_tls_auth.rs"]
mod ac_tls_auth;
#[path = "integration/ac_v2_features.rs"]
mod ac_v2_features;

use std::fs;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use herdr_relay_connect::{ConnectConfig, PairOptions, PairResult, dial_with_io, pair_machine};
use herdr_relay_core::logging::LogConfig;
use herdr_relay_core::storage::{connect_log_path, host_log_path, relay_log_path};
use herdr_relay_core::tls::install_crypto_provider;
use herdr_relay_core::types::{BindingId, SecretString, SpkiFingerprint};
use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits};
use herdr_relay_host::cli::{
    HostLoginIo, run_host_login_with_io, run_host_rename_to, run_host_revoke_to, run_host_status_to,
};
use herdr_relay_host::config::{
    HostCliConfig, HostDaemonConfig, HostLoginArgs, HostRenameArgs, HostRevokeArgs, HostStatusArgs,
};
use herdr_relay_host::daemon::{RunningHostDaemon, start_daemon};
use herdr_relay_server::{RateLimitConfig, RelayConfig, RelayTlsMode, RunningRelay};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};
use tokio::time::Instant;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn check(cond: bool, msg: &str) -> TestResult {
    if !cond {
        return Err(msg.to_owned().into());
    }
    Ok(())
}

fn short_temp_dir(prefix: &str) -> TestResult<TempDir> {
    install_crypto_provider();
    Ok(tempfile::Builder::new().prefix(prefix).tempdir_in("/tmp")?)
}

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_herdr-relay"))
}

fn loopback_ephemeral() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }

    fn pid(&self) -> TestResult<u32> {
        self.child
            .id()
            .ok_or_else(|| "child process already exited".into())
    }

    async fn stop_gracefully(&mut self) -> TestResult {
        if self.try_sigterm().await {
            return Ok(());
        }
        self.kill_now().await;
        Ok(())
    }

    async fn try_sigterm(&mut self) -> bool {
        let Some(pid) = self.child.id() else {
            return true;
        };
        let _status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .await;
        tokio::time::timeout(Duration::from_secs(3), self.child.wait())
            .await
            .is_ok()
    }

    async fn kill_now(&mut self) {
        let _kill = self.child.kill().await;
        let _wait = self.child.wait().await;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        drop(self.child.start_kill());
    }
}

struct SpawnedRelay {
    guard: ChildGuard,
    addr: SocketAddr,
    spki_fp: Option<SpkiFingerprint>,
    banner: String,
    state_dir: PathBuf,
}

async fn spawn_relay_process(
    xdg_state_home: &Path,
    listen_addr: SocketAddr,
    extra_args: &[&str],
) -> TestResult<SpawnedRelay> {
    let mut cmd = Command::new(bin_path());
    cmd.arg("serve")
        .arg("--listen")
        .arg(listen_addr.to_string())
        .args(extra_args)
        .env("XDG_STATE_HOME", xdg_state_home)
        .env_remove("HERDR_RELAY_STATE_DIR")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("HERDR_RELAY_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or("failed to capture relay stdout")?;
    let (addr, spki_fp, banner) = read_relay_banner(stdout).await?;

    Ok(SpawnedRelay {
        guard: ChildGuard::new(child),
        addr,
        spki_fp,
        banner,
        state_dir: xdg_state_home.join("herdr-relay"),
    })
}

async fn read_relay_banner(
    stdout: tokio::process::ChildStdout,
) -> TestResult<(SocketAddr, Option<SpkiFingerprint>, String)> {
    let mut reader = BufReader::new(stdout);
    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut bound_addr = None;
    let mut spki_fp = None;

    while Instant::now() < deadline {
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)).await;
        let Ok(Ok(n)) = read else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim().to_owned();
        if let Some(hex_fp) = trimmed.strip_prefix("TLS SPKI SHA-256: ") {
            spki_fp = Some(SpkiFingerprint::parse_hex(hex_fp.trim())?);
        }
        if let Some(url_part) = trimmed.strip_prefix("Listening on ") {
            let addr_str = url_part
                .strip_prefix("wss://")
                .or_else(|| url_part.strip_prefix("ws://"))
                .ok_or("unexpected listen URL prefix")?;
            bound_addr = Some(addr_str.parse::<SocketAddr>()?);
            lines.push(trimmed);
            break;
        }
        lines.push(trimmed);
    }

    let addr = bound_addr.ok_or("relay did not emit Listening banner")?;
    Ok((addr, spki_fp, lines.join("\n")))
}

fn test_log_config(path: PathBuf, max_bytes: u64, max_files: usize) -> LogConfig {
    LogConfig {
        path,
        max_bytes,
        max_files,
        mirror_stderr: false,
    }
}

async fn start_in_process_relay(
    state_dir: PathBuf,
    tls_mode: RelayTlsMode,
    access_token_override: Option<SecretString>,
    code_ttl: Duration,
) -> TestResult<RunningRelay> {
    let log = test_log_config(relay_log_path(&state_dir), 1024 * 1024, 3);
    start_in_process_relay_with_log(state_dir, tls_mode, access_token_override, code_ttl, log).await
}

async fn start_in_process_relay_with_log(
    state_dir: PathBuf,
    tls_mode: RelayTlsMode,
    access_token_override: Option<SecretString>,
    code_ttl: Duration,
    log: LogConfig,
) -> TestResult<RunningRelay> {
    let config = RelayConfig {
        listen_addr: loopback_ephemeral(),
        state_dir,
        access_token_override,
        tls_mode,
        code_ttl,
        uncommitted_pair_ttl: Duration::from_secs(30),
        stream_timeout: Duration::from_secs(5),
        heartbeat: WsHeartbeatConfig::new(Duration::from_secs(25), Duration::from_secs(15)),
        max_ws_frame_bytes: 128 * 1024,
        stream_buffer_bytes: 512 * 1024,
        max_pending_codes_per_host: 10,
        rate_limits: RateLimitConfig {
            pair_per_ip_per_min: 60,
            pair_failures_per_host_per_min: 60,
            pair_failures_global_per_min: 120,
            register_failures_per_ip_per_min: 60,
            window: Duration::from_secs(60),
        },
        cert_renew_before_secs: 30 * 86_400,
        log,
    };
    Ok(RunningRelay::start(config).await?)
}

async fn start_host_daemon(
    config_dir: PathBuf,
    hc_bin: PathBuf,
    reconnect_initial: Duration,
) -> TestResult<RunningHostDaemon> {
    let log = test_log_config(host_log_path(&config_dir), 1024 * 1024, 3);
    start_host_daemon_with_log(config_dir, hc_bin, reconnect_initial, log).await
}

async fn start_host_daemon_with_log(
    config_dir: PathBuf,
    hc_bin: PathBuf,
    reconnect_initial: Duration,
    log: LogConfig,
) -> TestResult<RunningHostDaemon> {
    let socket_path = config_dir.join("daemon.sock");
    let config = HostDaemonConfig {
        config_dir,
        socket_path,
        log,
        connect_timeout: Duration::from_secs(5),
        heartbeat: WsHeartbeatConfig::new(Duration::from_secs(25), Duration::from_secs(15)),
        reconnect_initial,
        reconnect_max: Duration::from_secs(2),
        ws_limits: WsLimits::new(128 * 1024, 128 * 1024),
        pair_handshake_timeout: Duration::from_secs(5),
        pair_commit_timeout: Duration::from_secs(5),
        hc_bin,
    };
    Ok(start_daemon(config).await?)
}

fn make_host_cli_config(config_dir: PathBuf) -> HostCliConfig {
    let socket_path = config_dir.join("daemon.sock");
    let log_path = host_log_path(&config_dir);
    HostCliConfig {
        config_dir,
        socket_path,
        log_path,
        connect_timeout: Duration::from_secs(5),
        ipc_timeout: Duration::from_secs(5),
        daemon_start_timeout: Duration::from_secs(5),
        self_exe: bin_path(),
    }
}

fn make_connect_config(config_dir: PathBuf, hc_bin: PathBuf) -> ConnectConfig {
    let log = test_log_config(connect_log_path(&config_dir), 1024 * 1024, 3);
    make_connect_config_with_log(config_dir, hc_bin, log)
}

fn make_connect_config_with_log(
    config_dir: PathBuf,
    hc_bin: PathBuf,
    log: LogConfig,
) -> ConnectConfig {
    ConnectConfig {
        config_dir,
        hc_bin,
        self_exe: bin_path(),
        connect_timeout: Duration::from_secs(5),
        heartbeat: WsHeartbeatConfig::new(Duration::from_secs(25), Duration::from_secs(15)),
        ws_limits: WsLimits::new(128 * 1024, 128 * 1024),
        pair_timeout: Duration::from_secs(5),
        unbind_timeout: Duration::from_secs(2),
        log,
    }
}

async fn host_login_json(
    cli_cfg: &HostCliConfig,
    relay_url: &str,
    token: Option<SecretString>,
    is_tty: bool,
    prompt_reply: &str,
) -> Result<(Value, String), herdr_relay_host::error::HostError> {
    host_login_named_json(cli_cfg, relay_url, token, None, is_tty, prompt_reply).await
}

async fn host_login_named_json(
    cli_cfg: &HostCliConfig,
    relay_url: &str,
    token: Option<SecretString>,
    name: Option<&str>,
    is_tty: bool,
    prompt_reply: &str,
) -> Result<(Value, String), herdr_relay_host::error::HostError> {
    let mut input = Cursor::new(prompt_reply.as_bytes().to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let io = HostLoginIo {
        is_tty,
        prompt_in: &mut input,
        stdout: &mut stdout,
        stderr: &mut stderr,
        prompt_password: || Ok(SecretString::new(String::new())),
    };
    run_host_login_with_io(
        cli_cfg,
        HostLoginArgs {
            relay_url: relay_url.to_owned(),
            access_token: token,
            name: name.map(str::to_owned),
            trust_fp: None,
            json: true,
        },
        io,
    )
    .await?;
    let parsed: Value = serde_json::from_slice(&stdout)
        .map_err(|err| herdr_relay_host::error::HostError::Daemon(err.to_string()))?;
    let err_str = String::from_utf8_lossy(&stderr).into_owned();
    Ok((parsed, err_str))
}

async fn host_rename_json(cli_cfg: &HostCliConfig, new_name: &str) -> TestResult<Value> {
    let mut out = Vec::new();
    run_host_rename_to(
        cli_cfg,
        HostRenameArgs {
            name: new_name.to_owned(),
            json: true,
        },
        &mut out,
    )
    .await?;
    Ok(serde_json::from_slice(&out)?)
}

fn extract_pairing_string(login_json: &Value) -> TestResult<String> {
    login_json
        .get("pairing_string")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "missing pairing_string in login JSON".into())
}

async fn host_status_json(cli_cfg: &HostCliConfig) -> TestResult<Value> {
    let mut out = Vec::new();
    run_host_status_to(cli_cfg, HostStatusArgs { json: true }, &mut out).await?;
    Ok(serde_json::from_slice(&out)?)
}

async fn host_status_text(cli_cfg: &HostCliConfig) -> TestResult<String> {
    let mut out = Vec::new();
    run_host_status_to(cli_cfg, HostStatusArgs { json: false }, &mut out).await?;
    Ok(String::from_utf8(out)?)
}

async fn host_revoke_client(cli_cfg: &HostCliConfig, client_id: &str) -> TestResult<String> {
    let mut out = Vec::new();
    run_host_revoke_to(
        cli_cfg,
        HostRevokeArgs {
            client_id: Some(client_id.to_owned()),
            relay_url: None,
            codes: false,
            all: false,
        },
        &mut out,
    )
    .await?;
    Ok(String::from_utf8(out)?)
}

async fn pair_with_name(
    cfg: &ConnectConfig,
    pairing_string: &str,
    name: Option<&str>,
    replace: bool,
) -> Result<PairResult, herdr_relay_connect::ConnectError> {
    pair_machine(
        cfg,
        pairing_string,
        &PairOptions {
            name: name.map(str::to_owned),
            replace,
            is_tty: false,
        },
    )
    .await
}

async fn dial_command(
    cfg: &ConnectConfig,
    binding_id: &BindingId,
    remote_cmd: &str,
    stdin_bytes: &[u8],
) -> (u8, Vec<u8>, Vec<u8>) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = dial_with_io(
        cfg,
        binding_id,
        Some(remote_cmd.to_owned()),
        stdin_bytes,
        &mut stdout,
        &mut stderr,
    )
    .await;
    (code, stdout, stderr)
}

fn relay_has_state(status: &Value, relay_url: &str, expected_state: &str) -> bool {
    let Some(arr) = status.get("relays").and_then(Value::as_array) else {
        return false;
    };
    arr.iter().any(|entry| {
        entry.get("relay_url").and_then(Value::as_str) == Some(relay_url)
            && entry.get("state").and_then(Value::as_str) == Some(expected_state)
    })
}

fn client_has_streams(status: &Value, client_id: &str, expected_streams: u64) -> bool {
    let Some(arr) = status.get("clients").and_then(Value::as_array) else {
        return false;
    };
    arr.iter().any(|entry| {
        entry.get("client_id").and_then(Value::as_str) == Some(client_id)
            && entry.get("active_streams").and_then(Value::as_u64) == Some(expected_streams)
    })
}

async fn wait_for_relay_state(
    cli_cfg: &HostCliConfig,
    relay_url: &str,
    expected_state: &str,
    timeout: Duration,
) -> TestResult {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let status = host_status_json(cli_cfg).await?;
        if relay_has_state(&status, relay_url, expected_state) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("relay {relay_url} did not reach state '{expected_state}'").into())
}

async fn wait_for_client_streams(
    cli_cfg: &HostCliConfig,
    client_id: &str,
    expected_streams: u64,
    timeout: Duration,
) -> TestResult {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let status = host_status_json(cli_cfg).await?;
        if client_has_streams(&status, client_id, expected_streams) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    Err(format!("client {client_id} did not reach active_streams={expected_streams}").into())
}

fn write_hc_shim(dir: &Path) -> TestResult<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    let machines_dir = dir.join("hc-machines");
    fs::create_dir_all(&machines_dir)?;
    let script_path = dir.join("hc-shim.sh");
    let script = format!(
        "#!/bin/sh\n\
         MDIR='{}'\n\
         mkdir -p \"$MDIR\"\n\
         json_escape() {{ printf '%s' \"$1\" | sed 's/\\\\/\\\\\\\\/g; s/\"/\\\\\"/g'; }}\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"ls\" ]; then\n\
           printf '{{\"machines\":['\n\
           first=1\n\
           for f in \"$MDIR\"/*.json; do\n\
             [ -f \"$f\" ] || continue\n\
             if [ \"$first\" = 0 ]; then printf ','; fi\n\
             first=0\n\
             cat \"$f\"\n\
           done\n\
           printf ']}}\\n'\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"add\" ]; then\n\
           NAME=\"$4\"\n\
           VIA=\"$(json_escape \"$6\")\"\n\
           printf '{{\"name\":\"%s\",\"state\":\"connected\",\"via\":true,\"target\":\"%s\",\"id\":\"0123456789abcdef0123456789abcdef\",\"host\":\"%s\",\"version\":\"0.1.23\"}}' \"$NAME\" \"$VIA\" \"$NAME\" > \"$MDIR/$NAME.json\"\n\
           printf '{{\"name\":\"%s\",\"via\":true,\"target\":\"%s\",\"id\":\"0123456789abcdef0123456789abcdef\",\"host\":\"%s\",\"version\":\"0.1.23\"}}\\n' \"$NAME\" \"$VIA\" \"$NAME\"\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"rename\" ]; then\n\
           OLD=\"$3\"\n\
           NEW=\"$4\"\n\
           if [ -f \"$MDIR/$OLD.json\" ]; then\n\
             sed \"s/\\\"name\\\":\\\"$OLD\\\"/\\\"name\\\":\\\"$NEW\\\"/\" \"$MDIR/$OLD.json\" > \"$MDIR/$NEW.json\"\n\
             rm -f \"$MDIR/$OLD.json\"\n\
             printf '{{\"name\":\"%s\"}}\\n' \"$NEW\"\n\
             exit 0\n\
           fi\n\
           exit 4\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"rm\" ]; then\n\
           NAME=\"$3\"\n\
           if [ -f \"$MDIR/$NAME.json\" ]; then\n\
             rm -f \"$MDIR/$NAME.json\"\n\
             printf '{{\"removed\":\"%s\"}}\\n' \"$NAME\"\n\
             exit 0\n\
           fi\n\
           printf '{{\"kind\":\"machine_unknown\"}}\\n' >&2\n\
           exit 4\n\
         fi\n\
         if [ \"$1\" = \"machine\" ] && [ \"$2\" = \"login\" ]; then\n\
           NAME=\"$3\"\n\
           if [ -f \"$MDIR/$NAME.json\" ]; then\n\
             cat \"$MDIR/$NAME.json\"\n\
             printf '\\n'\n\
             exit 0\n\
           fi\n\
           exit 4\n\
         fi\n\
         if [ \"$1\" = \"connect\" ]; then\n\
           exec cat\n\
         fi\n\
         exit 2\n",
        machines_dir.display()
    );
    fs::write(&script_path, script)?;
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755))?;
    Ok(script_path)
}

fn file_mode(path: &Path) -> TestResult<u32> {
    use std::os::unix::fs::PermissionsExt as _;
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

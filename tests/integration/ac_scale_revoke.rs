use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use herdr_relay_connect::{ConnectConfig, PairResult, dial_with_io};
use herdr_relay_core::crypto::sha256_hex;
use herdr_relay_core::storage::relay_access_token_path;
use herdr_relay_core::types::{BindingId, SecretString};
use herdr_relay_server::RelayTlsMode;
use tokio::io::{
    AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream, duplex,
};
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::{
    TestResult, check, dial_command, extract_pairing_string, host_login_json, host_revoke_client,
    loopback_ephemeral, make_connect_config, make_host_cli_config, pair_with_name, short_temp_dir,
    spawn_relay_process, start_host_daemon, start_in_process_relay, wait_for_client_streams,
    write_hc_shim,
};

const FRAMED_16_MIB_PAYLOAD: usize = 16 * 1024 * 1024;
const FRAMED_HEADER_LEN: usize = 9;
const STREAM_100_MIB_BYTES: u64 = 100 * 1024 * 1024;
const MAX_RSS_GROWTH_KIB: u64 = 64 * 1024;

fn build_framed_16mib_plus_9b() -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAMED_HEADER_LEN + FRAMED_16_MIB_PAYLOAD);
    frame.extend_from_slice(&0_u32.to_le_bytes());
    frame.push(0_u8);
    frame.extend_from_slice(&(16_777_216_u32).to_le_bytes());
    let mut state: u32 = 0x1234_5678;
    for _ in 0..(FRAMED_16_MIB_PAYLOAD / 4) {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        frame.extend_from_slice(&state.to_le_bytes());
    }
    frame
}

#[tokio::test]
async fn ac6_16mib_plus_9b_framed_roundtrip() -> TestResult {
    let tmp = short_temp_dir("hr-int-16m-")?;
    let relay = start_in_process_relay(
        tmp.path().join("relay"),
        RelayTlsMode::Auto,
        Some(SecretString::new("tok_16m".to_owned())),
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
    let ctrl_cfg = make_connect_config(tmp.path().join("ctrl"), hc_bin);

    let (login_json, _) = host_login_json(
        &host_cli,
        &relay.ws_url_string(),
        Some(SecretString::new("tok_16m".to_owned())),
        true,
        "y\n",
    )
    .await?;
    let pair_res = pair_with_name(
        &ctrl_cfg,
        &extract_pairing_string(&login_json)?,
        Some("frame-box"),
        false,
    )
    .await?;

    let payload = build_framed_16mib_plus_9b();
    check(
        payload.len() == FRAMED_16_MIB_PAYLOAD + FRAMED_HEADER_LEN,
        "constructed payload must be exact 16 MiB + 9 B",
    )?;
    let expected_hash = sha256_hex(&payload);

    let (code, stdout, stderr) =
        dial_command(&ctrl_cfg, &pair_res.binding_id, "cat", &payload).await;
    check(
        code == 0,
        &format!(
            "16 MiB + 9 B dial failed ({code}): {}",
            String::from_utf8_lossy(&stderr)
        ),
    )?;
    check(
        stdout.len() == payload.len(),
        &format!("expected {} bytes, got {}", payload.len(), stdout.len()),
    )?;
    check(
        sha256_hex(&stdout) == expected_hash,
        "16 MiB + 9 B roundtrip SHA-256 mismatch",
    )?;

    daemon.shutdown().await;
    relay.shutdown().await;
    Ok(())
}

async fn sample_rss_kib(pid: u32) -> TestResult<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .await?;
    check(out.status.success(), "ps rss query failed")?;
    let text = String::from_utf8(out.stdout)?;
    Ok(text.trim().parse::<u64>()?)
}

async fn poll_rss_peak(
    relay_pid: u32,
    peak_tracker: Arc<AtomicU64>,
    mut stop_rx: watch::Receiver<bool>,
) {
    while !*stop_rx.borrow() {
        if let Ok(cur) = sample_rss_kib(relay_pid).await {
            peak_tracker.fetch_max(cur, Ordering::Relaxed);
        }
        tokio::select! {
            _ = stop_rx.changed() => break,
            () = tokio::time::sleep(Duration::from_millis(80)) => {}
        }
    }
}

#[tokio::test]
async fn ac6_100mib_throttled_backpressure_bounded_rss() -> TestResult {
    let tmp = short_temp_dir("hr-int-100m-")?;
    let mut relay =
        spawn_relay_process(&tmp.path().join("state"), loopback_ephemeral(), &[]).await?;
    let relay_pid = relay.guard.pid()?;
    let token_raw = fs::read_to_string(relay_access_token_path(&relay.state_dir))?
        .trim()
        .to_owned();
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
        &format!("wss://{}", relay.addr),
        Some(SecretString::new(token_raw)),
        true,
        "y\n",
    )
    .await?;
    let pair_res = pair_with_name(
        &ctrl_cfg,
        &extract_pairing_string(&login_json)?,
        Some("rss-box"),
        false,
    )
    .await?;

    let baseline_kib = sample_rss_kib(relay_pid).await?;
    let peak_kib = Arc::new(AtomicU64::new(baseline_kib));
    let (stop_tx, stop_rx) = watch::channel(false);
    let sampler = tokio::spawn(poll_rss_peak(relay_pid, Arc::clone(&peak_kib), stop_rx));

    let received = stream_100mib_throttled(&ctrl_cfg, &pair_res.binding_id).await?;
    let _sent = stop_tx.send_replace(true);
    drop(sampler.await);

    let peak = peak_kib.load(Ordering::Relaxed);
    let growth_kib = peak.saturating_sub(baseline_kib);
    check(
        received == STREAM_100_MIB_BYTES,
        &format!("expected {STREAM_100_MIB_BYTES} bytes, got {received}"),
    )?;
    check(
        growth_kib < MAX_RSS_GROWTH_KIB,
        &format!(
            "relay RSS grew by {growth_kib} KiB (baseline {baseline_kib}, peak {peak}), exceeding cap {MAX_RSS_GROWTH_KIB} KiB"
        ),
    )?;

    daemon.shutdown().await;
    relay.guard.stop_gracefully().await?;
    Ok(())
}

async fn stream_100mib_throttled(
    ctrl_cfg: &ConnectConfig,
    binding_id: &BindingId,
) -> TestResult<u64> {
    let (out_w, mut out_r) = duplex(64 * 1024);
    let (err_w, mut err_r) = duplex(4096);
    let cfg = ctrl_cfg.clone();
    let bid = binding_id.clone();

    let dial_task = tokio::spawn(async move {
        dial_with_io(
            &cfg,
            &bid,
            Some("dd if=/dev/zero bs=1048576 count=100 2>/dev/null".to_owned()),
            tokio::io::empty(),
            out_w,
            err_w,
        )
        .await
    });

    let mut total: u64 = 0;
    let mut chunk_count: u64 = 0;
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = out_r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        total += u64::try_from(n)?;
        chunk_count += 1;
        if chunk_count.is_multiple_of(8) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    let mut err_bytes = Vec::new();
    drop(err_r.read_to_end(&mut err_bytes).await);
    let exit_code = dial_task.await?;
    check(
        exit_code == 0,
        &format!(
            "100 MiB stream failed ({exit_code}): {}",
            String::from_utf8_lossy(&err_bytes)
        ),
    )?;
    Ok(total)
}

struct LiveStream {
    stdin: DuplexStream,
    stdout: DuplexStream,
    task: JoinHandle<u8>,
}

fn spawn_live_stream(cfg: &ConnectConfig, binding_id: &BindingId, cmd: &str) -> LiveStream {
    let (stdin_w, stdin_r) = duplex(1024);
    let (stdout_w, stdout_r) = duplex(1024);
    let (stderr_w, _stderr_r) = duplex(1024);
    let owned_cfg = cfg.clone();
    let owned_id = binding_id.clone();
    let owned_cmd = cmd.to_owned();
    let task = tokio::spawn(async move {
        dial_with_io(
            &owned_cfg,
            &owned_id,
            Some(owned_cmd),
            stdin_r,
            stdout_w,
            stderr_w,
        )
        .await
    });
    LiveStream {
        stdin: stdin_w,
        stdout: stdout_r,
        task,
    }
}

async fn finish_echo_stream(mut stream: LiveStream, payload: &[u8], label: &str) -> TestResult {
    stream.stdin.write_all(payload).await?;
    stream.stdin.shutdown().await?;
    let mut out = Vec::new();
    stream.stdout.read_to_end(&mut out).await?;
    check(out == payload, &format!("{label} stream output mismatch"))?;
    check(stream.task.await? == 0, &format!("{label} must exit 0"))
}

#[tokio::test]
async fn ac7_fast_local_revoke_isolation_and_replace() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac7-")?;
    let relay1 = start_in_process_relay(
        tmp.path().join("r1"),
        RelayTlsMode::Auto,
        Some(SecretString::new("tok_r1".to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let relay2 = start_in_process_relay(
        tmp.path().join("r2"),
        RelayTlsMode::Auto,
        Some(SecretString::new("tok_r2".to_owned())),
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

    let (target_cfg, target_pair, sibling_cfg, sibling_pair, second_cfg, second_pair) =
        setup_three_revoke_clients(
            &host_cli,
            &relay1.ws_url_string(),
            &relay2.ws_url_string(),
            tmp.path(),
            &hc_bin,
        )
        .await?;

    let sibling_stream = spawn_live_stream(&sibling_cfg, &sibling_pair.binding_id, "cat");
    let second_stream = spawn_live_stream(&second_cfg, &second_pair.binding_id, "cat");
    verify_fast_revoke(&host_cli, &target_cfg, &target_pair).await?;
    finish_echo_stream(sibling_stream, b"still-alive-sibling\n", "sibling client").await?;
    finish_echo_stream(second_stream, b"still-alive-relay2\n", "relay2 client").await?;

    verify_replace_in_place(
        &host_cli,
        &relay1.ws_url_string(),
        &target_cfg,
        &target_pair.binding_id,
    )
    .await?;

    daemon.shutdown().await;
    relay1.shutdown().await;
    relay2.shutdown().await;
    Ok(())
}

async fn setup_three_revoke_clients(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    relay1_url: &str,
    relay2_url: &str,
    root: &std::path::Path,
    hc_bin: &std::path::Path,
) -> TestResult<(
    ConnectConfig,
    PairResult,
    ConnectConfig,
    PairResult,
    ConnectConfig,
    PairResult,
)> {
    let (first_login, _) = host_login_json(
        host_cli,
        relay1_url,
        Some(SecretString::new("tok_r1".to_owned())),
        true,
        "y\n",
    )
    .await?;
    let (peer_login, _) = host_login_json(host_cli, relay1_url, None, false, "").await?;
    let (other_login, _) = host_login_json(
        host_cli,
        relay2_url,
        Some(SecretString::new("tok_r2".to_owned())),
        true,
        "y\n",
    )
    .await?;

    let target_cfg = make_connect_config(root.join("ca"), hc_bin.to_path_buf());
    let sibling_cfg = make_connect_config(root.join("cb"), hc_bin.to_path_buf());
    let second_cfg = make_connect_config(root.join("cc"), hc_bin.to_path_buf());

    let target_pair = pair_with_name(
        &target_cfg,
        &extract_pairing_string(&first_login)?,
        Some("target-box"),
        false,
    )
    .await?;
    let sibling_pair = pair_with_name(
        &sibling_cfg,
        &extract_pairing_string(&peer_login)?,
        Some("other-box"),
        false,
    )
    .await?;
    let second_pair = pair_with_name(
        &second_cfg,
        &extract_pairing_string(&other_login)?,
        Some("r2-box"),
        false,
    )
    .await?;
    Ok((
        target_cfg,
        target_pair,
        sibling_cfg,
        sibling_pair,
        second_cfg,
        second_pair,
    ))
}

async fn verify_replace_in_place(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    relay1_url: &str,
    target_cfg: &ConnectConfig,
    orig_binding_id: &BindingId,
) -> TestResult {
    let (fresh_login, _) = host_login_json(host_cli, relay1_url, None, false, "").await?;
    let replaced = pair_with_name(
        target_cfg,
        &extract_pairing_string(&fresh_login)?,
        Some("target-box"),
        true,
    )
    .await?;
    check(
        replaced.binding_id == *orig_binding_id,
        "--replace must preserve existing binding_id in place",
    )?;
    let (code, stdout, _) =
        dial_command(target_cfg, &replaced.binding_id, "echo replaced-ok", b"").await;
    check(
        code == 0 && stdout == b"replaced-ok\n",
        "dial after --replace must work",
    )
}

async fn verify_fast_revoke(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    target_cfg: &ConnectConfig,
    target_pair: &PairResult,
) -> TestResult {
    let target_stream = spawn_live_stream(
        target_cfg,
        &target_pair.binding_id,
        "echo $$; exec sleep 30",
    );
    let mut pid_line = String::new();
    let mut reader = BufReader::new(target_stream.stdout);
    tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut pid_line)).await??;
    let remote_pid: u32 = pid_line.trim().parse()?;
    wait_for_client_streams(
        host_cli,
        target_pair.client_id.as_str(),
        1,
        Duration::from_secs(3),
    )
    .await?;

    let started = Instant::now();
    let _msg = host_revoke_client(host_cli, target_pair.client_id.as_str()).await?;
    wait_for_pid_exit(remote_pid, Duration::from_millis(100)).await?;
    let local_kill_ms = started.elapsed().as_millis();
    check(
        local_kill_ms < 100,
        &format!("local child kill took {local_kill_ms}ms (>= 100ms)"),
    )?;

    let drop_res = tokio::time::timeout(Duration::from_secs(1), target_stream.task).await;
    check(
        drop_res.is_ok(),
        "revoked controller stream must drop in <1s",
    )?;

    let (redial_code, _, redial_err) =
        dial_command(target_cfg, &target_pair.binding_id, "echo should-fail", b"").await;
    let err_str = String::from_utf8_lossy(&redial_err);
    check(redial_code == 255, "revoked redial must exit 255")?;
    check(
        err_str.contains("Permission denied (publickey)"),
        &format!("expected Permission denied (publickey), got '{err_str}'"),
    )
}

async fn wait_for_pid_exit(pid: u32, max_wait: Duration) -> TestResult {
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let alive = Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .is_ok_and(|s| s.success());
        if !alive {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Err(format!(
        "remote child pid {pid} did not exit within {}ms",
        max_wait.as_millis()
    )
    .into())
}

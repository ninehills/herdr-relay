use std::time::Duration;

use herdr_relay_connect::{ConnectConfig, ConnectStatusReport, dial_with_io, run_connect_status};
use herdr_relay_core::types::{BindingId, SecretString};
use herdr_relay_server::RelayTlsMode;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
use tokio::task::JoinHandle;

use crate::{
    TestResult, check, dial_command, extract_pairing_string, host_login_json, host_status_json,
    host_status_text, make_connect_config, make_host_cli_config, pair_with_name, short_temp_dir,
    start_host_daemon, start_in_process_relay, wait_for_client_streams, write_hc_shim,
};

struct ActiveCat {
    stdin: DuplexStream,
    stdout: DuplexStream,
    task: JoinHandle<u8>,
}

fn open_cat_stream(cfg: &ConnectConfig, binding_id: &BindingId) -> ActiveCat {
    let (in_w, in_r) = duplex(1024);
    let (out_w, out_r) = duplex(1024);
    let (err_w, _err_r) = duplex(1024);
    let owned_cfg = cfg.clone();
    let owned_id = binding_id.clone();
    let task = tokio::spawn(async move {
        dial_with_io(
            &owned_cfg,
            &owned_id,
            Some("cat".to_owned()),
            in_r,
            out_w,
            err_w,
        )
        .await
    });
    ActiveCat {
        stdin: in_w,
        stdout: out_r,
        task,
    }
}

async fn close_and_verify_cat(mut stream: ActiveCat, msg: &[u8]) -> TestResult {
    stream.stdin.write_all(msg).await?;
    stream.stdin.shutdown().await?;
    let mut out = Vec::new();
    stream.stdout.read_to_end(&mut out).await?;
    check(out == msg, "active cat stream output mismatch")?;
    check(stream.task.await? == 0, "active cat stream must exit 0")
}

#[tokio::test]
async fn ac5_m_by_n_concurrency_and_dual_status() -> TestResult {
    let tmp = short_temp_dir("hr-int-ac5-")?;
    let relay_a = start_in_process_relay(
        tmp.path().join("relay-a"),
        RelayTlsMode::Auto,
        Some(SecretString::new("tok_a".to_owned())),
        Duration::from_secs(600),
    )
    .await?;
    let relay_b = start_in_process_relay(
        tmp.path().join("relay-b"),
        RelayTlsMode::Auto,
        Some(SecretString::new("tok_b".to_owned())),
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

    let first_url = relay_a.ws_url_string();
    let other_url = relay_b.ws_url_string();
    let (ctrl1, p1, ctrl2, p2, ctrl3, p3) =
        setup_mn_clients(&host_cli, &first_url, &other_url, tmp.path(), &hc_bin).await?;

    exercise_concurrent_streams(
        &host_cli,
        &first_url,
        &other_url,
        (&ctrl1, &p1),
        (&ctrl2, &p2),
        (&ctrl3, &p3),
    )
    .await?;

    daemon.shutdown().await;
    relay_a.shutdown().await;
    relay_b.shutdown().await;
    Ok(())
}

async fn setup_mn_clients(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    first_url: &str,
    other_url: &str,
    root: &std::path::Path,
    hc_bin: &std::path::Path,
) -> TestResult<(
    ConnectConfig,
    herdr_relay_connect::PairResult,
    ConnectConfig,
    herdr_relay_connect::PairResult,
    ConnectConfig,
    herdr_relay_connect::PairResult,
)> {
    let (first_login, _) = host_login_json(
        host_cli,
        first_url,
        Some(SecretString::new("tok_a".to_owned())),
        true,
        "y\n",
    )
    .await?;
    let (second_login, _) = host_login_json(host_cli, first_url, None, false, "").await?;
    let (other_login, _) = host_login_json(
        host_cli,
        other_url,
        Some(SecretString::new("tok_b".to_owned())),
        true,
        "y\n",
    )
    .await?;

    let ctrl1 = make_connect_config(root.join("ctrl-1"), hc_bin.to_path_buf());
    let ctrl2 = make_connect_config(root.join("ctrl-2"), hc_bin.to_path_buf());
    let ctrl3 = make_connect_config(root.join("ctrl-3"), hc_bin.to_path_buf());

    let p1 = pair_with_name(
        &ctrl1,
        &extract_pairing_string(&first_login)?,
        Some("box-a1"),
        false,
    )
    .await?;
    let p2 = pair_with_name(
        &ctrl2,
        &extract_pairing_string(&second_login)?,
        Some("box-a2"),
        false,
    )
    .await?;
    let p3 = pair_with_name(
        &ctrl3,
        &extract_pairing_string(&other_login)?,
        Some("box-b1"),
        false,
    )
    .await?;
    Ok((ctrl1, p1, ctrl2, p2, ctrl3, p3))
}

async fn exercise_concurrent_streams(
    host_cli: &herdr_relay_host::config::HostCliConfig,
    first_url: &str,
    other_url: &str,
    first: (&ConnectConfig, &herdr_relay_connect::PairResult),
    second: (&ConnectConfig, &herdr_relay_connect::PairResult),
    third: (&ConnectConfig, &herdr_relay_connect::PairResult),
) -> TestResult {
    let stream1 = open_cat_stream(first.0, &first.1.binding_id);
    let stream3 = open_cat_stream(third.0, &third.1.binding_id);

    wait_for_client_streams(
        host_cli,
        first.1.client_id.as_str(),
        1,
        Duration::from_secs(3),
    )
    .await?;
    wait_for_client_streams(
        host_cli,
        third.1.client_id.as_str(),
        1,
        Duration::from_secs(3),
    )
    .await?;

    let (code2, out2, _) = dial_command(second.0, &second.1.binding_id, "echo ctrl2-ok", b"").await;
    check(
        code2 == 0 && out2 == b"ctrl2-ok\n",
        "ctrl2 parallel exec failed",
    )?;

    let status = host_status_json(host_cli).await?;
    verify_host_status_mn(
        &status,
        first_url,
        other_url,
        first.1.client_id.as_str(),
        third.1.client_id.as_str(),
    )?;
    let status_txt = host_status_text(host_cli).await?;
    check(
        status_txt.contains("RELAYS") && status_txt.contains("CLIENTS"),
        "host status text missing headers",
    )?;

    verify_connect_status_entry(first.0, "box-a1", first_url, first.1.client_id.as_str()).await?;
    verify_connect_status_entry(third.0, "box-b1", other_url, third.1.client_id.as_str()).await?;

    close_and_verify_cat(stream1, b"ping-from-1\n").await?;
    close_and_verify_cat(stream3, b"ping-from-3\n").await?;

    wait_for_client_streams(
        host_cli,
        first.1.client_id.as_str(),
        0,
        Duration::from_secs(3),
    )
    .await?;
    wait_for_client_streams(
        host_cli,
        third.1.client_id.as_str(),
        0,
        Duration::from_secs(3),
    )
    .await
}

fn verify_host_status_mn(
    status: &Value,
    relay_a: &str,
    relay_b: &str,
    c1: &str,
    c3: &str,
) -> TestResult {
    check(
        status.get("daemon_running").and_then(Value::as_bool) == Some(true),
        "daemon_running must be true",
    )?;
    let relays = status
        .get("relays")
        .and_then(Value::as_array)
        .ok_or("missing relays array")?;
    check(relays.len() == 2, "expected 2 connected relays")?;
    for expected in [relay_a, relay_b] {
        let ok = relays.iter().any(|r| {
            r.get("relay_url").and_then(Value::as_str) == Some(expected)
                && r.get("state").and_then(Value::as_str) == Some("connected")
        });
        check(ok, &format!("relay {expected} not connected in status"))?;
    }
    let clients = status
        .get("clients")
        .and_then(Value::as_array)
        .ok_or("missing clients array")?;
    for cid in [c1, c3] {
        let ok = clients.iter().any(|c| {
            c.get("client_id").and_then(Value::as_str) == Some(cid)
                && c.get("state").and_then(Value::as_str) == Some("connected")
                && c.get("active_streams").and_then(Value::as_u64) == Some(1)
        });
        check(ok, &format!("client {cid} not active in host status"))?;
    }
    Ok(())
}

async fn verify_connect_status_entry(
    ctrl_cfg: &ConnectConfig,
    name: &str,
    relay_url: &str,
    client_id: &str,
) -> TestResult {
    let raw_json = run_connect_status(ctrl_cfg, true).await?;
    let report: ConnectStatusReport = serde_json::from_str(&raw_json)?;
    let found = report.machines.iter().any(|m| {
        m.name == name
            && m.state == "connected"
            && m.relay_url.as_str() == relay_url
            && m.client_id.as_str() == client_id
            && m.relay_fp.is_some()
    });
    check(found, &format!("connect status missing {name}"))?;

    let table = run_connect_status(ctrl_cfg, false).await?;
    check(
        table.contains("TLS PIN") && table.contains("CLIENT ID") && table.contains(name),
        "connect status table formatting mismatch",
    )?;
    Ok(())
}

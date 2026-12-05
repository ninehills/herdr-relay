use std::fmt;
use std::io::{self, BufRead, IsTerminal as _, Write};
use std::path::PathBuf;

use herdr_relay_core::error::CoreError;
use herdr_relay_core::ipc::{
    ClientStatusView, HostDaemonRequest, HostDaemonResponse, RelayStatusView,
};
use herdr_relay_core::storage::{
    HostIdentityFile, RelaysFile, host_identity_path, now_unix, read_json,
};
use herdr_relay_core::tls::{install_crypto_provider, probe_relay_tls};
use herdr_relay_core::types::{
    ClientId, HostId, RelayUrl, SecretString, SpkiFingerprint, opt_spki_fingerprint,
};
use serde::Serialize;
use time::OffsetDateTime;

use crate::config::{
    HostCliConfig, HostLoginArgs, HostRenameArgs, HostRevokeArgs, HostStatusArgs, local_hostname,
    validate_host_name,
};
use crate::error::HostError;
use crate::ipc_client::{ensure_daemon_running, is_daemon_unreachable, send_request};

pub struct HostLoginIo<'a, R, WOut, WErr, FPass> {
    pub is_tty: bool,
    pub prompt_in: &'a mut R,
    pub stdout: &'a mut WOut,
    pub stderr: &'a mut WErr,
    pub prompt_password: FPass,
}

impl<R, WOut, WErr, FPass> fmt::Debug for HostLoginIo<'_, R, WOut, WErr, FPass> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostLoginIo")
            .field("is_tty", &self.is_tty)
            .finish_non_exhaustive()
    }
}

pub async fn run_host_login(config: &HostCliConfig, args: HostLoginArgs) -> Result<(), HostError> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let mut reader = io::BufReader::new(stdin);
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let login_io = HostLoginIo {
        is_tty,
        prompt_in: &mut reader,
        stdout: &mut stdout,
        stderr: &mut stderr,
        prompt_password: || {
            rpassword::prompt_password("Relay AccessToken: ")
                .map(SecretString::new)
                .map_err(HostError::Io)
        },
    };
    run_host_login_with_io(config, args, login_io).await
}

pub async fn run_host_login_with_io<R, WOut, WErr, FPass>(
    config: &HostCliConfig,
    args: HostLoginArgs,
    mut login_io: HostLoginIo<'_, R, WOut, WErr, FPass>,
) -> Result<(), HostError>
where
    R: BufRead + Send,
    WOut: Write + Send,
    WErr: Write + Send,
    FPass: FnMut() -> Result<SecretString, HostError> + Send,
{
    install_crypto_provider();
    config.validate()?;
    if let Some(ref name) = args.name {
        validate_host_name(name)?;
    }
    let relay_url = RelayUrl::parse(&args.relay_url)?;
    let (exists, existing_fp) = lookup_existing_relay(config, &relay_url).await?;

    let (relay_fp, access_token) = if exists {
        if let Some(expected_fp) = args.trust_fp
            && existing_fp != Some(expected_fp)
        {
            return Err(HostError::InvalidConfig(
                "relay is already pinned to a different TLS fingerprint; run 'herdr-relay host revoke --relay <url>' before pinning a new certificate".to_owned(),
            ));
        }
        (existing_fp, args.access_token)
    } else {
        let probed_fp =
            resolve_new_relay_fp(config, &relay_url, args.trust_fp, &mut login_io).await?;
        let token = resolve_access_token(args.access_token, &mut login_io)?;
        (probed_fp, Some(token))
    };

    ensure_daemon_running(config).await?;
    let response = send_request(
        &config.socket_path,
        &HostDaemonRequest::Login {
            relay_url: relay_url.clone(),
            relay_fp,
            access_token,
            host_name: args.name,
        },
        config.ipc_timeout,
    )
    .await?;

    render_login_response(login_io.stdout, response, relay_url, relay_fp, args.json)
}

fn render_login_response<W: Write>(
    out: &mut W,
    response: HostDaemonResponse,
    relay_url: RelayUrl,
    relay_fp: Option<SpkiFingerprint>,
    json: bool,
) -> Result<(), HostError> {
    let (pairing_string, exp, host_id, fingerprint_saved, host_name) = match response {
        HostDaemonResponse::LoginOk {
            pairing_string,
            exp,
            host_id,
            fingerprint_saved,
            host_name,
        } => (pairing_string, exp, host_id, fingerprint_saved, host_name),
        HostDaemonResponse::Error { code, message } => {
            return Err(HostError::from_daemon_error(code, message));
        }
        _ => {
            return Err(HostError::Daemon(
                "unexpected daemon response to login request".to_owned(),
            ));
        }
    };
    if json {
        return write_login_json(
            out,
            &LoginJsonOutput {
                pairing_string,
                exp,
                host_id,
                host_name,
                relay_url,
                relay_fp,
            },
        );
    }
    write_login_text(
        out,
        &relay_url,
        host_name.as_deref(),
        &pairing_string,
        exp,
        fingerprint_saved,
    )
}

async fn lookup_existing_relay(
    config: &HostCliConfig,
    relay_url: &RelayUrl,
) -> Result<(bool, Option<SpkiFingerprint>), HostError> {
    let req = HostDaemonRequest::GetRelay {
        relay_url: relay_url.clone(),
    };
    match send_request(&config.socket_path, &req, config.ipc_timeout).await {
        Ok(HostDaemonResponse::RelayInfo { exists, relay_fp }) => Ok((exists, relay_fp)),
        Ok(HostDaemonResponse::Error { code, message }) => {
            Err(HostError::from_daemon_error(code, message))
        }
        Ok(_) => Err(HostError::Daemon(
            "unexpected daemon response to get_relay".to_owned(),
        )),
        Err(err) if is_daemon_unreachable(&err) => {
            let relays = RelaysFile::load_or_empty(&config.config_dir)?;
            Ok(relays
                .relays
                .get(relay_url)
                .map_or((false, None), |entry| (true, entry.relay_fp)))
        }
        Err(err) => Err(err),
    }
}

async fn resolve_new_relay_fp<R, WOut, WErr, FPass>(
    config: &HostCliConfig,
    relay_url: &RelayUrl,
    trust_fp: Option<SpkiFingerprint>,
    login_io: &mut HostLoginIo<'_, R, WOut, WErr, FPass>,
) -> Result<Option<SpkiFingerprint>, HostError>
where
    R: BufRead + Send,
    WOut: Write + Send,
    WErr: Write + Send,
    FPass: FnMut() -> Result<SecretString, HostError> + Send,
{
    let probe = probe_relay_tls(relay_url, config.connect_timeout).await?;
    if probe.webpki_ok {
        return Ok(None);
    }
    if let Some(expected) = trust_fp {
        if probe.spki_fp != expected {
            return Err(HostError::Core(CoreError::Tls(format!(
                "SPKI fingerprint mismatch for '{relay_url}': expected {expected}, got {}",
                probe.spki_fp
            ))));
        }
        return Ok(Some(probe.spki_fp));
    }
    let fp_hex = probe.spki_fp.to_hex();
    if !login_io.is_tty {
        return Err(HostError::UntrustedCertificate {
            relay_url: relay_url.to_string(),
            fingerprint: fp_hex,
        });
    }
    writeln!(
        login_io.stderr,
        "The authenticity of relay '{relay_url}' can't be established."
    )?;
    writeln!(login_io.stderr, "TLS SPKI SHA-256 fingerprint: {fp_hex}")?;
    write!(
        login_io.stderr,
        "Trust this certificate and save fingerprint? [y/N] "
    )?;
    login_io.stderr.flush()?;

    let mut answer = String::new();
    let bytes = login_io.prompt_in.read_line(&mut answer)?;
    if bytes == 0 || !is_affirmative(answer.trim()) {
        return Err(HostError::UserAborted(
            "relay certificate was not trusted".to_owned(),
        ));
    }
    Ok(Some(probe.spki_fp))
}

fn is_affirmative(answer: &str) -> bool {
    matches!(answer, "y" | "Y" | "yes" | "YES")
}

fn resolve_access_token<R, WOut, WErr, FPass>(
    provided: Option<SecretString>,
    login_io: &mut HostLoginIo<'_, R, WOut, WErr, FPass>,
) -> Result<SecretString, HostError>
where
    R: BufRead,
    WOut: Write,
    WErr: Write,
    FPass: FnMut() -> Result<SecretString, HostError>,
{
    if let Some(token) = provided
        && !token.is_empty()
    {
        return Ok(token);
    }
    if !login_io.is_tty {
        return Err(HostError::MissingToken(
            "relay access token is required in non-interactive mode (--token or HERDR_RELAY_TOKEN)"
                .to_owned(),
        ));
    }
    let token = (login_io.prompt_password)()?;
    if token.is_empty() {
        return Err(HostError::MissingToken(
            "relay access token must not be empty".to_owned(),
        ));
    }
    Ok(token)
}

#[derive(Debug, Serialize)]
struct LoginJsonOutput {
    pairing_string: SecretString,
    exp: i64,
    host_id: HostId,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_name: Option<String>,
    relay_url: RelayUrl,
    #[serde(with = "opt_spki_fingerprint")]
    relay_fp: Option<SpkiFingerprint>,
}

fn write_login_json<W: Write>(out: &mut W, payload: &LoginJsonOutput) -> Result<(), HostError> {
    let text = serde_json::to_string_pretty(payload).map_err(CoreError::Json)?;
    writeln!(out, "{text}")?;
    out.flush()?;
    Ok(())
}

fn write_login_text<W: Write>(
    out: &mut W,
    relay_url: &RelayUrl,
    host_name: Option<&str>,
    pairing_string: &SecretString,
    exp: i64,
    fingerprint_saved: bool,
) -> Result<(), HostError> {
    let suffix = if fingerprint_saved {
        " (fingerprint saved)"
    } else {
        ""
    };
    let ttl_str = format_remaining_ttl(exp - now_unix());
    let token = pairing_string.expose();
    if let Some(name) = host_name {
        writeln!(out, "Connected to {relay_url} as '{name}'{suffix}")?;
    } else {
        writeln!(out, "Connected to {relay_url}{suffix}")?;
    }
    writeln!(out, "One-time pairing token (expires in {ttl_str}):")?;
    writeln!(out, "  {token}")?;
    writeln!(out)?;
    writeln!(out, "Run on your controller:")?;
    writeln!(out, "  herdr-relay connect add {token}")?;
    out.flush()?;
    Ok(())
}

#[derive(Debug, Serialize)]
struct RenameJsonOutput {
    host_name: String,
    previous_name: String,
    synced_relays: usize,
    online: bool,
}

pub async fn run_host_rename(
    config: &HostCliConfig,
    args: HostRenameArgs,
) -> Result<(), HostError> {
    let mut stdout = io::stdout();
    run_host_rename_to(config, args, &mut stdout).await
}

pub async fn run_host_rename_to<W: Write + Send>(
    config: &HostCliConfig,
    args: HostRenameArgs,
    out: &mut W,
) -> Result<(), HostError> {
    config.validate()?;
    validate_host_name(&args.name)?;

    let request = HostDaemonRequest::Rename {
        host_name: args.name.clone(),
    };
    let result = match send_request(&config.socket_path, &request, config.ipc_timeout).await {
        Ok(HostDaemonResponse::RenameOk {
            host_name,
            previous_name,
            synced_relays,
        }) => RenameJsonOutput {
            host_name,
            previous_name,
            synced_relays,
            online: true,
        },
        Ok(HostDaemonResponse::Error { code, message }) => {
            return Err(HostError::from_daemon_error(code, message));
        }
        Ok(_) => {
            return Err(HostError::Daemon(
                "unexpected daemon response to rename".to_owned(),
            ));
        }
        Err(err) if is_daemon_unreachable(&err) => apply_offline_rename(config, args.name)?,
        Err(err) => return Err(err),
    };

    if args.json {
        let text = serde_json::to_string_pretty(&result).map_err(CoreError::Json)?;
        writeln!(out, "{text}")?;
        out.flush()?;
        return Ok(());
    }
    write_rename_text(out, &result)
}

fn apply_offline_rename(
    config: &HostCliConfig,
    new_name: String,
) -> Result<RenameJsonOutput, HostError> {
    let mut identity = HostIdentityFile::load_or_create(&config.config_dir)?;
    let previous_name = identity.host_name.clone().unwrap_or_else(local_hostname);
    identity.host_name = Some(new_name.clone());
    identity.save(&config.config_dir)?;
    Ok(RenameJsonOutput {
        host_name: new_name,
        previous_name,
        synced_relays: 0,
        online: false,
    })
}

fn write_rename_text<W: Write>(out: &mut W, result: &RenameJsonOutput) -> Result<(), HostError> {
    if result.online {
        writeln!(
            out,
            "Host renamed from '{}' to '{}' (synced {} connected relay(s))",
            result.previous_name, result.host_name, result.synced_relays
        )?;
    } else {
        writeln!(
            out,
            "Host renamed offline from '{}' to '{}' (will sync on next daemon start)",
            result.previous_name, result.host_name
        )?;
    }
    writeln!(
        out,
        "Existing controllers can update their local alias with: hc machine rename {} {}",
        result.previous_name, result.host_name
    )?;
    out.flush()?;
    Ok(())
}

#[derive(Debug, Serialize)]
struct StatusJsonOutput {
    host_id: Option<HostId>,
    host_name: Option<String>,
    daemon_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    daemon_pid: Option<u32>,
    log_file: PathBuf,
    relays: Vec<RelayStatusView>,
    clients: Vec<ClientStatusView>,
}

pub async fn run_host_status(
    config: &HostCliConfig,
    args: HostStatusArgs,
) -> Result<(), HostError> {
    let mut stdout = io::stdout();
    run_host_status_to(config, args, &mut stdout).await
}

pub async fn run_host_status_to<W: Write + Send>(
    config: &HostCliConfig,
    args: HostStatusArgs,
    out: &mut W,
) -> Result<(), HostError> {
    config.validate()?;
    let status = fetch_status_view(config).await?;
    if args.json {
        let text = serde_json::to_string_pretty(&status).map_err(CoreError::Json)?;
        writeln!(out, "{text}")?;
        out.flush()?;
        return Ok(());
    }
    write_status_tables(out, &status)?;
    Ok(())
}

async fn fetch_status_view(config: &HostCliConfig) -> Result<StatusJsonOutput, HostError> {
    match send_request(
        &config.socket_path,
        &HostDaemonRequest::Status,
        config.ipc_timeout,
    )
    .await
    {
        Ok(HostDaemonResponse::StatusOk {
            host_id,
            host_name,
            log_file,
            pid,
            relays,
            clients,
        }) => Ok(StatusJsonOutput {
            host_id: Some(host_id),
            host_name,
            daemon_running: true,
            daemon_pid: pid,
            log_file: log_file.unwrap_or_else(|| config.log_path.clone()),
            relays,
            clients,
        }),
        Ok(HostDaemonResponse::Error { code, message }) => {
            Err(HostError::from_daemon_error(code, message))
        }
        Ok(_) => Err(HostError::Daemon(
            "unexpected daemon response to status".to_owned(),
        )),
        Err(err) if is_daemon_unreachable(&err) => load_offline_status(config),
        Err(err) => Err(err),
    }
}

fn load_offline_status(config: &HostCliConfig) -> Result<StatusJsonOutput, HostError> {
    let id_path = host_identity_path(&config.config_dir);
    let (host_id, host_name) = match read_json::<HostIdentityFile>(&id_path) {
        Ok(identity) => {
            identity.verify()?;
            let name = identity.host_name.unwrap_or_else(local_hostname);
            (Some(identity.host_id), Some(name))
        }
        Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            (None, Some(local_hostname()))
        }
        Err(err) => return Err(HostError::Core(err)),
    };

    let relays_file = RelaysFile::load_or_empty(&config.config_dir)?;
    let mut relays = Vec::with_capacity(relays_file.relays.len());
    let mut clients = Vec::new();
    for (url, entry) in relays_file.relays {
        relays.push(RelayStatusView {
            relay_url: url.clone(),
            state: "disconnected".to_owned(),
            relay_fp: entry.relay_fp,
            pending_codes: 0,
            next_code_exp: None,
            last_error: None,
            reconnect_attempts: 0,
        });
        for client in entry.clients.into_values() {
            clients.push(ClientStatusView {
                client_id: client.client_id,
                client_name: client.client_name,
                relay_url: url.clone(),
                state: "offline".to_owned(),
                active_streams: 0,
                connected_since: None,
                last_seen: client.last_seen,
            });
        }
    }
    Ok(StatusJsonOutput {
        host_id,
        host_name,
        daemon_running: false,
        daemon_pid: None,
        log_file: config.log_path.clone(),
        relays,
        clients,
    })
}

fn write_status_tables<W: Write>(out: &mut W, status: &StatusJsonOutput) -> Result<(), HostError> {
    let now = now_unix();
    let host_id_col = status
        .host_id
        .as_ref()
        .map_or_else(|| "-".to_owned(), HostId::abbreviated);
    let host_name_col = status.host_name.as_deref().unwrap_or("-");

    let relay_rows = build_relay_rows(&status.relays, &host_id_col, now);
    let client_rows = build_client_rows(&status.clients, now);

    writeln!(out, "HOST: {host_name_col} ({host_id_col})")?;
    if status.daemon_running {
        match status.daemon_pid {
            Some(pid) => writeln!(out, "DAEMON: running (pid {pid})")?,
            None => writeln!(out, "DAEMON: running")?,
        }
    } else {
        writeln!(out, "DAEMON: stopped")?;
    }
    writeln!(out)?;
    writeln!(out, "RELAYS")?;
    write_aligned_table(out, &relay_rows)?;
    writeln!(out)?;
    writeln!(out, "CLIENTS")?;
    write_aligned_table(out, &client_rows)?;
    writeln!(out)?;
    writeln!(out, "Log file: {}", status.log_file.display())?;
    out.flush()?;
    Ok(())
}

fn build_relay_rows(relays: &[RelayStatusView], host_id_col: &str, now: i64) -> Vec<Vec<String>> {
    let mut rows = vec![vec![
        "RELAY".to_owned(),
        "STATE".to_owned(),
        "TLS PIN".to_owned(),
        "HOST ID".to_owned(),
        "PENDING".to_owned(),
        "LAST ERROR".to_owned(),
    ]];
    for relay in relays {
        let pin = relay
            .relay_fp
            .map_or_else(|| "webpki".to_owned(), |fp| fp.abbreviated());
        let pending = format_pending_cell(relay.pending_codes, relay.next_code_exp, now);
        let err_col = relay
            .last_error
            .as_deref()
            .filter(|msg| !msg.is_empty())
            .unwrap_or("-")
            .to_owned();
        rows.push(vec![
            relay.relay_url.to_string(),
            relay.state.clone(),
            pin,
            host_id_col.to_owned(),
            pending,
            err_col,
        ]);
    }
    rows
}

fn build_client_rows(clients: &[ClientStatusView], now: i64) -> Vec<Vec<String>> {
    let mut rows = vec![vec![
        "CLIENT ID".to_owned(),
        "CLIENT NAME".to_owned(),
        "RELAY".to_owned(),
        "STATE".to_owned(),
        "STREAMS".to_owned(),
        "SINCE / LAST SEEN".to_owned(),
    ]];
    for client in clients {
        let time_col = format_client_time(client.connected_since, client.last_seen, now);
        rows.push(vec![
            client.client_id.to_string(),
            client.client_name.clone(),
            client.relay_url.to_string(),
            client.state.clone(),
            client.active_streams.to_string(),
            time_col,
        ]);
    }
    rows
}

fn write_aligned_table<W: Write>(out: &mut W, rows: &[Vec<String>]) -> Result<(), HostError> {
    let Some(header) = rows.first() else {
        return Ok(());
    };
    let widths = compute_column_widths(rows, header.len());
    for row in rows {
        writeln!(out, "{}", format_table_row(row, &widths))?;
    }
    Ok(())
}

fn compute_column_widths(rows: &[Vec<String>], col_count: usize) -> Vec<usize> {
    let mut widths = vec![0_usize; col_count];
    for row in rows {
        for (slot, cell) in widths.iter_mut().zip(row.iter()) {
            *slot = (*slot).max(cell.len());
        }
    }
    widths
}

fn format_table_row(row: &[String], widths: &[usize]) -> String {
    let mut line = String::new();
    let last_idx = row.len().saturating_sub(1);
    for (idx, cell) in row.iter().enumerate() {
        if idx > 0 {
            line.push_str("  ");
        }
        line.push_str(cell);
        let pad = if idx == last_idx {
            0
        } else {
            widths
                .get(idx)
                .copied()
                .unwrap_or(0)
                .saturating_sub(cell.len())
        };
        line.extend(std::iter::repeat_n(' ', pad));
    }
    line
}

fn format_pending_cell(count: usize, next_exp: Option<i64>, now: i64) -> String {
    if count == 0 {
        return "0".to_owned();
    }
    next_exp.map_or_else(
        || count.to_string(),
        |exp| format!("{count} ({} left)", format_remaining_ttl(exp - now)),
    )
}

fn format_remaining_ttl(delta_secs: i64) -> String {
    let secs = delta_secs.max(0);
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = (secs + 59) / 60;
    format!("{mins}m")
}

fn format_client_time(connected_since: Option<i64>, last_seen: Option<i64>, now: i64) -> String {
    if let Some(ts) = connected_since {
        return format_timestamp_hm(ts);
    }
    if let Some(ts) = last_seen {
        return format!("last seen {}", format_age(now - ts));
    }
    "-".to_owned()
}

fn format_timestamp_hm(ts: i64) -> String {
    let Ok(dt) = OffsetDateTime::from_unix_timestamp(ts) else {
        return "-".to_owned();
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}

fn format_age(delta_secs: i64) -> String {
    let secs = delta_secs.max(0);
    if secs < 60 {
        return format!("{secs}s ago");
    }
    if secs < 3600 {
        return format!("{}m ago", secs / 60);
    }
    if secs < 86_400 {
        return format!("{}h ago", secs / 3600);
    }
    format!("{}d ago", secs / 86_400)
}

pub async fn run_host_revoke(
    config: &HostCliConfig,
    args: HostRevokeArgs,
) -> Result<(), HostError> {
    let mut stdout = io::stdout();
    run_host_revoke_to(config, args, &mut stdout).await
}

pub async fn run_host_revoke_to<W: Write + Send>(
    config: &HostCliConfig,
    args: HostRevokeArgs,
    out: &mut W,
) -> Result<(), HostError> {
    config.validate()?;
    let request = build_revoke_request(&args)?;
    match send_request(&config.socket_path, &request, config.ipc_timeout).await {
        Ok(HostDaemonResponse::RevokeOk {
            revoked_clients,
            revoked_relays,
            revoked_codes,
        }) => {
            writeln!(
                out,
                "Revoked {revoked_clients} client(s), {revoked_relays} relay(s), {revoked_codes} pending code(s)"
            )?;
            out.flush()?;
            Ok(())
        }
        Ok(HostDaemonResponse::Error { code, message }) => {
            Err(HostError::from_daemon_error(code, message))
        }
        Ok(_) => Err(HostError::Daemon(
            "unexpected daemon response to revoke".to_owned(),
        )),
        Err(err) if is_daemon_unreachable(&err) => {
            let (clients, relays) = apply_offline_revoke(config, &request)?;
            writeln!(
                out,
                "Revoked offline: {clients} client(s), {relays} relay(s) (will sync on next daemon reconnect)"
            )?;
            out.flush()?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn build_revoke_request(args: &HostRevokeArgs) -> Result<HostDaemonRequest, HostError> {
    if args.all {
        if args.client_id.is_some() || args.relay_url.is_some() || args.codes {
            return Err(HostError::InvalidConfig(
                "--all cannot be combined with CLIENT_ID, --relay, or --codes".to_owned(),
            ));
        }
        return Ok(HostDaemonRequest::RevokeAll);
    }
    if args.codes {
        if args.client_id.is_some() {
            return Err(HostError::InvalidConfig(
                "--codes cannot be combined with CLIENT_ID".to_owned(),
            ));
        }
        let relay_url = args.relay_url.as_deref().map(RelayUrl::parse).transpose()?;
        return Ok(HostDaemonRequest::RevokeCodes { relay_url });
    }
    if let Some(raw_client) = args.client_id.as_deref() {
        if args.relay_url.is_some() {
            return Err(HostError::InvalidConfig(
                "CLIENT_ID cannot be combined with --relay".to_owned(),
            ));
        }
        let client_id = ClientId::parse(raw_client)?;
        return Ok(HostDaemonRequest::RevokeClient { client_id });
    }
    if let Some(raw_relay) = args.relay_url.as_deref() {
        let relay_url = RelayUrl::parse(raw_relay)?;
        return Ok(HostDaemonRequest::RevokeRelay { relay_url });
    }
    Err(HostError::InvalidConfig(
        "specify CLIENT_ID, --relay <RELAY_URL>, --codes, or --all".to_owned(),
    ))
}

fn apply_offline_revoke(
    config: &HostCliConfig,
    request: &HostDaemonRequest,
) -> Result<(usize, usize), HostError> {
    let mut relays_file = RelaysFile::load_or_empty(&config.config_dir)?;
    match request {
        HostDaemonRequest::RevokeClient { client_id } => {
            let removed = relays_file
                .relays
                .values_mut()
                .filter_map(|entry| entry.clients.remove(client_id))
                .count();
            if removed > 0 {
                relays_file.save(&config.config_dir)?;
            }
            Ok((removed, 0))
        }
        HostDaemonRequest::RevokeRelay { relay_url } => {
            let Some(entry) = relays_file.relays.remove(relay_url) else {
                return Ok((0, 0));
            };
            relays_file.save(&config.config_dir)?;
            Ok((entry.clients.len(), 1))
        }
        HostDaemonRequest::RevokeAll => {
            let relay_count = relays_file.relays.len();
            let client_count: usize = relays_file
                .relays
                .values()
                .map(|entry| entry.clients.len())
                .sum();
            if relay_count > 0 {
                relays_file.relays.clear();
                relays_file.save(&config.config_dir)?;
            }
            Ok((client_count, relay_count))
        }
        HostDaemonRequest::RevokeCodes { .. }
        | HostDaemonRequest::Ping
        | HostDaemonRequest::GetRelay { .. }
        | HostDaemonRequest::Login { .. }
        | HostDaemonRequest::Rename { .. }
        | HostDaemonRequest::Status
        | HostDaemonRequest::Shutdown => Ok((0, 0)),
    }
}

pub async fn run_host_stop(config: &HostCliConfig) -> Result<(), HostError> {
    let mut stdout = io::stdout();
    run_host_stop_to(config, &mut stdout).await
}

pub async fn run_host_stop_to<W: Write + Send>(
    config: &HostCliConfig,
    out: &mut W,
) -> Result<(), HostError> {
    config.validate()?;
    match send_request(
        &config.socket_path,
        &HostDaemonRequest::Shutdown,
        config.ipc_timeout,
    )
    .await
    {
        Ok(HostDaemonResponse::ShutdownOk) => {
            wait_for_daemon_exit(config).await;
            writeln!(out, "Host daemon stopped")?;
            out.flush()?;
            Ok(())
        }
        Ok(HostDaemonResponse::Error { code, message }) => {
            Err(HostError::from_daemon_error(code, message))
        }
        Ok(_) => Err(HostError::Daemon(
            "unexpected daemon response to shutdown".to_owned(),
        )),
        Err(err) if is_daemon_unreachable(&err) => {
            writeln!(out, "Host daemon is not running")?;
            out.flush()?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn wait_for_daemon_exit(config: &HostCliConfig) {
    let deadline = tokio::time::Instant::now() + config.daemon_start_timeout;
    let quick = std::time::Duration::from_millis(150);
    while tokio::time::Instant::now() < deadline {
        let down = !crate::ipc_client::ping_daemon(&config.socket_path, quick).await;
        if down && let Ok(lock) = herdr_relay_core::ipc::acquire_daemon_lock(&config.socket_path) {
            drop(lock);
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
}

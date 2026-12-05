use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, CommandFactory as _, Parser, Subcommand};
use herdr_relay_connect::{
    ConnectConfig, run_connect_add, run_connect_dial, run_connect_rename, run_connect_rm,
    run_connect_status,
};
use herdr_relay_core::logging::{LogConfig, env_flag_true};
use herdr_relay_core::storage::{
    config_dir, connect_log_path, daemon_socket_path, host_log_path, relay_log_path, state_dir,
};
use herdr_relay_core::types::{BindingId, SecretString, SpkiFingerprint};
use herdr_relay_core::ws::{WsHeartbeatConfig, WsLimits};
use herdr_relay_host::cli::{
    run_host_login, run_host_rename, run_host_revoke, run_host_status, run_host_stop,
};
use herdr_relay_host::config::{
    HostCliConfig, HostDaemonConfig, HostLoginArgs, HostRenameArgs, HostRevokeArgs, HostStatusArgs,
};
use herdr_relay_host::daemon::run_daemon_until_signal;
use herdr_relay_server::{
    RateLimitConfig, RelayConfig, RelayTlsMode, default_service_config, default_service_target,
    disable_relay_service, enable_relay_service, format_disable_output, format_enable_output,
    format_service_status, query_relay_service_status, run_serve,
};

const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8787";
const DEFAULT_CODE_TTL: Duration = Duration::from_secs(600);
const DEFAULT_UNCOMMITTED_PAIR_TTL: Duration = Duration::from_secs(30);
const DEFAULT_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_PONG_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_RECONNECT_INITIAL: Duration = Duration::from_secs(1);
const DEFAULT_RECONNECT_MAX: Duration = Duration::from_secs(15);
const DEFAULT_MAX_WS_FRAME_BYTES: usize = 128 * 1024;
const DEFAULT_STREAM_BUFFER_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_PENDING_CODES_PER_HOST: usize = 10;
const DEFAULT_PAIR_PER_IP_PER_MIN: u32 = 10;
const DEFAULT_PAIR_FAILURES_PER_HOST_PER_MIN: u32 = 20;
const DEFAULT_PAIR_FAILURES_GLOBAL_PER_MIN: u32 = 60;
const DEFAULT_REGISTER_FAILURES_PER_IP_PER_MIN: u32 = 10;
const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_CERT_RENEW_BEFORE_SECS: i64 = 30 * 86_400;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_IPC_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_DAEMON_START_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_PAIR_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_UNBIND_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_LOG_MAX_FILES: usize = 5;
const ENV_LOG_NO_STDERR: &str = "HERDR_RELAY_LOG_NO_STDERR";
const ENV_PING_INTERVAL_MS: &str = "HERDR_RELAY_PING_INTERVAL_MS";
const ENV_PONG_TIMEOUT_MS: &str = "HERDR_RELAY_PONG_TIMEOUT_MS";
const ENV_RECONNECT_INITIAL_MS: &str = "HERDR_RELAY_RECONNECT_INITIAL_MS";
const ENV_RECONNECT_MAX_MS: &str = "HERDR_RELAY_RECONNECT_MAX_MS";
const ENV_STREAM_TIMEOUT_MS: &str = "HERDR_RELAY_STREAM_TIMEOUT_MS";
const DIAL_ERROR_EXIT_CODE: u8 = 255;

#[derive(Debug, Parser)]
#[command(
    name = "herdr-relay",
    version,
    about = "End-to-end encrypted WSS relay for herdr-core (hc)"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    #[command(about = "Run the WSS relay server")]
    Serve(ServeArgs),
    #[command(about = "Manage the persistent relay background service")]
    Relay(RelayArgs),
    #[command(about = "Manage host relay connections and daemon")]
    Host(HostArgs),
    #[command(about = "Pair and manage remote hosts on the controller")]
    Connect(ConnectArgs),
}

#[derive(Debug, Args)]
struct RelayArgs {
    #[command(subcommand)]
    command: RelayCommand,
}

#[derive(Debug, Subcommand)]
enum RelayCommand {
    #[command(about = "Install and start the persistent relay service")]
    Enable(ServeArgs),
    #[command(about = "Stop and remove the persistent relay service")]
    Disable,
    #[command(about = "Show persistent relay service status")]
    Status(RelayStatusCliArgs),
}

#[derive(Debug, Args)]
struct RelayStatusCliArgs {
    #[arg(long, help = "Output status as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(
        long,
        value_name = "ADDR",
        default_value = DEFAULT_LISTEN_ADDR,
        help = "Address to listen on"
    )]
    listen: SocketAddr,
    #[arg(
        long,
        value_name = "TOKEN",
        env = "HERDR_RELAY_TOKEN",
        hide_env_values = true,
        help = "Fixed host registration access token (auto-generated if omitted)"
    )]
    token: Option<String>,
    #[arg(
        long,
        value_name = "PATH",
        requires = "tls_key",
        conflicts_with = "no_tls",
        help = "Custom PEM certificate path (requires --tls-key)"
    )]
    tls_cert: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        requires = "tls_cert",
        conflicts_with = "no_tls",
        help = "Custom PEM private key path (requires --tls-cert)"
    )]
    tls_key: Option<PathBuf>,
    #[arg(
        long,
        help = "Disable TLS for local reverse-proxy termination (loopback only)"
    )]
    no_tls: bool,
}

#[derive(Debug, Args)]
struct HostArgs {
    #[command(subcommand)]
    command: HostCommand,
}

#[derive(Debug, Subcommand)]
enum HostCommand {
    #[command(about = "Connect to a relay and issue a one-time pairing string")]
    Login(HostLoginCliArgs),
    #[command(about = "Rename this host and sync connected relays")]
    Rename(HostRenameCliArgs),
    #[command(about = "Show connected relays and authorized clients")]
    Status(HostStatusCliArgs),
    #[command(about = "Revoke client authorizations, relays, or pending pairing codes")]
    Revoke(HostRevokeCliArgs),
    #[command(about = "Stop the running host background daemon")]
    Stop,
    #[command(about = "Run the host background daemon in the foreground")]
    Daemon,
}

#[derive(Debug, Args)]
struct HostLoginCliArgs {
    #[arg(value_name = "RELAY_URL", help = "Relay wss:// URL")]
    relay_url: String,
    #[arg(
        long,
        value_name = "TOKEN",
        env = "HERDR_RELAY_TOKEN",
        hide_env_values = true,
        help = "Relay access token (prompted on first login if omitted)"
    )]
    token: Option<String>,
    #[arg(
        long,
        value_name = "NAME",
        help = "Custom host display name (defaults to local hostname)"
    )]
    name: Option<String>,
    #[arg(
        long,
        value_name = "SHA256_HEX",
        env = "HERDR_RELAY_TRUST_FP",
        help = "Pin the relay SPKI SHA-256 fingerprint non-interactively"
    )]
    trust_fp: Option<String>,
    #[arg(long, help = "Output pairing result as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct HostRenameCliArgs {
    #[arg(value_name = "NEW_NAME", help = "New host name")]
    name: String,
    #[arg(long, help = "Output rename result as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct HostStatusCliArgs {
    #[arg(long, help = "Output status as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct HostRevokeCliArgs {
    #[arg(value_name = "CLIENT_ID", help = "Client ID to revoke")]
    client_id: Option<String>,
    #[arg(
        long,
        value_name = "RELAY_URL",
        help = "Disconnect and revoke a relay and all of its clients"
    )]
    relay: Option<String>,
    #[arg(long, help = "Invalidate all pending pairing codes")]
    codes: bool,
    #[arg(long, help = "Revoke all relays and client authorizations")]
    all: bool,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    #[command(subcommand)]
    command: ConnectCommand,
}

#[derive(Debug, Subcommand)]
enum ConnectCommand {
    #[command(about = "Pair with a host using a one-time Base62 pairing string")]
    Add(ConnectAddCliArgs),
    #[command(about = "Show relay-managed machines and hc connection states")]
    Status(ConnectStatusCliArgs),
    #[command(about = "Rename a relay-managed machine in hc and local bindings")]
    Rename(ConnectRenameCliArgs),
    #[command(about = "Remove a relay-managed machine binding")]
    Rm(ConnectRmCliArgs),
    #[command(hide = true, about = "Internal E2EE stream dialer invoked by hc --via")]
    Dial(ConnectDialCliArgs),
}

#[derive(Debug, Args)]
struct ConnectAddCliArgs {
    #[arg(value_name = "PAIRING_STRING", help = "One-time Base62 pairing string")]
    pairing_string: String,
    #[arg(long, value_name = "NAME", help = "Local machine name override")]
    name: Option<String>,
    #[arg(
        long,
        help = "Replace credentials in place when the machine name already exists"
    )]
    replace: bool,
    #[arg(long, help = "Output binding result as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct ConnectStatusCliArgs {
    #[arg(long, help = "Output status as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct ConnectRenameCliArgs {
    #[arg(value_name = "OLD_NAME", help = "Existing machine name")]
    old_name: String,
    #[arg(value_name = "NEW_NAME", help = "New machine name")]
    new_name: String,
    #[arg(long, help = "Output rename result as JSON")]
    json: bool,
}

#[derive(Debug, Args)]
struct ConnectRmCliArgs {
    #[arg(value_name = "NAME", help = "Machine name to remove")]
    name: String,
}

#[derive(Debug, Args)]
struct ConnectDialCliArgs {
    #[arg(value_name = "BINDING_ID", help = "Local binding ID")]
    binding_id: String,
    #[arg(
        value_name = "REMOTE_CMD",
        allow_hyphen_values = true,
        help = "Remote command passed by hc --via"
    )]
    remote_cmd: Option<String>,
}

pub fn command() -> clap::Command {
    Cli::command()
}

pub async fn run() -> ExitCode {
    let parsed = Cli::parse();
    dispatch(parsed).await
}

async fn dispatch(cli: Cli) -> ExitCode {
    match cli.command {
        TopCommand::Serve(args) => finish(execute_serve(args).await),
        TopCommand::Relay(args) => finish(execute_relay(args)),
        TopCommand::Host(args) => finish(execute_host(args).await),
        TopCommand::Connect(args) => execute_connect(args).await,
    }
}

fn finish(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn env_duration_ms(name: &str, default: Duration, min_ms: u64, max_ms: u64) -> Duration {
    let Ok(raw) = std::env::var(name) else {
        return default;
    };
    let Ok(parsed) = raw.trim().parse::<u64>() else {
        return default;
    };
    Duration::from_millis(parsed.clamp(min_ms, max_ms))
}

fn default_heartbeat() -> WsHeartbeatConfig {
    let ping_interval = env_duration_ms(ENV_PING_INTERVAL_MS, DEFAULT_PING_INTERVAL, 200, 120_000);
    let pong_timeout = env_duration_ms(ENV_PONG_TIMEOUT_MS, DEFAULT_PONG_TIMEOUT, 200, 120_000);
    WsHeartbeatConfig::new(ping_interval, pong_timeout)
}

fn default_ws_limits() -> WsLimits {
    WsLimits::new(DEFAULT_MAX_WS_FRAME_BYTES, DEFAULT_MAX_WS_FRAME_BYTES)
}

fn resolve_self_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("failed to resolve current executable: {err}"))?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

fn resolve_hc_bin() -> PathBuf {
    if let Ok(raw) = std::env::var("HERDR_RELAY_HC_BIN")
        && !raw.is_empty()
    {
        return PathBuf::from(raw);
    }
    PathBuf::from("hc")
}

fn build_log_config(path: PathBuf, mirror_stderr: bool) -> LogConfig {
    LogConfig {
        path,
        max_bytes: DEFAULT_LOG_MAX_BYTES,
        max_files: DEFAULT_LOG_MAX_FILES,
        mirror_stderr,
    }
}

fn resolve_tls_mode(
    no_tls: bool,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
) -> RelayTlsMode {
    if no_tls {
        return RelayTlsMode::NoTls;
    }
    if let (Some(cert_path), Some(key_path)) = (tls_cert, tls_key) {
        return RelayTlsMode::Custom {
            cert_path,
            key_path,
        };
    }
    RelayTlsMode::Auto
}

fn build_relay_config(args: ServeArgs) -> Result<RelayConfig, String> {
    let dir = state_dir().map_err(|err| err.to_string())?;
    let tls_mode = resolve_tls_mode(args.no_tls, args.tls_cert, args.tls_key);
    let log = build_log_config(relay_log_path(&dir), !env_flag_true(ENV_LOG_NO_STDERR));

    Ok(RelayConfig {
        listen_addr: args.listen,
        state_dir: dir,
        access_token_override: args.token.map(SecretString::new),
        tls_mode,
        code_ttl: DEFAULT_CODE_TTL,
        uncommitted_pair_ttl: DEFAULT_UNCOMMITTED_PAIR_TTL,
        stream_timeout: env_duration_ms(
            ENV_STREAM_TIMEOUT_MS,
            DEFAULT_STREAM_TIMEOUT,
            500,
            120_000,
        ),
        heartbeat: default_heartbeat(),
        max_ws_frame_bytes: DEFAULT_MAX_WS_FRAME_BYTES,
        stream_buffer_bytes: DEFAULT_STREAM_BUFFER_BYTES,
        max_pending_codes_per_host: DEFAULT_MAX_PENDING_CODES_PER_HOST,
        rate_limits: RateLimitConfig {
            pair_per_ip_per_min: DEFAULT_PAIR_PER_IP_PER_MIN,
            pair_failures_per_host_per_min: DEFAULT_PAIR_FAILURES_PER_HOST_PER_MIN,
            pair_failures_global_per_min: DEFAULT_PAIR_FAILURES_GLOBAL_PER_MIN,
            register_failures_per_ip_per_min: DEFAULT_REGISTER_FAILURES_PER_IP_PER_MIN,
            window: DEFAULT_RATE_LIMIT_WINDOW,
        },
        cert_renew_before_secs: DEFAULT_CERT_RENEW_BEFORE_SECS,
        log,
    })
}

fn build_host_cli_config() -> Result<HostCliConfig, String> {
    let dir = config_dir().map_err(|err| err.to_string())?;
    let state = state_dir().map_err(|err| err.to_string())?;
    let socket_path = daemon_socket_path(&dir);
    let self_exe = resolve_self_exe()?;
    Ok(HostCliConfig {
        config_dir: dir,
        socket_path,
        log_path: host_log_path(&state),
        connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        ipc_timeout: DEFAULT_IPC_TIMEOUT,
        daemon_start_timeout: DEFAULT_DAEMON_START_TIMEOUT,
        self_exe,
    })
}

fn build_host_daemon_config() -> Result<HostDaemonConfig, String> {
    let dir = config_dir().map_err(|err| err.to_string())?;
    let state = state_dir().map_err(|err| err.to_string())?;
    let socket_path = daemon_socket_path(&dir);
    let log = build_log_config(host_log_path(&state), !env_flag_true(ENV_LOG_NO_STDERR));
    let reconnect_initial = env_duration_ms(
        ENV_RECONNECT_INITIAL_MS,
        DEFAULT_RECONNECT_INITIAL,
        50,
        60_000,
    );
    let reconnect_max = env_duration_ms(ENV_RECONNECT_MAX_MS, DEFAULT_RECONNECT_MAX, 200, 300_000)
        .max(reconnect_initial);
    Ok(HostDaemonConfig {
        config_dir: dir,
        socket_path,
        log,
        connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        heartbeat: default_heartbeat(),
        reconnect_initial,
        reconnect_max,
        ws_limits: default_ws_limits(),
        pair_handshake_timeout: DEFAULT_PAIR_TIMEOUT,
        pair_commit_timeout: DEFAULT_PAIR_TIMEOUT,
        hc_bin: resolve_hc_bin(),
    })
}

fn build_connect_config() -> Result<ConnectConfig, String> {
    let dir = config_dir().map_err(|err| err.to_string())?;
    let state = state_dir().map_err(|err| err.to_string())?;
    let self_exe = resolve_self_exe()?;
    let log = build_log_config(connect_log_path(&state), false);
    Ok(ConnectConfig {
        config_dir: dir,
        hc_bin: resolve_hc_bin(),
        self_exe,
        connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        heartbeat: default_heartbeat(),
        ws_limits: default_ws_limits(),
        pair_timeout: DEFAULT_PAIR_TIMEOUT,
        unbind_timeout: DEFAULT_UNBIND_TIMEOUT,
        log,
    })
}

async fn execute_serve(args: ServeArgs) -> Result<(), String> {
    let config = build_relay_config(args)?;
    run_serve(config).await.map_err(|err| err.to_string())
}

fn execute_relay(args: RelayArgs) -> Result<(), String> {
    match args.command {
        RelayCommand::Enable(serve_args) => execute_relay_enable(serve_args),
        RelayCommand::Disable => execute_relay_disable(),
        RelayCommand::Status(status_args) => execute_relay_status(status_args.json),
    }
}

fn execute_relay_enable(args: ServeArgs) -> Result<(), String> {
    let dir = state_dir().map_err(|err| err.to_string())?;
    let exe_path = resolve_self_exe()?;
    let tls_mode = resolve_tls_mode(args.no_tls, args.tls_cert, args.tls_key);
    let cfg = default_service_config(
        dir,
        exe_path,
        args.listen,
        tls_mode,
        args.token.map(SecretString::new),
        DEFAULT_CERT_RENEW_BEFORE_SECS,
    )
    .map_err(|err| err.to_string())?;
    let status = enable_relay_service(&cfg).map_err(|err| err.to_string())?;
    println!("{}", format_enable_output(&status));
    Ok(())
}

fn execute_relay_disable() -> Result<(), String> {
    let dir = state_dir().map_err(|err| err.to_string())?;
    let target = default_service_target(dir).map_err(|err| err.to_string())?;
    let status = disable_relay_service(&target).map_err(|err| err.to_string())?;
    println!("{}", format_disable_output(&status));
    Ok(())
}

fn execute_relay_status(json: bool) -> Result<(), String> {
    let dir = state_dir().map_err(|err| err.to_string())?;
    let target = default_service_target(dir).map_err(|err| err.to_string())?;
    let status = query_relay_service_status(&target).map_err(|err| err.to_string())?;
    if json {
        let text = serde_json::to_string_pretty(&status).map_err(|err| err.to_string())?;
        println!("{text}");
    } else {
        println!("{}", format_service_status(&status));
    }
    Ok(())
}

async fn execute_host_login(login: HostLoginCliArgs) -> Result<(), String> {
    let config = build_host_cli_config()?;
    let trust_fp = login
        .trust_fp
        .as_deref()
        .map(SpkiFingerprint::parse_hex)
        .transpose()
        .map_err(|err| err.to_string())?;
    let request = HostLoginArgs {
        relay_url: login.relay_url,
        access_token: login.token.map(SecretString::new),
        name: login.name,
        trust_fp,
        json: login.json,
    };
    run_host_login(&config, request)
        .await
        .map_err(|err| err.to_string())
}

async fn execute_host(args: HostArgs) -> Result<(), String> {
    match args.command {
        HostCommand::Login(login) => execute_host_login(login).await,
        HostCommand::Rename(rename) => {
            let config = build_host_cli_config()?;
            let request = HostRenameArgs {
                name: rename.name,
                json: rename.json,
            };
            run_host_rename(&config, request)
                .await
                .map_err(|err| err.to_string())
        }
        HostCommand::Status(status) => {
            let config = build_host_cli_config()?;
            let request = HostStatusArgs { json: status.json };
            run_host_status(&config, request)
                .await
                .map_err(|err| err.to_string())
        }
        HostCommand::Revoke(revoke) => {
            let config = build_host_cli_config()?;
            let request = HostRevokeArgs {
                client_id: revoke.client_id,
                relay_url: revoke.relay,
                codes: revoke.codes,
                all: revoke.all,
            };
            run_host_revoke(&config, request)
                .await
                .map_err(|err| err.to_string())
        }
        HostCommand::Stop => {
            let config = build_host_cli_config()?;
            run_host_stop(&config).await.map_err(|err| err.to_string())
        }
        HostCommand::Daemon => {
            let config = build_host_daemon_config()?;
            run_daemon_until_signal(config)
                .await
                .map_err(|err| err.to_string())
        }
    }
}

async fn execute_connect(args: ConnectArgs) -> ExitCode {
    match args.command {
        ConnectCommand::Dial(dial) => execute_connect_dial(dial).await,
        ConnectCommand::Add(add) => finish(execute_connect_add(add).await),
        ConnectCommand::Status(status) => finish(execute_connect_status(status).await),
        ConnectCommand::Rename(rename) => finish(execute_connect_rename(rename).await),
        ConnectCommand::Rm(rm) => finish(execute_connect_rm(rm).await),
    }
}

async fn execute_connect_add(args: ConnectAddCliArgs) -> Result<(), String> {
    let config = build_connect_config()?;
    let output = run_connect_add(
        &config,
        &args.pairing_string,
        args.name,
        args.replace,
        args.json,
    )
    .await
    .map_err(|err| err.to_string())?;
    println!("{output}");
    Ok(())
}

async fn execute_connect_status(args: ConnectStatusCliArgs) -> Result<(), String> {
    let config = build_connect_config()?;
    let output = run_connect_status(&config, args.json)
        .await
        .map_err(|err| err.to_string())?;
    println!("{output}");
    Ok(())
}

async fn execute_connect_rename(args: ConnectRenameCliArgs) -> Result<(), String> {
    let config = build_connect_config()?;
    let output = run_connect_rename(&config, &args.old_name, &args.new_name, args.json)
        .await
        .map_err(|err| err.to_string())?;
    println!("{output}");
    Ok(())
}

async fn execute_connect_rm(args: ConnectRmCliArgs) -> Result<(), String> {
    let config = build_connect_config()?;
    let removed = run_connect_rm(&config, &args.name)
        .await
        .map_err(|err| err.to_string())?;
    println!("Removed machine '{}'", removed.name);
    Ok(())
}

async fn execute_connect_dial(args: ConnectDialCliArgs) -> ExitCode {
    let config = match build_connect_config() {
        Ok(cfg) => cfg,
        Err(message) => {
            eprintln!("herdr-relay connect dial: {message}");
            return ExitCode::from(DIAL_ERROR_EXIT_CODE);
        }
    };
    let binding_id = match BindingId::parse(&args.binding_id) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("herdr-relay connect dial: invalid binding id: {err}");
            return ExitCode::from(DIAL_ERROR_EXIT_CODE);
        }
    };
    run_connect_dial(&config, &binding_id, args.remote_cmd).await
}

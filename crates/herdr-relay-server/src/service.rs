pub mod launchd;
pub mod systemd;

use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use herdr_relay_core::storage::{
    ensure_dir_0700, relay_access_token_path, relay_log_path, write_atomic_0600,
};
use herdr_relay_core::types::{SecretString, SpkiFingerprint, opt_spki_fingerprint};
use serde::{Deserialize, Serialize};

use crate::config::RelayTlsMode;
use crate::error::ServerError;
use crate::tls_mgr;

pub const SYSTEMD_SERVICE_NAME: &str = "herdr-relay.service";
pub const LAUNCHD_DEFAULT_LABEL: &str = "dev.herdr.relay";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceScope {
    System,
    User,
}

impl ServiceScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
        }
    }
}

impl fmt::Display for ServiceScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct RelayServiceConfig {
    pub scope: ServiceScope,
    pub label: String,
    pub unit_dir: PathBuf,
    pub state_dir: PathBuf,
    pub exe_path: PathBuf,
    pub listen_addr: SocketAddr,
    pub tls_mode: RelayTlsMode,
    pub access_token_override: Option<SecretString>,
    pub cert_renew_before_secs: i64,
    pub launchd_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayServiceTarget {
    pub scope: ServiceScope,
    pub label: String,
    pub unit_dir: PathBuf,
    pub state_dir: PathBuf,
    pub launchd_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayServiceStatus {
    pub platform: String,
    pub scope: ServiceScope,
    pub service_name: String,
    pub unit_path: PathBuf,
    pub installed: bool,
    pub enabled: bool,
    pub running: bool,
    pub state: String,
    pub pid: Option<u32>,
    pub state_dir: PathBuf,
    pub log_file: PathBuf,
    pub access_token_file: PathBuf,
    #[serde(with = "opt_spki_fingerprint")]
    pub spki_fp: Option<SpkiFingerprint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linger_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRelayService {
    pub state_dir: PathBuf,
    pub exe_path: PathBuf,
    pub tls_mode: RelayTlsMode,
    pub access_token_file: PathBuf,
    pub log_file: PathBuf,
    pub spki_fp: Option<SpkiFingerprint>,
}

pub fn default_service_target(state_dir: PathBuf) -> Result<RelayServiceTarget, ServerError> {
    #[cfg(target_os = "linux")]
    {
        systemd::default_target(state_dir)
    }
    #[cfg(target_os = "macos")]
    {
        launchd::default_target(state_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = state_dir;
        Err(unsupported_platform("service"))
    }
}

pub fn default_service_config(
    state_dir: PathBuf,
    exe_path: PathBuf,
    listen_addr: SocketAddr,
    tls_mode: RelayTlsMode,
    access_token_override: Option<SecretString>,
    cert_renew_before_secs: i64,
) -> Result<RelayServiceConfig, ServerError> {
    let target = default_service_target(state_dir)?;
    Ok(RelayServiceConfig {
        scope: target.scope,
        label: target.label,
        unit_dir: target.unit_dir,
        state_dir: target.state_dir,
        exe_path,
        listen_addr,
        tls_mode,
        access_token_override,
        cert_renew_before_secs,
        launchd_domain: target.launchd_domain,
    })
}

pub fn prepare_relay_service_state(
    config: &RelayServiceConfig,
) -> Result<PreparedRelayService, ServerError> {
    validate_service_config(config)?;

    let abs_exe = canonicalize_required(&config.exe_path, "executable path")?;
    ensure_dir_0700(&config.state_dir)?;
    let abs_state_dir = canonicalize_required(&config.state_dir, "state directory")?;
    let resolved_tls_mode = canonicalize_tls_mode(&config.tls_mode)?;

    let loaded_tls = tls_mgr::prepare_tls(
        &resolved_tls_mode,
        &abs_state_dir,
        config.listen_addr,
        config.cert_renew_before_secs,
        None,
    )?;

    let access_token_file =
        persist_service_access_token(&abs_state_dir, config.access_token_override.as_ref())?;

    Ok(PreparedRelayService {
        log_file: relay_log_path(&abs_state_dir),
        state_dir: abs_state_dir,
        exe_path: abs_exe,
        tls_mode: resolved_tls_mode,
        access_token_file,
        spki_fp: loaded_tls.spki_fp,
    })
}

pub fn enable_relay_service(
    config: &RelayServiceConfig,
) -> Result<RelayServiceStatus, ServerError> {
    #[cfg(target_os = "linux")]
    {
        systemd::enable(config)
    }
    #[cfg(target_os = "macos")]
    {
        launchd::enable(config)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = config;
        Err(unsupported_platform("enable"))
    }
}

pub fn disable_relay_service(
    target: &RelayServiceTarget,
) -> Result<RelayServiceStatus, ServerError> {
    #[cfg(target_os = "linux")]
    {
        systemd::disable(target)
    }
    #[cfg(target_os = "macos")]
    {
        launchd::disable(target)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = target;
        Err(unsupported_platform("disable"))
    }
}

pub fn query_relay_service_status(
    target: &RelayServiceTarget,
) -> Result<RelayServiceStatus, ServerError> {
    #[cfg(target_os = "linux")]
    {
        systemd::status(target)
    }
    #[cfg(target_os = "macos")]
    {
        launchd::status(target)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = target;
        Err(unsupported_platform("status"))
    }
}

pub fn format_enable_output(status: &RelayServiceStatus) -> String {
    let mut lines = Vec::with_capacity(7);
    lines.push(format!(
        "Enabled relay service: {} ({}, {})",
        status.service_name, status.platform, status.scope
    ));
    lines.push(format_state_line(&status.state, status.pid));
    lines.push(format!("Unit file: {}", status.unit_path.display()));
    if let Some(fp) = status.spki_fp {
        lines.push(format!("TLS SPKI SHA-256: {fp}"));
    }
    lines.push(format!(
        "Host AccessToken: <saved at {}>",
        status.access_token_file.display()
    ));
    lines.push(format!("Log file: {}", status.log_file.display()));
    if let Some(hint) = &status.linger_hint {
        lines.push(format!(
            "Hint: user services stop on logout unless linger is enabled: {hint}"
        ));
    }
    lines.join("\n")
}

pub fn format_disable_output(status: &RelayServiceStatus) -> String {
    if status.state == "not_installed" {
        return format!(
            "Relay service {} is not installed ({})",
            status.service_name,
            status.unit_path.display()
        );
    }
    format!(
        "Disabled and removed relay service: {} ({})",
        status.service_name,
        status.unit_path.display()
    )
}

pub fn format_service_status(status: &RelayServiceStatus) -> String {
    let mut lines = Vec::with_capacity(11);
    lines.push(format!(
        "Service: {} ({}, {})",
        status.service_name, status.platform, status.scope
    ));
    lines.push(format!("Installed: {}", yes_no(status.installed)));
    lines.push(format!("Enabled: {}", yes_no(status.enabled)));
    lines.push(format!("Running: {}", yes_no(status.running)));
    lines.push(format_state_line(&status.state, status.pid));
    lines.push(format!("Unit file: {}", status.unit_path.display()));
    lines.push(format!("State dir: {}", status.state_dir.display()));
    lines.push(format!(
        "Host AccessToken: <saved at {}>",
        status.access_token_file.display()
    ));
    if let Some(fp) = status.spki_fp {
        lines.push(format!("TLS SPKI SHA-256: {fp}"));
    }
    lines.push(format!("Log file: {}", status.log_file.display()));
    if let Some(hint) = &status.linger_hint {
        lines.push(format!("Hint: {hint}"));
    }
    lines.join("\n")
}

fn format_state_line(state: &str, pid: Option<u32>) -> String {
    pid.map_or_else(
        || format!("State: {state}"),
        |p| format!("State: {state} (pid {p})"),
    )
}

fn yes_no(val: bool) -> &'static str {
    if val { "yes" } else { "no" }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn unsupported_platform(op: &str) -> ServerError {
    ServerError::UnsupportedPlatform(format!(
        "herdr-relay relay {op} is only supported on Linux (systemd) and macOS (launchd)"
    ))
}

fn validate_service_config(config: &RelayServiceConfig) -> Result<(), ServerError> {
    if matches!(config.tls_mode, RelayTlsMode::NoTls) && !config.listen_addr.ip().is_loopback() {
        return Err(ServerError::InvalidConfig(format!(
            "--no-tls requires a loopback listen address, got {}",
            config.listen_addr
        )));
    }
    if config.cert_renew_before_secs < 0 {
        return Err(ServerError::InvalidConfig(
            "cert_renew_before_secs must be non-negative".to_owned(),
        ));
    }
    validate_service_label(&config.label)?;
    if let Some(token) = &config.access_token_override
        && token.is_empty()
    {
        return Err(ServerError::InvalidConfig(
            "access token override must not be empty".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn validate_service_label(label: &str) -> Result<(), ServerError> {
    let invalid = label.is_empty()
        || label
            .chars()
            .any(|ch| matches!(ch, '/' | '\\' | '\0' | '\r' | '\n') || ch.is_control());
    if invalid {
        return Err(ServerError::InvalidConfig(format!(
            "invalid service label '{label}'"
        )));
    }
    Ok(())
}

fn canonicalize_required(path: &Path, label: &str) -> Result<PathBuf, ServerError> {
    fs::canonicalize(path).map_err(|err| {
        ServerError::InvalidConfig(format!(
            "failed to resolve {label} '{}': {err}",
            path.display()
        ))
    })
}

fn canonicalize_tls_mode(tls_mode: &RelayTlsMode) -> Result<RelayTlsMode, ServerError> {
    match tls_mode {
        RelayTlsMode::Auto => Ok(RelayTlsMode::Auto),
        RelayTlsMode::NoTls => Ok(RelayTlsMode::NoTls),
        RelayTlsMode::Custom {
            cert_path,
            key_path,
        } => Ok(RelayTlsMode::Custom {
            cert_path: canonicalize_required(cert_path, "TLS certificate path")?,
            key_path: canonicalize_required(key_path, "TLS private key path")?,
        }),
    }
}

fn persist_service_access_token(
    state_dir: &Path,
    override_token: Option<&SecretString>,
) -> Result<PathBuf, ServerError> {
    let path = relay_access_token_path(state_dir);
    if let Some(token) = override_token {
        let contents = format!("{}\n", token.expose());
        write_atomic_0600(&path, contents.as_bytes())?;
        return Ok(path);
    }
    let _ = tls_mgr::load_or_create_access_token(state_dir, None)?;
    Ok(path)
}

pub(super) fn build_serve_args(
    listen_addr: SocketAddr,
    tls_mode: &RelayTlsMode,
) -> Result<Vec<String>, ServerError> {
    let mut args = vec![
        "serve".to_owned(),
        "--listen".to_owned(),
        listen_addr.to_string(),
    ];
    match tls_mode {
        RelayTlsMode::Auto => {}
        RelayTlsMode::NoTls => {
            args.push("--no-tls".to_owned());
        }
        RelayTlsMode::Custom {
            cert_path,
            key_path,
        } => {
            args.push("--tls-cert".to_owned());
            args.push(path_to_utf8(cert_path, "TLS certificate path")?);
            args.push("--tls-key".to_owned());
            args.push(path_to_utf8(key_path, "TLS private key path")?);
        }
    }
    Ok(args)
}

pub(super) fn path_to_utf8(path: &Path, label: &str) -> Result<String, ServerError> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| ServerError::InvalidConfig(format!("{label} is not valid UTF-8")))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn read_uid_via_id() -> Result<u32, ServerError> {
    let output = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .map_err(|err| ServerError::Service(format!("failed to run /usr/bin/id -u: {err}")))?;
    if !output.status.success() {
        return Err(ServerError::Service(format!(
            "/usr/bin/id -u exited with status {}",
            output.status
        )));
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    raw.trim()
        .parse::<u32>()
        .map_err(|err| ServerError::Service(format!("failed to parse uid '{}': {err}", raw.trim())))
}

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use herdr_relay_core::crypto::random_b64url;
use herdr_relay_core::storage::{
    ensure_dir_0700, now_unix, relay_access_token_path, relay_tls_dir, write_atomic_0600,
};
use herdr_relay_core::tls::{
    build_server_tls_config, cert_not_after_unix, generate_self_signed_cert,
    renew_self_signed_cert, spki_sha256_from_pem,
};
use herdr_relay_core::types::{SecretString, SpkiFingerprint};
use tokio_rustls::TlsAcceptor;

use crate::config::{DEFAULT_CERT_VALIDITY_DAYS, RelayTlsMode};
use crate::error::ServerError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessTokenSource {
    ConfiguredFlagOrEnv,
    SavedFile(PathBuf),
}

pub(crate) struct LoadedTls {
    pub(crate) acceptor: Option<TlsAcceptor>,
    pub(crate) spki_fp: Option<SpkiFingerprint>,
}

pub(crate) fn prepare_tls(
    tls_mode: &RelayTlsMode,
    state_dir: &Path,
    listen_addr: SocketAddr,
    cert_renew_before_secs: i64,
) -> Result<LoadedTls, ServerError> {
    match tls_mode {
        RelayTlsMode::NoTls => {
            if !listen_addr.ip().is_loopback() {
                return Err(ServerError::InvalidConfig(format!(
                    "--no-tls requires a loopback listen address, got {listen_addr}"
                )));
            }
            Ok(LoadedTls {
                acceptor: None,
                spki_fp: None,
            })
        }
        RelayTlsMode::Auto => {
            load_or_generate_auto_tls(state_dir, listen_addr, cert_renew_before_secs)
        }
        RelayTlsMode::Custom {
            cert_path,
            key_path,
        } => load_custom_tls(cert_path, key_path),
    }
}

fn build_auto_sans(listen_addr: SocketAddr) -> Vec<String> {
    let mut sans = vec![
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
        "localhost".to_owned(),
    ];
    let ip = listen_addr.ip();
    if !ip.is_unspecified() {
        let ip_str = ip.to_string();
        if !sans.contains(&ip_str) {
            sans.push(ip_str);
        }
    }
    sans
}

fn load_or_generate_auto_tls(
    state_dir: &Path,
    listen_addr: SocketAddr,
    cert_renew_before_secs: i64,
) -> Result<LoadedTls, ServerError> {
    let tls_dir = relay_tls_dir(state_dir);
    ensure_dir_0700(&tls_dir)?;

    let cert_path = tls_dir.join("cert.pem");
    let key_path = tls_dir.join("key.pem");
    let sans = build_auto_sans(listen_addr);

    let (cert_pem, key_pem, spki_fp) = if cert_path.exists() && key_path.exists() {
        load_or_renew_existing_cert(&cert_path, &key_path, &sans, cert_renew_before_secs)?
    } else {
        let generated = generate_self_signed_cert(&sans, DEFAULT_CERT_VALIDITY_DAYS)?;
        write_atomic_0600(&key_path, generated.key_pem.expose().as_bytes())?;
        write_atomic_0600(&cert_path, generated.cert_pem.as_bytes())?;
        (
            generated.cert_pem.into_bytes(),
            generated.key_pem.expose().as_bytes().to_vec(),
            generated.spki_fp,
        )
    };

    let server_cfg = build_server_tls_config(&cert_pem, &key_pem)?;
    Ok(LoadedTls {
        acceptor: Some(TlsAcceptor::from(Arc::clone(&server_cfg))),
        spki_fp: Some(spki_fp),
    })
}

fn load_or_renew_existing_cert(
    cert_path: &Path,
    key_path: &Path,
    sans: &[String],
    cert_renew_before_secs: i64,
) -> Result<(Vec<u8>, Vec<u8>, SpkiFingerprint), ServerError> {
    let cert_pem = fs::read(cert_path)?;
    let key_pem = fs::read(key_path)?;
    let not_after = cert_not_after_unix(&cert_pem)?;
    let renew_cutoff = now_unix().saturating_add(cert_renew_before_secs);

    if not_after <= renew_cutoff {
        let key_str = std::str::from_utf8(&key_pem).map_err(|err| {
            ServerError::Tls(format!("existing key.pem is not valid UTF-8: {err}"))
        })?;
        // Reuse existing private key so SPKI SHA-256 remains identical across renewals.
        let renewed = renew_self_signed_cert(key_str, sans, DEFAULT_CERT_VALIDITY_DAYS)?;
        write_atomic_0600(cert_path, renewed.cert_pem.as_bytes())?;
        return Ok((renewed.cert_pem.into_bytes(), key_pem, renewed.spki_fp));
    }

    let spki_fp = spki_sha256_from_pem(&cert_pem)?;
    Ok((cert_pem, key_pem, spki_fp))
}

fn load_custom_tls(cert_path: &Path, key_path: &Path) -> Result<LoadedTls, ServerError> {
    let cert_pem = fs::read(cert_path)?;
    let key_pem = fs::read(key_path)?;
    let spki_fp = spki_sha256_from_pem(&cert_pem)?;
    let server_cfg = build_server_tls_config(&cert_pem, &key_pem)?;
    Ok(LoadedTls {
        acceptor: Some(TlsAcceptor::from(server_cfg)),
        spki_fp: Some(spki_fp),
    })
}

pub(crate) fn load_or_create_access_token(
    state_dir: &Path,
    override_token: Option<SecretString>,
) -> Result<(SecretString, AccessTokenSource), ServerError> {
    ensure_dir_0700(state_dir)?;
    if let Some(token) = override_token {
        if token.is_empty() {
            return Err(ServerError::InvalidConfig(
                "access token override must not be empty".to_owned(),
            ));
        }
        return Ok((token, AccessTokenSource::ConfiguredFlagOrEnv));
    }

    let path = relay_access_token_path(state_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => {
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(ServerError::InvalidConfig(format!(
                    "saved access token file {} is empty",
                    path.display()
                )));
            }
            Ok((
                SecretString::new(trimmed.to_owned()),
                AccessTokenSource::SavedFile(path),
            ))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let generated = random_b64url(32)?;
            let contents = format!("{generated}\n");
            write_atomic_0600(&path, contents.as_bytes())?;
            Ok((
                SecretString::new(generated),
                AccessTokenSource::SavedFile(path),
            ))
        }
        Err(err) => Err(ServerError::Io(err)),
    }
}

pub fn format_startup_banner(
    listen_addr: SocketAddr,
    spki_fp: Option<&SpkiFingerprint>,
    token_source: &AccessTokenSource,
) -> String {
    let mut lines = Vec::with_capacity(3);
    if let Some(fp) = spki_fp {
        lines.push(format!("TLS SPKI SHA-256: {fp}"));
    }
    let token_desc = match token_source {
        AccessTokenSource::ConfiguredFlagOrEnv => "<configured via flag/env>".to_owned(),
        AccessTokenSource::SavedFile(path) => format!("<saved at {}>", path.display()),
    };
    lines.push(format!("Host AccessToken: {token_desc}"));
    let scheme = if spki_fp.is_some() { "wss" } else { "ws" };
    lines.push(format!("Listening on {scheme}://{listen_addr}"));
    lines.join("\n")
}

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::crypto::{
    derive_host_id, ed25519_public_from_secret, generate_ed25519_keypair, generate_noise_keypair,
    noise_public_from_secret, random_bytes,
};
use crate::error::CoreError;
use crate::types::{
    BindingId, ClientId, HostId, KeyBytes32, RelayUrl, SecretBytes32, SecretString,
    SpkiFingerprint, is_valid_machine_name, opt_spki_fingerprint,
};

pub const STORAGE_VERSION: u32 = 1;

pub fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(unix)]
pub fn config_dir() -> Result<PathBuf, CoreError> {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("herdr-relay"));
    }
    let home = env::var("HOME")
        .map_err(|_| CoreError::InvalidInput("HOME environment variable is not set".to_owned()))?;
    if home.is_empty() {
        return Err(CoreError::InvalidInput(
            "HOME environment variable is empty".to_owned(),
        ));
    }
    Ok(PathBuf::from(home).join(".config").join("herdr-relay"))
}

#[cfg(windows)]
pub fn config_dir() -> Result<PathBuf, CoreError> {
    let appdata = env::var("APPDATA").map_err(|_| {
        CoreError::InvalidInput("APPDATA environment variable is not set".to_owned())
    })?;
    Ok(PathBuf::from(appdata).join("herdr-relay"))
}

pub fn state_dir() -> Result<PathBuf, CoreError> {
    if let Ok(override_dir) = env::var("HERDR_RELAY_STATE_DIR")
        && !override_dir.is_empty()
    {
        return Ok(PathBuf::from(override_dir));
    }
    default_state_dir()
}

#[cfg(unix)]
fn default_state_dir() -> Result<PathBuf, CoreError> {
    if let Ok(xdg) = env::var("XDG_STATE_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("herdr-relay"));
    }
    let home = env::var("HOME")
        .map_err(|_| CoreError::InvalidInput("HOME environment variable is not set".to_owned()))?;
    if home.is_empty() {
        return Err(CoreError::InvalidInput(
            "HOME environment variable is empty".to_owned(),
        ));
    }
    Ok(PathBuf::from(home)
        .join(".local")
        .join("state")
        .join("herdr-relay"))
}

#[cfg(windows)]
fn default_state_dir() -> Result<PathBuf, CoreError> {
    let local = env::var("LOCALAPPDATA").map_err(|_| {
        CoreError::InvalidInput("LOCALAPPDATA environment variable is not set".to_owned())
    })?;
    Ok(PathBuf::from(local).join("herdr-relay"))
}

#[cfg(target_os = "linux")]
pub fn daemon_socket_path(config_dir: &Path) -> PathBuf {
    if let Ok(runtime_dir) = env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir)
            .join("herdr-relay")
            .join("daemon.sock");
    }
    config_dir.join("daemon.sock")
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn daemon_socket_path(config_dir: &Path) -> PathBuf {
    config_dir.join("daemon.sock")
}

#[cfg(windows)]
pub fn daemon_socket_path(config_dir: &Path) -> PathBuf {
    let hash = crate::crypto::sha256_hex(config_dir.to_string_lossy().as_bytes());
    let prefix = hash.get(..16).unwrap_or(&hash);
    PathBuf::from(format!(r"\\.\pipe\herdr-relay-daemon-{prefix}"))
}

pub fn host_identity_path(config_dir: &Path) -> PathBuf {
    config_dir.join("host.json")
}

pub fn relays_path(config_dir: &Path) -> PathBuf {
    config_dir.join("relays.json")
}

pub fn bindings_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("bindings")
}

pub fn binding_path(config_dir: &Path, binding_id: &BindingId) -> PathBuf {
    bindings_dir(config_dir).join(format!("{binding_id}.json"))
}

pub fn relay_tls_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("tls")
}

pub fn relay_access_token_path(state_dir: &Path) -> PathBuf {
    state_dir.join("access_token")
}

pub fn relay_state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("state.json")
}

pub fn logs_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("logs")
}

pub fn relay_log_path(state_dir: &Path) -> PathBuf {
    logs_dir(state_dir).join("relay.log")
}

pub fn host_log_path(state_dir: &Path) -> PathBuf {
    logs_dir(state_dir).join("host.log")
}

pub fn connect_log_path(state_dir: &Path) -> PathBuf {
    logs_dir(state_dir).join("connect.log")
}

pub fn ensure_dir_0700(path: &Path) -> Result<(), CoreError> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = parent_dir(path)?;
    ensure_dir_0700(parent)?;
    write_atomic_with_mode(path, parent, bytes, 0o600)
}

pub fn write_atomic_0644(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = parent_dir(path)?;
    fs::create_dir_all(parent)?;
    write_atomic_with_mode(path, parent, bytes, 0o644)
}

fn parent_dir(path: &Path) -> Result<&Path, CoreError> {
    path.parent()
        .ok_or_else(|| CoreError::InvalidInput("target file path has no parent".to_owned()))
}

fn write_atomic_with_mode(
    path: &Path,
    parent: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), CoreError> {
    let suffix = hex::encode(random_bytes::<8>()?);
    let base_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{base_name}.tmp.{suffix}"));

    let write_res = write_temp_file_with_mode(&tmp_path, bytes, mode);
    if let Err(err) = write_res {
        drop(fs::remove_file(&tmp_path));
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(fs::remove_file(&tmp_path));
        return Err(CoreError::Io(err));
    }
    Ok(())
}

fn write_temp_file_with_mode(tmp_path: &Path, bytes: &[u8], mode: u32) -> Result<(), CoreError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(mode);
    }
    let mut file = opts.open(tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, CoreError> {
    let data = fs::read(path)?;
    let parsed = serde_json::from_slice::<T>(&data)?;
    Ok(parsed)
}

pub fn write_json_atomic_0600<T: Serialize>(path: &Path, value: &T) -> Result<(), CoreError> {
    let mut json = serde_json::to_vec_pretty(value)?;
    json.push(b'\n');
    write_atomic_0600(path, &json)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostIdentityFile {
    pub v: u32,
    pub host_id: HostId,
    pub host_auth_sk: SecretBytes32,
    pub host_auth_pk: KeyBytes32,
    pub host_noise_sk: SecretBytes32,
    pub host_noise_pk: KeyBytes32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
}

fn check_storage_version(version: u32) -> Result<(), CoreError> {
    if version != STORAGE_VERSION {
        return Err(CoreError::VersionMismatch {
            expected: STORAGE_VERSION,
            actual: version,
        });
    }
    Ok(())
}

impl HostIdentityFile {
    pub fn generate() -> Result<Self, CoreError> {
        let (auth_secret, auth_public) = generate_ed25519_keypair()?;
        let host_id = derive_host_id(&auth_public);
        let (noise_secret, noise_public) = generate_noise_keypair()?;
        Ok(Self {
            v: STORAGE_VERSION,
            host_id,
            host_auth_sk: auth_secret,
            host_auth_pk: auth_public,
            host_noise_sk: noise_secret,
            host_noise_pk: noise_public,
            host_name: None,
        })
    }

    pub fn verify(&self) -> Result<(), CoreError> {
        if self.v != STORAGE_VERSION {
            return Err(CoreError::VersionMismatch {
                expected: STORAGE_VERSION,
                actual: self.v,
            });
        }
        let expected_auth_pk = ed25519_public_from_secret(&self.host_auth_sk);
        if expected_auth_pk != self.host_auth_pk {
            return Err(CoreError::Crypto(
                "host.json host_auth_pk does not match host_auth_sk".to_owned(),
            ));
        }
        let expected_host_id = derive_host_id(&self.host_auth_pk);
        if expected_host_id != self.host_id {
            return Err(CoreError::Crypto(
                "host.json host_id does not match host_auth_pk".to_owned(),
            ));
        }
        let expected_noise_pk = noise_public_from_secret(&self.host_noise_sk)?;
        if expected_noise_pk != self.host_noise_pk {
            return Err(CoreError::Crypto(
                "host.json host_noise_pk does not match host_noise_sk".to_owned(),
            ));
        }
        if let Some(name) = &self.host_name
            && !is_valid_machine_name(name)
        {
            return Err(CoreError::InvalidInput(format!(
                "host.json host_name '{name}' is not a valid machine name"
            )));
        }
        Ok(())
    }

    pub fn save(&self, config_dir: &Path) -> Result<(), CoreError> {
        self.verify()?;
        let path = host_identity_path(config_dir);
        write_json_atomic_0600(&path, self)
    }

    pub fn load_or_create(config_dir: &Path) -> Result<Self, CoreError> {
        let path = host_identity_path(config_dir);
        match read_json::<Self>(&path) {
            Ok(identity) => {
                identity.verify()?;
                Ok(identity)
            }
            Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
                let identity = Self::generate()?;
                write_json_atomic_0600(&path, &identity)?;
                Ok(identity)
            }
            Err(err) => Err(err),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedClient {
    pub client_id: ClientId,
    pub client_name: String,
    pub cpk: KeyBytes32,
    pub paired_at: i64,
    pub last_seen: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayEntry {
    pub relay_url: RelayUrl,
    #[serde(with = "opt_spki_fingerprint")]
    pub relay_fp: Option<SpkiFingerprint>,
    pub access_token: SecretString,
    pub added_at: i64,
    pub clients: BTreeMap<ClientId, AuthorizedClient>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaysFile {
    pub v: u32,
    pub relays: BTreeMap<RelayUrl, RelayEntry>,
}

impl RelaysFile {
    pub fn empty() -> Self {
        Self {
            v: STORAGE_VERSION,
            relays: BTreeMap::new(),
        }
    }

    pub fn load_or_empty(config_dir: &Path) -> Result<Self, CoreError> {
        let path = relays_path(config_dir);
        match read_json::<Self>(&path) {
            Ok(file) => {
                check_storage_version(file.v)?;
                Ok(file)
            }
            Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(Self::empty()),
            Err(err) => Err(err),
        }
    }

    pub fn save(&self, config_dir: &Path) -> Result<(), CoreError> {
        let path = relays_path(config_dir);
        write_json_atomic_0600(&path, self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BindingFile {
    pub v: u32,
    pub binding_id: BindingId,
    pub machine_name: String,
    pub host_name: String,
    pub relay_url: RelayUrl,
    #[serde(with = "opt_spki_fingerprint")]
    pub relay_fp: Option<SpkiFingerprint>,
    pub host_id: HostId,
    pub hpk: KeyBytes32,
    pub client_id: ClientId,
    pub csk: SecretBytes32,
    pub reconnect_token: SecretString,
    pub created_at: i64,
}

impl BindingFile {
    pub fn load(config_dir: &Path, binding_id: &BindingId) -> Result<Self, CoreError> {
        let path = binding_path(config_dir, binding_id);
        let binding = read_json::<Self>(&path)?;
        if binding.v != STORAGE_VERSION {
            return Err(CoreError::VersionMismatch {
                expected: STORAGE_VERSION,
                actual: binding.v,
            });
        }
        if binding.binding_id != *binding_id {
            return Err(CoreError::InvalidInput(
                "binding file id does not match filename".to_owned(),
            ));
        }
        Ok(binding)
    }

    pub fn save(&self, config_dir: &Path) -> Result<(), CoreError> {
        let path = binding_path(config_dir, &self.binding_id);
        write_json_atomic_0600(&path, self)
    }

    pub fn delete(config_dir: &Path, binding_id: &BindingId) -> Result<bool, CoreError> {
        let path = binding_path(config_dir, binding_id);
        match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(CoreError::Io(err)),
        }
    }
}

pub fn list_bindings(config_dir: &Path) -> Result<Vec<BindingFile>, CoreError> {
    let dir = bindings_dir(config_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CoreError::Io(err)),
    };

    let mut bindings = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let is_json = path.extension().and_then(|ext| ext.to_str()) == Some("json");
        if !is_json {
            continue;
        }
        let binding = read_json::<BindingFile>(&path)?;
        if binding.v != STORAGE_VERSION {
            return Err(CoreError::VersionMismatch {
                expected: STORAGE_VERSION,
                actual: binding.v,
            });
        }
        bindings.push(binding);
    }
    bindings.sort_by(|lhs, rhs| {
        lhs.machine_name
            .cmp(&rhs.machine_name)
            .then_with(|| lhs.binding_id.cmp(&rhs.binding_id))
    });
    Ok(bindings)
}

pub fn find_binding_by_name(
    config_dir: &Path,
    machine_name: &str,
) -> Result<Option<BindingFile>, CoreError> {
    let bindings = list_bindings(config_dir)?;
    Ok(bindings
        .into_iter()
        .find(|binding| binding.machine_name == machine_name))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayClientRecord {
    pub token_hash: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayHostRecord {
    pub host_auth_pk: KeyBytes32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    pub clients: BTreeMap<ClientId, RelayClientRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStateFile {
    pub v: u32,
    pub hosts: BTreeMap<HostId, RelayHostRecord>,
}

impl RelayStateFile {
    pub fn empty() -> Self {
        Self {
            v: STORAGE_VERSION,
            hosts: BTreeMap::new(),
        }
    }

    pub fn load_or_empty(state_dir: &Path) -> Result<Self, CoreError> {
        let path = relay_state_path(state_dir);
        match read_json::<Self>(&path) {
            Ok(file) => {
                check_storage_version(file.v)?;
                Ok(file)
            }
            Err(CoreError::Io(err)) if err.kind() == io::ErrorKind::NotFound => Ok(Self::empty()),
            Err(err) => Err(err),
        }
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), CoreError> {
        let path = relay_state_path(state_dir);
        write_json_atomic_0600(&path, self)
    }
}

use std::fmt;

use rustls_pki_types::ServerName;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::{Choice, ConstantTimeEq};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::crypto::{b64url_decode_32, b64url_encode, random_bytes};
use crate::error::CoreError;

pub const PAIRING_VERSION: u32 = 1;
pub const MAX_MACHINE_NAME_LEN: usize = 32;

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_prefixed_hex(
    raw: &str,
    prefix: &str,
    hex_len: usize,
    label: &str,
) -> Result<(), CoreError> {
    let Some(rest) = raw.strip_prefix(prefix) else {
        return Err(CoreError::InvalidInput(format!(
            "{label} must start with '{prefix}'"
        )));
    };
    if rest.len() != hex_len || !is_lower_hex(rest) {
        return Err(CoreError::InvalidInput(format!(
            "{label} must have {hex_len} lowercase hex characters after '{prefix}'"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct HostId(String);

impl HostId {
    pub fn parse(raw: impl Into<String>) -> Result<Self, CoreError> {
        let value = raw.into();
        validate_prefixed_hex(&value, "h_", 32, "host_id")?;
        Ok(Self(value))
    }

    pub fn from_hash_prefix(prefix_16: &[u8; 16]) -> Self {
        Self(format!("h_{}", hex::encode(prefix_16)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn abbreviated(&self) -> String {
        let prefix = self.0.get(..6).unwrap_or(&self.0);
        let suffix = self.0.get(self.0.len().saturating_sub(4)..).unwrap_or("");
        format!("{prefix}...{suffix}")
    }
}

impl AsRef<str> for HostId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HostId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ClientId(String);

impl ClientId {
    pub fn generate() -> Result<Self, CoreError> {
        let bytes = random_bytes::<8>()?;
        Ok(Self(format!("c_{}", hex::encode(bytes))))
    }

    pub fn parse(raw: impl Into<String>) -> Result<Self, CoreError> {
        let value = raw.into();
        validate_prefixed_hex(&value, "c_", 16, "client_id")?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ClientId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ClientId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct BindingId(String);

impl BindingId {
    pub fn generate() -> Result<Self, CoreError> {
        let bytes = random_bytes::<8>()?;
        Ok(Self(format!("b_{}", hex::encode(bytes))))
    }

    pub fn parse(raw: impl Into<String>) -> Result<Self, CoreError> {
        let value = raw.into();
        validate_prefixed_hex(&value, "b_", 16, "binding_id")?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for BindingId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BindingId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BindingId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct StreamId(String);

impl StreamId {
    pub fn generate() -> Result<Self, CoreError> {
        let bytes = random_bytes::<16>()?;
        Ok(Self(hex::encode(bytes)))
    }

    pub fn parse(raw: impl Into<String>) -> Result<Self, CoreError> {
        let value = raw.into();
        if value.len() != 32 || !is_lower_hex(&value) {
            return Err(CoreError::InvalidInput(
                "stream_id must be 32 lowercase hex characters".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for StreamId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for StreamId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy)]
pub struct SpkiFingerprint([u8; 32]);

impl SpkiFingerprint {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn parse_hex(raw: &str) -> Result<Self, CoreError> {
        if raw.len() != 64 || !is_lower_hex(raw) {
            return Err(CoreError::InvalidInput(
                "SPKI fingerprint must be 64 lowercase hex characters".to_owned(),
            ));
        }
        let decoded = hex::decode(raw)
            .map_err(|err| CoreError::InvalidInput(format!("invalid hex fingerprint: {err}")))?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
            CoreError::InvalidInput("SPKI fingerprint must decode to 32 bytes".to_owned())
        })?;
        Ok(Self(bytes))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn abbreviated(&self) -> String {
        let full = self.to_hex();
        let prefix = full.get(..8).unwrap_or(&full);
        let suffix = full.get(full.len().saturating_sub(4)..).unwrap_or("");
        format!("{prefix}...{suffix}")
    }
}

impl ConstantTimeEq for SpkiFingerprint {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SpkiFingerprint {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SpkiFingerprint {}

impl fmt::Debug for SpkiFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SpkiFingerprint")
            .field(&self.to_hex())
            .finish()
    }
}

impl fmt::Display for SpkiFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for SpkiFingerprint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for SpkiFingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_hex(&raw).map_err(serde::de::Error::custom)
    }
}

pub mod opt_spki_fingerprint {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::SpkiFingerprint;

    pub fn serialize<S>(value: &Option<SpkiFingerprint>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(fp) => serializer.serialize_str(&fp.to_hex()),
            None => serializer.serialize_str(""),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<SpkiFingerprint>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if raw.is_empty() {
            return Ok(None);
        }
        SpkiFingerprint::parse_hex(&raw)
            .map(Some)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy)]
pub struct KeyBytes32([u8; 32]);

impl KeyBytes32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_b64url(raw: &str) -> Result<Self, CoreError> {
        b64url_decode_32(raw).map(Self)
    }

    pub fn to_b64url(&self) -> String {
        b64url_encode(&self.0)
    }
}

impl ConstantTimeEq for KeyBytes32 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for KeyBytes32 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for KeyBytes32 {}

impl fmt::Debug for KeyBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeyBytes32")
            .field(&self.to_b64url())
            .finish()
    }
}

impl Serialize for KeyBytes32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_b64url())
    }
}

impl<'de> Deserialize<'de> for KeyBytes32 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_b64url(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone)]
pub struct SecretBytes32(Zeroizing<[u8; 32]>);

impl SecretBytes32 {
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn generate() -> Result<Self, CoreError> {
        random_bytes::<32>().map(Self::new)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_b64url(raw: &str) -> Result<Self, CoreError> {
        b64url_decode_32(raw).map(Self::new)
    }

    pub fn to_b64url(&self) -> String {
        b64url_encode(self.as_bytes())
    }
}

impl ConstantTimeEq for SecretBytes32 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl PartialEq for SecretBytes32 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SecretBytes32 {}

impl fmt::Debug for SecretBytes32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes32([REDACTED])")
    }
}

impl Serialize for SecretBytes32 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_b64url())
    }
}

impl<'de> Deserialize<'de> for SecretBytes32 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_b64url(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayUrl {
    normalized: String,
    url: Url,
}

impl RelayUrl {
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let parsed = Url::parse(raw)
            .map_err(|err| CoreError::InvalidInput(format!("invalid relay url: {err}")))?;
        if parsed.scheme() != "wss" {
            return Err(CoreError::InvalidInput(
                "relay url must use wss:// scheme".to_owned(),
            ));
        }
        if parsed.fragment().is_some() {
            return Err(CoreError::InvalidInput(
                "relay url must not contain #fragment".to_owned(),
            ));
        }
        if parsed.query().is_some() {
            return Err(CoreError::InvalidInput(
                "relay url must not contain query string".to_owned(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CoreError::InvalidInput(
                "relay url must not contain credentials".to_owned(),
            ));
        }
        if parsed.host().is_none() {
            return Err(CoreError::InvalidInput(
                "relay url must specify a host".to_owned(),
            ));
        }

        let trimmed = parsed.as_str().trim_end_matches('/').to_owned();
        let canonical = Url::parse(&trimmed)
            .map_err(|err| CoreError::InvalidInput(format!("invalid relay url: {err}")))?;
        Ok(Self {
            normalized: trimmed,
            url: canonical,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    pub fn tcp_target(&self) -> Result<(String, u16), CoreError> {
        let host = match self.url.host() {
            Some(Host::Domain(domain)) => domain.to_owned(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => {
                return Err(CoreError::InvalidInput("relay url missing host".to_owned()));
            }
        };
        let port = self.url.port_or_known_default().unwrap_or(443);
        Ok((host, port))
    }

    pub fn server_name(&self) -> Result<ServerName<'static>, CoreError> {
        match self.url.host() {
            Some(Host::Ipv4(ip)) => Ok(ServerName::IpAddress(ip.into())),
            Some(Host::Ipv6(ip)) => Ok(ServerName::IpAddress(ip.into())),
            Some(Host::Domain(domain)) => ServerName::try_from(domain.to_owned())
                .map_err(|err| CoreError::Tls(format!("invalid TLS server name: {err}"))),
            None => Err(CoreError::InvalidInput("relay url missing host".to_owned())),
        }
    }

    pub fn endpoint_uri(&self, endpoint_path: &str) -> Result<String, CoreError> {
        if !endpoint_path.starts_with('/') {
            return Err(CoreError::InvalidInput(
                "endpoint path must start with '/'".to_owned(),
            ));
        }
        Ok(format!("{}{}", self.normalized, endpoint_path))
    }
}

impl fmt::Display for RelayUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.normalized)
    }
}

impl Serialize for RelayUrl {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.normalized)
    }
}

impl<'de> Deserialize<'de> for RelayUrl {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingPayload {
    pub v: u32,
    pub url: RelayUrl,
    #[serde(with = "opt_spki_fingerprint")]
    pub fp: Option<SpkiFingerprint>,
    pub code: SecretString,
    pub hpk: KeyBytes32,
    pub psk: SecretBytes32,
    pub host: String,
    pub exp: i64,
}

fn is_terminal_id_shape(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('t') else {
        return false;
    };
    let mut bytes = rest.bytes();
    let Some(first_digit) = bytes.next() else {
        return false;
    };
    if !matches!(first_digit, b'1'..=b'9') {
        return false;
    }
    let mut saw_suffix = false;
    for byte in bytes {
        if saw_suffix {
            return false;
        }
        if byte.is_ascii_digit() {
            continue;
        }
        if matches!(byte, b'b'..=b'z') {
            saw_suffix = true;
            continue;
        }
        return false;
    }
    true
}

pub fn is_valid_machine_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_MACHINE_NAME_LEN {
        return false;
    }
    let Some(first) = name.bytes().next() else {
        return false;
    };
    if !matches!(first, b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    let valid_chars = name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    valid_chars && !is_terminal_id_shape(name)
}

pub fn normalize_machine_name(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(MAX_MACHINE_NAME_LEN));
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        let mapped = if matches!(lower, 'a'..='z' | '0'..='9' | '.' | '_' | '-') {
            lower
        } else {
            '-'
        };
        if cleaned.is_empty() && !matches!(mapped, 'a'..='z' | '0'..='9') {
            continue;
        }
        if cleaned.len() >= MAX_MACHINE_NAME_LEN {
            break;
        }
        cleaned.push(mapped);
    }
    if cleaned.is_empty() {
        return "host".to_owned();
    }
    if is_terminal_id_shape(&cleaned) {
        cleaned.truncate(MAX_MACHINE_NAME_LEN - 2);
        cleaned.push_str("-1");
    }
    cleaned
}

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use snow::params::NoiseParams;
use snow::resolvers::{CryptoResolver as _, DefaultResolver};
use snow::{Builder, HandshakeState, TransportState};
use subtle::ConstantTimeEq as _;

use crate::error::CoreError;
use crate::types::{ClientId, HostId, KeyBytes32, SecretBytes32};

pub const NOISE_PAIR_PATTERN: &str = "Noise_IKpsk1_25519_ChaChaPoly_SHA256";
pub const NOISE_DATA_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
pub const MAX_NOISE_MSG_LEN: usize = 65_535;
pub const MAX_NOISE_PLAINTEXT_LEN: usize = MAX_NOISE_MSG_LEN - 16;

const HOST_ID_DOMAIN: &[u8] = b"herdr-relay-host-id-v1";
const HOST_CHALLENGE_DOMAIN: &[u8] = b"herdr-relay-host-v1";

pub fn random_bytes<const N: usize>() -> Result<[u8; N], CoreError> {
    let mut buf = [0_u8; N];
    getrandom::fill(&mut buf).map_err(|err| CoreError::Crypto(format!("os rng failure: {err}")))?;
    Ok(buf)
}

pub fn random_b64url(num_bytes: usize) -> Result<String, CoreError> {
    let mut buf = vec![0_u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|err| CoreError::Crypto(format!("os rng failure: {err}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

pub fn random_u64() -> Result<u64, CoreError> {
    getrandom::u64().map_err(|err| CoreError::Crypto(format!("os rng failure: {err}")))
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(raw: &str) -> Result<Vec<u8>, CoreError> {
    URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|err| CoreError::InvalidInput(format!("invalid base64url: {err}")))
}

pub fn b64url_decode_32(raw: &str) -> Result<[u8; 32], CoreError> {
    let decoded = b64url_decode(raw)?;
    decoded
        .try_into()
        .map_err(|_| CoreError::InvalidInput("expected 32-byte base64url value".to_owned()))
}

pub fn b64url_decode_64(raw: &str) -> Result<[u8; 64], CoreError> {
    let decoded = b64url_decode(raw)?;
    decoded
        .try_into()
        .map_err(|_| CoreError::InvalidInput("expected 64-byte base64url value".to_owned()))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    digest.into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

pub fn ct_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    bool::from(lhs.ct_eq(rhs))
}

pub fn ct_eq_secret_str(lhs: &str, rhs: &str) -> bool {
    // Compare fixed-size digests so string length never leaks via timing.
    let lhs_digest = sha256(lhs.as_bytes());
    let rhs_digest = sha256(rhs.as_bytes());
    bool::from(lhs_digest.ct_eq(&rhs_digest))
}

pub fn generate_ed25519_keypair() -> Result<(SecretBytes32, KeyBytes32), CoreError> {
    let secret = SecretBytes32::generate()?;
    let public = ed25519_public_from_secret(&secret);
    Ok((secret, public))
}

pub fn ed25519_public_from_secret(sk: &SecretBytes32) -> KeyBytes32 {
    let signing = SigningKey::from_bytes(sk.as_bytes());
    KeyBytes32::from_bytes(signing.verifying_key().to_bytes())
}

pub fn derive_host_id(host_auth_pk: &KeyBytes32) -> HostId {
    let mut hasher = Sha256::new();
    hasher.update(HOST_ID_DOMAIN);
    hasher.update(host_auth_pk.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let mut prefix = [0_u8; 16];
    prefix.copy_from_slice(digest.get(..16).unwrap_or(&[0_u8; 16]));
    HostId::from_hash_prefix(&prefix)
}

fn host_challenge_message(nonce_32: &[u8; 32], host_id: &HostId) -> Vec<u8> {
    let mut msg =
        Vec::with_capacity(HOST_CHALLENGE_DOMAIN.len() + nonce_32.len() + host_id.as_str().len());
    msg.extend_from_slice(HOST_CHALLENGE_DOMAIN);
    msg.extend_from_slice(nonce_32);
    msg.extend_from_slice(host_id.as_str().as_bytes());
    msg
}

pub fn sign_host_challenge(sk: &SecretBytes32, nonce_32: &[u8; 32], host_id: &HostId) -> [u8; 64] {
    let signing = SigningKey::from_bytes(sk.as_bytes());
    let message = host_challenge_message(nonce_32, host_id);
    signing.sign(&message).to_bytes()
}

pub fn verify_host_challenge(
    pk: &KeyBytes32,
    nonce_32: &[u8; 32],
    host_id: &HostId,
    sig_bytes: &[u8; 64],
) -> Result<(), CoreError> {
    let verifying = VerifyingKey::from_bytes(pk.as_bytes())
        .map_err(|err| CoreError::Crypto(format!("invalid ed25519 public key: {err}")))?;
    let signature = Signature::from_bytes(sig_bytes);
    let message = host_challenge_message(nonce_32, host_id);
    verifying
        .verify_strict(&message, &signature)
        .map_err(|err| CoreError::Crypto(format!("ed25519 signature verification failed: {err}")))
}

fn parse_noise_params(pattern: &str) -> Result<NoiseParams, CoreError> {
    pattern
        .parse()
        .map_err(|err| CoreError::Crypto(format!("invalid noise pattern: {err}")))
}

pub fn generate_noise_keypair() -> Result<(SecretBytes32, KeyBytes32), CoreError> {
    let params = parse_noise_params(NOISE_DATA_PATTERN)?;
    let pair = Builder::new(params).generate_keypair()?;
    let sk_bytes: [u8; 32] = pair
        .private
        .try_into()
        .map_err(|_| CoreError::Crypto("unexpected noise private key length".to_owned()))?;
    let pk_bytes: [u8; 32] = pair
        .public
        .try_into()
        .map_err(|_| CoreError::Crypto("unexpected noise public key length".to_owned()))?;
    Ok((
        SecretBytes32::new(sk_bytes),
        KeyBytes32::from_bytes(pk_bytes),
    ))
}

pub fn noise_public_from_secret(sk: &SecretBytes32) -> Result<KeyBytes32, CoreError> {
    let params = parse_noise_params(NOISE_DATA_PATTERN)?;
    let mut dh = DefaultResolver
        .resolve_dh(&params.dh)
        .ok_or_else(|| CoreError::Crypto("failed to resolve X25519 DH".to_owned()))?;
    dh.set(sk.as_bytes());
    let pk_bytes: [u8; 32] = dh
        .pubkey()
        .try_into()
        .map_err(|_| CoreError::Crypto("unexpected X25519 public key length".to_owned()))?;
    Ok(KeyBytes32::from_bytes(pk_bytes))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairMsg1 {
    pub client_id: ClientId,
    pub client_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairMsg2 {
    pub host_name: String,
}

pub struct NoiseSession {
    transport: TransportState,
}

impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoiseSession(..)")
    }
}

impl NoiseSession {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        if plaintext.len() > MAX_NOISE_PLAINTEXT_LEN {
            return Err(CoreError::PayloadTooLarge {
                size: plaintext.len(),
                max: MAX_NOISE_PLAINTEXT_LEN,
            });
        }
        let mut out = vec![0_u8; plaintext.len() + 16];
        let written = self.transport.write_message(plaintext, &mut out)?;
        out.truncate(written);
        Ok(out)
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CoreError> {
        if ciphertext.len() > MAX_NOISE_MSG_LEN {
            return Err(CoreError::PayloadTooLarge {
                size: ciphertext.len(),
                max: MAX_NOISE_MSG_LEN,
            });
        }
        let mut out = vec![0_u8; ciphertext.len()];
        let read = self.transport.read_message(ciphertext, &mut out)?;
        out.truncate(read);
        Ok(out)
    }
}

pub struct PairInitiator {
    state: HandshakeState,
}

impl fmt::Debug for PairInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairInitiator(..)")
    }
}

impl PairInitiator {
    pub fn start(
        client_sk: &SecretBytes32,
        host_pk: &KeyBytes32,
        psk: &SecretBytes32,
        msg1: &PairMsg1,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let params = parse_noise_params(NOISE_PAIR_PATTERN)?;
        let mut state = Builder::new(params)
            .local_private_key(client_sk.as_bytes())?
            .remote_public_key(host_pk.as_bytes())?
            .psk(1, psk.as_bytes())?
            .build_initiator()?;
        let payload = serde_json::to_vec(msg1)?;
        let mut buf = vec![0_u8; MAX_NOISE_MSG_LEN];
        let len = state.write_message(&payload, &mut buf)?;
        buf.truncate(len);
        Ok((Self { state }, buf))
    }

    pub fn finish(mut self, msg2_bytes: &[u8]) -> Result<(NoiseSession, PairMsg2), CoreError> {
        if msg2_bytes.len() > MAX_NOISE_MSG_LEN {
            return Err(CoreError::PayloadTooLarge {
                size: msg2_bytes.len(),
                max: MAX_NOISE_MSG_LEN,
            });
        }
        let mut payload = vec![0_u8; msg2_bytes.len()];
        let len = self.state.read_message(msg2_bytes, &mut payload)?;
        payload.truncate(len);
        let msg2: PairMsg2 = serde_json::from_slice(&payload)?;
        let transport = self.state.into_transport_mode()?;
        Ok((NoiseSession { transport }, msg2))
    }
}

pub struct PairResponder {
    state: HandshakeState,
}

impl fmt::Debug for PairResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairResponder(..)")
    }
}

impl PairResponder {
    pub fn read_msg1(
        host_sk: &SecretBytes32,
        psk: &SecretBytes32,
        msg1_bytes: &[u8],
    ) -> Result<(Self, KeyBytes32, PairMsg1), CoreError> {
        if msg1_bytes.len() > MAX_NOISE_MSG_LEN {
            return Err(CoreError::PayloadTooLarge {
                size: msg1_bytes.len(),
                max: MAX_NOISE_MSG_LEN,
            });
        }
        let params = parse_noise_params(NOISE_PAIR_PATTERN)?;
        let mut state = Builder::new(params)
            .local_private_key(host_sk.as_bytes())?
            .psk(1, psk.as_bytes())?
            .build_responder()?;
        let mut payload = vec![0_u8; msg1_bytes.len()];
        let len = state.read_message(msg1_bytes, &mut payload)?;
        payload.truncate(len);
        let rs_raw = state.get_remote_static().ok_or_else(|| {
            CoreError::Crypto("missing remote static key in Noise msg1".to_owned())
        })?;
        let rs_bytes: [u8; 32] = rs_raw
            .try_into()
            .map_err(|_| CoreError::Crypto("invalid remote static key length".to_owned()))?;
        let msg1: PairMsg1 = serde_json::from_slice(&payload)?;
        Ok((Self { state }, KeyBytes32::from_bytes(rs_bytes), msg1))
    }

    pub fn write_msg2(mut self, msg2: &PairMsg2) -> Result<(NoiseSession, Vec<u8>), CoreError> {
        let payload = serde_json::to_vec(msg2)?;
        let mut buf = vec![0_u8; MAX_NOISE_MSG_LEN];
        let len = self.state.write_message(&payload, &mut buf)?;
        buf.truncate(len);
        let transport = self.state.into_transport_mode()?;
        Ok((NoiseSession { transport }, buf))
    }
}

pub struct DataInitiator {
    state: HandshakeState,
}

impl fmt::Debug for DataInitiator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataInitiator(..)")
    }
}

impl DataInitiator {
    pub fn start(
        client_sk: &SecretBytes32,
        host_pk: &KeyBytes32,
    ) -> Result<(Self, Vec<u8>), CoreError> {
        let params = parse_noise_params(NOISE_DATA_PATTERN)?;
        let mut state = Builder::new(params)
            .local_private_key(client_sk.as_bytes())?
            .remote_public_key(host_pk.as_bytes())?
            .build_initiator()?;
        let mut buf = vec![0_u8; MAX_NOISE_MSG_LEN];
        let len = state.write_message(&[], &mut buf)?;
        buf.truncate(len);
        Ok((Self { state }, buf))
    }

    pub fn finish(mut self, msg2_bytes: &[u8]) -> Result<NoiseSession, CoreError> {
        if msg2_bytes.len() > MAX_NOISE_MSG_LEN {
            return Err(CoreError::PayloadTooLarge {
                size: msg2_bytes.len(),
                max: MAX_NOISE_MSG_LEN,
            });
        }
        let mut payload = vec![0_u8; msg2_bytes.len()];
        let _ = self.state.read_message(msg2_bytes, &mut payload)?;
        let transport = self.state.into_transport_mode()?;
        Ok(NoiseSession { transport })
    }
}

pub struct DataResponder;

impl fmt::Debug for DataResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataResponder")
    }
}

impl DataResponder {
    pub fn accept(
        host_sk: &SecretBytes32,
        expected_client_pk: &KeyBytes32,
        msg1_bytes: &[u8],
    ) -> Result<(NoiseSession, Vec<u8>), CoreError> {
        if msg1_bytes.len() > MAX_NOISE_MSG_LEN {
            return Err(CoreError::PayloadTooLarge {
                size: msg1_bytes.len(),
                max: MAX_NOISE_MSG_LEN,
            });
        }
        let params = parse_noise_params(NOISE_DATA_PATTERN)?;
        let mut state = Builder::new(params)
            .local_private_key(host_sk.as_bytes())?
            .build_responder()?;
        let mut payload = vec![0_u8; msg1_bytes.len()];
        let _ = state.read_message(msg1_bytes, &mut payload)?;
        let rs_raw = state
            .get_remote_static()
            .ok_or_else(|| CoreError::Crypto("missing remote static key".to_owned()))?;
        let rs_bytes: [u8; 32] = rs_raw
            .try_into()
            .map_err(|_| CoreError::Crypto("invalid remote static key length".to_owned()))?;
        let remote_pk = KeyBytes32::from_bytes(rs_bytes);
        if !bool::from(remote_pk.ct_eq(expected_client_pk)) {
            return Err(CoreError::Crypto(
                "client static public key mismatch".to_owned(),
            ));
        }
        let mut msg2 = vec![0_u8; MAX_NOISE_MSG_LEN];
        let len = state.write_message(&[], &mut msg2)?;
        msg2.truncate(len);
        let transport = state.into_transport_mode()?;
        Ok((NoiseSession { transport }, msg2))
    }
}

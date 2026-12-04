use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme,
};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls_platform_verifier::Verifier as PlatformVerifier;
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::parse_x509_certificate;

use crate::crypto::sha256;
use crate::error::CoreError;
use crate::types::{RelayUrl, SecretString, SpkiFingerprint};

pub fn install_crypto_provider() {
    drop(rustls::crypto::aws_lc_rs::default_provider().install_default());
}

pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn spki_sha256_from_der(cert_der: &[u8]) -> Result<SpkiFingerprint, CoreError> {
    let (_, cert) = parse_x509_certificate(cert_der)
        .map_err(|err| CoreError::Tls(format!("failed to parse X.509 certificate: {err}")))?;
    let digest = sha256(cert.tbs_certificate.subject_pki.raw);
    Ok(SpkiFingerprint::from_bytes(digest))
}

pub fn spki_sha256_from_pem(cert_pem: &[u8]) -> Result<SpkiFingerprint, CoreError> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|err| CoreError::Tls(format!("failed to parse PEM certificate: {err}")))?;
    spki_sha256_from_der(cert.as_ref())
}

pub fn cert_not_after_unix(cert_pem: &[u8]) -> Result<i64, CoreError> {
    let cert_der = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|err| CoreError::Tls(format!("failed to parse PEM certificate: {err}")))?;
    let (_, cert) = parse_x509_certificate(cert_der.as_ref())
        .map_err(|err| CoreError::Tls(format!("failed to parse X.509 certificate: {err}")))?;
    Ok(cert.validity().not_after.timestamp())
}

pub fn build_server_tls_config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, CoreError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| CoreError::Tls(format!("failed to parse server PEM cert chain: {err}")))?;
    if certs.is_empty() {
        return Err(CoreError::Tls(
            "server certificate PEM contains no certificates".to_owned(),
        ));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|err| CoreError::Tls(format!("failed to parse server PEM private key: {err}")))?;

    let config = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| CoreError::Tls(format!("failed to configure TLS 1.3: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| CoreError::Tls(format!("invalid server TLS cert/key: {err}")))?;
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct PinnedSpkiVerifier {
    expected: SpkiFingerprint,
    provider: Arc<CryptoProvider>,
}

impl PinnedSpkiVerifier {
    fn new(expected: SpkiFingerprint, provider: Arc<CryptoProvider>) -> Self {
        Self { expected, provider }
    }
}

impl ServerCertVerifier for PinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = spki_sha256_from_der(end_entity.as_ref()).map_err(|err| {
            rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                Arc::new(err),
            )))
        })?;
        if !bool::from(actual.ct_eq(&self.expected)) {
            return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                rustls::OtherError(Arc::new(CoreError::Tls(format!(
                    "SPKI fingerprint mismatch: expected {}, got {actual}",
                    self.expected
                )))),
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_client_tls_config(
    expected_fp: Option<&SpkiFingerprint>,
) -> Result<Arc<ClientConfig>, CoreError> {
    let provider = crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| CoreError::Tls(format!("failed to configure client TLS 1.3: {err}")))?;

    let config = if let Some(fp) = expected_fp {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedSpkiVerifier::new(*fp, provider)))
            .with_no_client_auth()
    } else {
        let verifier = PlatformVerifier::new(provider).map_err(|err| {
            CoreError::Tls(format!("failed to initialize platform TLS verifier: {err}"))
        })?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth()
    };
    Ok(Arc::new(config))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub webpki_ok: bool,
    pub spki_fp: SpkiFingerprint,
}

struct ProbeVerifier {
    webpki: PlatformVerifier,
    provider: Arc<CryptoProvider>,
    captured: Arc<Mutex<Option<ProbeResult>>>,
}

impl fmt::Debug for ProbeVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProbeVerifier(..)")
    }
}

impl ServerCertVerifier for ProbeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki_fp = spki_sha256_from_der(end_entity.as_ref()).map_err(|err| {
            rustls::Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(
                Arc::new(err),
            )))
        })?;
        let webpki_ok = self
            .webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .is_ok();
        if let Ok(mut guard) = self.captured.lock() {
            *guard = Some(ProbeResult { webpki_ok, spki_fp });
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub async fn probe_relay_tls(
    relay_url: &RelayUrl,
    connect_timeout: Duration,
) -> Result<ProbeResult, CoreError> {
    let provider = crypto_provider();
    let webpki = PlatformVerifier::new(Arc::clone(&provider)).map_err(|err| {
        CoreError::Tls(format!("failed to initialize platform TLS verifier: {err}"))
    })?;
    let captured = Arc::new(Mutex::new(None));
    let verifier = ProbeVerifier {
        webpki,
        provider: Arc::clone(&provider),
        captured: Arc::clone(&captured),
    };
    let tls_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| CoreError::Tls(format!("failed to configure TLS 1.3 probe: {err}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();

    let (host, port) = relay_url.tcp_target()?;
    let server_name = relay_url.server_name()?;
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| CoreError::Timeout("tls probe tcp connect"))??;
    let connector = TlsConnector::from(Arc::new(tls_config));
    // Complete TLS 1.3 handshake to prove server key possession, then drop without sending HTTP.
    let tls_stream = tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| CoreError::Timeout("tls probe handshake"))?
        .map_err(|err| CoreError::Tls(format!("tls probe handshake failed: {err}")))?;
    drop(tls_stream);

    let result = captured
        .lock()
        .map_err(|_| CoreError::Tls("tls probe state poisoned".to_owned()))?
        .take()
        .ok_or_else(|| CoreError::Tls("server presented no certificate during probe".to_owned()))?;
    Ok(result)
}

#[derive(Debug, Clone)]
pub struct GeneratedCert {
    pub cert_pem: String,
    pub key_pem: SecretString,
    pub spki_fp: SpkiFingerprint,
}

fn sign_self_signed_with_keypair(
    key_pair: &KeyPair,
    sans: &[String],
    validity_days: u32,
) -> Result<GeneratedCert, CoreError> {
    let mut params = CertificateParams::new(sans.to_vec())
        .map_err(|err| CoreError::Tls(format!("invalid certificate SANs: {err}")))?;
    params
        .distinguished_name
        .push(DnType::CommonName, "herdr-relay");
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(i64::from(validity_days));

    let cert = params
        .self_signed(key_pair)
        .map_err(|err| CoreError::Tls(format!("failed to sign self-signed cert: {err}")))?;
    let spki_fp = spki_sha256_from_der(cert.der().as_ref())?;
    Ok(GeneratedCert {
        cert_pem: cert.pem(),
        key_pem: SecretString::new(key_pair.serialize_pem()),
        spki_fp,
    })
}

pub fn generate_self_signed_cert(
    sans: &[String],
    validity_days: u32,
) -> Result<GeneratedCert, CoreError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|err| CoreError::Tls(format!("failed to generate P-256 keypair: {err}")))?;
    sign_self_signed_with_keypair(&key_pair, sans, validity_days)
}

pub fn renew_self_signed_cert(
    existing_key_pem: &str,
    sans: &[String],
    validity_days: u32,
) -> Result<GeneratedCert, CoreError> {
    let key_pair = KeyPair::from_pem(existing_key_pem)
        .map_err(|err| CoreError::Tls(format!("failed to load existing PEM private key: {err}")))?;
    sign_self_signed_with_keypair(&key_pair, sans, validity_days)
}

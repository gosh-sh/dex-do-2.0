//! Technical section 8.1: TLS to a server that attests its own key. Its self-signed certificate
//! proves nothing alone, so a client compares the key of the connection with the attested one.

use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WantsClientCert,
    },
    crypto::{
        ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider,
        WebPkiSupportedAlgorithms,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, Error, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// SHA-256 of the SubjectPublicKeyInfo of the DER `certificate`.
pub fn spki_sha256(certificate: &[u8]) -> Option<[u8; 32]> {
    match x509_parser::parse_x509_certificate(certificate) {
        Ok(([], leaf)) => Some(Sha256::digest(leaf.public_key().raw).into()),
        _ => None,
    }
}

/// TLS 1.3 to a server with the attested key `pin`. Without it any key may answer, and the caller
/// compares it with the attested one before it trusts the connection.
pub fn client(
    pin: Option<[u8; 32]>,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, String> {
    client_with_signal(pin, None)
}

/// HTTP client that tells its owner when a different TLS key ends a handshake.
/// Ordinary transport errors do not set the signal.
pub fn watched_client_config(
    pin: [u8; 32],
    changed: Arc<AtomicBool>,
) -> Result<ClientConfig, String> {
    let mut config = client_with_signal(Some(pin), Some(changed))?.with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

fn client_with_signal(
    pin: Option<[u8; 32]>,
    changed: Option<Arc<AtomicBool>>,
) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, String> {
    let provider: Arc<CryptoProvider> = Arc::new(ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "cannot configure TLS")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AttestedKey {
            pin,
            algorithms,
            changed,
        })))
}

/// HTTP/1.1 over the TLS of [`client`], without a client certificate.
pub fn client_config(pin: Option<[u8; 32]>) -> Result<ClientConfig, String> {
    let mut config = client(pin)?.with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Accepts only a leaf with the key `pin`, or any leaf when unpinned; the handshake signature is
/// verified in both cases. Chains, names and validity dates carry no authority here.
#[derive(Debug)]
struct AttestedKey {
    changed: Option<Arc<AtomicBool>>,
    pin: Option<[u8; 32]>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for AttestedKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.pin {
            Some(pin) if spki_sha256(end_entity) != Some(pin) => {
                if let Some(changed) = &self.changed {
                    changed.store(true, Ordering::Release);
                }
                Err(Error::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ))
            }
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

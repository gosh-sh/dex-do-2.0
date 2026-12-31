//! Technical section 8.1: the client of an attested server accepts exactly the attested TLS key.

use crate::attested_tls::{client_config, spki_sha256};
use rcgen::KeyPair;
use rustls::{
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
    version::{TLS12, TLS13},
    ClientConnection, Error, ServerConfig, ServerConnection, SupportedProtocolVersion,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[derive(Debug)]
struct Presented(Arc<CertifiedKey>);

impl ResolvesServerCert for Presented {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// A new key and its self-signed certificate.
fn identity() -> (CertificateDer<'static>, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["another.name".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (certificate.into(), key)
}

/// The handshake of the client for `pin` with a server that presents `certificate` and signs with
/// `key`.
fn handshake(
    pin: Option<[u8; 32]>,
    certificate: &CertificateDer<'static>,
    key: &KeyPair,
    version: &'static SupportedProtocolVersion,
) -> Result<(), Error> {
    let secret = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let presented = CertifiedKey::new(
        vec![certificate.clone()],
        ring::sign::any_supported_type(&secret).unwrap(),
    );
    let server = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Presented(Arc::new(presented))));
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();
    let name = "192.0.2.1".try_into().unwrap();
    let mut client = ClientConnection::new(Arc::new(client_config(pin).unwrap()), name).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut wire = &wire[..];
        while !wire.is_empty() {
            server.read_tls(&mut wire).unwrap();
            server.process_new_packets()?;
        }
        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        let mut wire = &wire[..];
        while !wire.is_empty() {
            client.read_tls(&mut wire).unwrap();
            client.process_new_packets()?;
        }
    }
    Ok(())
}

#[test]
fn only_the_attested_key_with_its_signature_is_accepted() {
    let (certificate, key) = identity();
    let (_, other_key) = identity();
    let pin = spki_sha256(&certificate);
    assert_eq!(
        pin,
        Some(Sha256::digest(key.public_key_der()).into()),
        "the hash is of the DER SubjectPublicKeyInfo"
    );
    // Without a pin the caller compares the key itself, see `client_config`.
    for pin in [pin, None] {
        assert_eq!(handshake(pin, &certificate, &key, &TLS13), Ok(()));
        // The certificate is public: whoever copies it cannot sign the handshake.
        assert!(handshake(pin, &certificate, &other_key, &TLS13).is_err());
        assert!(handshake(pin, &certificate, &key, &TLS12).is_err());
    }
    assert!(handshake(Some([7; 32]), &certificate, &key, &TLS13).is_err());
    for broken in [
        &[][..],
        b"no certificate",
        &[&certificate[..], &[0]].concat(),
    ] {
        assert_eq!(spki_sha256(broken), None);
    }
}

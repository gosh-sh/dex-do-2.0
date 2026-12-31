//! `TEE_Market.md` P9, GOSH Sandbox Interfaces §4: only a client that proves a known Ed25519 key in
//! the TLS 1.3 handshake gets a connection. It proves the key with a self-signed certificate, of
//! which only the key counts.
#![forbid(unsafe_code)]

use ed25519_dalek::{
    pkcs8::{EncodePrivateKey as _, KeypairBytes},
    SigningKey,
};
use rustls::{
    client::{danger::HandshakeSignatureValid, WantsClientCert},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    CertificateError, ClientConfig, ConfigBuilder, DigitallySignedStruct, DistinguishedName, Error,
    SignatureScheme,
};
use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{sync::Notify, time::Instant};

/// The self-signed certificate of `key`.
pub fn certificate(key: &SigningKey) -> rcgen::CertifiedKey {
    // Without the public key: OpenSSL reads no PKCS#8 with it.
    let pkcs8 = KeypairBytes {
        secret_key: key.to_bytes(),
        public_key: None,
    };
    let made = || {
        let key_pair = rcgen::KeyPair::try_from(pkcs8.to_pkcs8_der().ok()?.as_bytes()).ok()?;
        let mut certificate = rcgen::CertificateParams::default();
        certificate.distinguished_name = rcgen::DistinguishedName::new();
        let cert = certificate.self_signed(&key_pair).ok()?;
        Some(rcgen::CertifiedKey { cert, key_pair })
    };
    made().expect("a certificate of a valid key")
}

/// The TLS configuration of a client that proves `key` on each of its connections.
pub fn proving(
    config: ConfigBuilder<ClientConfig, WantsClientCert>,
    key: &SigningKey,
) -> ClientConfig {
    let made = certificate(key);
    let key = PrivatePkcs8KeyDer::from(made.key_pair.serialize_der());
    let chain = vec![made.cert.der().clone()];
    config
        .with_client_auth_cert(chain, key.into())
        .expect("a certificate of this key")
}

/// Refuses each client in the handshake that proves no key, or one that the function does not know.
pub struct Known<F>(pub F);

impl<F> fmt::Debug for Known<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Known")
    }
}

impl<F: Fn(&[u8; 32]) -> bool + Send + Sync> ClientCertVerifier for Known<F> {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let known = x509_parser::parse_x509_certificate(leaf).is_ok_and(|(_, leaf)| {
            let key = &leaf.public_key().subject_public_key.data;
            <[u8; 32]>::try_from(&key[..]).is_ok_and(|key| (self.0)(&key))
        });
        let refused = CertificateError::ApplicationVerificationFailure;
        known
            .then(ClientCertVerified::assertion)
            .ok_or(refused.into())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 only".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let ring = rustls::crypto::ring::default_provider();
        let algorithms = &ring.signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, leaf, signature, algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// The connections of one listener. Those in the handshake and those with a known key have separate
/// places, so that a stranger never takes one from a known client.
#[derive(Default)]
pub struct Places {
    held: Mutex<(u64, BTreeMap<u64, Held>)>,
    freed: Notify,
}

struct Held {
    known: bool,
    /// Since when it has been of no use.
    idle: Instant,
    used: bool,
    /// It gave way to a new connection and closes.
    left: bool,
    leave: Arc<Notify>,
}

/// The place of one connection, from its accept until its close.
pub struct Place {
    places: Arc<Places>,
    id: u64,
    leave: Arc<Notify>,
}

impl Places {
    fn held(&self) -> MutexGuard<'_, (u64, BTreeMap<u64, Held>)> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of places taken now.
    pub fn taken(&self) -> usize {
        self.held().1.len()
    }

    /// A free one of the `all` places in the handshake, or of those with a `known` key.
    pub fn free(self: &Arc<Self>, known: bool, all: usize) -> Option<Place> {
        let mut held = self.held();
        if held.1.values().filter(|held| held.known == known).count() >= all {
            return None;
        }
        let leave = Arc::new(Notify::new());
        let id = held.0;
        held.0 += 1;
        let place = Held {
            known,
            idle: Instant::now(),
            used: false,
            left: false,
            leave: leave.clone(),
        };
        held.1.insert(id, place);
        Some(Place {
            places: self.clone(),
            id,
            leave,
        })
    }

    /// As [`Self::free`]; without a free place, the connection that has been of no use the longest
    /// closes first, one at a time. `None` if each is in use.
    pub async fn take(self: &Arc<Self>, known: bool, all: usize) -> Option<Place> {
        loop {
            let freed = self.freed.notified();
            if let Some(place) = self.free(known, all) {
                return Some(place);
            }
            if !self.give_way(known) {
                return None;
            }
            freed.await;
        }
    }

    /// Closes the connection in the handshake, or with a `known` key, that has been of no use the
    /// longest, one at a time. False if each is in use.
    pub fn give_way(&self, known: bool) -> bool {
        let mut held = self.held();
        let mut among: Vec<_> = held
            .1
            .values_mut()
            .filter(|held| held.known == known)
            .collect();
        if among.iter().any(|held| held.left) {
            return true;
        }
        among.retain(|held| !held.used);
        let Some(oldest) = among.into_iter().min_by_key(|held| held.idle) else {
            return false;
        };
        oldest.left = true;
        oldest.leave.notify_one();
        true
    }
}

impl Place {
    fn held<T>(&self, change: impl FnOnce(&mut Held) -> T) -> Option<T> {
        self.places.held().1.get_mut(&self.id).map(change)
    }

    /// Keeps the place for a request. False if it is already given away.
    pub fn using(&self) -> bool {
        self.held(|held| {
            held.used = !held.left;
            held.used
        })
        .unwrap_or(false)
    }

    /// The request did not count: the place is as before it.
    pub fn unused(&self) {
        self.held(|held| held.used = false);
    }

    /// The request ended.
    pub fn used(&self) {
        self.held(|held| {
            if std::mem::take(&mut held.used) {
                held.idle = Instant::now();
            }
        });
    }

    /// Returns once the connection must close, because a new one takes its place.
    pub async fn left(&self) {
        self.leave.notified().await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.held().1.remove(&self.id);
        self.places.freed.notify_waiters();
    }
}

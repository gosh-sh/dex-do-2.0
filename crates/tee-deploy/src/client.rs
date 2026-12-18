//! Operator connection to a deployment module (technical section 22.5).

use crate::{attested_tls_hash, tls13, HttpsMinerTransport, MinerTransport};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, DigitallySignedStruct, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc};
use tee_miner_verifier::{
    verify_attestation, Collateral, NitroCollateral, VerificationContext, VerificationPolicy,
    VerifiedTee,
};

/// Attests the module at `address`, which runs only as a Nitro Enclave
/// (section 22), with `context.expected_nonce` under section 7.3 and returns
/// a client that reaches only the attested TLS key, together with the
/// verified identity.
pub async fn connect(
    address: SocketAddr,
    policy: &VerificationPolicy,
    context: &VerificationContext,
) -> Result<(reqwest::Client, VerifiedTee), String> {
    // Any key may answer this single call; its leaf must then match the
    // attested hash before any other request is sent.
    let reply = transport(None, address.port())?
        .attest(&address.ip().to_string(), context.expected_nonce)
        .await
        .map_err(|_| "module attestation unavailable")?;
    let nitro = Collateral::Nitro(NitroCollateral {});
    let verified = verify_attestation(&reply.evidence, &nitro, policy, context)
        .map_err(|_| "module attestation rejected")?;
    let attested = attested_tls_hash(&reply.evidence, &verified)
        .map_err(|_| "module manifest attests no TLS key")?;
    if spki_sha256(&reply.peer_certificate) != Some(attested) {
        return Err("module TLS key differs from its attested key".to_owned());
    }
    Ok((transport(Some(attested), address.port())?.client, verified))
}

fn transport(pin: Option<[u8; 32]>, port: u16) -> Result<HttpsMinerTransport, String> {
    let verifier = ModuleKey {
        pin,
        algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
    };
    let tls = tls13()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    HttpsMinerTransport::with_tls(tls, port, None)
}

fn spki_sha256(certificate: &[u8]) -> Option<[u8; 32]> {
    match x509_parser::parse_x509_certificate(certificate) {
        Ok(([], leaf)) => Some(Sha256::digest(leaf.public_key().raw).into()),
        _ => None,
    }
}

/// Accepts only a leaf whose SubjectPublicKeyInfo hashes to `pin`, or any
/// leaf when unpinned; the handshake signature is verified in both cases.
/// Chains, names and validity dates carry no authority here.
#[derive(Debug)]
pub(crate) struct ModuleKey {
    pub(crate) pin: Option<[u8; 32]>,
    pub(crate) algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for ModuleKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.pin {
            Some(pin) if spki_sha256(end_entity) != Some(pin) => Err(
                rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure),
            ),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

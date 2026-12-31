//! Operator connection to a deployment module (technical section 22.5).

use crate::{attested_tls_hash, HttpsMinerTransport, MinerTransport};
use std::net::SocketAddr;
use tee_miner_provider_api::attested_tls::spki_sha256;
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
    let reply = HttpsMinerTransport::new(None, None)?
        .attest(address, context.expected_nonce)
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
    let client = HttpsMinerTransport::new(Some(attested), None)?.client(None)?;
    Ok((client, verified))
}

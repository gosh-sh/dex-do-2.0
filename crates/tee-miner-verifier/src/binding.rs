use crate::{
    bounds::at_most, wire::parse_hex, EvidenceEnvelope, VerificationContext, VerifyError,
    MAX_MANIFEST_BYTES,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;

pub(crate) struct ManifestFacts {
    pub miner_pubkey: [u8; 32],
    pub key_manifest_hash: [u8; 32],
    pub tool_keys: BTreeMap<String, BTreeMap<String, [u8; 32]>>,
    /// The raw `kem` key, which a Nitro document carries as `public_key`.
    #[cfg_attr(not(feature = "nitro"), allow(dead_code))]
    pub kem: [u8; 32],
}

// Declaration order is the miner's alphabetical canonical object order.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyManifest {
    kem: String,
    operator: Option<String>,
    sign: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_spki_sha256: Option<String>,
    tools: BTreeMap<String, BTreeMap<String, String>>,
    v: u8,
}

pub(crate) fn verify_manifest_binding(
    evidence: &EvidenceEnvelope,
    context: &VerificationContext,
    authenticated_report_data: &[u8; 64],
) -> Result<ManifestFacts, VerifyError> {
    let facts = verify_manifest(evidence, context)?;
    let mut report_data = Sha512::new();
    report_data.update(b"tee-miner/v1/attest\0");
    report_data.update(context.expected_nonce);
    report_data.update(facts.key_manifest_hash);
    let expected: [u8; 64] = report_data.finalize().into();
    if &expected != authenticated_report_data {
        return Err(VerifyError::InvalidBinding);
    }
    Ok(facts)
}

/// The checks every platform shares: the caller's nonce and the strict,
/// canonical key manifest.
pub(crate) fn verify_manifest(
    evidence: &EvidenceEnvelope,
    context: &VerificationContext,
) -> Result<ManifestFacts, VerifyError> {
    at_most(evidence.key_manifest.len(), MAX_MANIFEST_BYTES)?;
    if evidence.nonce != context.expected_nonce {
        return Err(VerifyError::InvalidBinding);
    }
    let manifest: KeyManifest =
        serde_json::from_slice(&evidence.key_manifest).map_err(|_| VerifyError::InvalidManifest)?;
    if manifest.tools.len() > 8 {
        return Err(VerifyError::InvalidManifest);
    }
    match (manifest.v, manifest.tls_spki_sha256.as_deref()) {
        (1, None) => {}
        (2, Some(hash)) => {
            parse_hex::<32>(hash).map_err(|_| VerifyError::InvalidManifest)?;
        }
        _ => return Err(VerifyError::InvalidManifest),
    }
    let kem = parse_hex::<32>(&manifest.kem).map_err(|_| VerifyError::InvalidManifest)?;
    let miner_pubkey = parse_hex::<32>(&manifest.sign).map_err(|_| VerifyError::InvalidManifest)?;
    VerifyingKey::from_bytes(&miner_pubkey).map_err(|_| VerifyError::InvalidManifest)?;
    if let Some(operator) = &manifest.operator {
        let operator = parse_hex::<32>(operator).map_err(|_| VerifyError::InvalidManifest)?;
        VerifyingKey::from_bytes(&operator).map_err(|_| VerifyError::InvalidManifest)?;
    }
    let mut tool_keys = BTreeMap::new();
    for (tool, keys) in &manifest.tools {
        if !tool_id(tool) || keys.len() > 8 {
            return Err(VerifyError::InvalidManifest);
        }
        let mut decoded = BTreeMap::new();
        for (purpose, value) in keys {
            if !purpose_id(purpose) {
                return Err(VerifyError::InvalidManifest);
            }
            decoded.insert(
                purpose.clone(),
                parse_hex::<32>(value).map_err(|_| VerifyError::InvalidManifest)?,
            );
        }
        tool_keys.insert(tool.clone(), decoded);
    }
    let canonical = serde_json::to_vec(&manifest).map_err(|_| VerifyError::InvalidManifest)?;
    if canonical != evidence.key_manifest {
        return Err(VerifyError::InvalidManifest);
    }
    Ok(ManifestFacts {
        miner_pubkey,
        key_manifest_hash: Sha256::digest(&evidence.key_manifest).into(),
        tool_keys,
        kem,
    })
}

fn tool_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn purpose_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

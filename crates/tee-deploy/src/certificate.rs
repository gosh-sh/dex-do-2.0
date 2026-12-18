//! DeployCert v1 encoding and autonomous verification against trusted policy.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tee_miner_verifier::HardwareIdentity;

pub const DEPLOY_CERT_PREIMAGE_LEN: usize = 156;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployCert {
    pub preimage: String,
    pub sig: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeployCertFields {
    pub module_pubkey: [u8; 32],
    pub module_release_id: [u8; 32],
    pub provider: String,
    pub machine_id: String,
    pub hw_identity: [u8; 32],
    pub deployed_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisteredModule {
    pub module_pubkey: String,
    pub module_release_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployCertPolicy {
    pub registrations: Vec<RegisteredModule>,
    pub allowed_module_releases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDeployCert {
    pub module_pubkey: [u8; 32],
    pub module_release_id: [u8; 32],
    pub provider: String,
    pub machine_id_hash: [u8; 32],
    pub hw_identity: [u8; 32],
    pub deployed_at: u64,
}

#[derive(Debug)]
pub struct CertificateError(&'static str);

impl std::fmt::Display for CertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for CertificateError {}

pub(crate) fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], CertificateError> {
    if value.len() != N * 2
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CertificateError("invalid canonical hex"));
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| CertificateError("invalid canonical hex"))?;
    Ok(bytes)
}

pub fn preimage(
    fields: &DeployCertFields,
) -> Result<[u8; DEPLOY_CERT_PREIMAGE_LEN], CertificateError> {
    let provider = fields.provider.as_bytes();
    if provider.is_empty() || provider.len() > 16 || !provider.is_ascii() || provider.contains(&0) {
        return Err(CertificateError("invalid provider"));
    }
    let mut bytes = [0; DEPLOY_CERT_PREIMAGE_LEN];
    bytes[..4].copy_from_slice(b"TDC1");
    bytes[4..36].copy_from_slice(&fields.module_pubkey);
    bytes[36..68].copy_from_slice(&fields.module_release_id);
    bytes[68..68 + provider.len()].copy_from_slice(provider);
    bytes[84..116].copy_from_slice(&Sha256::digest(fields.machine_id.as_bytes()));
    bytes[116..148].copy_from_slice(&fields.hw_identity);
    bytes[148..156].copy_from_slice(&fields.deployed_at.to_be_bytes());
    Ok(bytes)
}

pub fn sign(fields: &DeployCertFields, key: &SigningKey) -> Result<DeployCert, CertificateError> {
    if key.verifying_key().to_bytes() != fields.module_pubkey {
        return Err(CertificateError("signing key mismatch"));
    }
    let bytes = preimage(fields)?;
    Ok(DeployCert {
        preimage: hex::encode(bytes),
        sig: hex::encode(key.sign(&Sha256::digest(bytes)).to_bytes()),
    })
}

pub fn verify(
    certificate: &DeployCert,
    policy: &DeployCertPolicy,
    expected_hw_identity: &[u8; 32],
) -> Result<VerifiedDeployCert, CertificateError> {
    let bytes = decode_hex::<DEPLOY_CERT_PREIMAGE_LEN>(&certificate.preimage)?;
    let signature = decode_hex::<64>(&certificate.sig)?;
    if &bytes[..4] != b"TDC1" {
        return Err(CertificateError("invalid certificate magic"));
    }
    let provider_field = &bytes[68..84];
    let len = provider_field.iter().position(|&b| b == 0).unwrap_or(16);
    if len == 0
        || !provider_field[..len].is_ascii()
        || provider_field[len..].iter().any(|&b| b != 0)
    {
        return Err(CertificateError("invalid provider padding"));
    }
    let module_pubkey = bytes[4..36].try_into().expect("fixed certificate layout");
    let module_release_id = bytes[36..68].try_into().expect("fixed certificate layout");
    let machine_id_hash = bytes[84..116].try_into().expect("fixed certificate layout");
    let hw_identity = bytes[116..148]
        .try_into()
        .expect("fixed certificate layout");
    if &hw_identity != expected_hw_identity {
        return Err(CertificateError("hardware identity mismatch"));
    }
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    // Technical specification section 22, Versions: no version or certificate can be revoked.
    if !contains(&policy.allowed_module_releases, &module_release_id)? {
        return Err(CertificateError("module release not admitted"));
    }
    let mut registered = false;
    for registration in &policy.registrations {
        let key = decode_hex::<32>(&registration.module_pubkey)?;
        let release = decode_hex::<32>(&registration.module_release_id)?;
        if key == module_pubkey && release == module_release_id {
            registered = true;
        }
    }
    if !registered {
        return Err(CertificateError("module not registered"));
    }
    VerifyingKey::from_bytes(&module_pubkey)
        .map_err(|_| CertificateError("invalid module key"))?
        .verify_strict(&digest, &Signature::from_bytes(&signature))
        .map_err(|_| CertificateError("invalid certificate signature"))?;
    Ok(VerifiedDeployCert {
        module_pubkey,
        module_release_id,
        provider: String::from_utf8(provider_field[..len].to_vec())
            .map_err(|_| CertificateError("invalid provider"))?,
        machine_id_hash,
        hw_identity,
        deployed_at: u64::from_be_bytes(
            bytes[148..156]
                .try_into()
                .expect("fixed certificate layout"),
        ),
    })
}

fn contains(values: &[String], expected: &[u8; 32]) -> Result<bool, CertificateError> {
    let mut found = false;
    for value in values {
        found |= decode_hex::<32>(value)? == *expected;
    }
    Ok(found)
}

pub fn hardware_identity_hash(identity: &HardwareIdentity) -> [u8; 32] {
    match identity {
        HardwareIdentity::Snp { chip_id, .. } => Sha256::digest(chip_id).into(),
        HardwareIdentity::Tdx { ppid, .. } => Sha256::digest(ppid).into(),
        // Nitro evidence names no hardware, and no SNP CHIP_ID or TDX PPID has an
        // all-zero SHA-256 (finding one is infeasible). DeployCert issuance
        // rejects Nitro before it gets here.
        HardwareIdentity::Nitro => [0; 32],
    }
}

#[cfg(test)]
#[test]
fn nitro_has_the_all_zero_hardware_identity_hash() {
    assert_eq!(hardware_identity_hash(&HardwareIdentity::Nitro), [0; 32]);
}

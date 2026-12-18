//! The strict one-bytes JSON interface of market rule V10.

use crate::{json, MALFORMED};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{Map, Value};
#[cfg(any(feature = "snp", feature = "tdx"))]
use tee_miner_verifier::OsImagePolicy;
#[cfg(feature = "snp")]
use tee_miner_verifier::SnpUkiEntry;
use tee_miner_verifier::{Collateral, EvidenceEnvelope};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address {
    pub dapp_id: [u8; 32],
    pub account_id: [u8; 32],
}

impl Address {
    pub fn bytes(self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&self.dapp_id);
        bytes[32..].copy_from_slice(&self.account_id);
        bytes
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self {
            dapp_id: bytes[..32].try_into().expect("fixed address layout"),
            account_id: bytes[32..].try_into().expect("fixed address layout"),
        }
    }

    pub fn value(self) -> Value {
        serde_json::json!({"dapp_id":hex::encode(self.dapp_id),"account_id":hex::encode(self.account_id)})
    }
}

impl From<avm_contract_sdk::AccountAddress> for Address {
    fn from(value: avm_contract_sdk::AccountAddress) -> Self {
        Self {
            dapp_id: value.dapp_id,
            account_id: value.account_id,
        }
    }
}

impl From<Address> for avm_contract_sdk::AccountAddress {
    fn from(value: Address) -> Self {
        Self {
            dapp_id: value.dapp_id,
            account_id: value.account_id,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    pub measurements: Value,
    pub csp_ids: Vec<String>,
    pub module: bool,
    /// V2: `u64::MAX` while the release is not retired.
    pub retire_at: u64,
}

pub struct Admit {
    pub release: [u8; 32],
    pub entry: Admission,
}

pub struct Verification {
    pub evidence: EvidenceEnvelope,
    pub collateral: Option<Collateral>,
    pub cache_key: Option<[u8; 32]>,
    pub binding: Value,
    pub owner: Address,
}

/// V10, W4: the registration that a deployment module's wallet writes into the first bytes of `deploy_answer`:
/// `operator` (32) || `release_id` (32) || `nitro_epoch` (u64, little-endian).
pub const MODULE_REGISTRATION_LEN: usize = 72;

#[cfg(feature = "nitro")]
pub struct DeploymentAnswer {
    pub answer: Vec<u8>,
    pub signature: [u8; 64],
    /// V12: the historical relay of a refused daughter notification, with the current
    /// module key; absent for a fresh answer.
    pub relay: Option<([u8; 32], Relay)>,
    /// V12: the repeated `order`, `wallet` and `module_pubkey` of the exact historical
    /// five-field input; absent for the fresh input.
    pub historical: Option<(u64, Address, [u8; 32])>,
}

/// V12: the relay modes of a refused daughter notification.
#[cfg(feature = "nitro")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relay {
    Certify,
    Record,
    Dispose,
}

pub fn bytes(encoded: &[u8]) -> Result<&[u8], u32> {
    let prefix: [u8; 4] = encoded
        .get(..4)
        .ok_or(MALFORMED)?
        .try_into()
        .map_err(|_| MALFORMED)?;
    let body = encoded.get(4..).ok_or(MALFORMED)?;
    if body.len() != u32::from_le_bytes(prefix) as usize {
        return Err(MALFORMED);
    }
    Ok(body)
}

pub fn abi(body: &[u8]) -> Result<Vec<u8>, u32> {
    let length = u32::try_from(body.len()).map_err(|_| MALFORMED)?;
    let mut encoded = Vec::with_capacity(4 + body.len());
    encoded.extend_from_slice(&length.to_le_bytes());
    encoded.extend_from_slice(body);
    Ok(encoded)
}

pub fn decode(encoded: &[u8]) -> Result<Value, u32> {
    if encoded.len() > 1_048_576 {
        return Err(MALFORMED);
    }
    let value = json::parse(bytes(encoded)?).map_err(|_| MALFORMED)?;
    value.as_object().ok_or(MALFORMED)?;
    Ok(value)
}

pub fn object<'a>(
    value: &'a Value,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>, u32> {
    let object = value.as_object().ok_or(MALFORMED)?;
    if required.iter().any(|key| !object.contains_key(*key))
        || object
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(MALFORMED);
    }
    Ok(object)
}

pub fn uint(value: &Value, maximum: u64) -> Result<u64, u32> {
    let number = value.as_u64().ok_or(MALFORMED)?;
    if number > maximum {
        return Err(MALFORMED);
    }
    Ok(number)
}

pub fn text(value: &Value) -> Result<&str, u32> {
    value.as_str().ok_or(MALFORMED)
}

pub fn hex_bytes(value: &Value) -> Result<Vec<u8>, u32> {
    let value = text(value)?;
    if value.len() % 2 != 0
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(MALFORMED);
    }
    hex::decode(value).map_err(|_| MALFORMED)
}

pub fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], u32> {
    let encoded = text(value)?;
    if encoded.len() != 2 * N {
        return Err(MALFORMED);
    }
    hex_bytes(value)?.try_into().map_err(|_| MALFORMED)
}

pub fn address(value: &Value) -> Result<Address, u32> {
    let object = object(value, &["dapp_id", "account_id"], &[])?;
    Ok(Address {
        dapp_id: fixed(&object["dapp_id"])?,
        account_id: fixed(&object["account_id"])?,
    })
}

pub fn empty(value: &Value) -> Result<(), u32> {
    object(value, &[], &[]).map(|_| ())
}

pub fn times(value: &Value) -> Result<(u32, u32), u32> {
    let fields = object(value, &["challenge_s", "registration_s"], &[])?;
    let challenge = uint(&fields["challenge_s"], u32::MAX.into())? as u32;
    let registration = uint(&fields["registration_s"], u32::MAX.into())? as u32;
    if challenge == 0 || registration == 0 {
        return Err(MALFORMED);
    }
    Ok((challenge, registration))
}

pub fn admit(value: &Value) -> Result<Admit, u32> {
    let fields = object(
        value,
        &["release_id", "measurements", "csp_ids", "module"],
        &[],
    )?;
    let release = fixed(&fields["release_id"])?;
    let measurements = &fields["measurements"];
    #[cfg(feature = "snp")]
    {
        let fields = object(measurements, &["os_images", "uki"], &[])?;
        images(&fields["os_images"])?;
        for entry in fields["uki"].as_array().ok_or(MALFORMED)? {
            let uki = object(
                entry,
                &[
                    "release_id",
                    "measurement",
                    "guest_policy",
                    "firmware_sha256",
                    "vcpus",
                    "vcpu_type",
                    "guest_features",
                ],
                &[],
            )?;
            if fixed::<32>(&uki["release_id"])? != release {
                return Err(MALFORMED);
            }
            fixed::<48>(&uki["measurement"])?;
            fixed::<32>(&uki["firmware_sha256"])?;
            uint(&uki["guest_policy"], u64::MAX)?;
            uint(&uki["guest_features"], u64::MAX)?;
            uint(&uki["vcpus"], u32::MAX.into())?;
            text(&uki["vcpu_type"])?;
            let _: SnpUkiEntry = typed(entry)?;
        }
    }
    #[cfg(feature = "tdx")]
    {
        let fields = object(measurements, &["os_images"], &[])?;
        images(&fields["os_images"])?;
    }
    #[cfg(feature = "nitro")]
    {
        let fields = object(measurements, &["pcr0"], &[])?;
        for pcr in fields["pcr0"].as_array().ok_or(MALFORMED)? {
            fixed::<48>(pcr)?;
        }
    }
    let csp_ids: Vec<String> = typed(&fields["csp_ids"])?;
    if !cfg!(feature = "snp") && !csp_ids.is_empty() {
        return Err(MALFORMED);
    }
    Ok(Admit {
        release,
        entry: Admission {
            measurements: measurements.clone(),
            csp_ids,
            module: fields["module"].as_bool().ok_or(MALFORMED)?,
            retire_at: u64::MAX,
        },
    })
}

pub fn retire(value: &Value) -> Result<([u8; 32], u64), u32> {
    let fields = object(value, &["release_id", "retire_at"], &[])?;
    Ok((
        fixed(&fields["release_id"])?,
        uint(&fields["retire_at"], u64::MAX)?,
    ))
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn images(value: &Value) -> Result<(), u32> {
    for entry in value.as_array().ok_or(MALFORMED)? {
        let kind = text(entry.get("kind").ok_or(MALFORMED)?)?;
        match kind {
            "snp" if cfg!(feature = "snp") => {
                let fields = object(entry, &["kind", "os_image_hash"], &[])?;
                fixed::<32>(&fields["os_image_hash"])?;
            }
            "tdx_lite" if cfg!(feature = "tdx") => {
                let fields = object(entry, &["kind", "os_image_hash"], &[])?;
                fixed::<32>(&fields["os_image_hash"])?;
            }
            "tdx_legacy" if cfg!(feature = "tdx") => {
                let fields = object(entry, &["kind", "os_image_hash", "machines"], &[])?;
                fixed::<32>(&fields["os_image_hash"])?;
                for machine in fields["machines"].as_array().ok_or(MALFORMED)? {
                    let machine = object(
                        machine,
                        &[
                            "vm_config_sha256",
                            "mrtd",
                            "rtmr0",
                            "rtmr1",
                            "rtmr2",
                            "acpi",
                        ],
                        &[],
                    )?;
                    fixed::<32>(&machine["vm_config_sha256"])?;
                    for name in ["mrtd", "rtmr0", "rtmr1", "rtmr2"] {
                        fixed::<48>(&machine[name])?;
                    }
                    let acpi = object(&machine["acpi"], &["loader", "rsdp", "tables"], &[])?;
                    for name in ["loader", "rsdp", "tables"] {
                        fixed::<48>(&acpi[name])?;
                    }
                }
            }
            _ => return Err(MALFORMED),
        }
        let _: OsImagePolicy = typed(entry)?;
    }
    Ok(())
}

pub fn evidence(value: &Value) -> Result<EvidenceEnvelope, u32> {
    let fields = object(value, &["v", "nonce", "key_manifest", "attestation"], &[])?;
    uint(&fields["v"], u8::MAX.into())?;
    fixed::<32>(&fields["nonce"])?;
    text(&fields["key_manifest"])?;
    hex_bytes(&fields["attestation"])?;
    typed(value)
}

pub fn collateral(value: &Value) -> Result<Collateral, u32> {
    let fields = object(value, &["kind", "data"], &[])?;
    match text(&fields["kind"])? {
        "snp" => {
            object(
                &fields["data"],
                &["ark_der", "intermediate_der", "vek_der", "crls_der"],
                &[],
            )?;
        }
        "tdx" => {
            let fields = object(
                &fields["data"],
                &[
                    "pck_crl_issuer_chain",
                    "root_ca_crl",
                    "pck_crl",
                    "tcb_info_issuer_chain",
                    "tcb_info",
                    "tcb_info_signature",
                    "qe_identity_issuer_chain",
                    "qe_identity",
                    "qe_identity_signature",
                ],
                &["pck_certificate_chain"],
            )?;
            for name in [
                "root_ca_crl",
                "pck_crl",
                "tcb_info_signature",
                "qe_identity_signature",
            ] {
                hex_bytes(&fields[name])?;
            }
            if let Some(chain) = fields.get("pck_certificate_chain") {
                text(chain)?;
            }
        }
        "nitro" => {
            empty(&fields["data"])?;
        }
        _ => return Err(MALFORMED),
    }
    typed(value)
}

#[cfg(any(feature = "snp", feature = "tdx"))]
pub fn preparation(value: &Value) -> Result<(EvidenceEnvelope, Collateral), u32> {
    let fields = object(value, &["evidence", "collateral"], &[])?;
    Ok((
        evidence(&fields["evidence"])?,
        collateral(&fields["collateral"])?,
    ))
}

fn binding(value: &Value) -> Result<Address, u32> {
    let fields = object(
        value,
        &[
            "v",
            "network",
            "owner_contract",
            "owner_pubkey",
            "miner_pubkey",
            "nonce",
            "binding_hash",
            "owner_sig",
            "miner_sig",
        ],
        &[],
    )?;
    if uint(&fields["v"], u8::MAX.into())? != 1 {
        return Err(MALFORMED);
    }
    for name in [
        "network",
        "owner_pubkey",
        "miner_pubkey",
        "nonce",
        "binding_hash",
    ] {
        fixed::<32>(&fields[name])?;
    }
    fixed::<64>(&fields["owner_sig"])?;
    fixed::<64>(&fields["miner_sig"])?;
    address(&fields["owner_contract"])
}

pub fn verification(value: &Value) -> Result<Verification, u32> {
    let fields = object(
        value,
        &["evidence", "binding"],
        &["collateral", "cache_key"],
    )?;
    if fields.contains_key("collateral") == fields.contains_key("cache_key") {
        return Err(MALFORMED);
    }
    let collateral = fields.get("collateral").map(collateral).transpose()?;
    let cache_key = fields.get("cache_key").map(fixed).transpose()?;
    Ok(Verification {
        evidence: evidence(&fields["evidence"])?,
        collateral,
        cache_key,
        owner: binding(&fields["binding"])?,
        binding: fields["binding"].clone(),
    })
}

#[cfg(feature = "nitro")]
pub fn deployment_answer(value: &Value) -> Result<DeploymentAnswer, u32> {
    let fields = object(
        value,
        &["answer", "answer_sig"],
        &["module_pubkey", "relay", "order", "wallet"],
    )?;
    let historical = match (fields.get("order"), fields.get("wallet")) {
        (None, None) => None,
        (Some(order), Some(wallet)) if !fields.contains_key("relay") => Some((
            uint(order, u64::MAX)?,
            address(wallet)?,
            fixed(fields.get("module_pubkey").ok_or(MALFORMED)?)?,
        )),
        _ => return Err(MALFORMED),
    };
    let relay = match (fields.get("module_pubkey"), fields.get("relay").map(text)) {
        (None, None) => None,
        (Some(_), None) if historical.is_some() => None,
        (Some(key), Some(relay)) => Some((
            fixed(key)?,
            match relay? {
                "certify" => Relay::Certify,
                "record" => Relay::Record,
                "dispose" => Relay::Dispose,
                _ => return Err(MALFORMED),
            },
        )),
        _ => return Err(MALFORMED),
    };
    Ok(DeploymentAnswer {
        answer: hex_bytes(&fields["answer"])?,
        signature: fixed(&fields["answer_sig"])?,
        relay,
        historical,
    })
}

pub fn typed<T: DeserializeOwned>(value: &Value) -> Result<T, u32> {
    serde_json::from_value(value.clone()).map_err(|_| MALFORMED)
}

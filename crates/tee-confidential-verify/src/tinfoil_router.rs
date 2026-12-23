//! X6 appraisal of the Tinfoil inference router (Providers §6).
//!
//! The capture carries the router's v3 attestation document for the issued
//! challenge, the TLS leaf of the connection that carried it and the router's
//! `/.well-known/tinfoil-proxy` answer from that same connection. The SEV-SNP
//! report binds the challenge and the endorsed keys; the signed router release
//! fixes the measured code that verifies each model enclave before it lists
//! the enclave and routes to it.

use crate::{
    base64, certificate_spki, parse_capture, sha256, sigstore, snp, tinfoil, Appraisal, Reject,
    Result, Trust, Verified,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tee_miner_verifier::{SnpCollateral, VerificationPolicy};
use x509_cert::{der::Decode, Certificate};

/// The release profile's trust opening for one exact router model route.
pub struct TinfoilPolicy<'a> {
    pub endpoint: &'a str,
    pub model: &'a str,
    /// The model's project that the measured router release pins.
    pub model_project: &'a str,
    pub snp: &'a VerificationPolicy,
    pub repository: &'a str,
    pub artifact_sha256: &'a [u8; 32],
    pub sigstore_roots: &'a Value,
}

pub const TINFOIL_ATTESTATION_PATH: &str = "/.well-known/tinfoil-attestation";
pub const TINFOIL_PROXY_PATH: &str = "/.well-known/tinfoil-proxy";

const CAPTURE_SCHEMA: &str = "gosh-sandbox/tinfoil-router-capture/v1";
const SESSION_DOMAIN: &[u8] = b"gosh-sandbox/tinfoil-session/v1\0";
const DOCUMENT_FORMAT: &str = "https://tinfoil.sh/predicate/attestation/v3";
const REPORT_DATA_V1: &str = "https://tinfoil.sh/report-data/v1";
const SNP_REPORT_FORMAT: &str = "https://tinfoil.sh/format/sev-snp-report/v1";
const CRYPTO_MATERIAL_FORMAT: &str = "https://tinfoil.sh/crypto-material/v1";
const DEVICE_EVIDENCE_FORMAT: &str = "https://tinfoil.sh/device-evidence/v1";
const TLS_KEY_FORMAT: &str = "https://tinfoil.sh/key/spki-fp-sha256/v1";
const HPKE_KEY_FORMAT: &str = "https://tinfoil.sh/key/x25519-hpke/v1";
const VCEK_FORMAT: &str = "https://tinfoil.sh/collateral/amd-vcek/v1";
const CRL_FORMAT: &str = "https://tinfoil.sh/collateral/amd-crl/v1";
const CODE_FORMAT: &str = "https://tinfoil.sh/collateral/sigstore-code/v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    nonce: String,
    live_tls_leaf_certificate_der_base64: String,
    attestation_base64: String,
    proxy_base64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: String,
    challenge: Challenge,
    cpu_evidence: CpuEvidence,
    crypto_material: String,
    device_evidence: String,
    collateral: Vec<Collateral>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    nonce: String,
    report_data: String,
    report_data_algorithm: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CpuEvidence {
    format: String,
    report_base64: String,
    endorsed: Endorsed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endorsed {
    crypto_material_hash: String,
    device_evidence_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collateral {
    id: String,
    #[allow(dead_code)]
    role: String,
    format: String,
    #[serde(default)]
    #[allow(dead_code)]
    subjects: Vec<String>,
    data: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    format: String,
    items: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    id: String,
    format: String,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vcek {
    vcek_der_base64: String,
    cert_chain_pem: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Crl {
    crl_der_base64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    repo: String,
    #[allow(dead_code)]
    tag: String,
    digest: String,
    sigstore_bundle: Value,
}

/// The document's challenge-bound facts, before any hardware appraisal.
struct Bound {
    nonce: [u8; 32],
    report_data: [u8; 64],
    tls_spki_sha256: [u8; 32],
    hpke_key: [u8; 32],
    report: Vec<u8>,
    collateral: Vec<Collateral>,
}

fn hex32(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).map_err(|_| Reject::Malformed)?;
    if hex::encode(&bytes) != value {
        return Err(Reject::Malformed);
    }
    bytes.try_into().map_err(|_| Reject::Malformed)
}

/// Strictly parse a v3 document and check its report-data/v1 derivation:
/// REPORT_DATA = SHA-256(algorithm || nonce || SHA-256(crypto_material) ||
/// SHA-256(device_evidence)) || 32 zero bytes, over the exact decoded sections.
fn bind_document(raw: &[u8], nonce: &str) -> Result<Bound> {
    crate::check_evidence(raw)?;
    let doc: Document = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    if doc.format != DOCUMENT_FORMAT
        || doc.challenge.report_data_algorithm != REPORT_DATA_V1
        || doc.cpu_evidence.format != SNP_REPORT_FORMAT
    {
        return Err(Reject::Schema);
    }
    if doc.challenge.nonce != nonce {
        return Err(Reject::Challenge);
    }
    let nonce = hex32(nonce)?;
    let crypto = base64(&doc.crypto_material)?;
    let device = base64(&doc.device_evidence)?;
    let (crypto_hash, device_hash) = (sha256(&crypto), sha256(&device));
    if hex32(&doc.cpu_evidence.endorsed.crypto_material_hash)? != crypto_hash
        || hex32(&doc.cpu_evidence.endorsed.device_evidence_hash)? != device_hash
    {
        return Err(Reject::Key);
    }
    let mut preimage = REPORT_DATA_V1.as_bytes().to_vec();
    preimage.extend_from_slice(&nonce);
    preimage.extend_from_slice(&crypto_hash);
    preimage.extend_from_slice(&device_hash);
    let mut report_data = [0; 64];
    report_data[..32].copy_from_slice(&sha256(&preimage));
    if hex::encode(report_data) != doc.challenge.report_data {
        return Err(Reject::Challenge);
    }

    // The router serves inference on its own CPU: no device evidence.
    let device: Section = serde_json::from_slice(&device).map_err(|_| Reject::Malformed)?;
    if device.format != DEVICE_EVIDENCE_FORMAT || !device.items.is_empty() {
        return Err(Reject::Schema);
    }
    let crypto: Section = serde_json::from_slice(&crypto).map_err(|_| Reject::Malformed)?;
    if crypto.format != CRYPTO_MATERIAL_FORMAT {
        return Err(Reject::Schema);
    }
    let key = |id: &str, format: &str| -> Result<[u8; 32]> {
        let mut items = crypto.items.iter().filter(|item| item.id == id);
        match (items.next(), items.next()) {
            (Some(item), None) if item.format == format => hex32(&item.data),
            _ => Err(Reject::Key),
        }
    };
    Ok(Bound {
        nonce,
        report_data,
        tls_spki_sha256: key("tls", TLS_KEY_FORMAT)?,
        hpke_key: key("hpke", HPKE_KEY_FORMAT)?,
        report: base64(&doc.cpu_evidence.report_base64)?,
        collateral: doc.collateral,
    })
}

fn collateral<'a>(entries: &'a [Collateral], id: &str, format: &str) -> Result<&'a Value> {
    let mut found = entries.iter().filter(|entry| entry.id == id);
    match (found.next(), found.next()) {
        (Some(entry), None) if entry.format == format => Ok(&entry.data),
        _ => Err(Reject::Schema),
    }
}

fn typed<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T> {
    T::deserialize(value).map_err(|_| Reject::Malformed)
}

/// The DER certificates of a PEM chain, in order.
fn pem_chain(pem: &str) -> Result<Vec<Vec<u8>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut ders = Vec::new();
    let mut rest = pem.trim();
    while !rest.is_empty() {
        let body = rest.strip_prefix(BEGIN).ok_or(Reject::Malformed)?;
        let (body, tail) = body.split_once(END).ok_or(Reject::Malformed)?;
        let text: String = body.split_whitespace().collect();
        ders.push(base64(&text)?);
        rest = tail.trim();
    }
    Ok(ders)
}

fn session_descriptor(
    tls_spki_sha256: &[u8; 32],
    hpke_key: &[u8; 32],
    nonce: &[u8; 32],
) -> Vec<u8> {
    [SESSION_DOMAIN, tls_spki_sha256, hpke_key, nonce].concat()
}

/// Package the router's exact answers and the actual TLS leaf of the one
/// connection that carried them.
pub fn encode_tinfoil_capture(
    challenge: &[u8; 32],
    peer_certificate: &[u8],
    attestation: &[u8],
    proxy: &[u8],
) -> Result<Vec<u8>> {
    Certificate::from_der(peer_certificate).map_err(|_| Reject::Certificate)?;
    let wire = serde_json::to_vec(&Capture {
        schema: CAPTURE_SCHEMA.to_owned(),
        nonce: hex::encode(challenge),
        live_tls_leaf_certificate_der_base64: STANDARD.encode(peer_certificate),
        attestation_base64: STANDARD.encode(attestation),
        proxy_base64: STANDARD.encode(proxy),
    })
    .map_err(|_| Reject::Malformed)?;
    crate::check_evidence(&wire)?;
    Ok(wire)
}

/// The session descriptor that a full appraisal of `evidence` digests. It
/// establishes nothing by itself.
pub fn tinfoil_session_descriptor(evidence: &[u8]) -> Result<Vec<u8>> {
    let capture: Capture = parse_capture(evidence)?;
    let bound = bind_document(&base64(&capture.attestation_base64)?, &capture.nonce)?;
    Ok(session_descriptor(
        &bound.tls_spki_sha256,
        &bound.hpke_key,
        &bound.nonce,
    ))
}

/// A JSON value whose objects have unique keys at every depth.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UniqueKeys;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, _: bool) -> std::result::Result<UniqueKeys, E> {
                Ok(UniqueKeys)
            }
            fn visit_i64<E>(self, _: i64) -> std::result::Result<UniqueKeys, E> {
                Ok(UniqueKeys)
            }
            fn visit_u64<E>(self, _: u64) -> std::result::Result<UniqueKeys, E> {
                Ok(UniqueKeys)
            }
            fn visit_f64<E>(self, _: f64) -> std::result::Result<UniqueKeys, E> {
                Ok(UniqueKeys)
            }
            fn visit_str<E>(self, _: &str) -> std::result::Result<UniqueKeys, E> {
                Ok(UniqueKeys)
            }
            fn visit_unit<E>(self) -> std::result::Result<UniqueKeys, E> {
                Ok(UniqueKeys)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<UniqueKeys, A::Error> {
                while seq.next_element::<UniqueKeys>()?.is_some() {}
                Ok(UniqueKeys)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<UniqueKeys, A::Error> {
                let mut keys = std::collections::BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key) {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                    map.next_value::<UniqueKeys>()?;
                }
                Ok(UniqueKeys)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// The router lists a model enclave only after it verified the enclave's
/// hardware evidence against the project its measured release pins. Returns
/// the exclusive cutoff in seconds of the earliest freshness witness of the
/// listed enclaves, which must still hold at `now`.
fn check_proxy(raw: &[u8], model: &str, project: &str, now: u64) -> Result<u64> {
    serde_json::from_slice::<UniqueKeys>(raw).map_err(|_| Reject::Malformed)?;
    let proxy: Value = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    let entry = &proxy["models"][model];
    let verification = &entry["verification"];
    let enclaves = entry["enclaves"]
        .as_object()
        .ok_or(Reject::MissingTinfoilRouteProof)?;
    let listed = enclaves.values().all(|enclave| {
        matches!(
            enclave["predicate"].as_str(),
            Some(tinfoil::SNP_FORMAT | tinfoil::TDX_FORMAT)
        ) && enclave["tls_key_fp"]
            .as_str()
            .is_some_and(|fp| hex32(fp).is_ok())
    });
    if entry["project"].as_str() != Some(project)
        || entry["repo"].as_str() != Some("")
        || enclaves.is_empty()
        || !listed
        || verification["verified"].as_u64() != Some(enclaves.len() as u64)
        || verification["expired"].as_u64() != Some(0)
        || verification["unverified"].as_u64() != Some(0)
    {
        return Err(Reject::MissingTinfoilRouteProof);
    }
    let fresh_until = verification["earliest_freshness_expires_at"]
        .as_str()
        .and_then(crate::sigstore_sct::timestamp_ns)
        .map(|nanos| u64::try_from(nanos.div_ceil(1_000_000_000)).unwrap_or(u64::MAX))
        .ok_or(Reject::MissingTinfoilRouteProof)?;
    if now >= fresh_until {
        return Err(Reject::MissingTinfoilRouteProof);
    }
    Ok(fresh_until)
}

/// The exclusive nextUpdate cutoff of the AMD CRL that the appraisal used.
fn crl_next_update(der: &[u8]) -> Result<u64> {
    let crl = <x509_cert::crl::CertificateList>::from_der(der).map_err(|_| Reject::Backend)?;
    crl.tbs_cert_list
        .next_update
        .map(|time| time.to_unix_duration().as_secs())
        .ok_or(Reject::Backend)
}

pub fn appraise_tinfoil(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::Tinfoil(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    crate::check_evidence(input.evidence)?;
    if input.endpoint != policy.endpoint
        || !tee_market_api::canonical_endpoint(input.endpoint.as_bytes())
    {
        return Err(Reject::Endpoint);
    }
    if input.model != policy.model {
        return Err(Reject::Model);
    }
    let capture: Capture = parse_capture(input.evidence)?;
    if capture.schema != CAPTURE_SCHEMA {
        return Err(Reject::Schema);
    }
    input.challenge(&capture.nonce)?;
    let leaf = base64(&capture.live_tls_leaf_certificate_der_base64)?;
    if input.peer_certificate().is_some_and(|peer| peer != leaf) {
        return Err(Reject::Certificate);
    }
    let spki = certificate_spki(&leaf, input.now_seconds)?;
    let bound = bind_document(&base64(&capture.attestation_base64)?, &capture.nonce)?;
    if bound.tls_spki_sha256 != spki {
        return Err(Reject::Key);
    }

    let vcek: Vcek = typed(collateral(
        &bound.collateral,
        "cpu-endorsement",
        VCEK_FORMAT,
    )?)?;
    let crl: Crl = typed(collateral(&bound.collateral, "cpu-crl", CRL_FORMAT)?)?;
    let [ask, ark]: [Vec<u8>; 2] = pem_chain(&vcek.cert_chain_pem)?
        .try_into()
        .map_err(|_| Reject::Certificate)?;
    let amd = SnpCollateral {
        ark_der: ark,
        intermediate_der: ask,
        vek_der: base64(&vcek.vcek_der_base64)?,
        crls_der: vec![base64(&crl.crl_der_base64)?],
    };
    let facts = snp::appraise(&bound.report, &amd, policy.snp, input.now_seconds)?;
    if facts.report_data != bound.report_data {
        return Err(Reject::Challenge);
    }

    let code: Code = typed(collateral(&bound.collateral, "code", CODE_FORMAT)?)?;
    let digest = hex::encode(policy.artifact_sha256);
    if code.repo != policy.repository || code.digest != digest {
        return Err(Reject::Release("unapproved router release".to_owned()));
    }
    let release = sigstore::verify_tinfoil_sigstore_release(
        &code.sigstore_bundle,
        policy.repository,
        &digest,
        policy.sigstore_roots,
        input.now_seconds,
    )?;
    if hex::encode(facts.measurement) != release.snp_measurement {
        return Err(Reject::Measurement);
    }
    // A zero HOST_DATA leaves the configuration to the kernel command line
    // that the signed release names and its launch measurement covers.
    if facts.host_data != [0; 32] && hex::encode(facts.host_data) != release.config_sha256 {
        return Err(Reject::MissingLaunchConfigBinding);
    }

    let fresh_until = check_proxy(
        &base64(&capture.proxy_base64)?,
        policy.model,
        policy.model_project,
        input.now_seconds,
    )?;

    let certificate = Certificate::from_der(&leaf).map_err(|_| Reject::Certificate)?;
    // The earliest of the model freshness, the AMD CRL and the TLS leaf.
    let valid_until = certificate
        .tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration()
        .as_secs()
        .min(crl_next_update(&amd.crls_der[0])?)
        .min(fresh_until);
    Ok(Verified {
        model: policy.model.to_owned(),
        session_sha256: sha256(&session_descriptor(&spki, &bound.hpke_key, &bound.nonce)),
        instance: hex::encode(spki),
        peer_spki_sha256: spki,
        workload_key: Some(bound.hpke_key.to_vec()),
        measurements: vec![facts.measurement.to_vec()],
        receipt_key: None,
        valid_until_seconds: valid_until,
    })
}

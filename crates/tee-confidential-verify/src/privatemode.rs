// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{
    base64, certificate_spki, check_evidence, check_route, sha256, snp, Appraisal, Binding,
    CaptureRoute, Reject, Result, Trust, Verified,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tee_miner_verifier::{SnpCollateral, VerificationPolicy};
use x509_cert::{der::Decode, ext::pkix::BasicConstraints, Certificate};

const OID_RAW_SNP_REPORT: [u64; 5] = [1, 3, 9901, 2, 1];
const CONTRAST_CRL_EXTRA: &[u8] = b"00569ee4-e480-4fba-bbf4-45b629901180";

pub struct PrivatemodePolicy<'a> {
    pub route: CaptureRoute<'a>,
    pub version: &'a str,
    pub amd: &'a VerificationPolicy,
    pub manifest_sha256: &'a [u8; 32],
    pub measurement: &'a [u8; 48],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: String,
    raw_attestation_doc: String,
    attestation_type: Vec<u64>,
    manifests: Vec<String>,
    policies: Vec<String>,
    root_ca: String,
    mesh_ca: String,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "Policies")]
    policies: BTreeMap<String, ManifestPolicy>,
    #[serde(rename = "ReferenceValues", default)]
    references: ReferenceValues,
}

#[derive(Default, Deserialize)]
struct ReferenceValues {
    #[serde(default)]
    snp: Vec<Reference>,
}

#[derive(Deserialize)]
struct Reference {
    #[serde(rename = "ProductName")]
    product: String,
    #[serde(rename = "TrustedMeasurement")]
    measurement: String,
    #[serde(rename = "AllowedChipIDs", default)]
    chip_ids: Vec<String>,
}

#[derive(Deserialize)]
struct ManifestPolicy {
    #[serde(rename = "Role")]
    role: Option<String>,
}

pub fn appraise_privatemode(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::Privatemode(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    check_route(input, &policy.route)?;
    if let Some(peer) = input.peer_certificate() {
        certificate_spki(peer, input.now_seconds)?;
    }
    // The coordinator document does not carry the challenge its report binds.
    let challenge = match input.binding {
        Binding::Listing => None,
        Binding::Qualification { challenge, .. } | Binding::Live { challenge, .. } => {
            Some(challenge)
        }
    };
    let coverage = appraise_coordinator(input.evidence, challenge, input.now_seconds, policy)?;
    if coverage.served != coverage.active {
        return Err(Reject::MissingPrivatemodeStages);
    }
    // A coordinator attestation still supplies no measured Rust transport,
    // attested per-session key service or exact model routing.
    Err(input.unproved(Reject::MissingPrivatemodeProtocol))
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct PolicyCoverage {
    pub(crate) active: usize,
    pub(crate) served: usize,
}

/// Verify the deployed coordinator, its native inline CRL and its full
/// public challenge/manifest/CA commitment. Count the admitted active
/// policies actually served by this coordinator.
pub(crate) fn appraise_coordinator(
    raw: &[u8],
    challenge: Option<&[u8; 32]>,
    now_seconds: u64,
    policy: &PrivatemodePolicy<'_>,
) -> Result<PolicyCoverage> {
    check_evidence(raw)?;
    let document: Document = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    if document.version != policy.version || document.attestation_type != OID_RAW_SNP_REPORT {
        return Err(Reject::Schema);
    }
    let raw_attestation = base64(&document.raw_attestation_doc)?;
    if raw_attestation.len() > tee_miner_verifier::MAX_ATTESTATION_BYTES {
        return Err(Reject::TooLarge);
    }
    let (quote, collateral) = parse_attestation(&raw_attestation)?;
    let facts = snp::appraise_report(&quote, &collateral, policy.amd, now_seconds)?;
    snp::verify_amd_bulletin_tcb(&quote, &quote[REPORTED_TCB], &quote[CURRENT_TCB])?;
    if facts.measurement != *policy.measurement {
        return Err(Reject::Measurement);
    }

    let manifests: Vec<_> = document
        .manifests
        .iter()
        .map(|value| base64(value))
        .collect::<Result<_>>()?;
    let active = manifests.last().ok_or(Reject::Policy)?;
    if sha256(active) != *policy.manifest_sha256 {
        return Err(Reject::Measurement);
    }
    let active_policies = manifest(active)?;
    let measurement = hex::encode(facts.measurement);
    let chip = hex::encode(&quote[CHIP_ID]);
    if !active_policies.references.snp.iter().any(|entry| {
        entry.product == "Genoa"
            && entry.measurement.eq_ignore_ascii_case(&measurement)
            && entry
                .chip_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(&chip))
    }) {
        return Err(Reject::Policy);
    }
    let coordinator_policy = hex::encode(facts.host_data);
    if active_policies
        .policies
        .get(&coordinator_policy)
        .and_then(|policy| policy.role.as_deref())
        != Some("coordinator")
    {
        return Err(Reject::Policy);
    }

    let root = base64(&document.root_ca)?;
    let mesh = base64(&document.mesh_ca)?;
    validate_ca_pem(&root)?;
    validate_ca_pem(&mesh)?;
    let mut transition = [0; 32];
    let mut history_keys = BTreeSet::new();
    for item in &manifests {
        transition = Sha256::new()
            .chain_update(sha256(item))
            .chain_update(transition)
            .finalize()
            .into();
        history_keys.extend(manifest(item)?.policies.into_keys());
    }
    let challenge = challenge.ok_or(Reject::MissingListingChallenge)?;
    let mut expected = [0; 64];
    expected[..32].copy_from_slice(
        &Sha256::new()
            .chain_update(challenge)
            .chain_update(transition)
            .chain_update(sha256(&root))
            .chain_update(sha256(&mesh))
            .finalize(),
    );
    if expected != facts.report_data {
        return Err(Reject::Challenge);
    }
    let mut served = BTreeSet::new();
    let mut active_images = Vec::new();
    for encoded in &document.policies {
        let bytes = base64(encoded)?;
        let digest = hex::encode(sha256(&bytes));
        if active_policies.policies.contains_key(&digest) {
            active_images.extend(policy_images(&bytes)?);
        }
        if !history_keys.contains(&digest) || !served.insert(digest) {
            return Err(Reject::Policy);
        }
    }
    if !served.contains(&coordinator_policy) {
        return Err(Reject::Policy);
    }
    let active = active_policies.policies.len();
    let served = active_policies
        .policies
        .keys()
        .filter(|key| served.contains(*key))
        .count();
    if active == served
        && (active_images.is_empty() || active_images.iter().any(|image| !pinned_image(image)))
    {
        return Err(Reject::Policy);
    }
    Ok(PolicyCoverage { active, served })
}

fn validate_ca_pem(raw: &[u8]) -> Result<()> {
    let pem = std::str::from_utf8(raw)
        .map_err(|_| Reject::Certificate)?
        .trim();
    let encoded = pem
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|body| body.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or(Reject::Certificate)?;
    let contents: String = encoded
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    let der = base64(&contents).map_err(|_| Reject::Certificate)?;
    let certificate = Certificate::from_der(&der).map_err(|_| Reject::Certificate)?;
    let mut constraints = certificate
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .filter(|ext| ext.extn_id.to_string() == "2.5.29.19");
    let ext = constraints.next().ok_or(Reject::Certificate)?;
    if constraints.next().is_some()
        || !BasicConstraints::from_der(ext.extn_value.as_bytes())
            .map_err(|_| Reject::Certificate)?
            .ca
    {
        return Err(Reject::Certificate);
    }
    Ok(())
}

fn policy_images(raw: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(raw).map_err(|_| Reject::Policy)?;
    let markers = [
        r#"io.kubernetes.cri.image-name\": \""#,
        r#"io.kubernetes.cri.image-name": ""#,
    ];
    let mut images = Vec::new();
    for marker in markers {
        for (start, _) in text.match_indices(marker) {
            let image = text[start + marker.len()..]
                .chars()
                .take_while(|ch| ch.is_ascii_alphanumeric() || ".-_/:@".contains(*ch))
                .collect();
            images.push(image);
        }
    }
    Ok(images)
}

fn pinned_image(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(name, digest)| {
        !name.is_empty()
            && digest.len() == 64
            && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn manifest(raw: &[u8]) -> Result<Manifest> {
    serde_json::from_slice(raw).map_err(|_| Reject::Malformed)
}

const POLICY_OFFSET: usize = 0x08;
const VMPL_OFFSET: usize = 0x30;
const SIGNATURE_ALGO_OFFSET: usize = 0x34;
const CURRENT_TCB: std::ops::Range<usize> = 0x38..0x40;
const PLATFORM_INFO_OFFSET: usize = 0x40;
const HOST_DATA: std::ops::Range<usize> = 0xC0..0xE0;
const CPUID_FAMILY_OFFSET: usize = 0x188;
const COMMITTED_TCB: std::ops::Range<usize> = 0x1E0..0x1E8;
const LAUNCH_TCB: std::ops::Range<usize> = 0x1F0..0x1F8;
const LAUNCH_MIT_VECTOR_OFFSET: usize = 0x1F8;
const CURRENT_MIT_VECTOR_OFFSET: usize = 0x200;
const SIGNATURE_OFFSET: usize = 0x2A0;

const REPORT_LEN: usize = 1184;
const REPORT_DATA: std::ops::Range<usize> = 80..144;
const MEASUREMENT: std::ops::Range<usize> = 144..192;
const CHIP_ID: std::ops::Range<usize> = 416..480;
const REPORTED_TCB: std::ops::Range<usize> = 384..392;

fn parse_attestation(raw: &[u8]) -> Result<(Vec<u8>, SnpCollateral)> {
    let fields = wire_fields(raw)?;
    let report = rebuild_report(bytes_field(&fields, 1, "sevsnp.Attestation.report")?)?;
    let chain = wire_fields(bytes_field(
        &fields,
        2,
        "sevsnp.Attestation.certificate_chain",
    )?)?;
    let mut crls = Vec::new();
    for (_, value) in chain.iter().filter(|(number, _)| *number == 7) {
        let WireValue::Bytes(entry) = value else {
            return Err(Reject::Malformed);
        };
        let entry = wire_fields(entry)?;
        if bytes_field(&entry, 1, "extra key")? == CONTRAST_CRL_EXTRA {
            if !crls.is_empty() {
                return Err(Reject::Malformed);
            }
            crls.push(bytes_field(&entry, 2, "AMD CRL")?.to_vec());
        }
    }
    if crls.is_empty() {
        return Err(Reject::MissingPrivatemodeCrl);
    }
    Ok((
        report,
        SnpCollateral {
            vek_der: bytes_field(&chain, 1, "certificate_chain.vcek_cert")?.to_vec(),
            intermediate_der: bytes_field(&chain, 2, "certificate_chain.ask_cert")?.to_vec(),
            ark_der: bytes_field(&chain, 3, "certificate_chain.ark_cert")?.to_vec(),
            crls_der: crls,
        },
    ))
}

fn invalid(_: impl Into<String>) -> Reject {
    Reject::Malformed
}

enum WireValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    /// A fixed32/fixed64 field. None of the fields this verifier reads uses
    /// these wire types, so the value is skipped.
    Fixed,
}

type WireFields<'a> = Vec<(u64, WireValue<'a>)>;

fn read_varint(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    for shift in (0..64).step_by(7) {
        let byte = *data
            .get(*pos)
            .ok_or_else(|| invalid("truncated protobuf varint"))?;
        *pos += 1;
        // The tenth byte may only contribute the top bit of a u64.
        if shift == 63 && byte > 1 {
            break;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if shift != 0 && byte == 0 {
                return Err(invalid("noncanonical protobuf varint"));
            }
            return Ok(value);
        }
    }
    Err(invalid("protobuf varint overflows u64"))
}

fn skip<'a>(data: &'a [u8], pos: &mut usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| invalid(format!("truncated protobuf {what}")))?;
    let bytes = data
        .get(*pos..end)
        .ok_or_else(|| invalid(format!("truncated protobuf {what}")))?;
    *pos = end;
    Ok(bytes)
}

/// Decode one protobuf message into `(field number, value)` pairs.
fn wire_fields(data: &[u8]) -> Result<WireFields<'_>> {
    let mut fields = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        let tag = read_varint(data, &mut pos)?;
        let number = tag >> 3;
        if number == 0 {
            return Err(invalid("protobuf field number 0 is invalid"));
        }
        let value = match tag & 7 {
            0 => WireValue::Varint(read_varint(data, &mut pos)?),
            1 => {
                skip(data, &mut pos, 8, "fixed64")?;
                WireValue::Fixed
            }
            2 => {
                let len = usize::try_from(read_varint(data, &mut pos)?)
                    .map_err(|_| invalid("protobuf length exceeds supported range"))?;
                WireValue::Bytes(skip(data, &mut pos, len, "length-delimited field")?)
            }
            5 => {
                skip(data, &mut pos, 4, "fixed32")?;
                WireValue::Fixed
            }
            other => {
                return Err(invalid(format!("unsupported protobuf wire type {other}")));
            }
        };
        fields.push((number, value));
    }
    Ok(fields)
}

/// Look up a singular field. Protobuf lets a repeated occurrence override an
/// earlier one; two decoders disagreeing about which wins is exactly the kind
/// of ambiguity signed evidence must not have, so repeats are refused.
fn singular<'f, 'a>(
    fields: &'f [(u64, WireValue<'a>)],
    number: u64,
    name: &str,
) -> Result<Option<&'f WireValue<'a>>> {
    let mut matches = fields.iter().filter(|(n, _)| *n == number);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(invalid(format!("protobuf field {name} is repeated")));
    }
    Ok(first.map(|(_, value)| value))
}

/// A proto3 scalar; absent on the wire when zero.
fn varint_field(fields: &[(u64, WireValue<'_>)], number: u64, name: &str) -> Result<u64> {
    match singular(fields, number, name)? {
        None => Ok(0),
        Some(WireValue::Varint(value)) => Ok(*value),
        Some(_) => Err(invalid(format!("protobuf field {name} is not a varint"))),
    }
}

fn bytes_field<'a>(fields: &[(u64, WireValue<'a>)], number: u64, name: &str) -> Result<&'a [u8]> {
    match singular(fields, number, name)? {
        Some(WireValue::Bytes(bytes)) => Ok(bytes),
        Some(_) => Err(invalid(format!("protobuf field {name} is not bytes"))),
        None => Err(invalid(format!("protobuf field {name} is missing"))),
    }
}

fn rebuild_report(message: &[u8]) -> Result<Vec<u8>> {
    let fields = wire_fields(message)?;
    let mut report = vec![0_u8; REPORT_LEN];

    let put_bytes = |report: &mut [u8], number: u64, name: &str, offset: usize, len: usize| {
        let bytes = bytes_field(&fields, number, name)?;
        if bytes.len() != len {
            return Err(invalid(format!(
                "sevsnp.Report {name} is {} bytes, expected {len}",
                bytes.len()
            )));
        }
        report[offset..offset + len].copy_from_slice(bytes);
        Ok(())
    };
    let put_u64 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        let value = varint_field(&fields, number, name)?;
        report[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        Ok::<_, Reject>(())
    };
    // The ABI slot is narrower than the varint; a value that does not fit
    // cannot have come from a real report, so refuse rather than truncate.
    let put_u32 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        let value = u32::try_from(varint_field(&fields, number, name)?)
            .map_err(|_| invalid(format!("sevsnp.Report {name} does not fit in 32 bits")))?;
        report[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        Ok::<_, Reject>(())
    };
    let put_u8 = |report: &mut [u8], number: u64, name: &str, offset: usize| {
        report[offset] = u8::try_from(varint_field(&fields, number, name)?)
            .map_err(|_| invalid(format!("sevsnp.Report {name} does not fit in a byte")))?;
        Ok::<_, Reject>(())
    };

    put_u32(&mut report, 1, "version", 0x00)?;
    put_u32(&mut report, 2, "guest_svn", 0x04)?;
    put_u64(&mut report, 3, "policy", POLICY_OFFSET)?;
    put_bytes(&mut report, 4, "family_id", 0x10, 16)?;
    put_bytes(&mut report, 5, "image_id", 0x20, 16)?;
    put_u32(&mut report, 6, "vmpl", VMPL_OFFSET)?;
    put_u32(&mut report, 7, "signature_algo", SIGNATURE_ALGO_OFFSET)?;
    put_u64(&mut report, 8, "current_tcb", CURRENT_TCB.start)?;
    put_u64(&mut report, 9, "platform_info", PLATFORM_INFO_OFFSET)?;
    put_u32(&mut report, 10, "signer_info", 0x48)?;
    put_bytes(&mut report, 11, "report_data", REPORT_DATA.start, 64)?;
    put_bytes(&mut report, 12, "measurement", MEASUREMENT.start, 48)?;
    put_bytes(&mut report, 13, "host_data", HOST_DATA.start, 32)?;
    put_bytes(&mut report, 14, "id_key_digest", 0xE0, 48)?;
    put_bytes(&mut report, 15, "author_key_digest", 0x110, 48)?;
    put_bytes(&mut report, 16, "report_id", 0x140, 32)?;
    put_bytes(&mut report, 17, "report_id_ma", 0x160, 32)?;
    put_u64(&mut report, 18, "reported_tcb", REPORTED_TCB.start)?;
    // Report v3+ carries family/model/stepping; the protobuf stores them as a
    // CPUID Fn0000_0001 EAX value (go-sev-guest `FmsFromCpuid1Eax`).
    let cpuid_eax = u32::try_from(varint_field(&fields, 29, "cpuid1eax_fms")?)
        .map_err(|_| invalid("sevsnp.Report cpuid1eax_fms does not fit in 32 bits"))?;
    if u32::from_le_bytes(report[..4].try_into().expect("fixed report size")) >= 3 {
        let extended_family = (cpuid_eax >> 20) & 0xff;
        let family = (cpuid_eax >> 8) & 0xf;
        let extended_model = (cpuid_eax >> 16) & 0xf;
        let model = (cpuid_eax >> 4) & 0xf;
        // Byte-wide wrapping addition, as go-sev-guest computes it.
        report[CPUID_FAMILY_OFFSET] = (extended_family + family) as u8;
        report[CPUID_FAMILY_OFFSET + 1] = ((extended_model << 4) | model) as u8;
        report[CPUID_FAMILY_OFFSET + 2] = (cpuid_eax & 0xf) as u8;
    }
    put_bytes(&mut report, 19, "chip_id", CHIP_ID.start, 64)?;
    put_u64(&mut report, 20, "committed_tcb", COMMITTED_TCB.start)?;
    put_u8(&mut report, 21, "current_build", 0x1E8)?;
    put_u8(&mut report, 22, "current_minor", 0x1E9)?;
    put_u8(&mut report, 23, "current_major", 0x1EA)?;
    put_u8(&mut report, 24, "committed_build", 0x1EC)?;
    put_u8(&mut report, 25, "committed_minor", 0x1ED)?;
    put_u8(&mut report, 26, "committed_major", 0x1EE)?;
    put_u64(&mut report, 27, "launch_tcb", LAUNCH_TCB.start)?;
    put_u64(
        &mut report,
        30,
        "launch_mit_vector",
        LAUNCH_MIT_VECTOR_OFFSET,
    )?;
    put_u64(
        &mut report,
        31,
        "current_mit_vector",
        CURRENT_MIT_VECTOR_OFFSET,
    )?;
    put_bytes(
        &mut report,
        28,
        "signature",
        SIGNATURE_OFFSET,
        REPORT_LEN - SIGNATURE_OFFSET,
    )?;
    Ok(report)
}

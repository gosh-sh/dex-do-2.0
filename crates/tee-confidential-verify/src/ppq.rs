// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{
    base64, certificate_spki, check_route, parse_capture, tinfoil, Appraisal, CaptureRoute, Reject,
    Result, TinfoilHardware, TinfoilRelease, Trust, Verified,
};
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::{
    der::Decode,
    ext::pkix::{name::GeneralName, SubjectAltName},
    Certificate,
};

pub struct PpqPolicy<'a> {
    pub route: CaptureRoute<'a>,
    pub enclave_domain: &'a str,
    pub hardware: TinfoilHardware<'a>,
    pub release: TinfoilRelease<'a>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Capture {
    pub(crate) schema: String,
    pub(crate) provider: String,
    pub(crate) route_id: String,
    pub(crate) evidence_family: String,
    pub(crate) requested_model: String,
    pub(crate) policy_digest: String,
    pub(crate) evidence_endpoint: String,
    pub(crate) raw_bundle_base64: String,
}

pub(crate) const SCHEMA: &str = "confidential-inference.ppq-ehbp-live-evidence.v1";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle {
    domain: String,
    enclave_attestation_report: Attestation,
    enclave_cert: String,
    vcek: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    format: String,
    body: String,
}

pub(crate) struct Parsed {
    pub(crate) format: String,
    pub(crate) quote: Vec<u8>,
    pub(crate) certificate: Vec<u8>,
    pub(crate) hpke_key: [u8; 32],
    pub(crate) vcek: Vec<u8>,
}

/// Wrap the exact bundle bytes only after its SAN and attestation-document
/// bindings match a leaf key observed at the predeclared enclave host. Return
/// the same bundle's candidate X25519 key for the handle's private state.
pub fn encode_ppq_capture(
    route: &CaptureRoute<'_>,
    enclave_domain: &str,
    actual_enclave_leaf: &[u8],
    raw_bundle: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    let parsed = parse_bundle(raw_bundle, enclave_domain)?;
    let actual = Certificate::from_der(actual_enclave_leaf).map_err(|_| Reject::Certificate)?;
    let quoted = Certificate::from_der(&parsed.certificate).map_err(|_| Reject::Certificate)?;
    if crate::spki_digest(&actual)? != crate::spki_digest(&quoted)? {
        return Err(Reject::Certificate);
    }
    let capture = Capture {
        schema: SCHEMA.to_owned(),
        provider: "ppq".to_owned(),
        route_id: route.route_id.to_owned(),
        evidence_family: "ppq_ehbp".to_owned(),
        requested_model: route.model.to_owned(),
        policy_digest: route.policy_digest.to_owned(),
        evidence_endpoint: route.evidence_endpoint.to_owned(),
        raw_bundle_base64: base64::engine::general_purpose::STANDARD.encode(raw_bundle),
    };
    let wire = serde_json::to_vec(&capture).map_err(|_| Reject::Malformed)?;
    crate::check_evidence(&wire)?;
    Ok((wire, parsed.hpke_key))
}

pub fn appraise_ppq_private(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::PpqPrivate(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    check_route(input, &policy.route)?;
    let capture: Capture = parse_capture(input.evidence)?;
    if capture.schema != SCHEMA
        || capture.provider != "ppq"
        || capture.evidence_family != "ppq_ehbp"
    {
        return Err(Reject::Schema);
    }
    policy.route.check_capture(
        &capture.requested_model,
        &capture.evidence_endpoint,
        &capture.route_id,
        &capture.policy_digest,
    )?;

    let parsed = parse_bundle(&base64(&capture.raw_bundle_base64)?, policy.enclave_domain)?;
    let spki = certificate_spki(&parsed.certificate, input.now_seconds)?;
    let peer = input.peer_certificate();
    if let Some(peer) = peer {
        certificate_spki(peer, input.now_seconds)?;
    }
    if let TinfoilHardware::GenoaSnp { collateral, .. } = &policy.hardware {
        if parsed.vcek != collateral.vek_der {
            return Err(Reject::Certificate);
        }
    }

    let (report_data, observed) = tinfoil::appraise_hardware(
        &parsed.quote,
        &parsed.format,
        &policy.hardware,
        input.now_seconds,
    )?;
    check_report_data(&report_data, &spki, &parsed.hpke_key)?;
    observed.check_release(&policy.release, input.now_seconds)?;

    if peer.is_some_and(|peer| peer != parsed.certificate) {
        return Err(Reject::MissingPpqEnclaveConnection);
    }
    // The pinned protocol supplies session material. An authorized route also
    // needs live possession/application-session evidence and the exact model
    // and downstream plaintext-processing proof.
    Err(input.unproved(Reject::MissingPpqRouteProof))
}

pub(crate) fn check_report_data(
    report_data: &[u8; 64],
    spki: &[u8; 32],
    hpke_key: &[u8; 32],
) -> Result<()> {
    if report_data[..32] != *spki || report_data[32..] != *hpke_key {
        return Err(Reject::Key);
    }
    Ok(())
}

pub(crate) fn parse_bundle(raw: &[u8], expected_domain: &str) -> Result<Parsed> {
    crate::check_evidence(raw)?;
    let bundle: Bundle = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    if bundle.domain != expected_domain
        || !tee_market_api::canonical_endpoint(format!("https://{}", bundle.domain).as_bytes())
    {
        return Err(Reject::Endpoint);
    }
    let doc = bundle.enclave_attestation_report;
    if !matches!(
        doc.format.as_str(),
        tinfoil::SNP_FORMAT | tinfoil::TDX_FORMAT
    ) {
        return Err(Reject::Schema);
    }
    let pem = bundle.enclave_cert.trim();
    let encoded = pem
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|body| body.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or(Reject::Certificate)?;
    let certificate = base64(
        &encoded
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect::<String>(),
    )
    .map_err(|_| Reject::Certificate)?;
    let cert = Certificate::from_der(&certificate).map_err(|_| Reject::Certificate)?;
    let mut san_extensions = cert
        .tbs_certificate()
        .extensions()
        .into_iter()
        .flatten()
        .filter(|ext| ext.extn_id.to_string() == "2.5.29.17");
    let san = san_extensions.next().ok_or(Reject::Certificate)?;
    if san_extensions.next().is_some() {
        return Err(Reject::Certificate);
    }
    let san =
        SubjectAltName::from_der(san.extn_value.as_bytes()).map_err(|_| Reject::Certificate)?;
    let names: Vec<_> = san
        .0
        .iter()
        .filter_map(|name| match name {
            GeneralName::DnsName(name) => Some(name.as_str()),
            _ => None,
        })
        .collect();
    if !names.iter().any(|name| dns_matches(name, &bundle.domain)) {
        return Err(Reject::Certificate);
    }
    let hpke_key = decode_domains(&names, "hpke")?
        .try_into()
        .map_err(|_| Reject::Key)?;
    let attestation_hash = Sha256::new()
        .chain_update(&doc.format)
        .chain_update(&doc.body)
        .finalize();
    if decode_domains(&names, "hatt")? != hex::encode(attestation_hash).as_bytes() {
        return Err(Reject::Key);
    }
    let quote = tinfoil::decode_quote_body(&doc.body)?;
    let vcek = base64(bundle.vcek.as_deref().unwrap_or_default())?;
    if doc.format == tinfoil::SNP_FORMAT && (quote.len() != 1184 || vcek.is_empty()) {
        return Err(Reject::Malformed);
    }
    Ok(Parsed {
        format: doc.format,
        quote,
        certificate,
        hpke_key,
        vcek,
    })
}

fn dns_matches(pattern: &str, domain: &str) -> bool {
    pattern.eq_ignore_ascii_case(domain)
        || pattern.strip_prefix("*.").is_some_and(|suffix| {
            domain
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest.eq_ignore_ascii_case(suffix))
        })
}

fn decode_domains(names: &[&str], prefix: &str) -> Result<Vec<u8>> {
    let mut chunks = Vec::new();
    for name in names {
        let mut parts = name.split('.');
        let first = parts.next().unwrap_or_default();
        if !parts
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case(prefix))
        {
            continue;
        }
        let bytes = first.as_bytes();
        if bytes.len() < 3 || !bytes[..2].iter().all(u8::is_ascii_digit) {
            return Err(Reject::Certificate);
        }
        let index = (bytes[0] - b'0') * 10 + (bytes[1] - b'0');
        chunks.push((index, &first[2..]));
    }
    chunks.sort_by_key(|chunk| chunk.0);
    if chunks.is_empty()
        || chunks
            .iter()
            .enumerate()
            .any(|(i, part)| usize::from(part.0) != i)
    {
        return Err(Reject::Certificate);
    }
    let encoded: String = chunks.into_iter().map(|(_, part)| part).collect();
    let canonical = encoded.to_ascii_uppercase();
    let decoded = BASE32_NOPAD
        .decode(canonical.as_bytes())
        .map_err(|_| Reject::Certificate)?;
    if BASE32_NOPAD.encode(&decoded) != canonical {
        return Err(Reject::Certificate);
    }
    Ok(decoded)
}

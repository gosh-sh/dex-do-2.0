// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::spki_digest;
use crate::{
    base64, certificate_spki, check_route, parse_capture, sigstore, snp, Appraisal, Binding,
    CaptureRoute, Reject, Result, TdxPolicy, Trust, Verified,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::bufread::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use tee_miner_verifier::{SnpCollateral, VerificationPolicy};
use x509_cert::{der::Decode, Certificate};

pub enum TinfoilHardware<'a> {
    GenoaSnp {
        policy: &'a VerificationPolicy,
        collateral: &'a SnpCollateral,
        measurement: &'a [u8; 48],
    },
    Tdx(TdxPolicy<'a>),
}

/// The approved release artifact and its separately admitted Sigstore roots.
pub struct TinfoilRelease<'a> {
    pub repository: &'a str,
    pub artifact_sha256: &'a [u8; 32],
    pub sigstore_bundle: &'a Value,
    pub sigstore_roots: &'a Value,
}

pub struct TinfoilPolicy<'a> {
    pub route: CaptureRoute<'a>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) nonce: Option<String>,
    pub(crate) evidence_endpoint: String,
    pub(crate) live_tls_spki_sha256: String,
    pub(crate) live_tls_leaf_certificate_der_base64: String,
    pub(crate) raw_attestation_body_base64: String,
}

pub(crate) const CAPTURE_SCHEMA: &str = "confidential-inference.tinfoil-live-capture.v1";
pub(crate) const EVIDENCE_FAMILY: &str = "tinfoil_hw_verified_tls";
pub(crate) const SNP_FORMAT: &str = "https://tinfoil.sh/predicate/sev-snp-guest/v2";
pub(crate) const TDX_FORMAT: &str = "https://tinfoil.sh/predicate/tdx-guest/v2";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationDoc {
    format: String,
    body: String,
}

pub(crate) fn decode_attestation(raw: &[u8]) -> Result<(String, Vec<u8>)> {
    let attestation: AttestationDoc = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    if !matches!(attestation.format.as_str(), SNP_FORMAT | TDX_FORMAT) {
        return Err(Reject::Schema);
    }
    let quote = decode_quote_body(&attestation.body)?;
    Ok((attestation.format, quote))
}

pub(crate) fn decode_quote_body(body: &str) -> Result<Vec<u8>> {
    let compressed = base64(body)?;
    let mut decoder = GzDecoder::new(compressed.as_slice());
    let bound = tee_miner_verifier::MAX_QUOTE_BYTES;
    let mut quote = Vec::new();
    decoder
        .by_ref()
        .take((bound + 1) as u64)
        .read_to_end(&mut quote)
        .map_err(|_| Reject::Malformed)?;
    if quote.len() > bound {
        return Err(Reject::TooLarge);
    }
    if !decoder.get_ref().is_empty() {
        return Err(Reject::Malformed);
    }
    Ok(quote)
}

/// The pinned protocol can prove the live router's SPKI and measured code.
/// Its capture does not prove which model and downstream processing stages
/// actually receive this route's plaintext (X6 and X6.1).
pub fn appraise_tinfoil(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::Tinfoil(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    check_route(input, &policy.route)?;
    let capture: Capture = parse_capture(input.evidence)?;
    let (format, quote, spki) = bind_capture(input, &policy.route, &capture)?;
    let (report_data, observed) =
        appraise_hardware(&quote, &format, &policy.hardware, input.now_seconds)?;
    if report_data[..32] != spki {
        return Err(Reject::Key);
    }
    observed.check_release(&policy.release, input.now_seconds)?;
    // A capture without a nonce binds no issued challenge.
    if capture.nonce.is_none() && matches!(input.binding, Binding::Qualification { .. }) {
        return Err(Reject::Challenge);
    }
    Err(input.unproved(Reject::MissingTinfoilRouteProof))
}

pub(crate) fn appraise_hardware(
    quote: &[u8],
    format: &str,
    hardware: &TinfoilHardware<'_>,
    now_seconds: u64,
) -> Result<([u8; 64], Observed)> {
    match (hardware, format) {
        (
            TinfoilHardware::GenoaSnp {
                policy,
                collateral,
                measurement,
            },
            SNP_FORMAT,
        ) => {
            let facts = snp::appraise(quote, collateral, policy, now_seconds)?;
            if facts.measurement != **measurement {
                return Err(Reject::Measurement);
            }
            Ok((
                facts.report_data,
                Observed::Snp(facts.measurement, facts.host_data),
            ))
        }
        (TinfoilHardware::Tdx(policy), TDX_FORMAT) => {
            let facts = policy.appraise(quote, now_seconds)?;
            Ok((
                facts.report_data,
                Observed::Tdx([facts.rtmrs[1], facts.rtmrs[2]], facts.mr_config_id),
            ))
        }
        _ => Err(Reject::Schema),
    }
}

/// Package the exact public response and actual TLS leaf for shared appraisal.
/// The leaf must come from the live connection that carried the response.
pub fn encode_tinfoil_capture(
    route: &CaptureRoute<'_>,
    peer_certificate: &[u8],
    upstream_response: &[u8],
) -> Result<Vec<u8>> {
    crate::check_evidence(upstream_response)?;
    let certificate = Certificate::from_der(peer_certificate).map_err(|_| Reject::Certificate)?;
    let capture = Capture {
        schema: CAPTURE_SCHEMA.to_owned(),
        provider: "tinfoil".to_owned(),
        route_id: route.route_id.to_owned(),
        evidence_family: EVIDENCE_FAMILY.to_owned(),
        requested_model: route.model.to_owned(),
        policy_digest: route.policy_digest.to_owned(),
        nonce: None,
        evidence_endpoint: route.evidence_endpoint.to_owned(),
        live_tls_spki_sha256: hex::encode(spki_digest(&certificate)?),
        live_tls_leaf_certificate_der_base64: STANDARD.encode(peer_certificate),
        raw_attestation_body_base64: STANDARD.encode(upstream_response),
    };
    let wire = serde_json::to_vec(&capture).map_err(|_| Reject::Malformed)?;
    crate::check_evidence(&wire)?;
    Ok(wire)
}

fn bind_capture(
    input: &Appraisal<'_>,
    route: &CaptureRoute<'_>,
    capture: &Capture,
) -> Result<(String, Vec<u8>, [u8; 32])> {
    if capture.schema != CAPTURE_SCHEMA
        || capture.evidence_family != EVIDENCE_FAMILY
        || capture.provider != "tinfoil"
    {
        return Err(Reject::Schema);
    }
    route.check_capture(
        &capture.requested_model,
        &capture.evidence_endpoint,
        &capture.route_id,
        &capture.policy_digest,
    )?;
    if let Some(nonce) = &capture.nonce {
        input.challenge(nonce)?;
    }
    let leaf = base64(&capture.live_tls_leaf_certificate_der_base64)?;
    if input.peer_certificate().is_some_and(|peer| peer != leaf) {
        return Err(Reject::Certificate);
    }
    let spki = certificate_spki(&leaf, input.now_seconds)?;
    if capture.live_tls_spki_sha256 != hex::encode(spki) {
        return Err(Reject::Certificate);
    }
    let (format, quote) = decode_attestation(&base64(&capture.raw_attestation_body_base64)?)?;
    Ok((format, quote, spki))
}

pub(crate) enum Observed {
    Snp([u8; 48], [u8; 32]),
    Tdx([[u8; 48]; 2], [u8; 48]),
}

impl Observed {
    pub(crate) fn check_release(
        &self,
        policy: &TinfoilRelease<'_>,
        now_seconds: u64,
    ) -> Result<()> {
        let release = sigstore::verify_tinfoil_sigstore_release(
            policy.sigstore_bundle,
            policy.repository,
            &hex::encode(policy.artifact_sha256),
            policy.sigstore_roots,
            now_seconds,
        )?;
        let config_id = match self {
            Self::Snp(measurement, config_id) => {
                if hex::encode(measurement) != release.snp_measurement {
                    return Err(Reject::Measurement);
                }
                config_id.as_slice()
            }
            Self::Tdx(rtmrs, config_id) => {
                if hex::encode(rtmrs[0]) != release.rtmr1 || hex::encode(rtmrs[1]) != release.rtmr2
                {
                    return Err(Reject::Measurement);
                }
                config_id.as_slice()
            }
        };
        // A zero field requires proof of a launch-measured command-line
        // hash and a boot image that enforces it. The capture has no such proof.
        if config_id[..32] == [0; 32]
            || hex::encode(&config_id[..32]) != release.config_sha256
            || config_id[32..].iter().any(|byte| *byte != 0)
        {
            return Err(Reject::MissingLaunchConfigBinding);
        }
        Ok(())
    }
}

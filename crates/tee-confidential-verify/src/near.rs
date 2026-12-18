// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{
    base64, certificate_spki, check_route, gpu, parse_capture, Appraisal, CaptureRoute, Reject,
    Result, TdxPolicy, Trust, Verified,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub struct NearPolicy<'a> {
    pub route: CaptureRoute<'a>,
    pub quote: TdxPolicy<'a>,
    pub nras_jwks: &'a Value,
    pub gpu_count: usize,
    pub gpu_model: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    provider: String,
    route_id: String,
    evidence_family: String,
    requested_model: String,
    policy_digest: String,
    request_nonce: String,
    evidence_endpoint: String,
    live_tls_spki_sha256: String,
    live_tls_leaf_certificate_der_base64: String,
    raw_attestation_body_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gpu_attestation: Option<gpu::Capture>,
}

#[derive(Deserialize)]
struct Report {
    intel_quote: String,
    request_nonce: String,
    signing_address: String,
    signing_algo: String,
    tls_cert_fingerprint: String,
    model_name: Option<String>,
}

pub fn appraise_near_ai(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::NearAi(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    check_route(input, &policy.route)?;
    let capture: Capture = parse_capture(input.evidence)?;
    if capture.schema != "confidential-inference.near-live-evidence.v1"
        || capture.evidence_family != "near_hw_verified_tls"
        || capture.provider != "near"
    {
        return Err(Reject::Schema);
    }
    policy.route.check_capture(
        &capture.requested_model,
        &capture.evidence_endpoint,
        &capture.route_id,
        &capture.policy_digest,
    )?;

    let challenge = input.challenge(&capture.request_nonce)?;
    let leaf = base64(&capture.live_tls_leaf_certificate_der_base64)?;
    if input.peer_certificate().is_some_and(|peer| peer != leaf) {
        return Err(Reject::Certificate);
    }
    let spki = certificate_spki(&leaf, input.now_seconds)?;
    if capture.live_tls_spki_sha256 != hex::encode(spki) {
        return Err(Reject::Certificate);
    }

    let report: Report = serde_json::from_slice(&base64(&capture.raw_attestation_body_base64)?)
        .map_err(|_| Reject::Malformed)?;
    if report.signing_algo != "ecdsa" {
        return Err(Reject::Schema);
    }
    if report.request_nonce != capture.request_nonce {
        return Err(Reject::Challenge);
    }
    if report.model_name.as_deref() != Some(input.model) {
        return Err(Reject::Model);
    }

    let quoted = policy.quote.appraise(
        &hex::decode(report.intel_quote).map_err(|_| Reject::Malformed)?,
        input.now_seconds,
    )?;
    if quoted.mr_config_id[0] != 1 || quoted.mr_config_id[33..].iter().any(|byte| *byte != 0) {
        return Err(Reject::Policy);
    }
    let fingerprint = report
        .tls_cert_fingerprint
        .strip_prefix("sha256:")
        .unwrap_or(&report.tls_cert_fingerprint);
    if fingerprint != hex::encode(spki) {
        return Err(Reject::Certificate);
    }
    let address = report
        .signing_address
        .strip_prefix("0x")
        .unwrap_or(&report.signing_address);
    let address: [u8; 20] = hex::decode(address)
        .map_err(|_| Reject::Key)?
        .try_into()
        .map_err(|_| Reject::Key)?;
    check_binding(&quoted.report_data, &address, &spki, &challenge)?;
    capture
        .gpu_attestation
        .ok_or(Reject::MissingGpu)?
        .appraise(
            &challenge,
            policy.nras_jwks,
            policy.gpu_count,
            policy.gpu_model,
            input.now_seconds,
        )?;

    // The report's model name is outside its signed binding. The response
    // signing address and nonce cannot establish the exact processing path.
    Err(input.unproved(Reject::MissingNearRouteProof))
}

pub(crate) fn check_binding(
    report_data: &[u8; 64],
    signing_address: &[u8; 20],
    spki: &[u8; 32],
    challenge: &[u8; 32],
) -> Result<()> {
    let key_digest: [u8; 32] = Sha256::new()
        .chain_update(signing_address)
        .chain_update(spki)
        .finalize()
        .into();
    if report_data[..32] != key_digest {
        return Err(Reject::Key);
    }
    if report_data[32..] != *challenge {
        return Err(Reject::Challenge);
    }
    Ok(())
}

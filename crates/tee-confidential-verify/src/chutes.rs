// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{
    base64, certificate_spki, check_route, gpu, parse_capture, Appraisal, CaptureRoute, Reject,
    Result, TdxPolicy, Trust, Verified,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const CHUTES_SCHEMA: &str = "confidential-inference.chutes-live-evidence.v1";
const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;

pub struct ChutesPolicy<'a> {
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
    chute_id: String,
    instance_id: String,
    e2e_public_key_base64: String,
    quote_base64: String,
    certificate_der_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gpu_attestation: Option<gpu::Capture>,
}

/// The CPU quote binds the challenge, ML-KEM key and instance SPKI; detached
/// NRAS tokens authenticate the GPU evidence for the same key challenge.
/// The route and instance labels are unsigned metadata and there is no
/// evidence that these exact CPU/GPU stages serve the requested model.
pub fn appraise_chutes(input: &Appraisal<'_>, trust: &Trust<'_>) -> Result<Verified> {
    let Trust::Chutes(policy) = trust else {
        return Err(Reject::MissingTrust);
    };
    check_route(input, &policy.route)?;
    let capture: Capture = parse_capture(input.evidence)?;
    let challenge = bind_metadata(&capture, input, &policy.route)?;
    let gpu_attestation = capture.gpu_attestation.as_ref().ok_or(Reject::MissingGpu)?;

    // The outer relay's actual TLS certificate is a different object from
    // the attested instance certificate embedded in Chutes capture.
    if let Some(peer) = input.peer_certificate() {
        certificate_spki(peer, input.now_seconds)?;
    }
    let instance_cert = base64(&capture.certificate_der_base64)?;
    let instance_spki = certificate_spki(&instance_cert, input.now_seconds)?;
    let proof_nonce = chutes_gpu_nonce(&challenge, &capture.e2e_public_key_base64)?;
    let quote = base64(&capture.quote_base64)?;
    let facts = policy.quote.appraise(&quote, input.now_seconds)?;
    bind_report(&facts.report_data, &proof_nonce, &instance_spki)?;
    gpu_attestation.appraise(
        &proof_nonce,
        policy.nras_jwks,
        policy.gpu_count,
        policy.gpu_model,
        input.now_seconds,
    )?;

    Err(input.unproved(Reject::MissingChutesRouteProof))
}

fn bind_metadata(
    capture: &Capture,
    input: &Appraisal<'_>,
    route: &CaptureRoute<'_>,
) -> Result<[u8; 32]> {
    if capture.schema != CHUTES_SCHEMA
        || capture.evidence_family != "chutes_live_e2ee"
        || capture.provider != "chutes"
    {
        return Err(Reject::Schema);
    }
    route.check_capture(
        &capture.requested_model,
        &capture.evidence_endpoint,
        &capture.route_id,
        &capture.policy_digest,
    )?;
    let challenge = input.challenge(&capture.request_nonce)?;
    if capture.chute_id.is_empty() || capture.instance_id.is_empty() {
        return Err(Reject::Instance);
    }
    Ok(challenge)
}

/// Raw public bytes from instance discovery, attestation and NRAS.
pub struct ChutesCapture<'a> {
    pub chute_id: &'a str,
    pub instance_id: &'a str,
    pub key_base64: &'a str,
    pub quote_base64: &'a str,
    pub certificate_base64: &'a str,
    pub nras_arch: &'a str,
    pub gpu_payload: &'a [u8],
    pub nras_token: &'a str,
    pub nras_gpu_tokens: BTreeMap<String, String>,
}

pub fn encode_chutes_capture(
    route: &CaptureRoute<'_>,
    challenge: &[u8; 32],
    instance: ChutesCapture<'_>,
) -> Result<Vec<u8>> {
    crate::check_evidence(instance.gpu_payload)?;
    let gpu_nonce = chutes_gpu_nonce(challenge, instance.key_base64)?;
    let capture = Capture {
        schema: CHUTES_SCHEMA.to_owned(),
        provider: "chutes".to_owned(),
        route_id: route.route_id.to_owned(),
        evidence_family: "chutes_live_e2ee".to_owned(),
        requested_model: route.model.to_owned(),
        policy_digest: route.policy_digest.to_owned(),
        request_nonce: hex::encode(challenge),
        evidence_endpoint: route.evidence_endpoint.to_owned(),
        chute_id: instance.chute_id.to_owned(),
        instance_id: instance.instance_id.to_owned(),
        e2e_public_key_base64: instance.key_base64.to_owned(),
        quote_base64: instance.quote_base64.to_owned(),
        certificate_der_base64: instance.certificate_base64.to_owned(),
        gpu_attestation: Some(gpu::Capture::new(
            hex::encode(gpu_nonce),
            instance.nras_arch.to_owned(),
            format!(
                "sha256:{}",
                hex::encode(crate::sha256(instance.gpu_payload))
            ),
            STANDARD.encode(instance.gpu_payload),
            instance.nras_token.to_owned(),
            instance.nras_gpu_tokens,
        )),
    };
    let wire = serde_json::to_vec(&capture).map_err(|_| Reject::Malformed)?;
    crate::check_evidence(&wire)?;
    Ok(wire)
}

/// The NRAS nonce is the first half of the Chutes TD's expected REPORT_DATA.
pub fn chutes_gpu_nonce(challenge: &[u8; 32], encoded_key: &str) -> Result<[u8; 32]> {
    if base64(encoded_key)?.len() != ML_KEM_768_PUBLIC_KEY_BYTES {
        return Err(Reject::Key);
    }
    Ok(Sha256::new()
        .chain_update(hex::encode(challenge))
        .chain_update(encoded_key)
        .finalize()
        .into())
}

pub(crate) fn bind_report(
    report_data: &[u8; 64],
    proof_nonce: &[u8; 32],
    instance_spki: &[u8; 32],
) -> Result<()> {
    if report_data[..32] != *proof_nonce {
        return Err(Reject::Key);
    }
    if report_data[32..] != *instance_spki {
        return Err(Reject::Certificate);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_cannot_replace_the_challenge_instance_or_gpu_proof() {
        let route = CaptureRoute {
            endpoint: "https://chutes.example/v1",
            model: "model",
            evidence_endpoint: "https://control.example/instances",
            route_id: "chutes",
            policy_digest: "measured",
        };
        let mut capture = Capture {
            schema: CHUTES_SCHEMA.to_owned(),
            provider: "chutes".to_owned(),
            route_id: route.route_id.to_owned(),
            evidence_family: "chutes_live_e2ee".to_owned(),
            requested_model: route.model.to_owned(),
            policy_digest: route.policy_digest.to_owned(),
            request_nonce: hex::encode([3; 32]),
            evidence_endpoint: route.evidence_endpoint.to_owned(),
            chute_id: "discovered-chute".to_owned(),
            instance_id: "untrusted-instance-label".to_owned(),
            e2e_public_key_base64: String::new(),
            quote_base64: String::new(),
            certificate_der_base64: String::new(),
            gpu_attestation: None,
        };
        let collateral = crate::parse_dcap_collateral(include_bytes!(
            "../tests/fixtures/tdx_quote_collateral.json"
        ))
        .unwrap();
        let policy = ChutesPolicy {
            route,
            quote: TdxPolicy {
                collateral: &collateral,
                root_der: &[],
                mr_td: &[0; 48],
                mr_config_id: &[0; 48],
                rtmrs: &[[0; 48]; 4],
                allowed_platform_features: crate::TdxPlatformFeatures::default(),
            },
            nras_jwks: &serde_json::json!({}),
            gpu_count: 1,
            gpu_model: "GH100",
        };
        let appraise = |capture: &Capture, binding| {
            let evidence = serde_json::to_vec(capture).unwrap();
            appraise_chutes(
                &Appraisal {
                    evidence: &evidence,
                    endpoint: route.endpoint,
                    model: route.model,
                    binding,
                    now_seconds: 1,
                },
                &Trust::Chutes(&policy),
            )
        };
        let verify = |capture: &Capture, challenge| {
            appraise(
                capture,
                crate::Binding::Live {
                    challenge,
                    peer_certificate: &[],
                    exporter: &[7; 32],
                    session_descriptor: &[],
                },
            )
        };
        let qualify = |capture: &Capture, challenge| {
            appraise(
                capture,
                crate::Binding::Qualification {
                    challenge,
                    session_sha256: &[5; 32],
                },
            )
        };
        assert_eq!(verify(&capture, &[3; 32]), Err(Reject::MissingGpu));
        assert_eq!(verify(&capture, &[4; 32]), Err(Reject::Challenge));
        assert_eq!(qualify(&capture, &[3; 32]), Err(Reject::MissingGpu));
        assert_eq!(qualify(&capture, &[4; 32]), Err(Reject::Challenge));
        assert_eq!(
            appraise(&capture, crate::Binding::Listing),
            Err(Reject::MissingGpu)
        );
        capture.request_nonce = "03".repeat(31);
        assert_eq!(
            appraise(&capture, crate::Binding::Listing),
            Err(Reject::Challenge)
        );
        capture.request_nonce = hex::encode([3; 32]);
        capture.instance_id.clear();
        assert_eq!(verify(&capture, &[3; 32]), Err(Reject::Instance));
    }
}

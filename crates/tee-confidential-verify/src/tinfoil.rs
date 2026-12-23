// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{base64, sigstore, snp, Reject, Result, TdxPolicy};
use flate2::bufread::GzDecoder;
#[cfg(test)]
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use tee_miner_verifier::{SnpCollateral, VerificationPolicy};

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

/// A legacy v2 router capture, kept for the genuine component vectors.
#[cfg(test)]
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

pub(crate) const SNP_FORMAT: &str = "https://tinfoil.sh/predicate/sev-snp-guest/v2";
pub(crate) const TDX_FORMAT: &str = "https://tinfoil.sh/predicate/tdx-guest/v2";

#[cfg(test)]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationDoc {
    format: String,
    body: String,
}

#[cfg(test)]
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

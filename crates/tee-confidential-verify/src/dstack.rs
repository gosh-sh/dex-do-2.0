// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use crate::{check_evidence, sha256, Appraisal, Reject, Result, Trust, Verified};
use serde::Deserialize;

const NORMALIZED_SCHEMA: &str = "confidential-inference.dstack-evidence.v1";

#[derive(Deserialize)]
struct Normalized {
    schema: String,
    evidence_family: String,
    quote_measurements: Option<Measurements>,
    tcb_info: Option<TcbInfo>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurements {
    mr_td: String,
    rtmr0: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TcbInfo {
    mrtd: String,
    rtmr0: String,
    app_compose: String,
    compose_hash: String,
}

pub fn appraise_venice(input: &Appraisal<'_>, _: &Trust<'_>) -> Result<Verified> {
    reject_claims(input.evidence, Reject::MissingVeniceProtocol)
}

pub fn appraise_phala(input: &Appraisal<'_>, _: &Trust<'_>) -> Result<Verified> {
    reject_claims(input.evidence, Reject::MissingPhalaProtocol)
}

fn reject_claims(raw: &[u8], missing_protocol: Reject) -> Result<Verified> {
    check_evidence(raw)?;
    let document: Normalized = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    if document.schema != NORMALIZED_SCHEMA || document.evidence_family != "dstack_app_e2ee" {
        return Err(missing_protocol);
    }
    let measurements = document
        .quote_measurements
        .ok_or(Reject::MissingHardwareQuote)?;
    let tcb = document.tcb_info.ok_or(Reject::MissingHardwareQuote)?;
    if tcb.mrtd.is_empty() || tcb.rtmr0.is_empty() {
        return Err(Reject::MissingHardwareQuote);
    }
    if tcb.mrtd != measurements.mr_td
        || tcb.rtmr0 != measurements.rtmr0
        || tcb.compose_hash != hex::encode(sha256(tcb.app_compose.as_bytes()))
    {
        return Err(Reject::Measurement);
    }
    // A hash relationship between normalized fields establishes only their
    // consistency. The pinned sample omits the authenticated native quote,
    // the proof for its channel key and the actual model/stages.
    Err(Reject::MissingHardwareQuote)
}

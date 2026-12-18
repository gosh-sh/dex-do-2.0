//! Stateless TDX/SNP/Nitro attestation verification for authorized contract callers.
//! This crate's JSON is an application payload; SDK execution envelopes are not
//! redefined here. Policy and challenge authority belongs to the caller.
#![forbid(unsafe_code)]
// A Nitro-only build keeps the shared dstack decoder, types and binding code,
// whose other users need SNP or TDX; every build with either platform lints them.
#![cfg_attr(
    not(any(feature = "snp", feature = "tdx")),
    allow(dead_code, unused_imports)
)]

#[cfg(not(any(feature = "snp", feature = "tdx", feature = "nitro")))]
compile_error!("tee-miner-verifier requires at least one of the snp, tdx or nitro features");

#[cfg(any(feature = "snp", feature = "tdx"))]
mod appraisal;
mod binding;
mod bounds;
mod cache;
#[cfg(any(feature = "snp", feature = "tdx"))]
mod daughter;
mod error;
mod evidence;
#[cfg(feature = "nitro")]
mod nitro;
mod policy;
mod provider;
#[cfg(feature = "snp")]
mod snp;
#[cfg(feature = "tdx")]
mod tdx;
mod types;
mod wire;

#[cfg(test)]
mod tests;

pub(crate) use binding::verify_manifest_binding;
pub use bounds::{
    MAX_ADVISORIES, MAX_ADVISORY_BYTES, MAX_ATTESTATION_BYTES, MAX_CACHE_BYTES, MAX_CERT_BYTES,
    MAX_CONFIG_BYTES, MAX_CRLS, MAX_CRL_BYTES, MAX_EVENTS, MAX_EVENT_PAYLOAD_BYTES,
    MAX_LEGACY_MACHINES, MAX_MANIFEST_BYTES, MAX_NITRO_CERTIFICATES, MAX_NITRO_CERT_BYTES,
    MAX_NITRO_DOCUMENT_BYTES, MAX_OS_IMAGES, MAX_PROVIDER_IDS, MAX_QUOTE_BYTES, MAX_RELEASES,
    MAX_REPORT_VERSIONS, MAX_SNP_PLATFORMS, MAX_SNP_UKI_ENTRIES, MAX_TCB_RULES,
    MAX_TDX_POLICY_VALUES, MAX_WIRE_BYTES,
};
pub use cache::{
    decode_cached_call, decode_preparation_call, encode_preparation_result, policy_hash,
    prepare_call, prepare_collateral, verify_attestation_cached,
    verify_attestation_cached_with_csp_id, verify_attestation_cached_with_release_lookup,
    verify_cached_call,
};
#[cfg(any(feature = "snp", feature = "tdx"))]
pub use daughter::{daughter_policy, verify_daughter_attestation, VerifiedDaughter};
pub use error::VerifyError;
pub(crate) use policy::check_tcb;
pub(crate) use provider::check_provider;
#[cfg(feature = "snp")]
pub use snp::{snp_collateral_product, snp_host_refused, snp_report_product, snp_row_applies};
pub use types::*;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// Release key from an authenticated platform report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseLookup {
    Tdx([u8; 32]),
    SnpDstack([u8; 32]),
    SnpUki([u8; 48]),
    Nitro {
        release_id: [u8; 32],
        pcr0: [u8; 48],
    },
}

type ReleaseResolver<'a> = dyn FnMut(ReleaseLookup) -> Result<VerificationPolicy, VerifyError> + 'a;

fn lookup_policy(
    lookup: Option<&mut ReleaseResolver<'_>>,
    key: ReleaseLookup,
) -> Result<Option<VerificationPolicy>, VerifyError> {
    lookup.map(|lookup| lookup(key)).transpose()
}

/// Verify untrusted evidence against an authorized caller's policy and context.
/// The caller must separately issue/consume challenges and bind its chain and
/// governance state; this pure function does not establish those authorities.
pub fn verify_attestation(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    context: &VerificationContext,
) -> Result<VerifiedTee, VerifyError> {
    verify_attestation_with_csp_id(evidence, collateral, policy, context)
        .map(|(verified, _)| verified)
}

/// `verify_attestation` that also returns, beside the same `VerifiedTee`, the
/// `CSP_ID` of the authenticated VLEK that signed an SNP report, and `None` for
/// any other report. The core admits no `CSP_ID`: the verifier contract decides
/// `vlek` against the release's `csp_ids` (`TEE_Market.md` V5, V10).
pub fn verify_attestation_with_csp_id(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    context: &VerificationContext,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    verify_with_lookup(evidence, collateral, policy, context, None)
}

/// Verify with the fixed trust policy and resolve release entries from caller
/// state after authenticating the report. The returned policy supplies only
/// the release appraisal data. Other checks use the fixed policy.
pub fn verify_attestation_with_release_lookup(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: &mut dyn FnMut(ReleaseLookup) -> Result<VerificationPolicy, VerifyError>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    verify_with_lookup(evidence, collateral, policy, context, Some(lookup))
}

fn verify_with_lookup(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    if evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::evidence_bounds(evidence)?;
    bounds::collateral_bounds(collateral)?;
    bounds::policy_bounds(policy)?;
    if matches!(
        policy.provider,
        ProviderPolicy::UnsupportedC | ProviderPolicy::UnsupportedDcea
    ) {
        return Err(VerifyError::UnsupportedEvidence);
    }
    if let Collateral::Nitro(_) = collateral {
        #[cfg(feature = "nitro")]
        return nitro::verify(evidence, policy, context, lookup).map(|verified| (verified, None));
        #[cfg(not(feature = "nitro"))]
        return Err(VerifyError::UnsupportedEvidence);
    }
    verify_dstack(evidence, collateral, policy, context, lookup)
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn verify_dstack(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    let decoded = evidence::decode_attestation(&evidence.attestation)?;
    let authenticated = authenticate(&decoded, collateral, policy, context.now_seconds)?;
    finish_attestation(evidence, &decoded, &authenticated, policy, context, lookup)
}

/// The platform backend's authentication of a decoded dstack or UKI report.
#[cfg(any(feature = "snp", feature = "tdx"))]
fn authenticate(
    decoded: &evidence::DstackEvidence,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    now_seconds: u64,
) -> Result<appraisal::AuthenticatedPlatform, VerifyError> {
    Ok(match (&decoded.platform, collateral) {
        #[cfg(feature = "tdx")]
        (evidence::DstackPlatform::Tdx { quote, .. }, Collateral::Tdx(collateral)) => {
            appraisal::AuthenticatedPlatform::Tdx(tdx::verify_quote(
                quote,
                collateral,
                &policy.tdx,
                &policy.tcb,
                now_seconds,
            )?)
        }
        #[cfg(feature = "snp")]
        (evidence::DstackPlatform::Snp { report, .. }, Collateral::Snp(collateral)) => {
            appraisal::AuthenticatedPlatform::Snp(snp::verify_quote(
                report,
                collateral,
                &policy.snp,
                now_seconds,
                !decoded.uki,
            )?)
        }
        _ => return Err(VerifyError::UnsupportedEvidence),
    })
}

/// A build without SNP and TDX still decodes the dstack envelope, so malformed
/// evidence answers `malformed_input` before `unsupported_evidence`, as for
/// every platform that a build leaves out.
#[cfg(not(any(feature = "snp", feature = "tdx")))]
fn verify_dstack(
    evidence: &EvidenceEnvelope,
    _: &Collateral,
    _: &VerificationPolicy,
    _: &VerificationContext,
    _: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    evidence::decode_attestation(&evidence.attestation)?;
    Err(VerifyError::UnsupportedEvidence)
}

/// The authenticated platform facts and the appraised release that the miner and the daughter
/// verification share; neither checks a REPORT_DATA binding here.
#[cfg(any(feature = "snp", feature = "tdx"))]
pub(crate) struct PlatformFacts {
    platform: Platform,
    hw_identity: HardwareIdentity,
    report_data: [u8; 64],
    tcb_status: &'static str,
    collateral_expires_at: u64,
    csp_id: Option<String>,
    release_id: [u8; 32],
}

#[cfg(any(feature = "snp", feature = "tdx"))]
pub(crate) fn platform_facts(
    decoded: &evidence::DstackEvidence,
    authenticated: &appraisal::AuthenticatedPlatform,
    policy: &VerificationPolicy,
    // The SNP TCB rule's validity time; TDX applies its TCB policy in the backend.
    #[cfg_attr(not(feature = "snp"), allow(unused_variables))] now_seconds: u64,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<PlatformFacts, VerifyError> {
    let (platform, hw_identity, report_data, tcb_status, collateral_expires_at, csp_id) =
        match authenticated {
            #[cfg(feature = "tdx")]
            appraisal::AuthenticatedPlatform::Tdx(claims) => {
                let report = claims
                    .report
                    .as_td10()
                    .ok_or(VerifyError::UnsupportedEvidence)?;
                let ppid = claims
                    .platform
                    .pck
                    .ppid
                    .as_slice()
                    .try_into()
                    .map_err(|_| VerifyError::InvalidTdxEvidence)?;
                (
                    Platform::Tdx,
                    HardwareIdentity::Tdx {
                        ppid,
                        fmspc: claims.platform.pck.fmspc,
                    },
                    report.report_data,
                    tdx::status_name(claims.tcb.status),
                    claims.earliest_expiration_date,
                    None,
                )
            }
            #[cfg(feature = "snp")]
            appraisal::AuthenticatedPlatform::Snp(verified) => {
                let status = verified.tcb_status;
                check_tcb(status, &[], &policy.tcb, now_seconds)?;
                (
                    Platform::Snp,
                    HardwareIdentity::Snp {
                        chip_id: verified.report.chip_id,
                        key_type: verified.key_type,
                    },
                    verified.report.report_data,
                    status,
                    verified.collateral_expires_at,
                    verified.csp_id.clone(),
                )
            }
        };
    let release = appraisal::appraise_release_with_lookup(decoded, authenticated, policy, lookup)?;
    Ok(PlatformFacts {
        platform,
        hw_identity,
        report_data,
        tcb_status,
        collateral_expires_at,
        csp_id,
        release_id: release.release_id,
    })
}

#[cfg(any(feature = "snp", feature = "tdx"))]
pub(crate) fn finish_attestation(
    evidence: &EvidenceEnvelope,
    decoded: &evidence::DstackEvidence,
    authenticated: &appraisal::AuthenticatedPlatform,
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    let facts = platform_facts(decoded, authenticated, policy, context.now_seconds, lookup)?;
    let manifest = verify_manifest_binding(evidence, context, &facts.report_data)?;
    check_provider(&facts.hw_identity, &policy.provider)?;
    let verified = VerifiedTee {
        v: 1,
        platform: facts.platform,
        hw_identity: facts.hw_identity,
        release_id: facts.release_id,
        miner_pubkey: manifest.miner_pubkey,
        key_manifest_hash: manifest.key_manifest_hash,
        tool_keys: manifest.tool_keys,
        tcb_status: facts.tcb_status.to_owned(),
        collateral_expires_at: facts.collateral_expires_at,
        attestation_hash: Sha256::digest(&evidence.attestation).into(),
    };
    Ok((verified, facts.csp_id))
}

/// Execute the shared call using time supplied by the selected SDK adapter.
pub fn verify_call(call: &VerificationCall, now_seconds: u64) -> Result<VerifiedTee, VerifyError> {
    if call.v != 1 || call.submission.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    verify_attestation(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        &VerificationContext {
            now_seconds,
            expected_nonce: call.expected_nonce,
        },
    )
}

pub fn decode_submission(bytes: &[u8]) -> Result<Submission, VerifyError> {
    bounds::at_most(bytes.len(), MAX_WIRE_BYTES)?;
    let submission: Submission =
        serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedInput)?;
    if submission.v != 1 || submission.evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::evidence_bounds(&submission.evidence)?;
    bounds::collateral_bounds(&submission.collateral)?;
    Ok(submission)
}

pub fn decode_call(bytes: &[u8]) -> Result<VerificationCall, VerifyError> {
    bounds::at_most(bytes.len(), MAX_WIRE_BYTES)?;
    let call: VerificationCall =
        serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedInput)?;
    if call.v != 1 || call.submission.v != 1 || call.submission.evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::call_bounds(&call)?;
    Ok(call)
}

pub fn encode_result(result: Result<VerifiedTee, VerifyError>) -> Vec<u8> {
    #[derive(Serialize)]
    struct Success {
        v: u8,
        ok: bool,
        verified: VerifiedTee,
    }
    #[derive(Serialize)]
    struct Failure {
        v: u8,
        ok: bool,
        error: VerifyError,
    }
    let encoded = match result {
        Ok(verified) => serde_json::to_vec(&Success {
            v: 1,
            ok: true,
            verified,
        }),
        Err(error) => serde_json::to_vec(&Failure {
            v: 1,
            ok: false,
            error,
        }),
    };
    encoded.unwrap_or_else(|_| br#"{"v":1,"ok":false,"error":"malformed_input"}"#.to_vec())
}

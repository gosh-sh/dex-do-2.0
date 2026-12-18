//! GOSH Sandbox daughter attestation over the shared core (GOSH Sandbox §4; GOSH Sandbox
//! Interfaces §§3, 4.2): the platform, measurement and collateral checks of the miner path, with
//! the caller's daughter REPORT_DATA instead of the miner key manifest binding.

use crate::{
    authenticate, bounds, check_provider, evidence, platform_facts, Collateral, HardwareIdentity,
    OsImagePolicy, Platform, ProviderPolicy, ReleasePolicy, SnpUkiEntry, VerificationPolicy,
    VerifyError,
};
use serde::Deserialize;

/// The authenticated facts of a daughter report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDaughter {
    pub platform: Platform,
    pub hw_identity: HardwareIdentity,
    pub release_id: [u8; 32],
    pub tcb_status: String,
    pub collateral_expires_at: u64,
    /// The `CSP_ID` of the authenticated VLEK that signed an SNP report, `None` otherwise.
    pub csp_id: Option<String>,
}

/// Verifies the original `VersionedAttestation` bytes of a daughter under `policy` at
/// `now_seconds` and requires its authenticated REPORT_DATA to be exactly `report_data`
/// (GOSH Sandbox §4: "no miner REPORT_DATA substitution"). There is no Nitro daughter.
pub fn verify_daughter_attestation(
    attestation: &[u8],
    collateral: &Collateral,
    policy: &VerificationPolicy,
    now_seconds: u64,
    report_data: &[u8; 64],
) -> Result<VerifiedDaughter, VerifyError> {
    bounds::collateral_bounds(collateral)?;
    bounds::policy_bounds(policy)?;
    if matches!(
        policy.provider,
        ProviderPolicy::UnsupportedC | ProviderPolicy::UnsupportedDcea
    ) {
        return Err(VerifyError::UnsupportedEvidence);
    }
    let decoded = evidence::decode_attestation(attestation)?;
    let authenticated = authenticate(&decoded, collateral, policy, now_seconds)?;
    let facts = platform_facts(&decoded, &authenticated, policy, now_seconds, None)?;
    if facts.report_data != *report_data {
        return Err(VerifyError::InvalidBinding);
    }
    check_provider(&facts.hw_identity, &policy.provider)?;
    Ok(VerifiedDaughter {
        platform: facts.platform,
        hw_identity: facts.hw_identity,
        release_id: facts.release_id,
        tcb_status: facts.tcb_status.to_owned(),
        collateral_expires_at: facts.collateral_expires_at,
        csp_id: facts.csp_id,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnpMeasurements {
    os_images: Vec<OsImagePolicy>,
    uki: Vec<SnpUkiEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TdxMeasurements {
    os_images: Vec<OsImagePolicy>,
}

/// The reference policy of one daughter release (Interfaces §3): the `trust` policy selected
/// for its platform, with the release's launch `measurements`, the exact native V10 policy
/// measurement object (`TEE_Market.md` V10 `admit`), as its only release. On SNP the launch is a
/// measured UKI: `os_images` is empty and every `uki` entry names `release_id`.
pub fn daughter_policy(
    trust: &VerificationPolicy,
    platform: Platform,
    release_id: [u8; 32],
    measurements: &[u8],
) -> Result<VerificationPolicy, VerifyError> {
    let mut policy = trust.clone();
    policy.nitro = None;
    let os_images = match platform {
        Platform::Snp => {
            let m: SnpMeasurements =
                serde_json::from_slice(measurements).map_err(|_| VerifyError::MalformedInput)?;
            if !m.os_images.is_empty() || m.uki.iter().any(|e| e.release_id != release_id) {
                return Err(VerifyError::MalformedInput);
            }
            policy.snp.uki = m.uki;
            m.os_images
        }
        Platform::Tdx => {
            let m: TdxMeasurements =
                serde_json::from_slice(measurements).map_err(|_| VerifyError::MalformedInput)?;
            policy.snp.uki = Vec::new();
            m.os_images
        }
        Platform::Nitro => return Err(VerifyError::UnsupportedEvidence),
    };
    policy.releases = vec![ReleasePolicy {
        release_id,
        os_images,
    }];
    bounds::policy_bounds(&policy)?;
    Ok(policy)
}

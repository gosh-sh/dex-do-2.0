//! GOSH Sandbox §4 and Interfaces §§3, 4.2: the daughter appraisal of the shared core. The
//! platform, measurement and collateral checks are the core's; REPORT_DATA is the caller's
//! daughter value, never the miner binding; the reference policy is the selected trust policy
//! with the daughter release's V10 launch measurements. Evidence is signed under the synthetic
//! test root only.
#![cfg(feature = "snp")]

use tee_miner_verifier as verifier;
use verifier::{
    daughter_policy, verify_daughter_attestation, Collateral, HardwareIdentity, NitroCollateral,
    Platform, SnpKeyType, VerificationPolicy, VerifyError,
};

#[path = "../../../tests/sandbox/synthetic_daughter.rs"]
mod daughter;

const RELEASE: [u8; 32] = [0x71; 32];
const DATA: [u8; 64] = [0x5a; 64];

fn collateral() -> Collateral {
    serde_json::from_slice(&daughter::collateral()).unwrap()
}

fn policy() -> VerificationPolicy {
    daughter_policy(
        &daughter::trust(),
        Platform::Snp,
        RELEASE,
        &daughter::measurements(RELEASE),
    )
    .unwrap()
}

fn verify(
    attestation: &[u8],
    report_data: &[u8; 64],
) -> Result<verifier::VerifiedDaughter, VerifyError> {
    verify_daughter_attestation(
        attestation,
        &collateral(),
        &policy(),
        daughter::NOW,
        report_data,
    )
}

#[test]
fn a_daughter_report_with_the_exact_report_data_gives_its_release_and_csp_id() {
    let verified = verify(&daughter::attestation(&DATA), &DATA).unwrap();
    assert_eq!(verified.platform, Platform::Snp);
    assert_eq!(verified.release_id, RELEASE);
    assert_eq!(verified.csp_id.as_deref(), Some(daughter::CSP_ID));
    assert!(matches!(
        verified.hw_identity,
        HardwareIdentity::Snp {
            key_type: SnpKeyType::Vlek,
            ..
        }
    ));
}

#[test]
fn another_report_data_is_refused() {
    let mut other = DATA;
    other[63] ^= 1;
    assert_eq!(
        verify(&daughter::attestation(&other), &DATA),
        Err(VerifyError::InvalidBinding)
    );
}

#[test]
fn a_measurement_outside_the_daughter_launch_is_refused() {
    let mut other: serde_json::Value =
        serde_json::from_slice(&daughter::measurements(RELEASE)).unwrap();
    other["uki"][0]["measurement"] = "43".repeat(48).into();
    let policy = daughter_policy(
        &daughter::trust(),
        Platform::Snp,
        RELEASE,
        &serde_json::to_vec(&other).unwrap(),
    )
    .unwrap();
    let refused = |policy: &VerificationPolicy| {
        verify_daughter_attestation(
            &daughter::attestation(&DATA),
            &collateral(),
            policy,
            daughter::NOW,
            &DATA,
        )
    };
    assert_eq!(refused(&policy), Err(VerifyError::MeasurementRejected));
    // The trust policy alone admits no daughter release.
    assert_eq!(
        refused(&daughter::trust()),
        Err(VerifyError::MeasurementRejected)
    );
}

#[test]
fn there_is_no_nitro_daughter() {
    assert_eq!(
        verify_daughter_attestation(
            &daughter::attestation(&DATA),
            &Collateral::Nitro(NitroCollateral {}),
            &policy(),
            daughter::NOW,
            &DATA,
        ),
        Err(VerifyError::UnsupportedEvidence)
    );
    assert_eq!(
        daughter_policy(&daughter::trust(), Platform::Nitro, RELEASE, b"{}").err(),
        Some(VerifyError::UnsupportedEvidence)
    );
}

#[test]
fn the_launch_measurements_are_the_exact_v10_object_of_the_release() {
    let trust = daughter::trust();
    let snp = |m: &serde_json::Value| {
        daughter_policy(
            &trust,
            Platform::Snp,
            RELEASE,
            &serde_json::to_vec(m).unwrap(),
        )
        .err()
    };
    let good: serde_json::Value = serde_json::from_slice(&daughter::measurements(RELEASE)).unwrap();
    assert_eq!(snp(&good), None);
    let mut other_release = good.clone();
    other_release["uki"][0]["release_id"] = hex::encode([0x72; 32]).into();
    assert_eq!(snp(&other_release), Some(VerifyError::MalformedInput));
    let mut with_os_image = good.clone();
    with_os_image["os_images"] =
        serde_json::json!([{"kind": "snp", "os_image_hash": "11".repeat(32)}]);
    assert_eq!(snp(&with_os_image), Some(VerifyError::MalformedInput));
    let mut unknown = good.clone();
    unknown["pcr0"] = serde_json::json!([]);
    assert_eq!(snp(&unknown), Some(VerifyError::MalformedInput));
    // TDX takes only `os_images`.
    assert_eq!(
        daughter_policy(
            &trust,
            Platform::Tdx,
            RELEASE,
            &serde_json::to_vec(&good).unwrap()
        )
        .err(),
        Some(VerifyError::MalformedInput)
    );
    let tdx = daughter_policy(&trust, Platform::Tdx, RELEASE, br#"{"os_images":[]}"#).unwrap();
    assert!(tdx.snp.uki.is_empty());
    assert_eq!(tdx.releases.len(), 1);
}

fn vcek_policy() -> VerificationPolicy {
    daughter_policy(
        &daughter::vcek_trust(),
        Platform::Snp,
        RELEASE,
        &daughter::measurements(RELEASE),
    )
    .unwrap()
}

fn vcek_verify(attestation: &[u8]) -> Result<verifier::VerifiedDaughter, VerifyError> {
    verify_daughter_attestation(
        attestation,
        &serde_json::from_slice(&daughter::vcek_collateral()).unwrap(),
        &vcek_policy(),
        daughter::NOW,
        &DATA,
    )
}

/// Interfaces §4.2: the daughter appraisal verifies the report signature under the collateral.
#[test]
fn a_daughter_report_whose_signature_does_not_verify_is_refused() {
    assert!(vcek_verify(&daughter::vcek_attestation(&DATA)).is_ok());
    assert!(vcek_verify(&daughter::vcek_attestation_with_invalid_signature(&DATA)).is_err());
}

/// GOSH Sandbox §3 and Interfaces §3: an SNP daughter launches only the measured UKI; a dstack
/// launch is no daughter release.
#[test]
fn an_snp_dstack_report_is_no_daughter_launch() {
    assert!(vcek_verify(&daughter::vcek_dstack_attestation(&DATA)).is_err());
}

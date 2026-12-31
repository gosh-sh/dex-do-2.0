//! GOSH Sandbox Interfaces §3: a TDX dstack daughter is appraised by the exact V10 policy object
//! of its release. The genuine recorded quote carries the measured compose hash; its own
//! REPORT_DATA stands for the daughter value.
#![cfg(feature = "tdx")]

use tee_miner_verifier::{
    daughter_policy, verify_daughter_attestation, CollateralPreparationCall, Platform, VerifyError,
};

const NOW: u64 = 1_771_459_200;

fn call() -> CollateralPreparationCall {
    serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
    ))
    .unwrap()
}

/// REPORT_DATA of the signed quote: the last 64 bytes of its TD10 report.
fn report_data() -> [u8; 64] {
    let original: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/legacy/original/quote-report.json"
    ))
    .unwrap();
    let quote = hex::decode(original["quote"].as_str().unwrap()).unwrap();
    quote[568..632].try_into().unwrap()
}

/// Interfaces §3: `release_id` is the measured compose hash and `os_image_hash` is an admitted
/// entry of the release's own object.
#[test]
fn a_tdx_daughter_matches_the_compose_hash_and_the_image_of_its_release() {
    let call = call();
    let release = &call.policy.releases[0];
    let object = serde_json::json!({ "os_images": release.os_images });
    let verify = |release_id: [u8; 32], object: &serde_json::Value, data: &[u8; 64]| {
        let bytes = serde_json::to_vec(object).unwrap();
        let policy = daughter_policy(&call.policy, Platform::Tdx, release_id, &bytes).unwrap();
        verify_daughter_attestation(
            &call.submission.evidence.attestation,
            &call.submission.collateral,
            &policy,
            NOW,
            data,
        )
    };
    let data = report_data();
    let verified = verify(release.release_id, &object, &data).unwrap();
    assert_eq!(verified.platform, Platform::Tdx);
    assert_eq!(verified.release_id, release.release_id);
    assert_eq!(verified.csp_id, None);

    let mut other_release = release.release_id;
    other_release[31] ^= 1;
    assert_eq!(
        verify(other_release, &object, &data),
        Err(VerifyError::ReleaseRejected)
    );
    let mut other_image = object.clone();
    other_image["os_images"][0]["os_image_hash"] = "11".repeat(32).into();
    assert_eq!(
        verify(release.release_id, &other_image, &data),
        Err(VerifyError::ReleaseRejected)
    );
    let mut other_data = data;
    other_data[0] ^= 1;
    assert_eq!(
        verify(release.release_id, &object, &other_data),
        Err(VerifyError::InvalidBinding)
    );
}

//! TEST trust material validates before it is used as a contract oracle.
mod support;
use serde_json::json;
use support::*;

#[test]
fn immutable_test_input_excludes_dynamic_admissions_and_uses_provider_a() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        hex::encode(Sha256::digest(include_bytes!(
            "fixtures/synthetic_policy.json"
        ))),
        include_str!("fixtures/synthetic_policy.sha256").trim()
    );
    let p: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/synthetic_policy.json")).unwrap();
    assert_eq!(p["provider"], json!({"level":"a"}));
    assert_eq!(p["releases"], json!([]));
    assert_eq!(p["snp"]["uki"], json!([]));
    assert_eq!(p["nitro"]["pcr0"], json!([]));
    let source =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nitro_fixture.py");
    let output = std::process::Command::new("python3")
        .arg(source)
        .arg("--policy")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        p
    );
}

#[cfg(feature = "snp")]
#[test]
fn signed_synthetic_snp_fixture_accepts_only_test_root_release_and_fresh_nonce() {
    let nonce = challenge_nonce(WALLET, 0);
    let body = snp_verify(nonce, synthetic::ReportCase::Good);
    let evidence = serde_json::from_value(body["evidence"].clone()).unwrap();
    let collateral = synthetic::collateral();
    let mut p = policy();
    p.snp.uki = synthetic::policy(RELEASE).snp.uki;
    let context = tee_miner_verifier::VerificationContext {
        now_seconds: NOW as u64,
        expected_nonce: nonce,
    };
    let verified =
        tee_miner_verifier::verify_attestation(&evidence, &collateral, &p, &context).unwrap();
    assert_eq!(verified.release_id, RELEASE);
    assert_eq!(
        verified.miner_pubkey,
        hex::decode(body["binding"]["miner_pubkey"].as_str().unwrap())
            .unwrap()
            .as_slice()
    );
    assert_eq!(
        tee_miner_verifier::verify_attestation(&evidence, &collateral, &policy(), &context)
            .unwrap_err(),
        tee_miner_verifier::VerifyError::MeasurementRejected
    );
}

#[cfg(feature = "snp")]
#[test]
fn signed_synthetic_vlek_authenticates_csp_id_beside_verified_tee() {
    let nonce = challenge_nonce(WALLET, 0);
    let body = vlek_verify(nonce);
    let mut p = policy();
    p.snp.uki = synthetic::policy(RELEASE).snp.uki;
    let (verified, csp) = tee_miner_verifier::verify_attestation_with_csp_id(
        &serde_json::from_value(body["evidence"].clone()).unwrap(),
        &serde_json::from_value(body["collateral"].clone()).unwrap(),
        &p,
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW as u64,
            expected_nonce: nonce,
        },
    )
    .unwrap();
    assert_eq!(verified.release_id, RELEASE);
    assert_eq!(csp.as_deref(), Some("tee-test-csp"));
}

#[cfg(feature = "nitro")]
#[test]
fn signed_synthetic_nitro_fixture_authenticates_fresh_nonce_and_bound_keys() {
    let nonce = challenge_nonce(WALLET, 0);
    let sample = nitro_fixture(nonce, OWNER);
    let mut p = policy();
    p.nitro.as_mut().unwrap().pcr0 =
        vec![
            hex::decode(sample["admit"]["measurements"]["pcr0"][0].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ];
    let evidence = serde_json::from_value(sample["verify"]["evidence"].clone()).unwrap();
    let collateral = serde_json::from_value(sample["verify"]["collateral"].clone()).unwrap();
    let context = tee_miner_verifier::VerificationContext {
        now_seconds: NOW as u64,
        expected_nonce: nonce,
    };
    let verified =
        tee_miner_verifier::verify_attestation(&evidence, &collateral, &p, &context).unwrap();
    assert_eq!(
        hex::encode(verified.release_id),
        sample["admit"]["release_id"]
    );
    assert_eq!(verified.collateral_expires_at, 1893456000);
    assert_eq!(
        tee_miner_verifier::verify_attestation(&evidence, &collateral, &policy(), &context)
            .unwrap_err(),
        tee_miner_verifier::VerifyError::MeasurementRejected
    );
}

#[cfg(feature = "tdx")]
#[test]
fn distinct_tdx_pem_inputs_authenticate_with_distinct_deterministic_cache_keys() {
    let mut previous = None;
    for variant in [0, 1, 2, 255] {
        let body = tdx_preparation(variant);
        let prepared = tee_miner_verifier::prepare_collateral(
            &serde_json::from_value(body["evidence"].clone()).unwrap(),
            &serde_json::from_value(body["collateral"].clone()).unwrap(),
            &policy(),
            TDX_NOW as u64,
        )
        .unwrap();
        assert!(prepared.collateral_expires_at > TDX_NOW as u64);
        assert_ne!(previous, Some(prepared.cache_hash));
        previous = Some(prepared.cache_hash);
    }
}

#[cfg(feature = "tdx")]
#[test]
fn signed_synthetic_tdx_fixture_binds_a_fresh_v3_nonce_release_and_manifest() {
    let nonce = challenge_nonce(WALLET, 0);
    let sample = tdx_fixture(nonce);
    let evidence = serde_json::from_value(sample["verify"]["evidence"].clone()).unwrap();
    let collateral = serde_json::from_value(sample["verify"]["collateral"].clone()).unwrap();
    let p = serde_json::from_value(sample["policy"].clone()).unwrap();
    let verified = tee_miner_verifier::verify_attestation(
        &evidence,
        &collateral,
        &p,
        &tee_miner_verifier::VerificationContext {
            now_seconds: NOW as u64,
            expected_nonce: nonce,
        },
    )
    .unwrap();
    assert_eq!(
        hex::encode(verified.release_id),
        sample["admit"]["release_id"]
    );
    assert_eq!(
        hex::encode(verified.miner_pubkey),
        sample["verify"]["binding"]["miner_pubkey"]
    );
    assert_eq!(
        tee_miner_verifier::verify_attestation(
            &evidence,
            &collateral,
            &p,
            &tee_miner_verifier::VerificationContext {
                now_seconds: NOW as u64,
                expected_nonce: [0; 32]
            }
        )
        .unwrap_err(),
        tee_miner_verifier::VerifyError::InvalidBinding
    );
}

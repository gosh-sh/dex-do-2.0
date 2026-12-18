//! Independent, selected error ABI; written before verifier implementation.
//! Actual SDK transport tests consume the same frozen error vectors.
use serde_json::Value;
use tee_miner_verifier::VerifyError;

#[test]
fn selected_error_discriminants_are_stable() {
    let selected = [
        (VerifyError::MalformedInput, 1, "malformed_input"),
        (VerifyError::InputTooLarge, 2, "input_too_large"),
        (VerifyError::UnsupportedEvidence, 3, "unsupported_evidence"),
        (VerifyError::InvalidContext, 4, "invalid_context"),
        (VerifyError::InvalidManifest, 5, "invalid_manifest"),
        (VerifyError::InvalidBinding, 6, "invalid_binding"),
        (VerifyError::InvalidTdxEvidence, 7, "invalid_tdx_evidence"),
        (VerifyError::InvalidSnpEvidence, 8, "invalid_snp_evidence"),
        (VerifyError::PolicyRejected, 9, "policy_rejected"),
        (VerifyError::MeasurementRejected, 10, "measurement_rejected"),
        (VerifyError::ReleaseRejected, 11, "release_rejected"),
        (VerifyError::ProviderRejected, 12, "provider_rejected"),
        (
            VerifyError::InvalidNitroEvidence,
            13,
            "invalid_nitro_evidence",
        ),
        (VerifyError::ExpiredEvidence, 14, "expired_evidence"),
    ];
    let vectors: Value =
        serde_json::from_str(include_str!("../../../tests/tee-verifier/abi-errors.json")).unwrap();
    assert_eq!(vectors["v"], 1);
    assert_eq!(vectors["cases"].as_array().unwrap().len(), selected.len());
    assert_eq!(std::mem::size_of::<VerifyError>(), 2);
    for ((error, code, name), vector) in selected
        .into_iter()
        .zip(vectors["cases"].as_array().unwrap())
    {
        assert_eq!(error as u16, code);
        assert_eq!(vector["error"], name);
        assert_eq!(vector["core_code"], code);
        assert_eq!(vector["avm_status"], 1200 + code);
    }
}

#[test]
fn measured_uki_corpus_uses_the_existing_error_abi() {
    let abi: Value =
        serde_json::from_str(include_str!("../../../tests/tee-verifier/abi-errors.json")).unwrap();
    let corpus: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/cases.json"
    ))
    .unwrap();
    let rows = abi["measured_uki"].as_array().unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert_eq!(rows.len(), cases.len());
    for (row, case) in rows.iter().zip(cases) {
        assert_eq!(row["case"], case["name"]);
        assert_eq!(row["error"], case["expected_error"]);
        if row["error"].is_null() {
            assert_eq!(row["core_code"], 0);
        } else {
            let selected = abi["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|selected| selected["error"] == row["error"])
                .unwrap();
            assert_eq!(row["core_code"], selected["core_code"]);
        }
    }
}

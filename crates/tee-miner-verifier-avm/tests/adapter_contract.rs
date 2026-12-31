//! Native adapter ABI contract; authenticated caller/state effects are exercised
//! by the distinct actual-runtime caller fixtures.
use tee_miner_verifier::{
    Collateral, EvidenceEnvelope, VerificationContext, VerificationPolicy, VerifiedTee, VerifyError,
};
use tee_miner_verifier_avm::{contract_status, verification_context, verify_attestation};

fn canonical_input(block_time: u32) -> Vec<u8> {
    // Independently encoded ACMI plus canonical internal-message bytes, using
    // the pinned SDK decoder rather than constructing an invented MessageInput.
    let body = br#"{"now_seconds":999,"expected_nonce":"untrusted"}"#;
    let mut message = vec![0; 176];
    message[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    message[40..44].copy_from_slice(&123_u32.to_le_bytes());
    message[48..80].fill(0x11);
    message[80..112].fill(0x12);
    message[112..144].fill(0x21);
    message[144..176].fill(0x22);
    message.extend_from_slice(body);

    let mut bytes = b"ACMI".to_vec();
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    bytes.extend_from_slice(&block_time.to_le_bytes());
    bytes.extend_from_slice(&77_u32.to_le_bytes());
    bytes.extend_from_slice(&[0x33; 32]);
    bytes.extend_from_slice(&[0; 8]); // Internal caller and reserved bytes.
    bytes.extend_from_slice(&[0x11; 32]);
    bytes.extend_from_slice(&[0x12; 32]);
    bytes.extend_from_slice(&[0; 32]); // No external pubkey.
    bytes.extend_from_slice(&[0x21; 32]);
    bytes.extend_from_slice(&[0x22; 32]);
    bytes.extend_from_slice(&[0x44; 32]); // Selected code.
    bytes.extend_from_slice(&[0; 8]); // State-output mode and reserved bytes.
    bytes.extend_from_slice(&0_u16.to_le_bytes()); // No currencies.
    bytes.extend_from_slice(&0_u32.to_le_bytes()); // Empty state.
    bytes.extend_from_slice(&(message.len() as u32).to_le_bytes());
    bytes.extend_from_slice(&message);
    bytes.extend_from_slice(&0_u32.to_le_bytes()); // No event results.
    bytes
}

#[test]
fn core_errors_map_to_exact_legal_avm_failure_statuses() {
    let mut observed = std::collections::BTreeSet::new();
    for (error, code, status, name) in [
        (VerifyError::MalformedInput, 1, 1201, "malformed_input"),
        (VerifyError::InputTooLarge, 2, 1202, "input_too_large"),
        (
            VerifyError::UnsupportedEvidence,
            3,
            1203,
            "unsupported_evidence",
        ),
        (VerifyError::InvalidContext, 4, 1204, "invalid_context"),
        (VerifyError::InvalidManifest, 5, 1205, "invalid_manifest"),
        (VerifyError::InvalidBinding, 6, 1206, "invalid_binding"),
        (
            VerifyError::InvalidTdxEvidence,
            7,
            1207,
            "invalid_tdx_evidence",
        ),
        (
            VerifyError::InvalidSnpEvidence,
            8,
            1208,
            "invalid_snp_evidence",
        ),
        (VerifyError::PolicyRejected, 9, 1209, "policy_rejected"),
        (
            VerifyError::MeasurementRejected,
            10,
            1210,
            "measurement_rejected",
        ),
        (VerifyError::ReleaseRejected, 11, 1211, "release_rejected"),
        (VerifyError::ProviderRejected, 12, 1212, "provider_rejected"),
        (
            VerifyError::InvalidNitroEvidence,
            13,
            1213,
            "invalid_nitro_evidence",
        ),
        (VerifyError::ExpiredEvidence, 14, 1214, "expired_evidence"),
    ] {
        assert_eq!(error as u16, code, "the core discriminant is unchanged");
        assert_eq!(error.to_string(), name, "the core name is unchanged");
        assert_eq!(serde_json::to_value(error).unwrap(), name);
        assert_eq!(contract_status(error), status, "{name}");
        assert!(observed.insert(status), "no two core errors share a status");
        assert!(![1001, 1002, 1004, 1101, 1102, 1103].contains(&status));
        let output = avm_contract_sdk::MessageOutput::failure(contract_status(error));
        let encoded = avm_contract_sdk::encode_message_output(&output).unwrap();
        assert!(
            !encoded.is_empty(),
            "the approved status has a legal SDK envelope"
        );
        assert_eq!(output.status_code, status);
        assert!(output.state_update.is_none());
        assert!(output.event_intents.is_empty());
        assert!(output.outbound_intents.is_empty());
        assert!(output.callback_intents.is_empty());
        assert!(output.callback_result_body.is_empty());
        assert!(output.code_upgrade_intent.is_none());
    }
    assert_eq!(observed.len(), 14);
}

#[test]
#[allow(
    clippy::type_complexity,
    reason = "The explicit function types assert the exact adapter API."
)]
fn library_is_typed_for_embedding_in_the_authenticated_calling_contract() {
    let _: fn(&avm_contract_sdk::MessageInput<'_>, [u8; 32]) -> VerificationContext =
        verification_context;
    let _: fn(
        &avm_contract_sdk::MessageInput<'_>,
        &EvidenceEnvelope,
        &Collateral,
        &VerificationPolicy,
        [u8; 32],
    ) -> Result<VerifiedTee, VerifyError> = verify_attestation;
}

#[test]
fn context_uses_exact_runtime_block_seconds_and_the_callers_nonce() {
    for seconds in [0, 1, 1_800_000_000, u32::MAX] {
        let raw = canonical_input(seconds);
        let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
        assert_eq!(input.context.block_time, seconds);
        for expected_nonce in [[0; 32], [0x5a; 32]] {
            let context = verification_context(&input, expected_nonce);
            assert_eq!(context.now_seconds, u64::from(seconds));
            assert_eq!(context.expected_nonce, expected_nonce);
        }
    }
}

#[test]
#[allow(
    clippy::type_complexity,
    reason = "Explicit function types freeze the additive adapter API."
)]
fn collateral_cache_helpers_are_typed_additions_to_the_native_adapter() {
    let _: fn(
        &avm_contract_sdk::MessageInput<'_>,
        &EvidenceEnvelope,
        &Collateral,
        &VerificationPolicy,
    ) -> Result<tee_miner_verifier::PreparedCollateral, VerifyError> =
        tee_miner_verifier_avm::prepare_collateral;
    let _: fn(
        &avm_contract_sdk::MessageInput<'_>,
        &EvidenceEnvelope,
        &[u8],
        [u8; 32],
        &VerificationPolicy,
        [u8; 32],
    ) -> Result<VerifiedTee, VerifyError> = tee_miner_verifier_avm::verify_attestation_cached;
}

/// The recorded call with a current manifest, which its genuine report does not name.
#[cfg(any(feature = "snp", feature = "tdx"))]
fn unbound(call: &str) -> tee_miner_verifier::CollateralPreparationCall {
    let mut call: tee_miner_verifier::CollateralPreparationCall =
        serde_json::from_str(call).unwrap();
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ))
    .unwrap();
    let manifest = vectors["cases"][0]["manifest"].as_str().unwrap();
    call.submission.evidence.key_manifest = manifest.as_bytes().to_vec();
    call
}

#[test]
#[cfg(feature = "snp")]
fn cache_wrappers_use_runtime_block_seconds_for_preparation_and_renewal() {
    // Native adapter argument forwarding only. Actual state/cache/challenge
    // provenance and SDK effects are tested by the separate runtime callers.
    fn code<T>(result: Result<T, VerifyError>) -> u16 {
        match result {
            Err(error) => error as u16,
            Ok(_) => panic!("invalid evidence/cache unexpectedly admitted"),
        }
    }
    let call = unbound(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ));
    let raw = canonical_input(1_793_318_400);
    let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
    // canonical_input contains conflicting untrusted body time 999; using it
    // instead of the SDK block seconds would reject the authentic collateral.
    let prepared = tee_miner_verifier_avm::prepare_collateral(
        &input,
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
    )
    .expect("genuine collateral at runtime block time");
    let cache: serde_json::Value = serde_json::from_slice(&prepared.cache).unwrap();
    assert_eq!(cache["verified_at"], 1_793_318_400_u64);
    assert_eq!(
        code(tee_miner_verifier_avm::verify_attestation_cached(
            &input,
            &call.submission.evidence,
            &prepared.cache,
            prepared.cache_hash,
            &call.policy,
            call.submission.evidence.nonce,
        )),
        6
    );
    let raw = canonical_input(1_796_778_000);
    let expired = avm_contract_sdk::decode_message_input(&raw).unwrap();
    assert_eq!(
        code(tee_miner_verifier_avm::prepare_collateral(
            &expired,
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
        )),
        8
    );
    assert_eq!(
        code(tee_miner_verifier_avm::verify_attestation_cached(
            &expired,
            &call.submission.evidence,
            &prepared.cache,
            prepared.cache_hash,
            &call.policy,
            call.submission.evidence.nonce,
        )),
        8
    );
}

#[test]
#[cfg(feature = "tdx")]
fn tdx_cache_wrappers_forward_the_runtime_time_and_callers_nonce() {
    let mut call = unbound(include_str!(
        "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
    ));
    // TEE_Market.md V4: a prepared TDX collateral carries the machine's PCK
    // chain; the Legacy carrier's quote holds that chain.
    let carrier = &call.submission.evidence.attestation;
    let start = carrier
        .windows(27)
        .position(|w| w == b"-----BEGIN CERTIFICATE-----");
    let end = carrier
        .windows(25)
        .rposition(|w| w == b"-----END CERTIFICATE-----");
    let chain = String::from_utf8(carrier[start.unwrap()..end.unwrap() + 25].to_vec()).unwrap();
    if let tee_miner_verifier::Collateral::Tdx(material) = &mut call.submission.collateral {
        material.pck_certificate_chain = Some(chain + "\n");
    }
    let raw = canonical_input(1_771_459_200);
    let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
    let prepared = tee_miner_verifier_avm::prepare_collateral(
        &input,
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
    )
    .expect("unchanged TDX collateral at SDK runtime time");
    let cache: serde_json::Value = serde_json::from_slice(&prepared.cache).unwrap();
    assert_eq!(cache["verified_at"], 1_771_459_200_u64);
    for result in [
        verify_attestation(
            &input,
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
            call.submission.evidence.nonce,
        ),
        tee_miner_verifier_avm::verify_attestation_cached(
            &input,
            &call.submission.evidence,
            &prepared.cache,
            prepared.cache_hash,
            &call.policy,
            call.submission.evidence.nonce,
        ),
    ] {
        assert_eq!(result.unwrap_err(), VerifyError::InvalidBinding);
    }
    let raw = canonical_input(0);
    let before_validity = avm_contract_sdk::decode_message_input(&raw).unwrap();
    assert_eq!(
        tee_miner_verifier_avm::prepare_collateral(
            &before_validity,
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
        )
        .unwrap_err(),
        VerifyError::InvalidTdxEvidence,
    );
}

#[test]
fn disabled_platform_failures_forward_as_unsupported_on_all_native_wrappers() {
    let snp: tee_miner_verifier::CollateralPreparationCall = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap();
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_hash_vectors.json"
    ))
    .unwrap();
    for (enabled, fixture) in [
        (
            cfg!(feature = "snp"),
            include_str!("../../../tests/tee-verifier/fixtures/cache_preparation_call.json"),
        ),
        (
            cfg!(feature = "tdx"),
            include_str!(
                "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
            ),
        ),
    ] {
        if enabled {
            continue;
        }
        let call: tee_miner_verifier::CollateralPreparationCall =
            serde_json::from_str(fixture).unwrap();
        let raw = canonical_input(1_793_318_400);
        let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
        // This independently frozen codec cache tests forwarding/dispatch only.
        // It cannot become an authenticated collateral or admission positive.
        let cached = serde_json::json!({
            "v": 1,
            "evidence": call.submission.evidence,
            "cache": vectors["codec_specimen_cache_base64"],
            "expected_cache_hash": vectors["codec_specimen_cache_hash"],
            "policy": snp.policy,
            "expected_nonce": "55".repeat(32),
        });
        let cached =
            tee_miner_verifier::decode_cached_call(&serde_json::to_vec(&cached).unwrap()).unwrap();
        let errors = [
            verify_attestation(
                &input,
                &call.submission.evidence,
                &call.submission.collateral,
                &call.policy,
                call.submission.evidence.nonce,
            )
            .unwrap_err(),
            tee_miner_verifier_avm::prepare_collateral(
                &input,
                &call.submission.evidence,
                &call.submission.collateral,
                &call.policy,
            )
            .unwrap_err(),
            tee_miner_verifier_avm::verify_attestation_cached(
                &input,
                &cached.evidence,
                &cached.cache,
                cached.expected_cache_hash,
                &cached.policy,
                cached.expected_nonce,
            )
            .unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error, VerifyError::UnsupportedEvidence);
            assert_eq!(contract_status(error), 1_203);
        }
    }
}

#[cfg(feature = "snp")]
#[path = "../../../tests/tee-verifier/fixtures/genuine_v2.rs"]
mod capture;

#[test]
#[cfg(feature = "snp")]
fn genuine_v2_adapter() {
    for call in [capture::turin(), capture::milan()] {
        let raw = canonical_input(capture::RECORDED);
        let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
        let verified = verify_attestation(
            &input,
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
            call.expected_nonce,
        )
        .expect("recorded adapter admission");
        let core = tee_miner_verifier::verify_call(&call, u64::from(capture::RECORDED)).unwrap();
        assert_eq!(verified, core, "complete adapter verdict");
        let mut wrong = call.expected_nonce;
        wrong[0] ^= 1;
        assert_eq!(
            verify_attestation(
                &input,
                &call.submission.evidence,
                &call.submission.collateral,
                &call.policy,
                wrong
            )
            .unwrap_err(),
            VerifyError::InvalidBinding
        );
    }
}

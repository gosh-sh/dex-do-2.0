//! Market section 3.2 statuses at the actual contract and SDK boundary.
mod support;

use avm_contract_sdk::{AccountAddress, MessageOutput};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use support::*;

fn word(bytes: &[u8], offset: &mut usize) -> u32 {
    let value = u32::from_le_bytes(bytes[*offset..*offset + 4].try_into().unwrap());
    *offset += 4;
    value
}

// Independently walk the canonical state, including variable admissions and
// cache records. Event equality alone cannot prove that V5 stores the same code.
fn stored_codes(state: &[u8]) -> BTreeMap<Vec<u8>, u32> {
    assert_eq!(
        u32::from_le_bytes(state[..4].try_into().unwrap()) as usize,
        state.len() - 4
    );
    let (_, mut offset) = admission_records(state);
    for _ in 0..word(state, &mut offset) {
        offset += 32 + 8;
        let length = word(state, &mut offset) as usize;
        offset += length;
    }
    let count = word(state, &mut offset);
    let mut codes = BTreeMap::new();
    for _ in 0..count {
        let caller = state[offset..offset + 64].to_vec();
        offset += 64 + 32 + 8 + 8;
        assert!(codes.insert(caller, word(state, &mut offset)).is_none());
    }
    codes
}

fn malformed_core_call(nonce: [u8; 32]) -> Value {
    let fixture: Value = serde_json::from_slice(include_bytes!(
        "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap();
    let mut evidence = fixture["submission"]["evidence"].clone();
    evidence["nonce"] = json!(hex::encode(nonce));
    // MessagePack 0xc1 is reserved. The outer call is well formed, so this
    // reaches the shared decoder rather than the contract's JSON rejection.
    evidence["attestation"] = json!("c1");
    json!({"evidence":evidence,"collateral":fixture["submission"]["collateral"],"binding":binding(WALLET)})
}

fn successful_call(f: &mut Fixture, nonce: [u8; 32]) -> Value {
    #[cfg(feature = "snp")]
    {
        assert_eq!(f.admit(RELEASE, snp_measurements(), vec![]).status_code, 0);
        snp_verify(nonce, synthetic::ReportCase::Good)
    }
    #[cfg(feature = "tdx")]
    {
        let fixture = tdx_fixture(nonce);
        assert_eq!(
            f.call(store(), "tee.admit", &fixture["admit"]).status_code,
            0
        );
        fixture["verify"].clone()
    }
    #[cfg(feature = "nitro")]
    {
        let fixture = nitro_fixture(nonce, WALLET);
        assert_eq!(
            f.call(store(), "tee.admit", &fixture["admit"]).status_code,
            0
        );
        fixture["verify"].clone()
    }
}

fn semantic_result(output: &MessageOutput, state: &[u8], caller: AccountAddress, status: u32) {
    result(output, caller, u64::from(status));
    assert_eq!(stored_codes(state)[&address_bytes(caller)], status);
    assert!(output.callback_intents.is_empty());
    assert!(output.callback_result_body.is_empty());
    assert!(output.code_upgrade_intent.is_none());
}

#[test]
fn local_refusals_use_the_shared_statuses_without_consuming_a_challenge() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        let nonce = f.challenge(WALLET, 0);
        let body = successful_call(&mut f, nonce);
        let before = f.state.clone();
        refused(
            &f.call(
                OTHER,
                "tee.set_times",
                &json!({"challenge_s":1,"registration_s":1}),
            ),
            1001,
        );
        refused(&f.raw(WALLET, "tee.verify", &abi(b"{")), 1002);
        let mut injected = body.clone();
        injected["policy"] = json!({"verified":true});
        refused(&f.call(WALLET, "tee.verify", &injected), 1002);
        assert_eq!(f.state, before);
        assert_eq!(stored_codes(&f.state)[&address_bytes(WALLET)], u32::MAX);
        let output = f.call(WALLET, "tee.verify", &body);
        semantic_result(&output, &f.state, WALLET, 0);
        let before = f.state.clone();
        refused(&f.call(WALLET, "tee.verify", &body), 1101);
        assert_eq!(f.state, before);
    }
}

#[test]
fn core_refusals_store_and_emit_the_1200_namespace_in_both_state_modes() {
    for oversized in [false, true] {
        let expected = if oversized { 1202 } else { 1201 };
        let mut states = Vec::new();
        for patch in [false, true] {
            let mut f = Fixture::new();
            f.patch = patch;
            let nonce = f.challenge(WALLET, 0);
            f.challenge(OTHER, 1);
            let mut body = malformed_core_call(nonce);
            if oversized {
                body["evidence"]["key_manifest"] =
                    json!(STANDARD.encode(vec![b'a'; tee_miner_verifier::MAX_MANIFEST_BYTES + 1]));
            }
            let output = f.call(WALLET, "tee.verify", &body);
            semantic_result(&output, &f.state, WALLET, expected);
            assert_eq!(output.event_intents.len(), 1);
            assert!(output.outbound_intents.is_empty());
            assert_eq!(stored_codes(&f.state)[&address_bytes(OTHER)], u32::MAX);
            let before = f.state.clone();
            refused(&f.call(WALLET, "tee.verify", &body), 1101);
            assert_eq!(f.state, before);
            states.push(f.state);
        }
        assert_eq!(
            states[0], states[1],
            "V5 stores identical full and patched results"
        );
    }
}

#[test]
fn platform_proof_failures_store_the_platform_error_and_consume_only_the_callers_challenge() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        let nonce = f.challenge(WALLET, 0);
        f.challenge(OTHER, 1);
        let mut body = successful_call(&mut f, nonce);
        #[cfg(feature = "snp")]
        let expected = {
            body["evidence"] =
                snp_verify(nonce, synthetic::ReportCase::InvalidSignature)["evidence"].clone();
            1208
        };
        #[cfg(feature = "tdx")]
        let expected = {
            let mut control = Fixture {
                state: f.state.clone(),
                now: f.now,
                patch,
            };
            let passed = control.call(WALLET, "tee.verify", &body);
            semantic_result(&passed, &control.state, WALLET, 0);
            assert_eq!(passed.outbound_intents.len(), 1);
            // The verifier consumes this PCK chain, preferring it to the quote's
            // chain. The separate CRL issuer-chain text is not this trust input.
            body["collateral"]["data"]["pck_certificate_chain"] = json!("not a certificate");
            let policy = serde_json::from_value(tdx_fixture(nonce)["policy"].clone()).unwrap();
            assert_eq!(
                tee_miner_verifier::verify_attestation(
                    &serde_json::from_value(body["evidence"].clone()).unwrap(),
                    &serde_json::from_value(body["collateral"].clone()).unwrap(),
                    &policy,
                    &tee_miner_verifier::VerificationContext {
                        now_seconds: u64::from(f.now),
                        expected_nonce: nonce,
                    },
                )
                .unwrap_err(),
                tee_miner_verifier::VerifyError::InvalidTdxEvidence,
            );
            1207
        };
        #[cfg(feature = "nitro")]
        let expected = {
            let mut bytes = hex::decode(body["evidence"]["attestation"].as_str().unwrap()).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            body["evidence"]["attestation"] = json!(hex::encode(bytes));
            1213
        };
        let output = f.call(WALLET, "tee.verify", &body);
        semantic_result(&output, &f.state, WALLET, expected);
        assert_eq!(output.event_intents.len(), 1);
        assert!(output.outbound_intents.is_empty());
        assert_eq!(stored_codes(&f.state)[&address_bytes(OTHER)], u32::MAX);
        let before = f.state.clone();
        refused(&f.call(WALLET, "tee.verify", &body), 1101);
        assert_eq!(f.state, before);
    }
}

#[cfg(feature = "nitro")]
#[test]
fn expired_authenticated_nitro_evidence_records_1214_with_a_fresh_challenge() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        // The unchanged synthetic fixture's authenticated chain ends here.
        f.now = 1_893_456_001;
        let nonce = f.challenge(WALLET, 0);
        let body = successful_call(&mut f, nonce);
        let output = f.call(WALLET, "tee.verify", &body);
        semantic_result(&output, &f.state, WALLET, 1214);
        assert_eq!(output.event_intents.len(), 1);
        assert!(output.outbound_intents.is_empty());
        refused(&f.call(WALLET, "tee.verify", &body), 1101);
    }
}

#[cfg(any(feature = "snp", feature = "tdx"))]
#[test]
fn v4_core_failures_return_the_same_namespace_without_state_events_or_challenge_consumption() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        let nonce = f.challenge(WALLET, 0);
        let body = malformed_core_call(nonce);
        let malformed = json!({"evidence":body["evidence"],"collateral":body["collateral"]});
        let mut oversized = malformed.clone();
        oversized["evidence"]["key_manifest"] =
            json!(STANDARD.encode(vec![b'a'; tee_miner_verifier::MAX_MANIFEST_BYTES + 1]));
        let foreign = nitro_fixture(nonce, WALLET);
        let unsupported = json!({"evidence":foreign["verify"]["evidence"],"collateral":foreign["verify"]["collateral"]});
        let mut platform = successful_call(&mut f, nonce);
        #[cfg(feature = "snp")]
        let platform_status = {
            platform["collateral"]["data"]["vek_der"] = json!("");
            1208
        };
        #[cfg(feature = "tdx")]
        let platform_status = {
            platform["collateral"]["data"]
                .as_object_mut()
                .unwrap()
                .remove("pck_certificate_chain");
            1207
        };
        let platform = json!({"evidence":platform["evidence"],"collateral":platform["collateral"]});
        let before = f.state.clone();
        for (call, expected) in [
            (malformed, 1201),
            (oversized, 1202),
            (unsupported, 1203),
            (platform, platform_status),
        ] {
            refused(&f.call(WALLET, "tee.prepare_collateral", &call), expected);
            assert_eq!(f.state, before);
            assert_eq!(stored_codes(&f.state)[&address_bytes(WALLET)], u32::MAX);
        }
    }
}

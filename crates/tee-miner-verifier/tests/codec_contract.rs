//! Frozen codec boundary tests. These are wire-only specimens, never hardware
//! attestation acceptance fixtures or substitute cryptographic positives.
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tee_miner_verifier::{
    decode_call, decode_submission, encode_result, HardwareIdentity, Platform, VerifiedTee,
    VerifyError,
};

fn error_code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("malformed/unsupported wire input was accepted"),
    }
}

fn submission() -> Value {
    json!({
        "v":1,
        "evidence":{"v":1,"nonce":"00".repeat(32),"key_manifest":"e30=","attestation":""},
        "collateral":{"kind":"snp","data":{
            "ark_der":"","intermediate_der":"","vek_der":"","crls_der":[]
        }}
    })
}

fn call() -> Value {
    json!({
        "v":1,"submission":submission(),"expected_nonce":"00".repeat(32),
        "policy":{
            "releases":[],
            "tdx":{"root_ca_der":"","modules":[],"xfam":[],"mr_config_ids":[],"mr_owners":[],"mr_owner_configs":[]},
            "snp":{"platforms":[]},"tcb":{"rules":[]},"provider":{"level":"a"}
        }
    })
}

#[test]
fn wire_decoding_does_not_claim_evidence_authenticity() {
    // Empty evidence is structurally valid wire data; only verification decides
    // authenticity. An empty release policy is deny-all, never an allow-all.
    assert!(decode_submission(&serde_json::to_vec(&submission()).unwrap()).is_ok());
    assert!(decode_call(&serde_json::to_vec(&call()).unwrap()).is_ok());
}

#[test]
fn version_and_unknown_fields_fail_closed_before_verification() {
    for raw in [
        b"".as_slice(),
        b"{}".as_slice(),
        b"not json".as_slice(),
        b"{} trailing".as_slice(),
    ] {
        assert_eq!(error_code(decode_call(raw)), 1);
    }
    // Submitter time and verification claims inside the submission and its
    // evidence are malformed, as at the top level.
    for pointer in ["/submission", "/submission/evidence"] {
        for member in [
            "now_seconds",
            "context",
            "signature_valid",
            "os_verified",
            "acpi_verified",
        ] {
            let mut changed = call();
            changed.pointer_mut(pointer).unwrap()[member] = json!(true);
            assert_eq!(
                error_code(decode_call(&serde_json::to_vec(&changed).unwrap())),
                1,
                "{pointer} {member}"
            );
        }
    }
    for member in [
        "now_seconds",
        "context",
        "signature_valid",
        "os_image_hash_verified",
        "acpi_tables_verified",
    ] {
        let mut changed = call();
        changed[member] = json!(true);
        assert_eq!(
            error_code(decode_call(&serde_json::to_vec(&changed).unwrap())),
            1,
            "{member}"
        );
    }
    for member in ["policy", "expected_nonce", "now_seconds", "context"] {
        let mut changed = submission();
        changed[member] = json!(true);
        assert_eq!(
            error_code(decode_submission(&serde_json::to_vec(&changed).unwrap())),
            1,
            "{member}"
        );
    }
    let mut changed = call();
    changed["v"] = json!(2);
    assert_eq!(
        error_code(decode_call(&serde_json::to_vec(&changed).unwrap())),
        3
    );
    let mut changed = submission();
    changed["v"] = json!(2);
    assert_eq!(
        error_code(decode_submission(&serde_json::to_vec(&changed).unwrap())),
        3
    );
    let mut changed = submission();
    changed["evidence"]["v"] = json!(2);
    assert_eq!(
        error_code(decode_submission(&serde_json::to_vec(&changed).unwrap())),
        3
    );
}

/// Technical specification section 20.1: no part of the submitter's input declares a TCB level.
#[test]
fn a_self_declared_tcb_level_is_malformed() {
    for pointer in [
        "",
        "/submission",
        "/submission/evidence",
        "/submission/collateral",
        "/submission/collateral/data",
    ] {
        for (member, claim) in [
            ("tcb_status", json!("UpToDate")),
            ("tcb", json!({"tcb_status":"UpToDate","snp":255})),
        ] {
            let mut changed = call();
            changed.pointer_mut(pointer).unwrap()[member] = claim;
            assert_eq!(
                error_code(decode_call(&serde_json::to_vec(&changed).unwrap())),
                1,
                "{pointer} {member}"
            );
        }
    }
}

#[test]
fn fixed_bytes_and_binary_fields_use_exact_hex_and_padded_base64() {
    for nonce in [
        "ab".repeat(31),
        "AA".repeat(32),
        format!("0x{}", "00".repeat(32)),
    ] {
        let mut changed = call();
        changed["expected_nonce"] = json!(nonce);
        assert_eq!(
            error_code(decode_call(&serde_json::to_vec(&changed).unwrap())),
            1
        );
    }
    for encoded in ["e30", "!notbase64!", "AB=="] {
        let mut changed = submission();
        changed["evidence"]["key_manifest"] = json!(encoded);
        assert_eq!(
            error_code(decode_submission(&serde_json::to_vec(&changed).unwrap())),
            1
        );
    }
    let mut encoded = submission();
    encoded["evidence"]["attestation"] = json!("00ab");
    let decoded = decode_submission(&serde_json::to_vec(&encoded).unwrap())
        .ok()
        .unwrap();
    assert_eq!(decoded.evidence.attestation, vec![0, 0xab]);
    assert_eq!(decoded.evidence.key_manifest, b"{}");
    for malformed in ["00AB", "0x00ab", "0", "AA=="] {
        let mut encoded = submission();
        encoded["evidence"]["attestation"] = json!(malformed);
        assert_eq!(
            error_code(decode_submission(&serde_json::to_vec(&encoded).unwrap())),
            1
        );
    }
}

#[test]
fn partial_or_wildcard_legacy_records_and_bypass_flags_are_not_wire_policy() {
    let mut encoded = call();
    encoded["policy"]["releases"] = json!([{
        "release_id":"33".repeat(32),"os_images":[{
            "kind":"tdx_legacy","os_image_hash":"44".repeat(32),
            "machines":[{"vm_config_sha256":"55".repeat(32),"mrtd":"66".repeat(48)}]
        }]
    }]);
    assert_eq!(
        error_code(decode_call(&serde_json::to_vec(&encoded).unwrap())),
        1
    );
    for field in [
        "allow_debug",
        "signature_valid",
        "os_verified",
        "acpi_verified",
    ] {
        let mut encoded = call();
        encoded["policy"]["tdx"][field] = json!(true);
        assert_eq!(
            error_code(decode_call(&serde_json::to_vec(&encoded).unwrap())),
            1,
            "{field}"
        );
    }
    let mut encoded = call();
    encoded["policy"]["tdx"]["mr_config_ids"] = json!(["*"]);
    assert_eq!(
        error_code(decode_call(&serde_json::to_vec(&encoded).unwrap())),
        1
    );
}

fn errors() -> [(VerifyError, &'static str); 12] {
    [
        (VerifyError::MalformedInput, "malformed_input"),
        (VerifyError::InputTooLarge, "input_too_large"),
        (VerifyError::UnsupportedEvidence, "unsupported_evidence"),
        (VerifyError::InvalidContext, "invalid_context"),
        (VerifyError::InvalidManifest, "invalid_manifest"),
        (VerifyError::InvalidBinding, "invalid_binding"),
        (VerifyError::InvalidTdxEvidence, "invalid_tdx_evidence"),
        (VerifyError::InvalidSnpEvidence, "invalid_snp_evidence"),
        (VerifyError::PolicyRejected, "policy_rejected"),
        (VerifyError::MeasurementRejected, "measurement_rejected"),
        (VerifyError::ReleaseRejected, "release_rejected"),
        (VerifyError::ProviderRejected, "provider_rejected"),
    ]
}

#[test]
fn error_envelopes_are_exact_mutually_exclusive_and_deterministic() {
    for ((first, name), (second, _)) in errors().into_iter().zip(errors()) {
        let encoded = encode_result(Err(first));
        assert_eq!(encoded, encode_result(Err(second)));
        assert_eq!(
            serde_json::from_slice::<Value>(&encoded).unwrap(),
            json!({"v":1,"ok":false,"error":name})
        );
    }
}

fn specimen() -> VerifiedTee {
    VerifiedTee {
        v: 1,
        platform: Platform::Tdx,
        hw_identity: HardwareIdentity::Tdx {
            ppid: [0x11; 16],
            fmspc: [0x22; 6],
        },
        release_id: [0x33; 32],
        miner_pubkey: [0x44; 32],
        key_manifest_hash: [0x55; 32],
        tool_keys: BTreeMap::from([(
            "tool".into(),
            BTreeMap::from([("wallet_ed25519".into(), [0x66; 32])]),
        )]),
        tcb_status: "UpToDate".into(),
        collateral_expires_at: 1_800_000_000,
        attestation_hash: [0x77; 32],
    }
}

#[test]
fn success_has_only_the_exact_normalized_spec_fields() {
    let encoded = encode_result(Ok(specimen()));
    assert_eq!(encoded, encode_result(Ok(specimen())));
    assert_eq!(
        serde_json::from_slice::<Value>(&encoded).unwrap(),
        json!({
            "v":1,"ok":true,"verified":{
                "v":1,"platform":"tdx","hw_identity":{"kind":"tdx","ppid":"11".repeat(16),"fmspc":"22".repeat(6)},
                "release_id":"33".repeat(32),"miner_pubkey":"44".repeat(32),"key_manifest_hash":"55".repeat(32),
                "tool_keys":{"tool":{"wallet_ed25519":"66".repeat(32)}},"tcb_status":"UpToDate",
                "collateral_expires_at":1_800_000_000,"attestation_hash":"77".repeat(32)
            }
        })
    );
}

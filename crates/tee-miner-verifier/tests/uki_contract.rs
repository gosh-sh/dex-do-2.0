//! Independent byte/JSON ABI tests, frozen before the UKI implementation.
//! Real signed reports; caller-owned test policy; no mocked authentication.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::path::PathBuf;
#[cfg(feature = "snp")]
use tee_miner_verifier::{
    decode_cached_call, decode_preparation_call, encode_result, prepare_call, verify_cached_call,
    verify_call, VerifiedTee,
};
use tee_miner_verifier::{decode_call, VerifyError};

#[cfg(feature = "snp")]
#[path = "../../../tests/tee-verifier/fixtures/messagepack.rs"]
mod packed;

#[cfg(feature = "snp")]
const MAX_SNP_UKI_ENTRIES: usize = 32;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31")
            .join(name),
    )
    .unwrap()
}

fn corpus() -> Value {
    serde_json::from_slice(&fixture("cases.json")).unwrap()
}

#[cfg(feature = "snp")]
fn call(corpus: &Value, case: &Value) -> Value {
    let mut call = corpus["base_call"].clone();
    call["submission"]["evidence"] = case["evidence"].clone();
    call["policy"] = case["policy"].clone();
    call["expected_nonce"] = case["expected_nonce"].clone();
    if let Some(collateral) = case.get("collateral") {
        call["submission"]["collateral"] = collateral.clone();
    }
    call
}

#[cfg(feature = "snp")]
fn cold(value: &Value, now: u64) -> Result<VerifiedTee, VerifyError> {
    decode_call(&serde_json::to_vec(value).unwrap()).and_then(|call| verify_call(&call, now))
}

fn code<T>(result: &Result<T, VerifyError>) -> u16 {
    result.as_ref().err().map_or(0, |error| *error as u16)
}

#[cfg(feature = "snp")]
fn expected(case: &Value) -> Value {
    // The historical corpus retains its original signed v1 bytes and recorded
    // outcomes. Calls that reach manifest validation now refuse that version;
    // failures earlier in platform authentication keep their original code.
    let error = match case["name"].as_str().unwrap() {
        "positive_5a"
        | "positive_5b"
        | "matching_entry_is_first"
        | "matching_entry_is_second"
        | "relabelled_5b_nonce"
        | "uki1_approved_but_unbound"
        | "uki2_placeholder_not_full_positive"
        | "wrong_manifest"
        | "provider_b_rejected" => "invalid_manifest",
        _ => case["expected_error"].as_str().expect("frozen negative"),
    };
    json!({"v":1,"ok":false,"error":error})
}

#[cfg(feature = "snp")]
fn check_case(name: &str) {
    let corpus = corpus();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    let call = call(&corpus, case);
    let now = case["now_seconds"]
        .as_u64()
        .unwrap_or_else(|| corpus["now_seconds"].as_u64().unwrap());
    let actual = cold(&call, now);
    println!("frozen case={name} actual_code={}", code(&actual));
    let bytes = encode_result(actual);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        expected(case),
        "{name}"
    );
    assert_eq!(
        bytes,
        encode_result(cold(&call, now)),
        "deterministic {name}"
    );
}

macro_rules! frozen_case {
    ($($name:ident),+ $(,)?) => {$(
        #[test]
        #[cfg(feature = "snp")]
        fn $name() { check_case(stringify!($name)); }
    )+};
}

frozen_case!(
    positive_5a,
    positive_5b,
    wrong_nonce_5b_with_5a_context,
    relabelled_5b_nonce,
    wrong_manifest,
    substituted_stack_report_data_nonce,
    substituted_stack_report_data_manifest,
    uki1_other_release,
    grub_no_measured_boot,
    uki2_placeholder_not_full_positive,
    uki2_against_uki1_only,
    uki1_approved_but_unbound,
    empty_uki_list,
    no_uki_field,
    recorded_policy_mismatch,
    debug_policy_entry_at_bounds,
    migration_policy_entry_at_bounds,
    matching_entry_is_second,
    matching_entry_is_first,
    flipped_report_byte,
    tampered_host_data,
    tampered_id_key_digest,
    tampered_report_debug,
    tampered_debug_even_if_recorded,
    report_signature_only_corrupted,
    ask_signature_corrupted,
    vcek_signature_corrupted,
    crl_signature_corrupted,
    absent_crl,
    collateral_expired,
    tdx_platform_uki_stack,
    vmpl_rejected,
    report_version_rejected,
    tcb_floor_rejected,
    ark_pin_rejected,
    provider_b_rejected,
);

#[test]
fn retained_hardware_and_derived_files_have_exact_provenance_hashes() {
    let provenance: Value = serde_json::from_slice(&fixture("provenance.json")).unwrap();
    let parent: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/provenance.json"
    ))
    .unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(fixture("provenance.json"))),
        parent["measured_uki_snp"]["sha256"]
    );
    let files = provenance["files"].as_array().unwrap();
    for file in files {
        let bytes = fixture(file["path"].as_str().unwrap());
        assert_eq!(bytes.len() as u64, file["bytes"].as_u64().unwrap());
        assert_eq!(hex::encode(Sha256::digest(bytes)), file["sha256"]);
    }
    let generator = include_bytes!("../../../tests/tee-verifier/fixtures/uki_vectors.py");
    assert_eq!(
        hex::encode(Sha256::digest(generator)),
        provenance["generator"]["sha256"]
    );
    assert_eq!(
        provenance["full_binding_reports"],
        json!(["uki2-bound-5a.hex", "uki2-bound-5b.hex"])
    );
    assert_eq!(
        provenance["measurement_stage_only"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn genuine_positive_report_data_matches_independent_miner_rule_and_fixed_manifest() {
    let corpus = corpus();
    let template: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap();
    assert_eq!(
        corpus["base_call"]["submission"]["evidence"]["key_manifest"],
        template["submission"]["evidence"]["key_manifest"]
    );
    for suffix in ["5a", "5b"] {
        let raw = hex::decode(
            String::from_utf8(fixture(&format!("uki2-bound-{suffix}.hex")))
                .unwrap()
                .trim(),
        )
        .unwrap();
        let manifest = STANDARD
            .decode(
                template["submission"]["evidence"]["key_manifest"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let mut hash = Sha512::new();
        hash.update(b"tee-miner/v1/attest\0");
        hash.update(hex::decode(suffix.repeat(32)).unwrap());
        hash.update(Sha256::digest(manifest));
        assert_eq!(&raw[0x50..0x90], hash.finalize().as_slice());
        assert_eq!(
            hex::encode(&raw[0x50..0x90]),
            String::from_utf8(fixture(&format!("report_data_bound_{suffix}.txt")))
                .unwrap()
                .trim()
        );
        let case = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == format!("positive_{suffix}"))
            .unwrap();
        let carrier = hex::decode(case["evidence"]["attestation"].as_str().unwrap()).unwrap();
        let document: Value = rmp_serde::from_slice(&carrier).unwrap();
        assert_eq!(
            document["stack"],
            json!({"kind":"uki","data":{"report_data":raw[0x50..0x90]}})
        );
        assert_eq!(document["platform"]["data"]["report"], json!(raw));
        assert_eq!(
            hex::encode(Sha256::digest(carrier)),
            case["expected_verified"]["attestation_hash"]
        );
    }
    for case in corpus["cases"].as_array().unwrap().iter().filter(|case| {
        case["name"] == "substituted_stack_report_data_nonce"
            || case["name"] == "substituted_stack_report_data_manifest"
    }) {
        let carrier = hex::decode(case["evidence"]["attestation"].as_str().unwrap()).unwrap();
        let document: Value = rmp_serde::from_slice(&carrier).unwrap();
        let raw = hex::decode(
            String::from_utf8(fixture(case["source_report"].as_str().unwrap()))
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert_eq!(document["platform"]["data"]["report"], json!(raw));
        let mut hash = Sha512::new();
        hash.update(b"tee-miner/v1/attest\0");
        hash.update(hex::decode(case["evidence"]["nonce"].as_str().unwrap()).unwrap());
        hash.update(Sha256::digest(
            STANDARD
                .decode(case["evidence"]["key_manifest"].as_str().unwrap())
                .unwrap(),
        ));
        let substituted = hash.finalize();
        assert_eq!(
            document["stack"]["data"]["report_data"],
            json!(substituted.to_vec())
        );
        assert_ne!(&raw[0x50..0x90], substituted.as_slice());
        assert_eq!(case["evidence"]["nonce"], case["expected_nonce"]);
        assert_eq!(case["expected_error"], "measurement_rejected");
    }
}

#[test]
#[cfg(feature = "snp")]
fn genuine_turin_platform_path_already_authenticates_all_five_reports() {
    // A structurally valid dstack placeholder reaches only the existing release
    // rejection. It cannot manufacture a UKI positive or alter signed bytes.
    let corpus = corpus();
    for name in [
        "uki2-bound-5a.hex",
        "uki2-bound-5b.hex",
        "report-uki2.hex",
        "report-uki1.hex",
        "report.hex",
    ] {
        let raw = hex::decode(String::from_utf8(fixture(name)).unwrap().trim()).unwrap();
        let container = json!({"version":1,"platform":{"kind":"sev-snp","data":{"report":raw,"cert_chain":[],"mr_config":"{}"}},
            "stack":{"kind":"dstack","data":{"report_data":raw[0x50..0x90],"runtime_events":[],"config":"{}"}}});
        let mut call = corpus["base_call"].clone();
        call["policy"]["snp"].as_object_mut().unwrap().remove("uki");
        call["submission"]["evidence"]["attestation"] =
            json!(hex::encode(packed::messagepack(&container)));
        // Technical section 20.2: a platform row that records no POLICY admits
        // no dstack report; one that records the report's POLICY admits it.
        assert_eq!(
            code(&cold(&call, corpus["now_seconds"].as_u64().unwrap())),
            9,
            "no recorded POLICY {name}"
        );
        let policy = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        for row in call["policy"]["snp"]["platforms"].as_array_mut().unwrap() {
            row["guest_policy"] = json!(policy);
        }
        assert_eq!(
            code(&cold(&call, corpus["now_seconds"].as_u64().unwrap())),
            10,
            "authenticated platform {name}"
        );
        assert_eq!(
            code(&cold(&call, 1_796_778_000)),
            8,
            "exclusive CRL expiry {name}"
        );
        if name == "uki2-bound-5a.hex" {
            for (offset, mask) in [(0x50, 1), (0xc0, 1), (0xe0, 1), (10, 8)] {
                let mut changed = container.clone();
                let byte = changed["platform"]["data"]["report"][offset]
                    .as_u64()
                    .unwrap();
                changed["platform"]["data"]["report"][offset] = json!(byte ^ mask);
                call["submission"]["evidence"]["attestation"] =
                    json!(hex::encode(packed::messagepack(&changed)));
                assert_eq!(
                    code(&cold(&call, corpus["now_seconds"].as_u64().unwrap())),
                    8,
                    "signed-byte mutation at {offset}"
                );
            }
        }
    }
    // Reproduce the established error/preparation mappings with the current
    // backend. This dstack-shaped release-negative path is not a UKI positive.
    for case in corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["group"] == "platform_authentication")
    {
        let mut value = call(&corpus, case);
        value["policy"]["snp"]
            .as_object_mut()
            .unwrap()
            .remove("uki");
        let carrier = hex::decode(case["evidence"]["attestation"].as_str().unwrap()).unwrap();
        let mut document: Value = rmp_serde::from_slice(&carrier).unwrap();
        document["stack"]["kind"] = json!("dstack");
        document["stack"]["data"]["runtime_events"] = json!([]);
        document["stack"]["data"]["config"] = json!("{}");
        value["submission"]["evidence"]["attestation"] =
            json!(hex::encode(packed::messagepack(&document)));
        let now = corpus["now_seconds"].as_u64().unwrap();
        let case_now = case["now_seconds"].as_u64().unwrap_or(now);
        assert_eq!(code(&cold(&value, case_now)), 8, "cold {}", case["name"]);
        let mut prep = value.clone();
        prep.as_object_mut().unwrap().remove("expected_nonce");
        let decoded = decode_preparation_call(&serde_json::to_vec(&prep).unwrap()).unwrap();
        let preparation = prepare_call(&decoded, case_now);
        assert_eq!(
            code(&preparation),
            if case["expected_preparation_error"].is_null() {
                0
            } else {
                8
            },
            "preparation {}",
            case["name"]
        );
        if case["name"] == "report_signature_only_corrupted" || case["name"] == "collateral_expired"
        {
            let prepared = prepare_call(&decoded, now).expect("genuine collateral at valid time");
            let cached = json!({"v":1,"evidence":value["submission"]["evidence"],
                "cache":STANDARD.encode(&prepared.cache),"expected_cache_hash":hex::encode(prepared.cache_hash),
                "policy":value["policy"],"expected_nonce":value["expected_nonce"]});
            let cached = decode_cached_call(&serde_json::to_vec(&cached).unwrap()).unwrap();
            assert_eq!(
                code(&verify_cached_call(&cached, case_now)),
                8,
                "cached {}",
                case["name"]
            );
        }
    }
}

#[test]
fn uki_wire_fields_are_strict_and_hash_lengths_exact() {
    let corpus = corpus();
    let baseline = &corpus["base_call"];
    let raw = serde_json::to_vec(baseline).unwrap();
    let decoded = decode_call(&raw);
    println!("frozen case=uki_wire_fields actual_code={}", code(&decoded));
    let decoded = decoded.expect("valid caller UKI policy must decode");
    assert_eq!(
        serde_json::to_value(decoded.policy).unwrap(),
        baseline["policy"]
    );
    for (field, bytes) in [
        ("release_id", 32),
        ("firmware_sha256", 32),
        ("measurement", 48),
    ] {
        for malformed in [
            "00".repeat(bytes - 1),
            "00".repeat(bytes + 1),
            "AA".repeat(bytes),
            format!("0x{}", "00".repeat(bytes)),
        ] {
            let mut changed = baseline.clone();
            changed["policy"]["snp"]["uki"][0][field] = json!(malformed);
            assert_eq!(
                code(&decode_call(&serde_json::to_vec(&changed).unwrap())),
                1,
                "{field}"
            );
        }
    }
    for field in [
        "release_id",
        "measurement",
        "guest_policy",
        "firmware_sha256",
        "vcpus",
        "vcpu_type",
        "guest_features",
    ] {
        let mut changed = baseline.clone();
        changed["policy"]["snp"]["uki"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert_eq!(
            code(&decode_call(&serde_json::to_vec(&changed).unwrap())),
            1,
            "required provenance {field}"
        );
    }
    for field in [
        "signature_valid",
        "is_valid",
        "os_image_hash_verified",
        "allow_debug",
    ] {
        let mut changed = baseline.clone();
        changed["policy"]["snp"]["uki"][0][field] = json!(true);
        assert_eq!(
            code(&decode_call(&serde_json::to_vec(&changed).unwrap())),
            1,
            "no authority flag {field}"
        );
    }
}

#[test]
#[cfg(feature = "snp")]
fn uki_stack_payload_fields_and_report_data_length_are_strict() {
    let corpus = corpus();
    let baseline = &corpus["base_call"];
    let carrier = hex::decode(
        baseline["submission"]["evidence"]["attestation"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let document: Value = rmp_serde::from_slice(&carrier).unwrap();
    for (field, value) in [
        ("runtime_events", json!([])),
        ("config", json!("{}")),
        ("is_valid", json!(true)),
        ("os_image_hash_verified", json!(true)),
    ] {
        let mut invalid = document.clone();
        invalid["stack"]["data"][field] = value;
        let mut changed = baseline.clone();
        changed["submission"]["evidence"]["attestation"] =
            json!(hex::encode(packed::messagepack(&invalid)));
        assert_eq!(
            code(&cold(&changed, corpus["now_seconds"].as_u64().unwrap())),
            1,
            "no dstack stack field {field}"
        );
    }
    for length in [63, 65] {
        let mut invalid = document.clone();
        invalid["stack"]["data"]["report_data"] = json!(vec![0_u8; length]);
        let mut changed = baseline.clone();
        changed["submission"]["evidence"]["attestation"] =
            json!(hex::encode(packed::messagepack(&invalid)));
        assert_eq!(
            code(&cold(&changed, corpus["now_seconds"].as_u64().unwrap())),
            1,
            "64-byte stack report_data"
        );
    }
}

#[test]
#[cfg(feature = "snp")]
fn uki_policy_bounds_accept_32_reject_33_and_forbid_unsafe_unused_entries() {
    let corpus = corpus();
    assert_eq!(corpus["max_snp_uki_entries"], MAX_SNP_UKI_ENTRIES);
    let mut at = corpus["base_call"].clone();
    let approved = at["policy"]["snp"]["uki"][0].clone();
    let mut entries = Vec::new();
    for index in 0..MAX_SNP_UKI_ENTRIES - 1 {
        let mut row = approved.clone();
        row["release_id"] = json!(format!("{index:064x}"));
        row["measurement"] = json!(format!("{index:096x}"));
        entries.push(row);
    }
    entries.push(approved.clone());
    at["policy"]["snp"]["uki"] = json!(entries);
    let result = cold(&at, corpus["now_seconds"].as_u64().unwrap());
    println!("frozen case=uki_bounds_at_32 actual_code={}", code(&result));
    assert_eq!(
        code(&result),
        VerifyError::InvalidManifest as u16,
        "entry 32 passes platform appraisal but the original v1 manifest is refused"
    );
    entries.push(approved.clone());
    at["policy"]["snp"]["uki"] = json!(entries);
    assert_eq!(code(&decode_call(&serde_json::to_vec(&at).unwrap())), 2);
    for bit in [1_u64 << 19, 1_u64 << 18] {
        let mut unsafe_row = approved.clone();
        unsafe_row["measurement"] = json!("00".repeat(48));
        unsafe_row["guest_policy"] = json!(196_608 | bit);
        let mut changed = corpus["base_call"].clone();
        changed["policy"]["snp"]["uki"] = json!([approved, unsafe_row]);
        assert_eq!(
            code(&decode_call(&serde_json::to_vec(&changed).unwrap())),
            9,
            "unused unsafe entry"
        );
    }
}

#[test]
#[cfg(feature = "snp")]
fn preparation_and_cached_verification_recheck_each_frozen_live_decision() {
    let corpus = corpus();
    let now = corpus["now_seconds"].as_u64().unwrap();
    let mut baseline_cache = None;
    for case in corpus["cases"].as_array().unwrap() {
        let cold_call = call(&corpus, case);
        let case_now = case["now_seconds"].as_u64().unwrap_or(now);
        let mut prep_wire = cold_call.clone();
        prep_wire.as_object_mut().unwrap().remove("expected_nonce");
        let preparation = decode_preparation_call(&serde_json::to_vec(&prep_wire).unwrap())
            .and_then(|prep| prepare_call(&prep, case_now));
        println!(
            "frozen cache_case={} preparation_code={}",
            case["name"],
            code(&preparation)
        );
        let prepared = if !case["expected_preparation_error"].is_null() {
            assert_eq!(
                serde_json::to_value(preparation.expect_err("invalid bounds/platform/collateral"))
                    .unwrap(),
                case["expected_preparation_error"]
            );
            let Some(preparation_now) = case["cached_preparation_now_seconds"].as_u64() else {
                continue;
            };
            // Expiry rejection must also be checked against genuinely prepared
            // collateral from the earlier valid time, never a fabricated cache.
            decode_preparation_call(&serde_json::to_vec(&prep_wire).unwrap())
                .and_then(|prep| prepare_call(&prep, preparation_now))
                .expect("real collateral preparation before expiry")
        } else {
            preparation.expect("collateral-only preparation")
        };
        // Preparation authenticates collateral only, even with a bad report,
        // release, nonce or manifest. No report admission can be cached.
        if case["name"] == "positive_5a" {
            baseline_cache = Some((prepared.cache.clone(), prepared.cache_hash));
        }
        if case["policy"] == corpus["base_call"]["policy"]
            && cold_call["submission"]["collateral"]
                == corpus["base_call"]["submission"]["collateral"]
        {
            let (cache, hash) = baseline_cache.as_ref().unwrap();
            assert_eq!(&prepared.cache, cache, "no carrier verdict in cache");
            assert_eq!(&prepared.cache_hash, hash);
        }
        assert_eq!(prepared.collateral_expires_at, 1_796_778_000);
        let cached = json!({"v":1,"evidence":case["evidence"],"cache":STANDARD.encode(&prepared.cache),
            "expected_cache_hash":hex::encode(prepared.cache_hash),"policy":case["policy"],"expected_nonce":case["expected_nonce"]});
        let decoded = decode_cached_call(&serde_json::to_vec(&cached).unwrap()).unwrap();
        let first = verify_cached_call(&decoded, case_now);
        println!(
            "frozen cache_case={} cached_code={}",
            case["name"],
            code(&first)
        );
        let bytes = encode_result(first);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            expected(case),
            "cached {}",
            case["name"]
        );
        assert_eq!(
            bytes,
            encode_result(verify_cached_call(&decoded, case_now)),
            "cached determinism"
        );
        assert_eq!(
            bytes,
            encode_result(cold(&cold_call, case_now)),
            "cold/cached parity"
        );
    }
}

#[test]
#[cfg(feature = "snp")]
fn prepared_cache_binds_uki_policy_and_keeps_fresh_nonce_and_expiry_checks() {
    let corpus = corpus();
    let now = corpus["now_seconds"].as_u64().unwrap();
    let prep = decode_preparation_call(&fixture("preparation-call.json"));
    println!(
        "frozen case=prepared_cache_uki_policy decode_code={}",
        code(&prep)
    );
    let prep = prep.expect("UKI preparation ABI");
    let first = prepare_call(&prep, now).expect("real AMD chain and CRL");
    let second = prepare_call(&prep, now).unwrap();
    assert_eq!(first.cache, second.cache);
    assert_eq!(first.cache_hash, second.cache_hash);
    let cached = json!({"v":1,"evidence":prep.submission.evidence,"cache":STANDARD.encode(&first.cache),
        "expected_cache_hash":hex::encode(first.cache_hash),"policy":corpus["base_call"]["policy"],"expected_nonce":"5a".repeat(32)});
    let decoded = decode_cached_call(&serde_json::to_vec(&cached).unwrap()).unwrap();
    assert_eq!(code(&verify_cached_call(&decoded, now)), 5);
    assert_eq!(code(&verify_cached_call(&decoded, 1_796_777_999)), 5);
    assert_eq!(code(&verify_cached_call(&decoded, 1_796_778_000)), 8);
    for field in [
        "release_id",
        "firmware_sha256",
        "measurement",
        "guest_policy",
        "vcpus",
        "vcpu_type",
        "guest_features",
    ] {
        let mut changed = cached.clone();
        let row = &mut changed["policy"]["snp"]["uki"][0];
        row[field] = match field {
            "release_id" | "firmware_sha256" => json!("42".repeat(32)),
            "measurement" => json!("42".repeat(48)),
            "guest_policy" => json!(131_072),
            "vcpus" | "guest_features" => json!(2),
            _ => json!("EPYC-Genoa"),
        };
        // TEE_Market.md V4: policy_hash leaves out the admitted releases, so a
        // changed `snp.uki` entry keeps the key, and the cached call refuses a
        // report that is not in the new entries exactly as the cold call does.
        // The entries are matched by `measurement` and `guest_policy`; the
        // other fields change only what the admitted entry records.
        let mut changed_prep = prep.clone();
        changed_prep.policy = serde_json::from_value(changed["policy"].clone()).unwrap();
        assert_eq!(
            prepare_call(&changed_prep, now).unwrap().cache_hash,
            first.cache_hash,
            "cache key leaves out {field}"
        );
        let decoded = decode_cached_call(&serde_json::to_vec(&changed).unwrap()).unwrap();
        let cached_result = verify_cached_call(&decoded, now);
        if matches!(field, "measurement" | "guest_policy") {
            assert_ne!(code(&cached_result), 0, "changed {field} admits the report");
        }
        let cold_call = json!({"v":1,"submission":prep.submission,
            "policy":changed["policy"],"expected_nonce":changed["expected_nonce"]});
        assert_eq!(
            encode_result(cached_result),
            encode_result(cold(&cold_call, now)),
            "cached/cold parity after changing {field}"
        );
    }
}

/// T §7.1. The signed 5a capture predates manifest v2. Authenticate the
/// platform and UKI before checking the precise boundary of that refusal.
#[cfg(feature = "snp")]
#[test]
fn signed_turin_5a_requires_collateral_before_manifest_appraisal() {
    let corpus = corpus();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "positive_5a")
        .unwrap();
    let value = call(&corpus, case);
    let now = corpus["now_seconds"].as_u64().unwrap();
    assert_eq!(now, 1_793_463_366);
    let platform = &value["policy"]["snp"]["platforms"][0];
    assert_eq!(platform["product"], "turin");
    assert_eq!(platform["key_type"], "vcek");
    assert_eq!(platform["allowed_report_versions"], json!([5]));
    let raw = hex::decode(
        String::from_utf8(fixture("uki2-bound-5a.hex"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let carrier = hex::decode(
        value["submission"]["evidence"]["attestation"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let mut document: Value = rmp_serde::from_slice(&carrier).unwrap();
    assert_eq!(document["platform"]["data"]["report"], json!(raw));
    let row = &value["policy"]["snp"]["uki"][0];
    let measurement = hex::encode(&raw[0x90..0xc0]);
    assert_eq!(measurement, "979208c066b4e9b6c1bc4483fc79911245a595fd560fba84b8c74af7d4649b6615e82530499313816d942f8586a072e9");
    assert_eq!(measurement, row["measurement"]);
    assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 196608);
    assert_eq!(row["guest_policy"], 196608);
    let manifest = STANDARD
        .decode(
            value["submission"]["evidence"]["key_manifest"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let mut binding = Sha512::new();
    binding.update(b"tee-miner/v1/attest\0");
    binding.update([0x5a; 32]);
    binding.update(Sha256::digest(manifest));
    assert_eq!(&raw[0x50..0x90], binding.finalize().as_slice());
    let mut preparation = value.clone();
    preparation
        .as_object_mut()
        .unwrap()
        .remove("expected_nonce");
    let input = decode_preparation_call(&serde_json::to_vec(&preparation).unwrap()).unwrap();
    let prepared = prepare_call(&input, now).expect("T7.1: authentic Turin chain and CRL");
    assert_eq!(prepared.collateral_expires_at, 1_796_778_000);
    assert_eq!(
        code(&cold(&value, now)),
        VerifyError::InvalidManifest as u16,
        "T7.1: only the historical manifest is refused"
    );

    let mut missing = value.clone();
    missing["submission"]["collateral"]["data"]["crls_der"] = json!([]);
    assert_eq!(
        code(&cold(&missing, now)),
        VerifyError::InvalidSnpEvidence as u16,
        "T7.1: missing SNP revocation list"
    );

    let mut bad_leaf = value.clone();
    let leaf = &mut bad_leaf["submission"]["collateral"]["data"]["vek_der"];
    let mut der = STANDARD.decode(leaf.as_str().unwrap()).unwrap();
    *der.last_mut().unwrap() ^= 1;
    *leaf = json!(STANDARD.encode(der));
    assert_eq!(
        code(&cold(&bad_leaf, now)),
        8,
        "T7.1: altered VCEK signature"
    );

    let mut wrong_row = value.clone();
    wrong_row["policy"]["snp"]["uki"][0]["measurement"] = json!("01".repeat(48));
    assert_eq!(
        code(&cold(&wrong_row, now)),
        VerifyError::MeasurementRejected as u16,
        "T7.1: unlisted launch measurement"
    );

    let mut forged = value;
    document["platform"]["data"]["report"][0x2a0] = json!(raw[0x2a0] ^ 1);
    forged["submission"]["evidence"]["attestation"] =
        json!(hex::encode(packed::messagepack(&document)));
    assert_eq!(
        code(&cold(&forged, now)),
        VerifyError::InvalidSnpEvidence as u16,
        "T7.1: altered report signature"
    );
}

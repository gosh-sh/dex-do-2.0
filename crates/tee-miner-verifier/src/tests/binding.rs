//! Exact-byte, non-cryptographic binding tests with independent hashlib vectors.
use crate::{EvidenceEnvelope, VerificationContext, VerifyError};
use serde_json::{json, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ))
    .unwrap()
}

fn fixed<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

fn specimen(vector: &Value) -> (EvidenceEnvelope, VerificationContext, [u8; 64]) {
    let nonce = fixed(vector["nonce"].as_str().unwrap());
    (
        EvidenceEnvelope {
            v: 1,
            nonce,
            key_manifest: vector["manifest"].as_str().unwrap().as_bytes().to_vec(),
            attestation: vec![],
        },
        VerificationContext {
            now_seconds: 1_800_000_000,
            expected_nonce: nonce,
        },
        fixed(vector["report_data"].as_str().unwrap()),
    )
}

fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("invalid manifest or report binding was accepted"),
    }
}

#[test]
fn independent_hashlib_vectors_extract_only_the_exact_manifest_keys_and_hash() {
    let vectors = vectors();
    for vector in vectors["cases"].as_array().unwrap() {
        let (evidence, context, report_data) = specimen(vector);
        let facts = match crate::verify_manifest_binding(&evidence, &context, &report_data) {
            Ok(facts) => facts,
            Err(error) => panic!(
                "binding vector {} rejected with {}",
                vector["name"], error as u16
            ),
        };
        let manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        assert_eq!(
            facts.miner_pubkey,
            fixed::<32>(manifest["sign"].as_str().unwrap())
        );
        assert_eq!(
            facts.key_manifest_hash,
            fixed::<32>(vector["manifest_hash"].as_str().unwrap())
        );
        assert_eq!(
            facts.tool_keys.len(),
            manifest["tools"].as_object().unwrap().len()
        );
        for (tool, keys) in manifest["tools"].as_object().unwrap() {
            assert_eq!(facts.tool_keys[tool].len(), keys.as_object().unwrap().len());
            for (purpose, expected) in keys.as_object().unwrap() {
                assert_eq!(
                    facts.tool_keys[tool][purpose],
                    fixed::<32>(expected.as_str().unwrap())
                );
            }
        }
    }
}

#[test]
fn expected_nonce_and_every_report_data_byte_are_binding_authority() {
    let vectors = vectors();
    let vector = &vectors["cases"][0];
    for offset in 0..32 {
        let (mut evidence, context, report) = specimen(vector);
        evidence.nonce[offset] ^= 1;
        assert_eq!(
            code(crate::verify_manifest_binding(&evidence, &context, &report)),
            6
        );
        let (evidence, mut context, report) = specimen(vector);
        context.expected_nonce[offset] ^= 1;
        assert_eq!(
            code(crate::verify_manifest_binding(&evidence, &context, &report)),
            6
        );
    }
    for offset in 0..64 {
        let (evidence, context, mut report) = specimen(vector);
        report[offset] ^= 1;
        assert_eq!(
            code(crate::verify_manifest_binding(&evidence, &context, &report)),
            6
        );
    }
}

#[test]
fn changing_canonical_manifest_key_values_cannot_reuse_an_old_binding() {
    let vectors = vectors();
    for changed in 0..5 {
        let (mut evidence, context, report) = specimen(&vectors["cases"][0]);
        let mut manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        match changed {
            0 => manifest["sign"] = manifest["operator"].clone(),
            1 => manifest["kem"] = json!("01".repeat(32)),
            2 => manifest["operator"] = Value::Null,
            3 => manifest["tools"]["alpha"]["wallet_ed25519"] = json!("88".repeat(32)),
            4 => manifest["tools"]["beta"] = json!({"new_purpose":"99".repeat(32)}),
            _ => unreachable!(),
        }
        evidence.key_manifest = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            code(crate::verify_manifest_binding(&evidence, &context, &report)),
            6
        );
    }
}

#[test]
fn noncanonical_duplicate_unknown_and_malformed_manifests_fail_closed() {
    let vectors = vectors();
    let (evidence, context, report) = specimen(&vectors["cases"][0]);
    let raw = String::from_utf8(evidence.key_manifest.clone()).unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    let without_v = raw
        .strip_prefix('{')
        .unwrap()
        .strip_suffix(",\"v\":2}")
        .unwrap();
    let cases = [
        format!(" {raw}"),
        format!("{{\"v\":2,{without_v}}}"),
        serde_json::to_string_pretty(&parsed).unwrap(),
        raw.replacen("\"v\":2", "\"v\":2,\"v\":2", 1),
        raw.replacen("\"tools\":{", "\"tools\":{\"alpha\":{},", 1),
        raw.replacen(
            "\"wallet_ed25519\":",
            &format!(
                "\"wallet_ed25519\":\"{}\",\"wallet_ed25519\":",
                "77".repeat(32)
            ),
            1,
        ),
        "{}".into(),
        "not json".into(),
    ];
    for raw in cases {
        let (mut changed, _, _) = specimen(&vectors["cases"][0]);
        changed.key_manifest = raw.into_bytes();
        assert_eq!(
            code(crate::verify_manifest_binding(&changed, &context, &report)),
            5
        );
    }
    for (field, value) in [
        ("v", json!(1)),
        ("sign", json!("AA".repeat(32))),
        ("kem", json!("00".repeat(31))),
        ("operator", json!("wrong")),
        ("signature_valid", json!(true)),
    ] {
        let (mut changed, _, _) = specimen(&vectors["cases"][0]);
        let mut manifest = parsed.clone();
        manifest[field] = value;
        changed.key_manifest = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            code(crate::verify_manifest_binding(&changed, &context, &report)),
            5
        );
    }
}

#[test]
fn manifest_tool_and_purpose_identifiers_follow_the_miner_contract() {
    let vectors = vectors();
    for id in ["", "A", "1tool", "alpha_", "\u{e9}", &"a".repeat(33)] {
        let (mut evidence, context, report) = specimen(&vectors["cases"][0]);
        let mut manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        manifest["tools"] = json!({});
        manifest["tools"][id] = json!({});
        evidence.key_manifest = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            code(crate::verify_manifest_binding(&evidence, &context, &report)),
            5,
            "tool {id}"
        );
    }
    for id in ["", "Wallet", "a-b", "\u{e9}", &"a".repeat(33)] {
        let (mut evidence, context, report) = specimen(&vectors["cases"][0]);
        let mut manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        manifest["tools"] = json!({"alpha":{}});
        manifest["tools"]["alpha"][id] = json!("77".repeat(32));
        evidence.key_manifest = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            code(crate::verify_manifest_binding(&evidence, &context, &report)),
            5,
            "purpose {id}"
        );
    }
}

#[test]
fn manifest_tool_and_key_counts_are_bounded_by_bytes_only() {
    let source = vectors();
    for (programs, keys) in [(9, 1), (1, 9), (16, 9)] {
        let (mut evidence, context, _) = specimen(&source["cases"][0]);
        let mut manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        manifest["tools"] = json!({});
        for program in 0..programs {
            let mut entries = serde_json::Map::new();
            for key in 0..keys {
                entries.insert(format!("purpose{key}"), json!("77".repeat(32)));
            }
            entries.sort_keys();
            manifest["tools"][format!("tool{program}")] = Value::Object(entries);
        }
        manifest["tools"].as_object_mut().unwrap().sort_keys();
        evidence.key_manifest = serde_json::to_vec(&manifest).unwrap();
        assert!(evidence.key_manifest.len() <= crate::MAX_MANIFEST_BYTES);
        let facts = crate::binding::verify_manifest(&evidence, &context)
            .unwrap_or_else(|error| panic!("{programs} programs, {keys} keys: {error:?}"));
        assert_eq!(facts.tool_keys.len(), programs);
        for program in 0..programs {
            let entries = &facts.tool_keys[&format!("tool{program}")];
            assert_eq!(entries.len(), keys);
            for key in 0..keys {
                assert_eq!(entries[&format!("purpose{key}")], [0x77; 32]);
            }
        }
    }
}

#[test]
fn manifest_byte_limit_still_bounds_large_key_lists() {
    let (mut evidence, context, _) = specimen(&vectors()["cases"][0]);
    let mut manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
    manifest["tools"] = json!({"alpha": {}});
    let mut previous = evidence.clone();
    for index in 0..crate::MAX_MANIFEST_BYTES {
        manifest["tools"]["alpha"][format!("purpose{index}")] = json!("77".repeat(32));
        manifest["tools"]["alpha"]
            .as_object_mut()
            .unwrap()
            .sort_keys();
        evidence.key_manifest = serde_json::to_vec(&manifest).unwrap();
        if evidence.key_manifest.len() > crate::MAX_MANIFEST_BYTES {
            assert!(crate::binding::verify_manifest(&previous, &context).is_ok());
            assert!(matches!(
                crate::binding::verify_manifest(&evidence, &context),
                Err(VerifyError::InputTooLarge)
            ));
            return;
        }
        previous = evidence.clone();
    }
    panic!("manifest growth must reach the byte limit");
}

#[test]
fn original_version_one_binding_vectors_are_refused_unchanged() {
    let original: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/binding_vectors.json"
    ))
    .unwrap();
    for vector in original["cases"].as_array().unwrap() {
        let (evidence, context, report_data) = specimen(vector);
        assert_eq!(
            code(crate::verify_manifest_binding(
                &evidence,
                &context,
                &report_data
            )),
            VerifyError::InvalidManifest as u16
        );
    }
}

//! AWS Nitro evidence ABI tests, frozen before the `nitro` implementation.
//! Genuine NSM documents and offline-derived negatives drive one data-driven test
//! behind the non-default `nitro` feature, beside a test of the cache entry points;
//! see the fixture README.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
#[cfg(feature = "nitro")]
use tee_miner_verifier::{
    decode_cached_call, decode_preparation_call, encode_preparation_result, prepare_call,
    verify_cached_call, VerificationPolicy, VerifyError,
};
use tee_miner_verifier::{decode_call, encode_result, verify_call};

/// SHA-256 of the root certificate DER published by AWS for Nitro Enclaves.
const AWS_ROOT_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
/// SHA-256 of the fixture manifest `SHA256SUMS` and of `generate.py`, which wrote it.
const SHA256SUMS_SHA256: &str = "48d6ea133e7fa51823d21fde5991bc7685ee0d3b4d7b217e6b501e83832473d5";
const GENERATOR_SHA256: &str = "0f1900e1ef1aa2fc541bac660070f6bacff2fbd5bb4cf3e3deb5ba9f4e23274a";
const UNSUPPORTED: &str = r#"{"v":1,"ok":false,"error":"unsupported_evidence"}"#;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures/aws-nitro-2026-11-07")
            .join(name),
    )
    .unwrap()
}

fn vectors() -> Value {
    serde_json::from_slice(&fixture("vectors.json")).unwrap()
}

fn call(vectors: &Value, case: &Value) -> Value {
    let mut policy = json!({
        "releases": [],
        "tdx": {
            "root_ca_der": "",
            "modules": [],
            "xfam": [],
            "mr_config_ids": [],
            "mr_owners": [],
            "mr_owner_configs": [],
        },
        "snp": {"platforms": []},
        "tcb": {"rules": []},
        "provider": case.get("provider").cloned().unwrap_or_else(|| json!({"level": "a"})),
    });
    // A null case policy leaves the optional policy.nitro section out.
    if !case["policy"].is_null() {
        policy["nitro"] = case["policy"].clone();
    }
    json!({
        "v": 1,
        "submission": {
            "v": 1,
            "evidence": {
                "v": 1,
                "nonce": case["nonce"],
                "key_manifest": vectors["manifests"][case["manifest"].as_str().unwrap()],
                "attestation": hex::encode(fixture(case["document"].as_str().unwrap())),
            },
            "collateral": {
                "kind": "nitro",
                "data": case.get("collateral_data").cloned().unwrap_or_else(|| json!({})),
            },
        },
        "policy": policy,
        "expected_nonce": case["expected_nonce"],
    })
}

fn run(vectors: &Value, case: &Value) -> Vec<u8> {
    let bytes = serde_json::to_vec(&call(vectors, case)).unwrap();
    let now = case["now"].as_u64().unwrap();
    encode_result(decode_call(&bytes).and_then(|call| verify_call(&call, now)))
}

fn genuine_prod_n1(vectors: &Value) -> &Value {
    let cases = vectors["cases"].as_array().unwrap();
    cases
        .iter()
        .find(|case| case["name"] == "genuine-prod-n1")
        .unwrap()
}

#[test]
fn nitro_fixtures_match_their_hashes_and_the_published_aws_root() {
    let sums = fixture("SHA256SUMS");
    assert_eq!(hex::encode(Sha256::digest(&sums)), SHA256SUMS_SHA256);
    let generator =
        include_bytes!("../../../tests/tee-verifier/fixtures/aws-nitro-2026-11-07/generate.py");
    assert_eq!(hex::encode(Sha256::digest(generator)), GENERATOR_SHA256);
    let sums = String::from_utf8(sums).unwrap();
    for line in sums.lines() {
        let (digest, path) = line.split_once("  ").unwrap();
        assert_eq!(hex::encode(Sha256::digest(fixture(path))), digest, "{path}");
    }
    let pem = String::from_utf8(fixture("aws-nitro-root-g1.pem")).unwrap();
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let root = STANDARD.decode(body).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&root)), AWS_ROOT_SHA256);
    let vectors = vectors();
    assert_eq!(vectors["aws_root_sha256"], AWS_ROOT_SHA256);
    let genuine: Vec<&str> = sums
        .lines()
        .filter_map(|line| line.split_once("  genuine/").map(|(_, name)| name))
        .collect();
    assert_eq!(genuine.len(), 12);
    for name in genuine {
        let document = fixture(&format!("genuine/{name}"));
        assert!(
            document.windows(root.len()).any(|bytes| bytes == root),
            "{name}"
        );
    }
}

#[cfg(feature = "nitro")]
#[test]
fn nitro_vectors_freeze_verification_outcomes() {
    let vectors = vectors();
    for (name, code) in vectors["error_codes"].as_object().unwrap() {
        let error: Option<VerifyError> = serde_json::from_value(json!(name)).ok();
        assert_eq!(
            error.map(|error| (error as u64, error.to_string())),
            Some((code.as_u64().unwrap(), name.clone())),
            "error class {name}",
        );
    }
    let mut failures = Vec::new();
    let mut tcb_status: Option<Value> = None;
    for case in vectors["cases"].as_array().unwrap() {
        let expect = &case["expect"];
        let encoded = run(&vectors, case);
        assert_eq!(encoded, run(&vectors, case), "{} repeats", case["name"]);
        let actual: Value = serde_json::from_slice(&encoded).unwrap();
        let matched = match expect.get("ok") {
            Some(fields) => {
                let verified = &actual["verified"];
                // hw_identity carries no identity; tcb_status is one fixed value whose
                // encoding the implementation chooses.
                actual["ok"] == true
                    && verified["v"] == 1
                    && verified["platform"] == "nitro"
                    && verified["hw_identity"] == json!({"kind": "nitro"})
                    && fields
                        .as_object()
                        .unwrap()
                        .iter()
                        .all(|(key, value)| &verified[key] == value)
                    && *tcb_status.get_or_insert_with(|| verified["tcb_status"].clone())
                        == verified["tcb_status"]
            }
            None => actual == json!({"v": 1, "ok": false, "error": expect["error"]}),
        };
        if !matched {
            failures.push(format!("{}: {actual}", case["name"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[cfg(feature = "nitro")]
fn domain_hash(domain: &[u8], bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hex::encode(hash.finalize())
}

#[cfg(feature = "nitro")]
#[test]
fn nitro_collateral_has_no_cache_path() {
    let vectors = vectors();
    let case = genuine_prod_n1(&vectors);
    let call = call(&vectors, case);
    let now = case["now"].as_u64().unwrap();
    let preparation = serde_json::to_vec(&json!({
        "v": 1,
        "submission": call["submission"],
        "policy": call["policy"],
    }))
    .unwrap();
    let prepared = decode_preparation_call(&preparation).and_then(|call| prepare_call(&call, now));
    assert_eq!(
        String::from_utf8(encode_preparation_result(prepared)).unwrap(),
        UNSUPPORTED,
        "prepare_collateral",
    );
    // A well-formed cache bound to this policy that claims a nitro backend.
    let policy: VerificationPolicy =
        serde_json::from_value(call["policy"].clone()).expect("policy.nitro parses");
    // TEE_Market.md V4: policy_hash covers the policy with no admitted release.
    let mut fixed = policy.clone();
    fixed.releases.clear();
    fixed.snp.uki.clear();
    let policy_hash = domain_hash(
        b"TEE_MINER_VERIFIER_POLICY_V1\0",
        &serde_json::to_vec(&fixed).unwrap(),
    );
    let cache = serde_json::to_vec(&json!({
        "v": 1,
        "policy_hash": policy_hash,
        "collateral_hash": "00".repeat(32),
        "verified_at": now,
        "expires_at": now + 1,
        "backend": {"platform": "nitro", "data": ""},
    }))
    .unwrap();
    let cached = serde_json::to_vec(&json!({
        "v": 1,
        "evidence": call["submission"]["evidence"],
        "cache": STANDARD.encode(&cache),
        // TEE_Market.md V4: the key is SHA-256(policy_hash || collateral_hash).
        "expected_cache_hash": domain_hash(&hex::decode(&policy_hash).unwrap(), &[0; 32]),
        "policy": call["policy"],
        "expected_nonce": call["expected_nonce"],
    }))
    .unwrap();
    let verified = decode_cached_call(&cached).and_then(|call| verify_cached_call(&call, now));
    assert_eq!(
        String::from_utf8(encode_result(verified)).unwrap(),
        UNSUPPORTED,
        "verify_cached",
    );
}

#[cfg(not(feature = "nitro"))]
#[test]
fn builds_without_nitro_reject_nitro_evidence() {
    let vectors = vectors();
    assert_eq!(
        String::from_utf8(run(&vectors, genuine_prod_n1(&vectors))).unwrap(),
        UNSUPPORTED,
    );
}

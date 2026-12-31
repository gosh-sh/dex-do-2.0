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
    for case in vectors["cases"].as_array().unwrap() {
        let expect = &case["expect"];
        let encoded = run(&vectors, case);
        assert_eq!(encoded, run(&vectors, case), "{} repeats", case["name"]);
        let actual: Value = serde_json::from_slice(&encoded).unwrap();
        // Original signed v1 captures are retained, but no longer admit a miner.
        let manifest_v1 = matches!(
            case["name"].as_str(),
            Some("genuine-manifest-v1" | "genuine-manifest-substituted")
        );
        let matched = if manifest_v1 {
            actual == json!({"v": 1, "ok": false, "error": "invalid_manifest"})
        } else {
            match expect.get("ok") {
                Some(fields) => {
                    let verified = &actual["verified"];
                    // Section 20.3: hw_identity carries no identity and tcb_status no level.
                    actual["ok"] == true
                        && verified["v"] == 1
                        && verified["platform"] == "nitro"
                        && verified["hw_identity"] == json!({"kind": "nitro"})
                        && fields
                            .as_object()
                            .unwrap()
                            .iter()
                            .all(|(key, value)| &verified[key] == value)
                        && verified["tcb_status"] == "NotApplicable"
                }
                None => actual == json!({"v": 1, "ok": false, "error": expect["error"]}),
            }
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

/// Technical section 20.4: the root that the policy pins by its hash is not checked by its own
/// signature too. Every later certificate is checked by the signature of the one before it.
#[cfg(feature = "nitro")]
#[test]
fn a_pinned_root_is_not_checked_by_its_own_signature() {
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};
    /// The public test key `leaf` of `generate.py`.
    const LEAF: &str = "f84c23c99ae1e5dc34e2d7ddb655a79122f3eac999324a66b9d3ae7e4ea1490e34548712a4fac5614e0f55ccc82ad60b";
    let leaf = SigningKey::from_slice(&hex::decode(LEAF).unwrap()).unwrap();
    let vectors = vectors();
    let cases = vectors["cases"].as_array().unwrap();
    let case = cases
        .iter()
        .find(|case| case["name"] == "test-root-control")
        .unwrap();
    let document = fixture(case["document"].as_str().unwrap());
    // A certificate of the bundle: a byte string with a two-byte length.
    let certificate = |head: usize| {
        let length = u16::from_be_bytes([document[head + 1], document[head + 2]]);
        head + 3..head + 3 + usize::from(length)
    };
    let bundle = document
        .windows(8)
        .position(|name| name == b"cabundle")
        .unwrap();
    let root = certificate(bundle + 9);
    let next = certificate(root.end);
    // Protected header, unprotected header, payload and signature; the signature is the end.
    let signature = document.len() - 96;
    for (changed, error) in [
        (None, None),
        (Some(root.end - 1), None),
        (Some(next.end - 1), Some("invalid_nitro_evidence")),
    ] {
        let mut document = document.clone();
        if let Some(last_byte_of_a_signature) = changed {
            document[last_byte_of_a_signature] ^= 1;
        }
        // RFC 9052 section 4.4: the signature covers the protected header and the payload.
        let mut signed = b"\x84\x6aSignature1".to_vec();
        signed.extend_from_slice(&document[1..6]);
        signed.push(0x40);
        signed.extend_from_slice(&document[7..signature - 2]);
        let value: Signature = leaf.sign(&signed);
        document[signature..].copy_from_slice(&value.to_bytes());

        let mut call = call(&vectors, case);
        call["submission"]["evidence"]["attestation"] = json!(hex::encode(&document));
        call["policy"]["nitro"]["root_sha256"] =
            json!(hex::encode(Sha256::digest(&document[root.clone()])));
        let call = decode_call(&serde_json::to_vec(&call).unwrap());
        let now = case["now"].as_u64().unwrap();
        let outcome = encode_result(call.and_then(|call| verify_call(&call, now)));
        let outcome: Value = serde_json::from_slice(&outcome).unwrap();
        assert_eq!(outcome["ok"], error.is_none(), "{outcome}");
        assert_eq!(outcome.get("error").and_then(Value::as_str), error);
    }
}

/// Technical Specification section 7.3: the signature and the certificate chain of a Nitro document
/// are verified with `p384`, `x509-cert` and `der`, the crates that the SNP backend already uses.
#[test]
fn nitro_uses_only_crates_of_the_snp_backend() {
    let crates = |backend: &str| -> Vec<String> {
        let line = include_str!("../Cargo.toml")
            .lines()
            .find_map(|line| line.strip_prefix(backend)?.strip_prefix(" = "))
            .unwrap();
        serde_json::from_str(line).unwrap()
    };
    assert_eq!(crates("nitro"), ["dep:p384", "dep:x509-cert", "dep:der"]);
    for name in crates("nitro") {
        assert!(crates("snp").contains(&name), "{name}");
    }
}

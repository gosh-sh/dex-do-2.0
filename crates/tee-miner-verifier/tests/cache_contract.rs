//! Frozen collateral cache seam. Authentic collateral is distinct from quote/miner
//! admission; the wire-only specimen is never an authenticated cache positive.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_verifier::{
    decode_cached_call, decode_call, decode_preparation_call, decode_submission,
    encode_preparation_result, prepare_call, prepare_collateral, verify_attestation_cached,
    verify_cached_call, CachedVerificationCall, Collateral, CollateralPreparationCall,
    EvidenceEnvelope, PreparedCollateral, VerificationContext, VerificationPolicy, VerifiedTee,
    VerifyError, MAX_ATTESTATION_BYTES, MAX_CACHE_BYTES, MAX_WIRE_BYTES,
};
#[cfg(feature = "snp")]
use tee_miner_verifier::{verify_attestation, ProviderPolicy, SnpTcb, MAX_CRL_BYTES};

#[cfg(feature = "snp")]
const NOW: u64 = 1_793_318_400;
const EXPIRES: u64 = 1_796_778_000;
#[cfg(feature = "snp")]
const INVALID_SIGNATURE: &[u8] = include_bytes!(
    "../../../tests/tee-verifier/fixtures/dstack/snp_v3_invalid_signature_bound.msgpack"
);

fn specimen() -> CollateralPreparationCall {
    let mut call: CollateralPreparationCall = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap();
    // Keep the genuine signed report intact. A current v2 manifest remains
    // deliberately unbound to it, so these cache tests still exercise binding.
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ))
    .unwrap();
    call.submission.evidence.key_manifest = vectors["cases"][0]["manifest"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    call
}

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/cache_hash_vectors.json"
    ))
    .unwrap()
}

fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("invalid cache/evidence or forbidden live decision accepted"),
    }
}

fn reference_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

/// TEE_Market.md V4: `policy_hash` covers the code-fixed policy with no
/// admitted release (`releases` and `snp.uki` empty).
fn fixed_policy_bytes(policy: &VerificationPolicy) -> Vec<u8> {
    let mut fixed = policy.clone();
    fixed.releases.clear();
    fixed.snp.uki.clear();
    serde_json::to_vec(&fixed).unwrap()
}

/// TEE_Market.md V4: `cache_key = SHA-256(policy_hash || collateral_hash)`.
fn v4_key(policy_hash: &[u8; 32], collateral_hash: &[u8; 32]) -> [u8; 32] {
    let mut key = Sha256::new();
    key.update(policy_hash);
    key.update(collateral_hash);
    key.finalize().into()
}

#[cfg(feature = "snp")]
fn context(call: &CollateralPreparationCall, now_seconds: u64) -> VerificationContext {
    VerificationContext {
        now_seconds,
        expected_nonce: call.submission.evidence.nonce,
    }
}

fn cached_wire() -> Value {
    let call = specimen();
    json!({"v":1,"evidence":call.submission.evidence,"cache":"AAEC",
        "expected_cache_hash":"00".repeat(32),"policy":call.policy,
        "expected_nonce":"55".repeat(32)})
}

#[test]
#[allow(
    clippy::type_complexity,
    reason = "Explicit function types freeze the additive public API."
)]
fn additive_public_signatures_and_cache_limit_are_exact() {
    let _: fn(
        &EvidenceEnvelope,
        &Collateral,
        &VerificationPolicy,
        u64,
    ) -> Result<PreparedCollateral, VerifyError> = prepare_collateral;
    let _: fn(
        &EvidenceEnvelope,
        &[u8],
        &[u8; 32],
        &VerificationPolicy,
        &VerificationContext,
    ) -> Result<VerifiedTee, VerifyError> = verify_attestation_cached;
    let _: fn(&[u8]) -> Result<CollateralPreparationCall, VerifyError> = decode_preparation_call;
    let _: fn(&CollateralPreparationCall, u64) -> Result<PreparedCollateral, VerifyError> =
        prepare_call;
    let _: fn(Result<PreparedCollateral, VerifyError>) -> Vec<u8> = encode_preparation_result;
    let _: fn(&[u8]) -> Result<CachedVerificationCall, VerifyError> = decode_cached_call;
    let _: fn(&CachedVerificationCall, u64) -> Result<VerifiedTee, VerifyError> =
        verify_cached_call;
    assert_eq!(MAX_CACHE_BYTES, 524_288);
    assert_eq!(MAX_CACHE_BYTES, MAX_WIRE_BYTES / 2);
}

#[test]
fn exact_typed_input_bytes_match_independent_python_hash_vectors() {
    let call = specimen();
    let vectors = vectors();
    let policy = serde_json::to_vec(&call.policy).unwrap();
    let collateral = serde_json::to_vec(&call.submission.collateral).unwrap();
    assert_eq!(
        policy,
        vectors["policy_json_utf8"].as_str().unwrap().as_bytes()
    );
    assert_eq!(
        collateral,
        vectors["collateral_json_utf8"].as_str().unwrap().as_bytes()
    );
    let fixed_policy = fixed_policy_bytes(&call.policy);
    for (domain, bytes, expected) in [
        (
            b"TEE_MINER_VERIFIER_POLICY_V1\0".as_slice(),
            fixed_policy.as_slice(),
            "policy_hash",
        ),
        (
            b"TEE_MINER_VERIFIER_COLLATERAL_INPUT_V1\0".as_slice(),
            collateral.as_slice(),
            "collateral_hash",
        ),
    ] {
        assert_eq!(
            hex::encode(reference_hash(domain, bytes)),
            vectors[expected].as_str().unwrap()
        );
    }
    // TEE_Market.md V4: the codec specimen's key is SHA-256(policy_hash ||
    // collateral_hash) of the two hashes the specimen carries.
    let specimen: Value =
        serde_json::from_str(vectors["codec_specimen_cache_utf8"].as_str().unwrap()).unwrap();
    let field = |value: &Value, name: &str| -> [u8; 32] {
        hex::decode(value[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    assert_eq!(
        hex::encode(v4_key(
            &field(&specimen, "policy_hash"),
            &field(&specimen, "collateral_hash")
        )),
        vectors["codec_specimen_cache_hash"].as_str().unwrap()
    );
}

#[test]
fn additive_wire_is_strict_and_cannot_change_the_cold_v1_call() {
    let prep = serde_json::to_value(specimen()).unwrap();
    assert!(decode_preparation_call(&serde_json::to_vec(&prep).unwrap()).is_ok());
    assert!(decode_cached_call(&serde_json::to_vec(&cached_wire()).unwrap()).is_ok());
    for field in [
        "now_seconds",
        "context",
        "signature_valid",
        "verified",
        "cache_epoch",
    ] {
        for is_cached in [false, true] {
            let mut value = if is_cached {
                cached_wire()
            } else {
                prep.clone()
            };
            value[field] = json!(true);
            let raw = serde_json::to_vec(&value).unwrap();
            let actual = if is_cached {
                code(decode_cached_call(&raw))
            } else {
                code(decode_preparation_call(&raw))
            };
            assert_eq!(actual, 1, "unknown field {field}");
        }
    }
    for is_cached in [false, true] {
        let mut value = if is_cached {
            cached_wire()
        } else {
            prep.clone()
        };
        value["v"] = json!(2);
        let raw = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            if is_cached {
                code(decode_cached_call(&raw))
            } else {
                code(decode_preparation_call(&raw))
            },
            3
        );
        let raw = serde_json::to_string(&if is_cached {
            cached_wire()
        } else {
            prep.clone()
        })
        .unwrap();
        let duplicate = format!("{{\"v\":1,{}", &raw[1..]);
        assert_eq!(
            if is_cached {
                code(decode_cached_call(duplicate.as_bytes()))
            } else {
                code(decode_preparation_call(duplicate.as_bytes()))
            },
            1
        );
    }
    let mut cold = json!({"v":1,"submission":prep["submission"],"policy":prep["policy"],"expected_nonce":"55".repeat(32)});
    for field in ["cache", "expected_cache_hash", "prepared"] {
        cold[field] = json!(true);
        assert_eq!(code(decode_call(&serde_json::to_vec(&cold).unwrap())), 1);
        cold.as_object_mut().unwrap().remove(field);
        let mut submission = prep["submission"].clone();
        submission[field] = json!(true);
        assert_eq!(
            code(decode_submission(&serde_json::to_vec(&submission).unwrap())),
            1
        );
    }
}

#[test]
fn new_byte_codecs_and_wire_child_limits_reject_before_crypto() {
    for cache in ["AAE", "!", "AB=="] {
        let mut value = cached_wire();
        value["cache"] = json!(cache);
        assert_eq!(
            code(decode_cached_call(&serde_json::to_vec(&value).unwrap())),
            1
        );
    }
    for hash in [
        "00".repeat(31),
        "AA".repeat(32),
        format!("0x{}", "00".repeat(32)),
    ] {
        let mut value = cached_wire();
        value["expected_cache_hash"] = json!(hash);
        assert_eq!(
            code(decode_cached_call(&serde_json::to_vec(&value).unwrap())),
            1
        );
    }
    let oversized_wire = vec![b'!'; MAX_WIRE_BYTES + 1];
    assert_eq!(code(decode_preparation_call(&oversized_wire)), 2);
    assert_eq!(code(decode_cached_call(&oversized_wire)), 2);
    let mut value = cached_wire();
    value["cache"] = json!(STANDARD.encode(vec![0; MAX_CACHE_BYTES]));
    // Wire-only decoding does not authenticate the opaque cache or evidence.
    assert!(decode_cached_call(&serde_json::to_vec(&value).unwrap()).is_ok());
    value["cache"] = json!(STANDARD.encode(vec![0; MAX_CACHE_BYTES + 1]));
    assert_eq!(
        code(decode_cached_call(&serde_json::to_vec(&value).unwrap())),
        2
    );
    let mut value = serde_json::to_value(specimen()).unwrap();
    value["submission"]["evidence"]["attestation"] = json!("00".repeat(MAX_ATTESTATION_BYTES + 1));
    assert_eq!(
        code(decode_preparation_call(
            &serde_json::to_vec(&value).unwrap()
        )),
        2
    );
}

#[test]
fn preparation_result_codec_is_exact_and_does_not_claim_authenticity() {
    let vectors = vectors();
    let cache = vectors["codec_specimen_cache_utf8"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let cache_hash = hex::decode(vectors["codec_specimen_cache_hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let prepared = PreparedCollateral {
        v: 1,
        cache,
        cache_hash,
        collateral_expires_at: EXPIRES,
    };
    let encoded = encode_preparation_result(Ok(prepared.clone()));
    assert_eq!(encoded, encode_preparation_result(Ok(prepared)));
    assert_eq!(
        serde_json::from_slice::<Value>(&encoded).unwrap(),
        json!({"v":1,"ok":true,"prepared":{
            "v":1,"cache":vectors["codec_specimen_cache_base64"],"cache_hash":vectors["codec_specimen_cache_hash"],"collateral_expires_at":EXPIRES
        }})
    );
    for error in [
        VerifyError::MalformedInput,
        VerifyError::InvalidContext,
        VerifyError::InvalidTdxEvidence,
        VerifyError::InvalidSnpEvidence,
        VerifyError::ProviderRejected,
    ] {
        let expected = json!({"v":1,"ok":false,"error":error});
        assert_eq!(
            serde_json::from_slice::<Value>(&encode_preparation_result(Err(error))).unwrap(),
            expected
        );
    }
}

#[test]
#[cfg(feature = "snp")]
fn authentic_snp_preparation_binds_exact_typed_inputs_and_keeps_full_binding_failure() {
    let call = specimen();
    let vectors = vectors();
    let prepared = prepare_call(&call, NOW).expect("genuine manufacturer collateral");
    let direct = prepare_collateral(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        NOW,
    )
    .unwrap();
    assert_eq!(prepared.cache, direct.cache);
    assert_eq!(prepared.cache_hash, direct.cache_hash);
    assert_eq!(prepared.v, 1);
    assert_eq!(prepared.collateral_expires_at, EXPIRES);
    assert!(prepared.cache.len() <= MAX_CACHE_BYTES);
    let cache: Value = serde_json::from_slice(&prepared.cache).unwrap();
    assert_eq!(cache.as_object().unwrap().len(), 6);
    assert_eq!(cache["policy_hash"], vectors["policy_hash"]);
    assert_eq!(cache["collateral_hash"], vectors["collateral_hash"]);
    assert_eq!(cache["verified_at"], NOW);
    assert_eq!(cache["expires_at"], EXPIRES);
    assert_eq!(cache["backend"]["platform"], "snp");
    assert_eq!(cache["backend"].as_object().unwrap().len(), 2);
    assert!(!STANDARD
        .decode(cache["backend"]["data"].as_str().unwrap())
        .unwrap()
        .is_empty());
    let canonical = format!("{{\"v\":1,\"policy_hash\":\"{}\",\"collateral_hash\":\"{}\",\"verified_at\":{NOW},\"expires_at\":{EXPIRES},\"backend\":{{\"platform\":\"snp\",\"data\":\"{}\"}}}}", vectors["policy_hash"].as_str().unwrap(), vectors["collateral_hash"].as_str().unwrap(), cache["backend"]["data"].as_str().unwrap());
    assert_eq!(prepared.cache, canonical.as_bytes());
    // TEE_Market.md V4: the entry is stored under cache_key = SHA-256(policy_hash ||
    // collateral_hash), so the key depends neither on verified_at nor on the
    // admitted releases: the same collateral prepared later without releases has it.
    let mut later = call.clone();
    later.policy.releases.clear();
    assert_eq!(
        prepared.cache_hash,
        prepare_call(&later, NOW + 3_600).unwrap().cache_hash
    );
    let vector = |name: &str| -> [u8; 32] {
        hex::decode(vectors[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    assert_eq!(
        prepared.cache_hash,
        v4_key(&vector("policy_hash"), &vector("collateral_hash"))
    );
    assert_eq!(
        code(verify_attestation(
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
            &context(&call, NOW)
        )),
        6
    );
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &call.policy,
            &context(&call, NOW)
        )),
        6
    );
    let cached = CachedVerificationCall {
        v: 1,
        evidence: call.submission.evidence.clone(),
        cache: prepared.cache,
        expected_cache_hash: prepared.cache_hash,
        policy: call.policy.clone(),
        expected_nonce: call.submission.evidence.nonce,
    };
    assert_eq!(code(verify_cached_call(&cached, NOW)), 6);
}

#[test]
#[cfg(feature = "snp")]
fn preparation_authenticates_collateral_not_the_carrier_signature_or_live_report_policy() {
    let mut call = specimen();
    call.submission.evidence.key_manifest = b"not a manifest".to_vec();
    call.policy.releases.clear();
    call.policy.snp.platforms[0].vmpl = 1;
    call.policy.snp.platforms[0].min_reported_tcb.bootloader = u8::MAX;
    let prepared = prepare_call(&call, NOW).expect("report decisions do not authorize collateral");
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &call.policy,
            &context(&call, NOW)
        )),
        9
    );
    call.submission.evidence.attestation = INVALID_SIGNATURE.to_vec();
    let prepared =
        prepare_call(&call, NOW).expect("invalid carrier signature is not a collateral signature");
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &call.policy,
            &context(&call, NOW)
        )),
        8
    );
    let Collateral::Snp(collateral) = &mut call.submission.collateral else {
        unreachable!()
    };
    *collateral.vek_der.last_mut().unwrap() ^= 1;
    assert_eq!(code(prepare_call(&call, NOW)), 8);
}

#[test]
#[cfg(feature = "snp")]
fn cached_guards_preserve_hash_policy_platform_and_interval_precedence() {
    let call = specimen();
    let prepared = prepare_call(&call, NOW).unwrap();
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &[],
            &prepared.cache_hash,
            &call.policy,
            &context(&call, NOW)
        )),
        1
    );
    let mut wrong_hash = prepared.cache_hash;
    wrong_hash[0] ^= 1;
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &prepared.cache,
            &wrong_hash,
            &call.policy,
            &context(&call, NOW)
        )),
        4
    );
    let mut changed_policy = call.policy.clone();
    changed_policy.provider = ProviderPolicy::UnsupportedC;
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &changed_policy,
            &context(&call, NOW)
        )),
        4
    );
    for now in [NOW - 1, EXPIRES, EXPIRES + 1] {
        assert_eq!(
            code(verify_attestation_cached(
                &call.submission.evidence,
                &prepared.cache,
                &prepared.cache_hash,
                &call.policy,
                &context(&call, now)
            )),
            8
        );
    }
    // Same whole policy and still-current collateral; its grace deadline is live.
    // REPORTED_TCB (4, 0, 23, 213) is below this test minimum: OutOfDate.
    let mut graced = call.clone();
    graced.policy.snp.platforms[0].up_to_date_tcb = Some(SnpTcb {
        bootloader: 4,
        tee: 0,
        snp: 24,
        microcode: 213,
        fmc: None,
    });
    let graced_cache = prepare_call(&graced, NOW).unwrap();
    for (now, expected) in [(NOW + 3599, 6), (NOW + 3600, 9)] {
        assert_eq!(
            code(verify_attestation_cached(
                &graced.submission.evidence,
                &graced_cache.cache,
                &graced_cache.cache_hash,
                &graced.policy,
                &context(&graced, now)
            )),
            expected
        );
    }
    let mut tdx = call.submission.evidence.clone();
    tdx.attestation =
        include_bytes!("../../../tests/tee-verifier/fixtures/dstack/tdx_lite_v1.msgpack").to_vec();
    assert_eq!(
        code(verify_attestation_cached(
            &tdx,
            &prepared.cache,
            &prepared.cache_hash,
            &call.policy,
            &context(&call, NOW)
        )),
        3
    );
    let original = std::str::from_utf8(&prepared.cache).unwrap();
    let unsupported = original.replacen("\"v\":1", "\"v\":2", 1).into_bytes();
    // V4: the entry's key is SHA-256(policy_hash || collateral_hash), which a
    // changed envelope version does not change.
    let hash = prepared.cache_hash;
    assert_eq!(
        code(verify_attestation_cached(
            &call.submission.evidence,
            &unsupported,
            &hash,
            &call.policy,
            &context(&call, NOW)
        )),
        3
    );
    for prefix in ["{\"unknown\":true,", "{\"v\":1,"] {
        let malformed = format!("{prefix}{}", &original[1..]).into_bytes();
        let hash = prepared.cache_hash;
        assert_eq!(
            code(verify_attestation_cached(
                &call.submission.evidence,
                &malformed,
                &hash,
                &call.policy,
                &context(&call, NOW)
            )),
            1
        );
    }
}

#[test]
fn enabled_evidence_foreign_cache_rejects_before_cached_call_interval_checks() {
    for (platform, enabled, raw, now, foreign_backend) in [
        (
            "snp",
            cfg!(feature = "snp"),
            include_str!("../../../tests/tee-verifier/fixtures/cache_preparation_call.json"),
            1_793_318_400,
            "tdx",
        ),
        (
            "tdx",
            cfg!(feature = "tdx"),
            include_str!(
                "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
            ),
            1_771_459_200,
            "snp",
        ),
    ] {
        if !enabled {
            continue;
        }
        let call: CollateralPreparationCall = serde_json::from_str(raw).unwrap();
        // A wire-only foreign snapshot must be rejected before its interval or
        // malformed backend data can be used; it is not authenticated collateral.
        let policy_hash = reference_hash(
            b"TEE_MINER_VERIFIER_POLICY_V1\0",
            &fixed_policy_bytes(&call.policy),
        );
        let cache = serde_json::to_vec(&json!({
            "v": 1,
            "policy_hash": hex::encode(policy_hash),
            "collateral_hash": "00".repeat(32),
            "verified_at": now,
            "expires_at": now + 1,
            "backend": {"platform": foreign_backend, "data": "AAEC"},
        }))
        .unwrap();
        let cached = CachedVerificationCall {
            v: 1,
            expected_cache_hash: v4_key(&policy_hash, &[0; 32]),
            expected_nonce: call.submission.evidence.nonce,
            evidence: call.submission.evidence,
            cache,
            policy: call.policy,
        };
        for now_seconds in [now - 1, now, now + 1] {
            assert_eq!(
                code(verify_cached_call(&cached, now_seconds)),
                3,
                "{platform} enabled evidence/cache={foreign_backend} at {now_seconds}",
            );
        }
    }
}

#[test]
#[cfg(feature = "snp")]
fn same_policy_unsupported_provider_rejects_before_new_report_crypto() {
    for provider in [
        ProviderPolicy::UnsupportedC,
        ProviderPolicy::UnsupportedDcea,
    ] {
        let mut call = specimen();
        call.policy.provider = provider;
        call.submission.evidence.attestation = INVALID_SIGNATURE.to_vec();
        let prepared =
            prepare_call(&call, NOW).expect("provider admission is not collateral preparation");
        assert_eq!(
            code(verify_attestation_cached(
                &call.submission.evidence,
                &prepared.cache,
                &prepared.cache_hash,
                &call.policy,
                &context(&call, NOW)
            )),
            3
        );
    }
}

#[test]
#[cfg(feature = "snp")]
fn cold_typed_api_does_not_receive_the_new_cache_size_cap() {
    let mut call = specimen();
    let Collateral::Snp(collateral) = &mut call.submission.collateral else {
        unreachable!()
    };
    collateral.crls_der = vec![vec![0; MAX_CRL_BYTES]; 3];
    assert!(
        serde_json::to_vec(&call.submission.collateral)
            .unwrap()
            .len()
            > MAX_CACHE_BYTES
    );
    // Each existing child/vector bound holds; malformed CRL remains SNP8, not
    // the new cache output-size error2. Cold crypto is not a cache preparation.
    assert_eq!(
        code(verify_attestation(
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
            &context(&call, NOW)
        )),
        8
    );
}

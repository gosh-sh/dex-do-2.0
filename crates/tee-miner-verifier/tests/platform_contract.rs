//! Platform feature dispatch, frozen before splitting the implementation.
//! The cache-shaped values below test dispatch only; they are not authenticated
//! collateral and cannot establish a verifier or miner-admission positive.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_verifier::{
    encode_result, prepare_collateral, verify_attestation, verify_attestation_cached, Collateral,
    CollateralPreparationCall, EvidenceEnvelope, VerificationContext, VerificationPolicy,
    VerifyError, MAX_ATTESTATION_BYTES, MAX_CACHE_BYTES, MAX_CERT_BYTES, MAX_MANIFEST_BYTES,
    MAX_QUOTE_BYTES, MAX_RELEASES,
};

#[path = "../../../tests/tee-verifier/fixtures/messagepack.rs"]
mod packed;

struct Specimen {
    name: &'static str,
    kind: &'static str,
    backend: &'static str,
    enabled: bool,
    now: u64,
    call: CollateralPreparationCall,
}

fn specimens() -> [Specimen; 2] {
    [
        Specimen {
            name: "snp",
            kind: "sev-snp",
            backend: "snp",
            enabled: cfg!(feature = "snp"),
            now: 1_793_318_400,
            call: serde_json::from_str(include_str!(
                "../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
            ))
            .unwrap(),
        },
        Specimen {
            name: "tdx",
            kind: "tdx",
            backend: "tdx",
            enabled: cfg!(feature = "tdx"),
            now: 1_771_459_200,
            call: with_quote_chain(
                serde_json::from_str(include_str!(
                    "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
                ))
                .unwrap(),
            ),
        },
    ]
}

/// TEE_Market.md V4: a TDX collateral given to `prepare_collateral` carries the
/// machine's PCK chain; the Legacy carrier's quote holds that chain.
fn with_quote_chain(mut call: CollateralPreparationCall) -> CollateralPreparationCall {
    let carrier = &call.submission.evidence.attestation;
    let start = carrier
        .windows(27)
        .position(|w| w == b"-----BEGIN CERTIFICATE-----");
    let end = carrier
        .windows(25)
        .rposition(|w| w == b"-----END CERTIFICATE-----");
    let chain = String::from_utf8(carrier[start.unwrap()..end.unwrap() + 25].to_vec()).unwrap();
    if let Collateral::Tdx(material) = &mut call.submission.collateral {
        material.pck_certificate_chain = Some(chain + "\n");
    }
    call
}

fn hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

fn cache_bytes(value: &Value) -> (Vec<u8>, [u8; 32]) {
    let bytes = serde_json::to_vec(value).unwrap();
    // TEE_Market.md V4: the key is SHA-256(policy_hash || collateral_hash).
    let mut key = Sha256::new();
    key.update(hex::decode(value["policy_hash"].as_str().unwrap()).unwrap());
    key.update(hex::decode(value["collateral_hash"].as_str().unwrap()).unwrap());
    (bytes, key.finalize().into())
}

fn cache_shape(specimen: &Specimen, backend: &str) -> Value {
    // TEE_Market.md V4: policy_hash covers the policy with no admitted release.
    let mut policy = specimen.call.policy.clone();
    policy.releases.clear();
    policy.snp.uki.clear();
    json!({
        "v": 1,
        "policy_hash": hex::encode(hash(
            b"TEE_MINER_VERIFIER_POLICY_V1\0",
            &serde_json::to_vec(&policy).unwrap(),
        )),
        "collateral_hash": "00".repeat(32),
        "verified_at": specimen.now,
        "expires_at": specimen.now + 1,
        "backend": {"platform": backend, "data": "AAEC"},
    })
}

fn context(specimen: &Specimen) -> VerificationContext {
    VerificationContext {
        now_seconds: specimen.now,
        expected_nonce: specimen.call.submission.evidence.nonce,
    }
}

fn code<T>(result: Result<T, VerifyError>) -> u16 {
    result.err().map_or(0, |error| error as u16)
}

fn dispatch_codes(
    specimen: &Specimen,
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    cache: &[u8],
    cache_hash: &[u8; 32],
) -> [u16; 3] {
    [
        code(verify_attestation(
            evidence,
            collateral,
            policy,
            &context(specimen),
        )),
        code(prepare_collateral(
            evidence,
            collateral,
            policy,
            specimen.now,
        )),
        code(verify_attestation_cached(
            evidence,
            cache,
            cache_hash,
            policy,
            &context(specimen),
        )),
    ]
}

fn header(kind: &str, platform_data: Value) -> Vec<u8> {
    // Intentionally invalid backend/stack data inside a complete named header.
    // Unknown platforms are rejected before those typed payloads are decoded.
    packed::messagepack(&json!({
        "version": 1,
        "platform": {"kind": kind, "data": platform_data},
        "stack": {"kind": "dstack", "data": null},
    }))
}

#[test]
fn enabled_platforms_keep_the_frozen_historical_binding_failure_and_cache_path() {
    for specimen in specimens().iter().filter(|specimen| specimen.enabled) {
        let call = &specimen.call;
        let cold = verify_attestation(
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
            &context(specimen),
        );
        assert_eq!(code(cold.clone()), 6, "{} cold", specimen.name);
        let prepared = prepare_collateral(
            &call.submission.evidence,
            &call.submission.collateral,
            &call.policy,
            specimen.now,
        )
        .expect("unchanged authentic collateral on an enabled platform");
        let cached = verify_attestation_cached(
            &call.submission.evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &call.policy,
            &context(specimen),
        );
        assert_eq!(code(cached.clone()), 6, "{} cached", specimen.name);
        assert_eq!(
            encode_result(cold),
            encode_result(cached),
            "{}",
            specimen.name
        );
    }
}

#[test]
fn disabled_platforms_reject_cold_preparation_and_cached_entrypoints() {
    for specimen in specimens().iter().filter(|specimen| !specimen.enabled) {
        let (cache, cache_hash) = cache_bytes(&cache_shape(specimen, specimen.backend));
        assert_eq!(
            dispatch_codes(
                specimen,
                &specimen.call.submission.evidence,
                &specimen.call.submission.collateral,
                &specimen.call.policy,
                &cache,
                &cache_hash,
            ),
            [3, 3, 3],
            "{} must be unsupported before backend authentication",
            specimen.name,
        );
    }
}

#[test]
fn disabled_platform_dispatch_matches_unknown_platform_before_inner_payload_decoding() {
    for specimen in specimens().iter().filter(|specimen| !specimen.enabled) {
        let (cache, cache_hash) = cache_bytes(&cache_shape(specimen, specimen.backend));
        for data in [null_value(), json!({"quote": vec![0; MAX_QUOTE_BYTES + 1]})] {
            for kind in ["unsupported-platform", specimen.kind] {
                let mut evidence = specimen.call.submission.evidence.clone();
                evidence.attestation = header(kind, data.clone());
                assert_eq!(
                    dispatch_codes(
                        specimen,
                        &evidence,
                        &specimen.call.submission.collateral,
                        &specimen.call.policy,
                        &cache,
                        &cache_hash,
                    ),
                    [3, 3, 3],
                    "{} header dispatch for {kind}",
                    specimen.name,
                );
                for malformed in [
                    evidence.attestation[..evidence.attestation.len() - 1].to_vec(),
                    [evidence.attestation.as_slice(), &[0xc0]].concat(),
                ] {
                    evidence.attestation = malformed;
                    assert_eq!(
                        dispatch_codes(
                            specimen,
                            &evidence,
                            &specimen.call.submission.collateral,
                            &specimen.call.policy,
                            &cache,
                            &cache_hash,
                        ),
                        [1, 1, 1],
                        "{} malformed complete envelope for {kind}",
                        specimen.name,
                    );
                }
            }
        }
    }
}

fn null_value() -> Value {
    Value::Null
}

#[test]
fn disabled_platform_dispatch_preserves_prior_version_and_outer_bound_errors() {
    for specimen in specimens().iter().filter(|specimen| !specimen.enabled) {
        let call = &specimen.call;
        let (cache, cache_hash) = cache_bytes(&cache_shape(specimen, specimen.backend));
        for (name, maximum) in [
            ("attestation", MAX_ATTESTATION_BYTES),
            ("key_manifest", MAX_MANIFEST_BYTES),
        ] {
            let mut evidence = call.submission.evidence.clone();
            if name == "attestation" {
                evidence.attestation = vec![0; maximum + 1];
            } else {
                evidence.key_manifest = vec![0; maximum + 1];
            }
            assert_eq!(
                dispatch_codes(
                    specimen,
                    &evidence,
                    &call.submission.collateral,
                    &call.policy,
                    &cache,
                    &cache_hash
                ),
                [2, 2, 2],
                "{} outer {name} bounds",
                specimen.name,
            );
            evidence.v = 2;
            assert_eq!(
                dispatch_codes(
                    specimen,
                    &evidence,
                    &call.submission.collateral,
                    &call.policy,
                    &cache,
                    &cache_hash
                ),
                [3, 3, 3],
                "{} version before bounds",
                specimen.name,
            );
        }
        let mut collateral = call.submission.collateral.clone();
        #[allow(unreachable_patterns)]
        match &mut collateral {
            Collateral::Snp(value) => value.vek_der = vec![0; MAX_CERT_BYTES + 1],
            Collateral::Tdx(value) => value.tcb_info_signature = vec![0; MAX_CERT_BYTES + 1],
            _ => unreachable!("the dispatch specimens are SNP and TDX"),
        }
        let actual = dispatch_codes(
            specimen,
            &call.submission.evidence,
            &collateral,
            &call.policy,
            &cache,
            &cache_hash,
        );
        assert_eq!(&actual[..2], &[2, 2], "{} collateral bounds", specimen.name);
        let mut policy = call.policy.clone();
        policy
            .releases
            .resize(MAX_RELEASES + 1, policy.releases[0].clone());
        assert_eq!(
            dispatch_codes(
                specimen,
                &call.submission.evidence,
                &call.submission.collateral,
                &policy,
                &cache,
                &cache_hash
            ),
            [2, 2, 2],
            "{} policy bounds before dispatch or cache authority",
            specimen.name,
        );
    }
}

#[test]
fn disabled_platform_cache_dispatch_preserves_envelope_hash_and_policy_precedence() {
    for specimen in specimens().iter().filter(|specimen| !specimen.enabled) {
        let evidence = &specimen.call.submission.evidence;
        let policy = &specimen.call.policy;
        let shape = cache_shape(specimen, specimen.backend);
        let (cache, cache_hash) = cache_bytes(&shape);
        let cached = |bytes: &[u8], digest: &[u8; 32]| {
            code(verify_attestation_cached(
                evidence,
                bytes,
                digest,
                policy,
                &context(specimen),
            ))
        };
        assert_eq!(
            cached(&vec![0; MAX_CACHE_BYTES + 1], &cache_hash),
            2,
            "{} cache bound",
            specimen.name
        );
        assert_eq!(cached(b"{", &cache_hash), 1, "{} cache JSON", specimen.name);
        let mut changed = shape.clone();
        changed["v"] = json!(2);
        let (bytes, digest) = cache_bytes(&changed);
        assert_eq!(
            cached(&bytes, &digest),
            3,
            "{} cache version",
            specimen.name
        );
        let mut wrong_hash = cache_hash;
        wrong_hash[0] ^= 1;
        assert_eq!(
            cached(&cache, &wrong_hash),
            4,
            "{} saved cache hash",
            specimen.name
        );
        let mut changed = shape.clone();
        changed["policy_hash"] = json!("00".repeat(32));
        let (bytes, digest) = cache_bytes(&changed);
        assert_eq!(
            cached(&bytes, &digest),
            4,
            "{} saved policy hash",
            specimen.name
        );
        let mut changed = shape.clone();
        changed["backend"]["platform"] = json!("unknown");
        let (bytes, digest) = cache_bytes(&changed);
        assert_eq!(
            cached(&bytes, &digest),
            1,
            "{} existing cache enum codec",
            specimen.name
        );
        for backend in ["snp", "tdx"] {
            let mut changed = shape.clone();
            changed["backend"]["platform"] = json!(backend);
            // Dispatch precedes both an expired interval and malformed backend
            // snapshot data, as it does for an unknown evidence platform.
            changed["expires_at"] = json!(specimen.now);
            let (bytes, digest) = cache_bytes(&changed);
            assert_eq!(
                cached(&bytes, &digest),
                3,
                "{} disabled evidence/cache={backend}",
                specimen.name
            );
        }
    }
}

#[test]
fn enabled_platforms_reject_foreign_cache_before_interval_and_backend_restore() {
    for specimen in specimens().iter().filter(|specimen| specimen.enabled) {
        let foreign_backend = if specimen.backend == "snp" {
            "tdx"
        } else {
            "snp"
        };
        for (interval, verified_at, expires_at) in [
            ("current", specimen.now, specimen.now + 1),
            ("future", specimen.now + 1, specimen.now + 2),
            ("expired", specimen.now - 1, specimen.now),
            ("reversed", specimen.now + 1, specimen.now),
        ] {
            let mut shape = cache_shape(specimen, foreign_backend);
            shape["verified_at"] = json!(verified_at);
            shape["expires_at"] = json!(expires_at);
            let (cache, cache_hash) = cache_bytes(&shape);
            assert_eq!(
                code(verify_attestation_cached(
                    &specimen.call.submission.evidence,
                    &cache,
                    &cache_hash,
                    &specimen.call.policy,
                    &context(specimen),
                )),
                3,
                "{} enabled evidence/cache={foreign_backend} interval={interval}",
                specimen.name,
            );
        }
    }
}

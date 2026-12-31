//! Strict manifest-v2 acceptance; the attestation binding domain and outer ABI stay unchanged.

use crate::{verify_manifest_binding, EvidenceEnvelope, VerificationContext, VerifyError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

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
            attestation: Vec::new(),
        },
        VerificationContext {
            now_seconds: 1_800_000_000,
            expected_nonce: nonce,
        },
        fixed(vector["report_data"].as_str().unwrap()),
    )
}

fn report_data(evidence: &EvidenceEnvelope) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(b"tee-miner/v1/attest\0");
    hash.update(evidence.nonce);
    hash.update(Sha256::digest(&evidence.key_manifest));
    hash.finalize().into()
}

fn error<T>(value: Result<T, VerifyError>) -> u16 {
    match value {
        Ok(_) => panic!("invalid binding was accepted"),
        Err(error) => error as u16,
    }
}

#[test]
fn canonical_v2_vectors_keep_the_exact_v1_report_data_domain_and_keys() {
    for vector in vectors()["cases"].as_array().unwrap() {
        let (evidence, context, report) = specimen(vector);
        let manifest: Value = serde_json::from_slice(&evidence.key_manifest).unwrap();
        assert_eq!(
            serde_json::to_vec(&manifest).unwrap(),
            evidence.key_manifest
        );
        assert_eq!(report_data(&evidence), report);
        let facts = verify_manifest_binding(&evidence, &context, &report)
            .expect("strict canonical v2 must authenticate through the existing binding path");
        assert_eq!(
            facts.key_manifest_hash,
            fixed::<32>(vector["manifest_hash"].as_str().unwrap())
        );
        assert_eq!(
            facts.miner_pubkey,
            fixed::<32>(manifest["sign"].as_str().unwrap())
        );
        assert_eq!(facts.tool_keys["alpha"]["tls_spki_sha256"], [0x44; 32]);
        assert_eq!(manifest["tls_spki_sha256"], "33".repeat(32));
        assert_eq!(evidence.v, 1, "the outer evidence format remains version 1");
    }
}

#[test]
fn manifest_v2_rejects_missing_malformed_unknown_and_cross_version_fields() {
    let (base, context, _) = specimen(&vectors()["cases"][0]);
    let manifest: Value = serde_json::from_slice(&base.key_manifest).unwrap();
    let mut cases = Vec::new();
    let mut missing = manifest.clone();
    missing.as_object_mut().unwrap().remove("tls_spki_sha256");
    cases.push(missing);
    let mut missing_operator = manifest.clone();
    missing_operator.as_object_mut().unwrap().remove("operator");
    cases.push(missing_operator);
    let mut legacy = manifest.clone();
    legacy["v"] = json!(1);
    legacy["tls_spki_sha256"] = Value::Null;
    cases.push(legacy.clone());
    legacy.as_object_mut().unwrap().remove("tls_spki_sha256");
    legacy.as_object_mut().unwrap().remove("operator");
    cases.push(legacy);
    for value in [
        json!(null),
        json!(true),
        json!(0),
        json!(""),
        json!("33".repeat(31)),
        json!("33".repeat(33)),
        json!("AA".repeat(32)),
        json!("gg".repeat(32)),
    ] {
        let mut changed = manifest.clone();
        changed["tls_spki_sha256"] = value;
        cases.push(changed);
    }
    for (field, value) in [
        ("v", json!(1)),
        ("v", json!(3)),
        ("peer_spki_sha256", json!("33".repeat(32))),
        ("verified", json!(true)),
    ] {
        let mut changed = manifest.clone();
        changed[field] = value;
        cases.push(changed);
    }
    for value in cases {
        let mut evidence = base.clone();
        evidence.key_manifest = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            error(verify_manifest_binding(
                &evidence,
                &context,
                &report_data(&evidence)
            )),
            5,
            "strict v2 schema: {value}"
        );
    }
}

#[test]
fn manifest_v2_rejects_duplicate_fields_noncanonical_order_and_whitespace() {
    let (base, context, _) = specimen(&vectors()["cases"][0]);
    let raw = String::from_utf8(base.key_manifest.clone()).unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    let cases = [
        format!(" {raw}"),
        serde_json::to_string_pretty(&parsed).unwrap(),
        raw.replacen("\"v\":2", "\"v\":2,\"v\":2", 1),
        raw.replacen(
            "\"tls_spki_sha256\":",
            &format!(
                "\"tls_spki_sha256\":\"{}\",\"tls_spki_sha256\":",
                "55".repeat(32)
            ),
            1,
        ),
        format!(
            "{{\"v\":2,{}",
            raw.trim_start_matches('{').trim_end_matches(",\"v\":2}")
        ) + "}",
    ];
    for raw in cases {
        let mut evidence = base.clone();
        evidence.key_manifest = raw.as_bytes().to_vec();
        assert_eq!(
            error(verify_manifest_binding(
                &evidence,
                &context,
                &report_data(&evidence)
            )),
            5,
            "noncanonical manifest must be rejected"
        );
    }
}

#[test]
fn v2_tls_hash_nonce_and_every_report_data_byte_are_authenticated() {
    let (base, context, report) = specimen(&vectors()["cases"][0]);
    let mut changed = base.clone();
    let mut manifest: Value = serde_json::from_slice(&changed.key_manifest).unwrap();
    manifest["tls_spki_sha256"] = json!("55".repeat(32));
    changed.key_manifest = serde_json::to_vec(&manifest).unwrap();
    assert_eq!(
        error(verify_manifest_binding(&changed, &context, &report)),
        6
    );
    for offset in 0..32 {
        let mut changed = base.clone();
        changed.nonce[offset] ^= 1;
        assert_eq!(
            error(verify_manifest_binding(&changed, &context, &report)),
            6
        );
        let mut changed = context;
        changed.expected_nonce[offset] ^= 1;
        assert_eq!(error(verify_manifest_binding(&base, &changed, &report)), 6);
    }
    for offset in 0..64 {
        let mut changed = report;
        changed[offset] ^= 1;
        assert_eq!(error(verify_manifest_binding(&base, &context, &changed)), 6);
    }
}

#[cfg(feature = "snp")]
use crate as verifier;
#[cfg(feature = "snp")]
#[path = "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
mod synthetic;

#[test]
#[cfg(feature = "snp")]
fn complete_synthetic_v1_signatures_do_not_authorize_an_old_manifest() {
    let legacy: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/binding_vectors.json"
    ))
    .unwrap();
    let nonce = fixed(legacy["cases"][0]["nonce"].as_str().unwrap());
    let evidence = synthetic::evidence(
        nonce,
        legacy["cases"][0]["manifest"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
        synthetic::ReportCase::Good,
    );
    assert_eq!(
        error(crate::verify_attestation(
            &evidence,
            &synthetic::collateral(),
            &synthetic::policy([0x71; 32]),
            &VerificationContext {
                now_seconds: synthetic::NOW,
                expected_nonce: nonce,
            },
        )),
        VerifyError::InvalidManifest as u16
    );
    let context = VerificationContext {
        now_seconds: synthetic::NOW,
        expected_nonce: nonce,
    };
    let policy = synthetic::policy([0x71; 32]);
    let prepared = crate::prepare_collateral(
        &evidence,
        &synthetic::collateral(),
        &policy,
        context.now_seconds,
    )
    .unwrap();
    assert_eq!(
        error(crate::verify_attestation_cached(
            &evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &policy,
            &context,
        )),
        VerifyError::InvalidManifest as u16
    );
}

#[test]
#[cfg(feature = "snp")]
fn synthetic_dstack_reuses_only_launch_fields_and_returns_actual_release_rejected() {
    let legacy: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ))
    .unwrap();
    let nonce = fixed(legacy["cases"][0]["nonce"].as_str().unwrap());
    let evidence = synthetic::evidence(
        nonce,
        legacy["cases"][0]["manifest"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
        synthetic::ReportCase::DstackReleaseRejected,
    );
    assert_eq!(
        error(crate::verify_attestation(
            &evidence,
            &synthetic::collateral(),
            &synthetic::policy([0x71; 32]),
            &VerificationContext {
                now_seconds: synthetic::NOW,
                expected_nonce: nonce,
            }
        )),
        11,
        "a real release-appraisal error, without relabeling another rejection"
    );
}

/// T §20.2, SNP: "`POLICY.DEBUG = 0`; the migration agent is forbidden; the other `POLICY` bits
/// (including SMT) equal the value recorded in the policy for this provider". On the dstack path,
/// two signed reports of one admitted launch that differ only in POLICY.SMT (bit 16) cannot both
/// equal one recorded value, so they cannot both be admitted, and a platform row that records no
/// POLICY admits neither.
#[test]
#[cfg(feature = "snp")]
fn dstack_snp_reports_that_differ_only_in_policy_smt_are_not_both_admitted() {
    use p384::ecdsa::signature::hazmat::PrehashSigner;
    let legacy: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ))
    .unwrap();
    let nonce = fixed(legacy["cases"][0]["nonce"].as_str().unwrap());
    let manifest = legacy["cases"][0]["manifest"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let call: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap();
    // The synthetic dstack launch, with the release of its launch admitted. The platform records
    // the genuine launch's POLICY 0x30000 (SMT allowed): the current record, pending the
    // pre-release security audit.
    let recorded = call["policy"]["snp"]["platforms"][0]["guest_policy"]
        .as_u64()
        .unwrap();
    assert_eq!(recorded, 0x3_0000);
    let mut policy = synthetic::policy([0x71; 32]);
    policy.releases = serde_json::from_value(call["policy"]["releases"].clone()).unwrap();
    let mut admitted = |row: Option<u64>, guest_policy: u64| {
        policy.snp.platforms[0].guest_policy = row;
        let mut evidence = synthetic::evidence(
            nonce,
            manifest.clone(),
            synthetic::ReportCase::DstackReleaseRejected,
        );
        let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
        let mut report: Vec<u8> =
            serde_json::from_value(document["platform"]["data"]["report"].take()).unwrap();
        report[8..16].copy_from_slice(&guest_policy.to_le_bytes());
        // Signed again with the fixture's deliberately public synthetic VCEK scalar.
        let signature: p384::ecdsa::Signature = p384::ecdsa::SigningKey::from_slice(&[0x73; 48])
            .unwrap()
            .sign_prehash(&sha2::Sha384::digest(&report[..0x2a0]))
            .unwrap();
        let signature = signature.to_bytes();
        for (offset, scalar) in [(0x2a0, &signature[..48]), (0x2e8, &signature[48..])] {
            for (index, byte) in scalar.iter().rev().enumerate() {
                report[offset + index] = *byte;
            }
        }
        document["platform"]["data"]["report"] = json!(report);
        evidence.attestation = synthetic::messagepack(&document);
        crate::verify_attestation(
            &evidence,
            &synthetic::collateral(),
            &policy,
            &VerificationContext {
                now_seconds: synthetic::NOW,
                expected_nonce: nonce,
            },
        )
        .map(|_| 0)
        .unwrap_or_else(|error| error as u16)
    };
    assert_eq!(
        [
            admitted(Some(recorded), recorded),
            admitted(Some(recorded), recorded ^ (1 << 16)),
            admitted(None, recorded),
        ],
        [0, 9, 9],
        "[the recorded POLICY, one SMT bit off, no POLICY recorded for the platform]"
    );
}

#[test]
#[cfg(feature = "snp")]
fn full_synthetic_v2_core_positive_preserves_the_existing_result_envelope() {
    let (base, context, _) = specimen(&vectors()["cases"][0]);
    let evidence = synthetic::evidence(base.nonce, base.key_manifest, synthetic::ReportCase::Good);
    let verified = crate::verify_attestation(
        &evidence,
        &synthetic::collateral(),
        &synthetic::policy([0x71; 32]),
        &context,
    )
    .expect("synthetic v2 exercises the full core without asserting hardware provenance");
    let result: Value = serde_json::from_slice(&crate::encode_result(Ok(verified))).unwrap();
    assert_eq!(result["v"], 1);
    assert_eq!(result["ok"], true);
    let mut fields: Vec<_> = result["verified"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "attestation_hash",
            "collateral_expires_at",
            "hw_identity",
            "key_manifest_hash",
            "miner_pubkey",
            "platform",
            "release_id",
            "tcb_status",
            "tool_keys",
            "v"
        ]
    );
    assert_eq!(
        result["verified"]["key_manifest_hash"],
        vectors()["cases"][0]["manifest_hash"]
    );
    assert!(result["verified"].get("tls_spki_sha256").is_none());
    let envelope = serde_json::to_value(&evidence).unwrap();
    let mut fields: Vec<_> = envelope
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["attestation", "key_manifest", "nonce", "v"]);
}

#[test]
#[cfg(feature = "snp")]
fn release_lookup_uses_the_authenticated_measurement_on_both_verification_paths() {
    let (base, context, _) = specimen(&vectors()["cases"][0]);
    let make_evidence = |case| synthetic::evidence(base.nonce, base.key_manifest.clone(), case);
    let good = make_evidence(synthetic::ReportCase::Good);
    let forged = make_evidence(synthetic::ReportCase::InvalidSignature);
    let collateral = synthetic::collateral();
    let mut admitted = synthetic::policy([0x71; 32]);
    let mut fixed = admitted.clone();
    fixed.snp.uki.clear();
    let measurement = admitted.snp.uki[0].clone();
    admitted
        .snp
        .uki
        .resize(crate::MAX_SNP_UKI_ENTRIES + 1, measurement);
    assert_eq!(
        error(crate::verify_attestation(
            &good,
            &collateral,
            &admitted,
            &context
        )),
        VerifyError::InputTooLarge as u16
    );
    let cache = crate::prepare_collateral(&good, &collateral, &fixed, context.now_seconds).unwrap();
    for cached in [false, true] {
        let verify =
            |evidence: &EvidenceEnvelope,
             lookup: &mut dyn FnMut(crate::ReleaseLookup) -> Result<_, VerifyError>| {
                if cached {
                    crate::verify_attestation_cached_with_release_lookup(
                        evidence,
                        &cache.cache,
                        &cache.cache_hash,
                        &fixed,
                        &context,
                        lookup,
                    )
                } else {
                    crate::verify_attestation_with_release_lookup(
                        evidence,
                        &collateral,
                        &fixed,
                        &context,
                        lookup,
                    )
                }
            };
        assert_eq!(
            error(verify(&forged, &mut |_| panic!("unauthenticated report"))),
            VerifyError::InvalidSnpEvidence as u16
        );
        let (verified, _) = verify(&good, &mut |key| {
            assert_eq!(key, crate::ReleaseLookup::SnpUki(synthetic::MEASUREMENT));
            Ok(admitted.clone())
        })
        .unwrap();
        assert_eq!(verified.release_id, [0x71; 32]);
    }
}

#[test]
#[cfg(feature = "snp")]
fn synthetic_authority_does_not_bypass_report_signature_nonce_or_measurement() {
    let (base, context, _) = specimen(&vectors()["cases"][0]);
    for (case, expected) in [
        (synthetic::ReportCase::WrongNonce, 6),
        (synthetic::ReportCase::InvalidSignature, 8),
        (synthetic::ReportCase::OtherMeasurement, 10),
    ] {
        let evidence = synthetic::evidence(base.nonce, base.key_manifest.clone(), case);
        assert_eq!(
            error(crate::verify_attestation(
                &evidence,
                &synthetic::collateral(),
                &synthetic::policy([0x71; 32]),
                &context
            )),
            expected
        );
    }
}

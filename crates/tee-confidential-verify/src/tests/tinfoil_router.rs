//! X6 appraisal of the genuine Tinfoil router v3 evidence: one live TLS
//! connection to the router carried the attestation for the recorded
//! challenge, the model view and the leaf certificate.

use crate::{
    appraise_tinfoil, encode_tinfoil_capture, sha256, tinfoil_session_descriptor, Appraisal,
    Binding, Reject, TinfoilPolicy, Trust, Verified,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use tee_miner_verifier::VerificationPolicy;

const ATTESTATION: &[u8] =
    include_bytes!("../../tests/fixtures/tinfoil-router-v3/attestation.json");
const PROXY: &[u8] = include_bytes!("../../tests/fixtures/tinfoil-router-v3/proxy.json");
const LEAF: &[u8] = include_bytes!("../../tests/fixtures/tinfoil-router-v3/leaf.der");
const OTHER_LEAF: &[u8] = include_bytes!("../../tests/fixtures/tinfoil-vcek.der");
const POLICY: &[u8] = include_bytes!("../../profiles/tinfoil/policy.json");
const ROOTS: &[u8] = include_bytes!("../../profiles/tinfoil/sigstore_trusted_root.json");
/// The recorded challenge and the capture time of the fixture.
const NONCE: &str = "3391921916b7d120235c4e80c9be294eef9acbf0a6c9141be5e815f48194862c";
const CAPTURED_AT: u64 = 1_797_883_081;
/// The leaf certificate's notAfter, 2027-03-21T03:10:59Z.
const LEAF_NOT_AFTER: u64 = 1_805_598_659;
/// The router's earliest model freshness cutoff, 2026-12-26T02:21:02Z.
const FRESH_UNTIL: u64 = 1_798_251_662;
/// The AMD CRL nextUpdate, 2027-01-09T01:00:00Z.
const CRL_NEXT_UPDATE: u64 = 1_799_456_400;
const ENDPOINT: &str = "https://inference.tinfoil.sh/v1";
const MODEL: &str = "gpt-oss-120b";

fn challenge() -> [u8; 32] {
    hex::decode(NONCE).unwrap().try_into().unwrap()
}

struct Opening {
    snp: VerificationPolicy,
    project: String,
    repository: String,
    artifact: [u8; 32],
    roots: Value,
}

fn opening() -> Opening {
    let policy: Value = serde_json::from_slice(POLICY).unwrap();
    Opening {
        snp: serde_json::from_value(policy["snp"].clone()).unwrap(),
        project: policy["model_project"].as_str().unwrap().to_owned(),
        repository: policy["repository"].as_str().unwrap().to_owned(),
        artifact: hex::decode(policy["artifact_sha256"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        roots: serde_json::from_slice(ROOTS).unwrap(),
    }
}

fn capture(attestation: &[u8], proxy: &[u8], leaf: &[u8]) -> Vec<u8> {
    encode_tinfoil_capture(&challenge(), leaf, attestation, proxy).unwrap()
}

fn genuine() -> Vec<u8> {
    capture(ATTESTATION, PROXY, LEAF)
}

fn appraise_with(
    opening: &Opening,
    evidence: &[u8],
    binding: Binding<'_>,
    now: u64,
) -> Result<Verified, Reject> {
    let policy = TinfoilPolicy {
        endpoint: ENDPOINT,
        model: MODEL,
        model_project: &opening.project,
        snp: &opening.snp,
        repository: &opening.repository,
        artifact_sha256: &opening.artifact,
        sigstore_roots: &opening.roots,
    };
    appraise_tinfoil(
        &Appraisal {
            evidence,
            endpoint: ENDPOINT,
            model: MODEL,
            binding,
            now_seconds: now,
        },
        &Trust::Tinfoil(&policy),
    )
}

fn live<'a>(challenge: &'a [u8; 32], peer: &'a [u8]) -> Binding<'a> {
    Binding::Live {
        challenge,
        peer_certificate: peer,
        exporter: &[7; 32],
        session_descriptor: &[],
    }
}

fn appraise(evidence: &[u8], binding: Binding<'_>) -> Result<Verified, Reject> {
    appraise_with(&opening(), evidence, binding, CAPTURED_AT)
}

/// Edit the attestation document as JSON and re-serialize it.
fn edited(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut document: Value = serde_json::from_slice(ATTESTATION).unwrap();
    edit(&mut document);
    serde_json::to_vec(&document).unwrap()
}

fn edited_proxy(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut proxy: Value = serde_json::from_slice(PROXY).unwrap();
    edit(&mut proxy);
    serde_json::to_vec(&proxy).unwrap()
}

fn spki_sha256() -> [u8; 32] {
    crate::certificate_spki(LEAF, CAPTURED_AT).unwrap()
}

#[test]
fn genuine_router_evidence_verifies_for_every_binding() {
    let evidence = genuine();
    let challenge = challenge();
    let verified = appraise(&evidence, live(&challenge, LEAF)).unwrap();
    let descriptor = tinfoil_session_descriptor(&evidence).unwrap();
    assert_eq!(verified.session_sha256, sha256(&descriptor));
    assert_eq!(verified.peer_spki_sha256, spki_sha256());
    assert_eq!(verified.model, MODEL);
    assert_eq!(verified.valid_until_seconds, FRESH_UNTIL);
    assert_eq!(verified.receipt_key, None);
    // The endorsed X25519 HPKE key is the workload key.
    let document: Value = serde_json::from_slice(ATTESTATION).unwrap();
    let crypto: Value = serde_json::from_slice(
        &STANDARD
            .decode(document["crypto_material"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let hpke = crypto["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "hpke")
        .unwrap()["data"]
        .as_str()
        .unwrap();
    assert_eq!(verified.workload_key, Some(hex::decode(hpke).unwrap()));

    assert_eq!(appraise(&evidence, Binding::Listing).unwrap(), verified);
    let session = verified.session_sha256;
    assert_eq!(
        appraise(
            &evidence,
            Binding::Qualification {
                challenge: &challenge,
                session_sha256: &session,
            }
        )
        .unwrap(),
        verified
    );
}

#[test]
fn another_challenge_or_nonce_is_refused() {
    let evidence = genuine();
    assert_eq!(
        appraise(&evidence, live(&[3; 32], LEAF)),
        Err(Reject::Challenge)
    );
    assert_eq!(
        appraise(
            &evidence,
            Binding::Qualification {
                challenge: &[3; 32],
                session_sha256: &[5; 32],
            }
        ),
        Err(Reject::Challenge)
    );
    // A document answering another nonce does not bind this challenge.
    let other = encode_tinfoil_capture(&[3; 32], LEAF, ATTESTATION, PROXY).unwrap();
    assert_eq!(
        appraise(&other, live(&[3; 32], LEAF)),
        Err(Reject::Challenge)
    );
}

#[test]
fn wrong_spki_or_replaced_connection_is_refused() {
    let evidence = genuine();
    let challenge = challenge();
    // The live connection presents another certificate than the capture.
    assert_eq!(
        appraise(&evidence, live(&challenge, OTHER_LEAF)),
        Err(Reject::Certificate)
    );
    // A capture whose leaf is not the attested TLS key.
    let swapped = capture(ATTESTATION, PROXY, OTHER_LEAF);
    assert_eq!(appraise(&swapped, Binding::Listing), Err(Reject::Key));
    assert_eq!(
        appraise(&swapped, live(&challenge, OTHER_LEAF)),
        Err(Reject::Key)
    );
}

#[test]
fn mutated_or_mismatched_keys_are_refused() {
    let challenge = challenge();
    // Another endorsed key without a matching endorsement hash.
    let mutated = edited(|document| {
        let raw = STANDARD
            .decode(document["crypto_material"].as_str().unwrap())
            .unwrap();
        let mut crypto: Value = serde_json::from_slice(&raw).unwrap();
        for item in crypto["items"].as_array_mut().unwrap() {
            if item["id"] == "hpke" {
                item["data"] = json!("00".repeat(32));
            }
        }
        document["crypto_material"] = json!(STANDARD.encode(serde_json::to_vec(&crypto).unwrap()));
    });
    let evidence = capture(&mutated, PROXY, LEAF);
    assert_eq!(
        appraise(&evidence, live(&challenge, LEAF)),
        Err(Reject::Key)
    );

    // The same key with a recomputed endorsement no longer matches the
    // report data that the SNP report signs.
    let rebound = edited(|document| {
        let raw = STANDARD
            .decode(document["crypto_material"].as_str().unwrap())
            .unwrap();
        let mut crypto: Value = serde_json::from_slice(&raw).unwrap();
        crypto["items"]
            .as_array_mut()
            .unwrap()
            .retain(|item| item["id"] != "hpke-pq");
        let bytes = serde_json::to_vec(&crypto).unwrap();
        let hash = sha256(&bytes);
        document["crypto_material"] = json!(STANDARD.encode(&bytes));
        document["cpu_evidence"]["endorsed"]["crypto_material_hash"] = json!(hex::encode(hash));
    });
    let evidence = capture(&rebound, PROXY, LEAF);
    assert_eq!(
        appraise(&evidence, live(&challenge, LEAF)),
        Err(Reject::Challenge)
    );

    // A signed report changed in one byte.
    let tampered = edited(|document| {
        let mut report = STANDARD
            .decode(document["cpu_evidence"]["report_base64"].as_str().unwrap())
            .unwrap();
        report[0x90] ^= 1;
        document["cpu_evidence"]["report_base64"] = json!(STANDARD.encode(report));
    });
    let evidence = capture(&tampered, PROXY, LEAF);
    assert_eq!(
        appraise(&evidence, live(&challenge, LEAF)),
        Err(Reject::Backend)
    );
}

#[test]
fn unapproved_release_or_measurement_is_refused() {
    let challenge = challenge();
    let evidence = genuine();
    let mut other = opening();
    other.artifact[0] ^= 1;
    assert!(matches!(
        appraise_with(&other, &evidence, live(&challenge, LEAF), CAPTURED_AT),
        Err(Reject::Release(_))
    ));
    let mut other = opening();
    other.repository = "tinfoilsh/other-router".to_owned();
    assert!(matches!(
        appraise_with(&other, &evidence, live(&challenge, LEAF), CAPTURED_AT),
        Err(Reject::Release(_))
    ));

    // The genuine signed release of another router version names another
    // measurement than the report signs.
    const OLD_DIGEST: &str = "adc71cdb94b8762993777156f3290463f3a8ee2ea42665289a83d502cdf69d76";
    let old: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/sigstore_bundle_fixture.json"
    ))
    .unwrap();
    let replaced = edited(|document| {
        for entry in document["collateral"].as_array_mut().unwrap() {
            if entry["id"] == "code" {
                entry["data"]["digest"] = json!(OLD_DIGEST);
                entry["data"]["sigstore_bundle"] = old.clone();
            }
        }
    });
    let mut pinned = opening();
    pinned.artifact = hex::decode(OLD_DIGEST).unwrap().try_into().unwrap();
    assert_eq!(
        appraise_with(
            &pinned,
            &capture(&replaced, PROXY, LEAF),
            live(&challenge, LEAF),
            CAPTURED_AT
        ),
        Err(Reject::Measurement)
    );
}

#[test]
fn stale_or_premature_evidence_is_refused() {
    let challenge = challenge();
    let evidence = genuine();
    let opening = opening();
    assert_eq!(
        appraise_with(&opening, &evidence, live(&challenge, LEAF), LEAF_NOT_AFTER),
        Err(Reject::Certificate)
    );
    // Before the router release entered the transparency log.
    assert!(appraise_with(&opening, &evidence, live(&challenge, LEAF), 1_797_826_000).is_err());
}

/// The qualification ends at the earliest of the model freshness, the AMD CRL
/// and the TLS leaf cutoff, each exclusive.
#[test]
fn the_qualification_ends_at_its_earliest_cutoff() {
    let challenge = challenge();
    let opening = opening();
    let at = |evidence: &[u8], now| appraise_with(&opening, evidence, live(&challenge, LEAF), now);
    let genuine = genuine();
    assert_eq!(
        at(&genuine, FRESH_UNTIL - 1).unwrap().valid_until_seconds,
        FRESH_UNTIL
    );
    assert_eq!(
        at(&genuine, FRESH_UNTIL),
        Err(Reject::MissingTinfoilRouteProof)
    );

    let fresh = |until: &str| {
        let proxy = edited_proxy(|proxy| {
            proxy["models"][MODEL]["verification"]["earliest_freshness_expires_at"] = json!(until);
        });
        capture(ATTESTATION, &proxy, LEAF)
    };
    let later = fresh("2027-06-01T00:00:00Z");
    assert_eq!(
        at(&later, CRL_NEXT_UPDATE - 1).unwrap().valid_until_seconds,
        CRL_NEXT_UPDATE
    );
    assert_eq!(at(&later, CRL_NEXT_UPDATE), Err(Reject::Backend));
    // A subsecond cutoff holds through its last whole second.
    let subsecond = fresh("2026-12-26T02:21:01.5Z");
    assert_eq!(
        at(&subsecond, FRESH_UNTIL - 1).unwrap().valid_until_seconds,
        FRESH_UNTIL
    );
    assert_eq!(
        at(&subsecond, FRESH_UNTIL),
        Err(Reject::MissingTinfoilRouteProof)
    );
}

#[test]
fn model_stage_needs_the_routers_verified_enclaves() {
    let challenge = challenge();
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: [(&str, Edit); 8] = [
        (
            "missing freshness",
            Box::new(|proxy| {
                proxy["models"][MODEL]["verification"]
                    .as_object_mut()
                    .unwrap()
                    .remove("earliest_freshness_expires_at");
            }),
        ),
        (
            "invalid freshness",
            Box::new(|proxy| {
                proxy["models"][MODEL]["verification"]["earliest_freshness_expires_at"] =
                    json!("2026-12-26 02:21:02");
            }),
        ),
        (
            "past freshness",
            Box::new(|proxy| {
                proxy["models"][MODEL]["verification"]["earliest_freshness_expires_at"] =
                    json!("2026-12-21T00:00:00Z");
            }),
        ),
        (
            "absent model",
            Box::new(|proxy| {
                proxy["models"].as_object_mut().unwrap().remove(MODEL);
            }),
        ),
        (
            "other project",
            Box::new(|proxy| {
                proxy["models"][MODEL]["project"] = json!("tinfoil-inference/other");
            }),
        ),
        (
            "no enclave",
            Box::new(|proxy| {
                proxy["models"][MODEL]["enclaves"] = json!({});
            }),
        ),
        (
            "expired enclave",
            Box::new(|proxy| {
                proxy["models"][MODEL]["verification"]["expired"] = json!(1);
            }),
        ),
        (
            "unverified enclave",
            Box::new(|proxy| {
                proxy["models"][MODEL]["verification"]["unverified"] = json!(1);
            }),
        ),
    ];
    for (case, edit) in cases {
        let proxy = edited_proxy(|proxy| edit(proxy));
        assert_eq!(
            appraise(&capture(ATTESTATION, &proxy, LEAF), live(&challenge, LEAF)),
            Err(Reject::MissingTinfoilRouteProof),
            "{case}"
        );
    }
}

#[test]
fn another_endpoint_model_or_noncanonical_capture_is_refused() {
    let evidence = genuine();
    let opening = opening();
    let policy = TinfoilPolicy {
        endpoint: ENDPOINT,
        model: MODEL,
        model_project: &opening.project,
        snp: &opening.snp,
        repository: &opening.repository,
        artifact_sha256: &opening.artifact,
        sigstore_roots: &opening.roots,
    };
    let at = |evidence: &[u8], endpoint, model| {
        appraise_tinfoil(
            &Appraisal {
                evidence,
                endpoint,
                model,
                binding: Binding::Listing,
                now_seconds: CAPTURED_AT,
            },
            &Trust::Tinfoil(&policy),
        )
    };
    assert_eq!(
        at(&evidence, "https://inference.tinfoil.sh", MODEL),
        Err(Reject::Endpoint)
    );
    assert_eq!(at(&evidence, ENDPOINT, "llama3-3-70b"), Err(Reject::Model));
    let mut trailing = evidence.clone();
    trailing.push(b'\n');
    assert_eq!(at(&trailing, ENDPOINT, MODEL), Err(Reject::Malformed));
}

#[test]
fn a_duplicate_key_in_the_model_view_is_refused() {
    let challenge = challenge();
    let text = std::str::from_utf8(PROXY).unwrap();
    let duplicated = text.replacen("{\"attempted\"", "{\"errors\":[],\"attempted\"", 1);
    assert_ne!(duplicated, text);
    assert_eq!(
        appraise(
            &capture(ATTESTATION, duplicated.as_bytes(), LEAF),
            live(&challenge, LEAF)
        ),
        Err(Reject::Malformed)
    );
}

/// A document that is consistent for another challenge, with the original
/// signed report, reaches the final comparison of the signed report data.
#[test]
fn a_consistent_document_for_another_challenge_fails_the_signed_report_data() {
    let other = [3; 32];
    let document = edited(|document| {
        let crypto = STANDARD
            .decode(document["crypto_material"].as_str().unwrap())
            .unwrap();
        let device = STANDARD
            .decode(document["device_evidence"].as_str().unwrap())
            .unwrap();
        let mut preimage = b"https://tinfoil.sh/report-data/v1".to_vec();
        preimage.extend_from_slice(&other);
        preimage.extend_from_slice(&sha256(&crypto));
        preimage.extend_from_slice(&sha256(&device));
        let mut report_data = [0; 64];
        report_data[..32].copy_from_slice(&sha256(&preimage));
        document["challenge"]["nonce"] = json!(hex::encode(other));
        document["challenge"]["report_data"] = json!(hex::encode(report_data));
    });
    let evidence = encode_tinfoil_capture(&other, LEAF, &document, PROXY).unwrap();
    assert!(tinfoil_session_descriptor(&evidence).is_ok());
    assert_eq!(
        appraise(&evidence, live(&other, LEAF)),
        Err(Reject::Challenge)
    );
}

/// The release appraiser refuses the legacy v2 document and another
/// report-data algorithm.
#[test]
fn the_release_appraiser_refuses_legacy_and_other_algorithms() {
    use sandbox_records::protected::{AppraisalError, AppraisalTime, EvidenceBinding};
    let profile = crate::release_profile(ENDPOINT, MODEL).unwrap();
    let time = AppraisalTime {
        chain_time: CAPTURED_AT,
        policy_selection: [0; 32],
        policy_effective_at: 0,
        release_id: [0; 32],
        measurements_sha256: [0; 32],
    };
    let listing = |attestation: &[u8]| {
        profile.appraise(
            time,
            &capture(attestation, PROXY, LEAF),
            EvidenceBinding::Listing,
        )
    };
    assert!(listing(ATTESTATION).is_ok());
    let legacy: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/tinfoil-live-capture.json"
    ))
    .unwrap();
    let legacy = STANDARD
        .decode(legacy["raw_attestation_body_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(listing(&legacy), Err(AppraisalError::Evidence));
    let algorithm = edited(|document| {
        document["challenge"]["report_data_algorithm"] = json!("https://tinfoil.sh/report-data/v2");
    });
    assert_eq!(listing(&algorithm), Err(AppraisalError::Evidence));
}

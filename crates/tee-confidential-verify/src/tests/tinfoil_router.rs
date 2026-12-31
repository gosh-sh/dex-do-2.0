//! X6 appraisal of the genuine Tinfoil router v3 evidence: one live TLS
//! connection to the router carried the attestation for the recorded
//! challenge, the model view and the leaf certificate.

use crate::{
    appraise_tinfoil, encode_tinfoil_capture, reduce_tinfoil_answers, sha256,
    tinfoil_session_descriptor, Appraisal, Binding, Reject, TinfoilPolicy, Trust, Verified,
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
    repository: String,
    roots: Value,
}

fn opening() -> Opening {
    let policy: Value = serde_json::from_slice(POLICY).unwrap();
    Opening {
        snp: serde_json::from_value(policy["snp"].clone()).unwrap(),
        repository: policy["repository"].as_str().unwrap().to_owned(),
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
        snp: &opening.snp,
        repository: &opening.repository,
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

/// The attestation with an edited Sigstore collateral of the router release.
fn edited_code(document: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut document: Value = serde_json::from_slice(document).unwrap();
    let entries = document["collateral"].as_array_mut().unwrap();
    let code = entries.iter_mut().find(|entry| entry["id"] == "code");
    edit(&mut code.unwrap()["data"]);
    serde_json::to_vec(&document).unwrap()
}

/// Another collateral of the captured attestation: its artifact digest and
/// its Sigstore bundle.
fn collateral(id: &str) -> (Value, Value) {
    let document: Value = serde_json::from_slice(ATTESTATION).unwrap();
    let mut entries = document["collateral"].as_array().unwrap().iter();
    let data = &entries.find(|entry| entry["id"] == id).unwrap()["data"];
    let bundle = data["sigstore_bundle"].clone();
    let statement = STANDARD.decode(bundle["dsseEnvelope"]["payload"].as_str().unwrap());
    let statement: Value = serde_json::from_slice(&statement.unwrap()).unwrap();
    (statement["subject"][0]["digest"]["sha256"].clone(), bundle)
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
    assert_eq!(verified.workload_key, None);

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

/// X6: a router release counts only when a workflow of the router's own
/// repository signed it, on a tag, and the transparency log has the entry.
#[test]
fn a_release_without_the_repositorys_signature_and_log_entry_is_refused() {
    let refused = |document: &[u8]| {
        let evidence = capture(document, PROXY, LEAF);
        match appraise(&evidence, live(&challenge(), LEAF)) {
            Err(Reject::Release(reason)) => reason,
            other => panic!("{other:?}"),
        }
    };
    // A genuine release that a workflow of another repository signed on a
    // tag, and a genuine statement of a third repository's workflow over the
    // very same router release.
    let (router, _) = collateral("code");
    for (id, same_artifact) in [("platform", false), ("code-freshness", true)] {
        let (digest, bundle) = collateral(id);
        assert_eq!(digest == router, same_artifact, "{id}");
        let foreign = edited_code(ATTESTATION, |code| {
            code["digest"] = digest;
            code["sigstore_bundle"] = bundle;
        });
        assert_eq!(
            refused(&foreign),
            "certificate workflow identity mismatch",
            "{id}"
        );
    }
    let renamed = edited_code(ATTESTATION, |code| {
        code["repo"] = json!("tinfoilsh/another-router");
    });
    assert_eq!(refused(&renamed), "another repository");

    let unlogged = edited_code(ATTESTATION, |code| {
        code["sigstore_bundle"]["verificationMaterial"]["tlogEntries"] = json!([]);
    });
    assert_eq!(
        refused(&unlogged),
        "expected exactly one transparency entry"
    );
    // The log entry of another signature, and the entry without the log's own.
    let (_, other) = collateral("code-freshness");
    let borrowed = edited_code(ATTESTATION, |code| {
        let entries = &other["verificationMaterial"]["tlogEntries"];
        code["sigstore_bundle"]["verificationMaterial"]["tlogEntries"] = entries.clone();
    });
    refused(&borrowed);
    let unsigned = edited_code(ATTESTATION, |code| {
        let entries = &mut code["sigstore_bundle"]["verificationMaterial"]["tlogEntries"];
        entries[0]
            .as_object_mut()
            .unwrap()
            .remove("inclusionPromise");
    });
    refused(&unsigned);
    // The signature covers another artifact than the document names.
    let relabelled = edited_code(ATTESTATION, |code| code["digest"] = json!("00".repeat(32)));
    assert_eq!(refused(&relabelled), "artifact digest mismatch");
}

/// X6: no router version is named. Another genuine release verifies for the
/// machine that runs it, and for no machine that runs this one.
#[test]
fn another_release_counts_only_with_its_own_measurement() {
    const OLD_DIGEST: &str = "adc71cdb94b8762993777156f3290463f3a8ee2ea42665289a83d502cdf69d76";
    let old: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/sigstore_bundle_fixture.json"
    ))
    .unwrap();
    let statement = STANDARD.decode(old["dsseEnvelope"]["payload"].as_str().unwrap());
    let statement: Value = serde_json::from_slice(&statement.unwrap()).unwrap();
    let measurement = statement["predicate"]["snp_measurement"].as_str().unwrap();
    let measurement = hex::decode(measurement).unwrap();
    let released = |document: &[u8]| {
        let document = edited_code(document, |code| {
            code["digest"] = json!(OLD_DIGEST);
            code["sigstore_bundle"] = old.clone();
        });
        capture(&document, PROXY, LEAF)
    };
    let challenge = challenge();
    assert_eq!(
        appraise(&released(ATTESTATION), live(&challenge, LEAF)),
        Err(Reject::Measurement)
    );
    let (running, opening) = resigned_with(|report| {
        report[144..192].copy_from_slice(&measurement);
        // The launch configuration is then the one of the measured command line.
        report[192..224].fill(0);
    });
    let at =
        |evidence: &[u8]| appraise_with(&opening, evidence, live(&challenge, LEAF), CAPTURED_AT);
    let verified = at(&released(&running)).unwrap();
    assert_eq!(verified.measurements, vec![measurement]);
    assert_eq!(
        at(&capture(&running, PROXY, LEAF)),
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

/// The captured attestation with its report signed again by the test-only
/// Genoa hierarchy, whose VCEK ends first of all cutoffs, and the policy that
/// pins that hierarchy.
fn resigned() -> (Vec<u8>, Opening) {
    resigned_with(|_| ())
}

/// As `resigned`, with `edit` of the report before its signature.
fn resigned_with(edit: impl FnOnce(&mut Vec<u8>)) -> (Vec<u8>, Opening) {
    use ring::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
    use x509_cert::der::Decode;

    let ark = include_bytes!("../../tests/fixtures/synthetic-genoa/ark.der");
    let ask = include_bytes!("../../tests/fixtures/synthetic-genoa/ask.der");
    let vcek = include_bytes!("../../tests/fixtures/synthetic-genoa/vcek.der");
    let crl = include_bytes!("../../tests/fixtures/synthetic-genoa/ark-crl.der");
    let pem = |der: &[u8]| {
        let text = STANDARD.encode(der);
        let lines: Vec<_> = text
            .as_bytes()
            .chunks(64)
            .map(String::from_utf8_lossy)
            .collect();
        let body = lines.join("\n");
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    };
    let certificate = x509_cert::Certificate::from_der(vcek).unwrap();
    let public = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .unwrap();
    let random = ring::rand::SystemRandom::new();
    let key = EcdsaKeyPair::from_private_key_and_public_key(
        &ECDSA_P384_SHA384_FIXED_SIGNING,
        &[0x73; 48],
        public,
        &random,
    )
    .unwrap();
    let attestation = edited(|document| {
        let mut report = report(document);
        edit(&mut report);
        let signature = key.sign(&random, &report[..672]).unwrap();
        for (at, limb) in [(672, 0..48), (744, 48..96)] {
            let limb = signature.as_ref()[limb].iter().rev().copied();
            report.splice(at..at + 48, limb);
        }
        document["cpu_evidence"]["report_base64"] = json!(STANDARD.encode(report));
        for entry in document["collateral"].as_array_mut().unwrap() {
            if entry["id"] == "cpu-endorsement" {
                entry["data"]["vcek_der_base64"] = json!(STANDARD.encode(vcek));
                entry["data"]["cert_chain_pem"] = json!(pem(ask) + &pem(ark));
            } else if entry["id"] == "cpu-crl" {
                entry["data"]["crl_der_base64"] = json!(STANDARD.encode(crl));
            }
        }
    });
    let mut opening = opening();
    opening.snp.snp.platforms[0].ark_sha256 = sha256(ark);
    (attestation, opening)
}

fn report(document: &Value) -> Vec<u8> {
    STANDARD
        .decode(document["cpu_evidence"]["report_base64"].as_str().unwrap())
        .unwrap()
}

/// GOSH Sandbox security protocol: the qualification never outlives the AMD
/// certificates that its appraisal checked.
#[test]
fn the_qualification_ends_with_the_checked_amd_certificate_chain() {
    /// The test VCEK's notAfter, 2026-12-25T00:00:00Z.
    const VCEK_NOT_AFTER: u64 = 1_798_156_800;
    const { assert!(CAPTURED_AT < VCEK_NOT_AFTER && VCEK_NOT_AFTER < FRESH_UNTIL) };
    let challenge = challenge();
    let (attestation, opening) = resigned();
    let evidence = capture(&attestation, PROXY, LEAF);
    let at = |now| appraise_with(&opening, &evidence, live(&challenge, LEAF), now);
    assert_eq!(at(CAPTURED_AT).unwrap().valid_until_seconds, VCEK_NOT_AFTER);
    assert_eq!(at(VCEK_NOT_AFTER + 1), Err(Reject::Backend));
}

/// A report whose HOST_DATA names another launch configuration than the
/// release is refused.
#[test]
fn a_foreign_launch_configuration_is_refused() {
    let challenge = challenge();
    let (attestation, opening) = resigned_with(|report| report[192..224].fill(0x5a));
    let evidence = capture(&attestation, PROXY, LEAF);
    assert_eq!(
        appraise_with(&opening, &evidence, live(&challenge, LEAF), CAPTURED_AT),
        Err(Reject::MissingLaunchConfigBinding)
    );
}

/// The report's guest policy, VMPL and version are those of the platform
/// policy.
#[test]
fn a_report_outside_the_platform_policy_is_refused() {
    let evidence = genuine();
    let challenge = challenge();
    let edits: [fn(&mut Opening); 3] = [
        |opening| *opening.snp.snp.platforms[0].guest_policy.as_mut().unwrap() ^= 1,
        |opening| opening.snp.snp.platforms[0].vmpl = 1,
        |opening| opening.snp.snp.platforms[0].allowed_report_versions = vec![3],
    ];
    for edit in edits {
        let mut opening = opening();
        assert_eq!(opening.snp.snp.platforms.len(), 1);
        edit(&mut opening);
        assert_eq!(
            appraise_with(&opening, &evidence, live(&challenge, LEAF), CAPTURED_AT),
            Err(Reject::Policy)
        );
    }
}

/// A policy that does not decide about a machine admits none (technical
/// specification section 20.2).
#[test]
fn an_undecided_platform_policy_admits_no_machine() {
    use tee_miner_verifier::{GovernedTcbStatus, SnpPlatformPolicy, TcbRule};

    const DEBUG: u64 = 1 << 19;
    const MIGRATION: u64 = 1 << 18;
    let listing = |opening: &Opening, evidence: &[u8]| {
        appraise_with(opening, evidence, Binding::Listing, CAPTURED_AT)
    };
    let evidence = genuine();
    let mut admitted = opening();
    listing(&admitted, &evidence).unwrap();
    let edits: [fn(&mut SnpPlatformPolicy); 3] = [
        |row| row.min_reported_tcb.fmc = Some(0),
        |row| row.up_to_date_tcb = None,
        |row| row.up_to_date_tcb.as_mut().unwrap().fmc = Some(0),
    ];
    let row = admitted.snp.snp.platforms[0].clone();
    for (case, edit) in edits.into_iter().enumerate() {
        edit(&mut admitted.snp.snp.platforms[0]);
        assert_eq!(listing(&admitted, &evidence), Err(Reject::Policy), "{case}");
        admitted.snp.snp.platforms[0] = row.clone();
    }
    // One row that admits is enough, but the rows that apply name one minimum.
    admitted.snp.snp.platforms.push(row.clone());
    admitted.snp.snp.platforms[1].allowed_report_versions = vec![3];
    listing(&admitted, &evidence).unwrap();
    let minimum = &mut admitted.snp.snp.platforms[1].up_to_date_tcb;
    minimum.as_mut().unwrap().snp += 1;
    assert_eq!(listing(&admitted, &evidence), Err(Reject::Policy));
    // A guest policy or a VMPL that is never admitted, also when the row names it.
    let named = row.guest_policy.unwrap();
    for (guest_policy, vmpl) in [(named | DEBUG, 0), (named | MIGRATION, 0), (named, 4)] {
        let (attestation, mut opening) = resigned_with(|report| {
            report[8..16].copy_from_slice(&guest_policy.to_le_bytes());
            report[48] = vmpl;
        });
        let row = &mut opening.snp.snp.platforms[0];
        (row.guest_policy, row.vmpl) = (Some(guest_policy), vmpl.into());
        let refused = listing(&opening, &capture(&attestation, PROXY, LEAF));
        assert_eq!(refused, Err(Reject::Policy), "{guest_policy:#x} {vmpl}");
    }

    // The recorded server is one version below this minimum: only a single
    // running exception admits it.
    let mut opening = opening();
    let current = report(&serde_json::from_slice(ATTESTATION).unwrap())[390];
    let minimum = &mut opening.snp.snp.platforms[0].up_to_date_tcb;
    minimum.as_mut().unwrap().snp = current + 1;
    let mut admits = |deadlines: &[u64]| {
        let rules = deadlines.iter().map(|deadline| TcbRule {
            status: GovernedTcbStatus::OutOfDate,
            allowed_advisory_ids: Vec::new(),
            valid_until_seconds: Some(*deadline),
        });
        opening.snp.tcb.rules = rules.collect();
        match listing(&opening, &evidence) {
            Ok(_) => true,
            Err(refused) => {
                assert_eq!(refused, Reject::Policy);
                false
            }
        }
    };
    let (past, running) = (CAPTURED_AT, CAPTURED_AT + 1);
    assert!(admits(&[running]));
    for deadlines in [&[][..], &[past], &[past, past], &[running, running]] {
        assert!(!admits(deadlines), "{deadlines:?}");
    }
}

#[test]
fn model_stage_needs_the_routers_verified_enclaves() {
    let challenge = challenge();
    type Edit = Box<dyn Fn(&mut Value)>;
    let cases: [(&str, Edit); 10] = [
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
            "service of the router",
            Box::new(|proxy| {
                proxy["models"][MODEL] = proxy["models"]["websearch"].clone();
            }),
        ),
        (
            "no project",
            Box::new(|proxy| {
                proxy["models"][MODEL]["project"] = json!(null);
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
            "an enclave without a verification",
            Box::new(|proxy| {
                let verification = &mut proxy["models"][MODEL]["verification"];
                let verified = verification["verified"].as_u64().unwrap();
                verification["verified"] = json!(verified - 1);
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
        snp: &opening.snp,
        repository: &opening.repository,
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

/// X6, X6.1: the domain profile serves every model that the router's view
/// lists under a model project, and none of the router's own services. The
/// opening of a protected offer travels in one native message body: the
/// reduced answers keep every fact that the appraisal reads, and only that
/// model's route.
#[test]
fn every_listed_model_verifies_from_its_reduced_answers_and_no_other() {
    use sandbox_records::protected::{AppraisalError, AppraisalTime, EvidenceBinding};
    use sandbox_records::Record as _;
    // The largest raw evidence that the seller wallet's W1 body carries with
    // the longest endpoint (`protected_sizes`).
    const NATIVE_EVIDENCE_BYTES: usize = 65_536 - 742;
    let time = AppraisalTime {
        chain_time: CAPTURED_AT,
        policy_selection: [0x27; 32],
        policy_effective_at: 20,
        release_id: [0x55; 32],
        measurements_sha256: [0x56; 32],
    };
    let view: Value = serde_json::from_slice(PROXY).unwrap();
    let (models, services): (Vec<_>, Vec<_>) = view["models"]
        .as_object()
        .unwrap()
        .iter()
        .partition(|(_, entry)| entry["project"].is_string());
    let models: Vec<&str> = models.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!((models.len(), services.len()), (20, 3));
    assert!(genuine().len() > NATIVE_EVIDENCE_BYTES);
    let mut digests = std::collections::BTreeSet::new();
    for (at, model) in models.iter().enumerate() {
        let profile = crate::release_profile(ENDPOINT, model).unwrap();
        assert!(digests.insert(profile.profile.sha256()));
        let (attestation, proxy) = reduce_tinfoil_answers(ATTESTATION, PROXY, model).unwrap();
        let evidence = capture(&attestation, &proxy, LEAF);
        assert!(evidence.len() <= NATIVE_EVIDENCE_BYTES, "{model}");
        let listing = |evidence: &[u8]| profile.appraise(time, evidence, EvidenceBinding::Listing);
        let verified = listing(&evidence).unwrap();
        let full = listing(&genuine()).unwrap();
        assert_eq!(verified.session_sha256, full.session_sha256, "{model}");
        assert_eq!(verified.valid_until, full.valid_until, "{model}");
        let other = models[(at + 1) % models.len()];
        let other = crate::release_profile(ENDPOINT, other).unwrap();
        assert_eq!(
            other.appraise(time, &evidence, EvidenceBinding::Listing),
            Err(AppraisalError::RouteProof),
            "{model}"
        );
    }
    let services = services.iter().map(|(name, _)| name.as_str());
    for model in services.chain(["auto", "gpt-oss-120b/", ""]) {
        assert_eq!(
            reduce_tinfoil_answers(ATTESTATION, PROXY, model),
            Err(Reject::MissingTinfoilRouteProof),
            "{model}"
        );
        let profile = crate::release_profile(ENDPOINT, model).unwrap();
        assert_eq!(
            profile.appraise(time, &genuine(), EvidenceBinding::Listing),
            Err(AppraisalError::RouteProof),
            "{model}"
        );
    }
    for malformed in [
        b"[]".as_slice(),
        b"\"text\"",
        b"{\"models\":[],\"models\":{}}",
    ] {
        assert!(reduce_tinfoil_answers(malformed, PROXY, MODEL).is_err());
        assert!(reduce_tinfoil_answers(ATTESTATION, malformed, MODEL).is_err());
    }
}

/// The evidence of an offer is one exact text (X12.1), not any JSON of the same content.
#[test]
fn another_text_of_the_same_capture_is_refused() {
    let exact = genuine();
    let capture: Value = serde_json::from_slice(&exact).unwrap();
    let members = capture.as_object().unwrap().clone();
    let reversed: serde_json::Map<_, _> = members.into_iter().rev().collect();
    assert!(appraise(&exact, Binding::Listing).is_ok());
    for text in [
        serde_json::to_vec_pretty(&capture).unwrap(),
        [b" ", &exact[..]].concat(),
        serde_json::to_vec(&reversed).unwrap(),
    ] {
        assert_eq!(serde_json::from_slice::<Value>(&text).unwrap(), capture);
        assert_eq!(appraise(&text, Binding::Listing), Err(Reject::Malformed));
    }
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

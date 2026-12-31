use sha2::{Digest, Sha256};
use tee_miner_verifier::{ProviderPolicy, SnpKeyType, SnpProduct, SnpTcb, VerificationPolicy};

const CANDIDATE: &[u8] = include_bytes!("../../../contracts/tee-verifier/policy/production.json");
const SHA256: &str = include_str!("../../../contracts/tee-verifier/policy/production.sha256");
const MILAN_ARK: &str = "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd";
const TURIN_ARK: &str = "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a";
const AWS_ROOT: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

fn candidate() -> VerificationPolicy {
    serde_json::from_slice(CANDIDATE).expect("a full VerificationPolicy")
}

#[test]
fn candidate_pins_vendor_roots_and_leaves_admissions_to_k3() {
    assert_eq!(
        hex::encode(Sha256::digest(CANDIDATE)),
        "f1b31f68d3332bf9606535c9d1f78564164f6f3a3c730d4f00222f812e7969e4"
    );
    assert_eq!(hex::encode(Sha256::digest(CANDIDATE)), SHA256.trim_end());
    let policy = candidate();
    assert!(matches!(policy.provider, ProviderPolicy::A));
    assert!(policy.releases.is_empty() && policy.snp.uki.is_empty());
    assert!(policy.tcb.rules.is_empty());

    assert_eq!(policy.snp.platforms.len(), 4);
    for key in [SnpKeyType::Vcek, SnpKeyType::Vlek] {
        for (product, stepping, root, tcb, fmc) in [
            (SnpProduct::Milan, Some(1), MILAN_ARK, [3, 0, 28, 222], None),
            (SnpProduct::Turin, None, TURIN_ARK, [3, 2, 6, 98], Some(1)),
        ] {
            let matching: Vec<_> = policy
                .snp
                .platforms
                .iter()
                .filter(|row| {
                    row.product == product && row.stepping == stepping && row.key_type == key
                })
                .collect();
            let [row] = matching.as_slice() else {
                panic!("expected exactly one {product:?} {stepping:?} {key:?} row");
            };
            assert_eq!(hex::encode(row.ark_sha256), root);
            assert_eq!(row.allowed_report_versions, [5]);
            assert_eq!(row.vmpl, 0);
            assert_eq!(row.guest_policy, Some(0x30000));
            let [bootloader, tee, snp, microcode] = tcb;
            let expected = SnpTcb {
                bootloader,
                tee,
                snp,
                microcode,
                fmc,
            };
            assert_eq!(row.min_reported_tcb, expected, "{product:?} TCB floor");
            assert_eq!(row.up_to_date_tcb, Some(expected));
            assert_eq!(row.required_current_mit_vector, 0);
            assert_eq!(row.required_launch_mit_vector, 0);
            assert_eq!(row.required_platform_info, 0);
        }
    }

    let nitro = policy.nitro.expect("vendor Nitro trust root");
    assert_eq!(hex::encode(nitro.root_sha256), AWS_ROOT);
    assert!(nitro.pcr0.is_empty());
}

#[cfg(feature = "snp")]
#[test]
fn candidate_verifies_row23_turin_as_up_to_date() {
    use serde_json::Value;
    use tee_miner_verifier::{
        verify_attestation, verify_attestation_with_release_lookup, ReleaseLookup, SnpUkiEntry,
        Submission, VerificationContext, VerifyError,
    };

    let bytes = include_bytes!("production-candidate/shellnet-snp-row23.json");
    assert_eq!(
        hex::encode(Sha256::digest(bytes)),
        "ecf2e24df56d6c4c42abc9aec792d0d2d1affefba4c8b416bfab47269d1d9b6e"
    );
    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    let submission: Submission = serde_json::from_value(fixture["submission"].clone()).unwrap();
    let context = VerificationContext {
        now_seconds: fixture["now_seconds"].as_u64().unwrap(),
        expected_nonce: hex::decode(fixture["expected_nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let policy = candidate();

    // The test caller opens the original K3 admission only for the report measurement.
    let opening = &fixture["admission"];
    assert_eq!(
        hex::encode(Sha256::digest(serde_json::to_vec(opening).unwrap())),
        fixture["source"]["measurements_sha256"].as_str().unwrap(),
    );
    let entries: Vec<SnpUkiEntry> = serde_json::from_value(opening["uki"].clone()).unwrap();
    let entry = entries
        .into_iter()
        .find(|entry| entry.vcpu_type == "EPYC-Turin")
        .unwrap();
    let measurement = entry.measurement;
    let mut admitted = policy.clone();
    admitted.snp.uki.push(entry);
    let (tee, _) = verify_attestation_with_release_lookup(
        &submission.evidence,
        &submission.collateral,
        &policy,
        &context,
        &mut |key| {
            assert_eq!(key, ReleaseLookup::SnpUki(measurement));
            Ok(admitted.clone())
        },
    )
    .expect("the genuine row 23 report under the candidate and original K3 admission");
    assert_eq!(tee.tcb_status, "UpToDate");
    assert_eq!(
        hex::encode(tee.release_id),
        fixture["release_id"].as_str().unwrap()
    );

    assert_eq!(
        verify_attestation(
            &submission.evidence,
            &submission.collateral,
            &policy,
            &context
        )
        .err(),
        Some(VerifyError::MeasurementRejected),
        "a policy with no K3 admission must not authorize the test UKI",
    );
}

#[cfg(feature = "snp")]
#[test]
fn candidate_rejects_synthetic_snp_collateral() {
    use tee_miner_verifier::{
        decode_preparation_call, prepare_collateral, Collateral, SnpCollateral, VerifyError,
    };

    // Preparation authenticates collateral without authenticating the carrier report.
    let carrier = decode_preparation_call(include_bytes!(
        "../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/preparation-call.json"
    ))
    .unwrap();
    let evidence = carrier.submission.evidence;
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/tee-verifier/fixtures/synthetic-vcek-resolution");
    let load = |name| std::fs::read(fixture_dir.join(name)).unwrap();
    let ark_der = load("turin-ark.der");
    let synthetic_pin = Sha256::digest(&ark_der).into();
    let collateral = Collateral::Snp(SnpCollateral {
        ark_der,
        intermediate_der: load("turin-ask.der"),
        vek_der: load("turin-vcek-a.der"),
        crls_der: vec![load("turin-ark-crl.der")],
    });
    let now = 1_800_000_000;
    let policy = candidate();
    let mut test_policy = policy.clone();
    let row = test_policy
        .snp
        .platforms
        .iter_mut()
        .find(|row| row.product == SnpProduct::Turin && row.key_type == SnpKeyType::Vcek)
        .unwrap();
    row.ark_sha256 = synthetic_pin;
    prepare_collateral(&evidence, &collateral, &test_policy, now)
        .expect("synthetic control under its test root");

    assert_eq!(
        prepare_collateral(&evidence, &collateral, &policy, now).err(),
        Some(VerifyError::InvalidSnpEvidence),
    );
}

#[cfg(feature = "nitro")]
#[test]
fn candidate_authenticates_aws_root_and_rejects_synthetic_nitro_root() {
    use serde_json::{json, Value};
    use tee_miner_verifier::{decode_call, verify_call, VerifyError};

    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/tee-verifier/fixtures/aws-nitro-2026-11-07");
    let vectors: Value =
        serde_json::from_slice(&std::fs::read(fixture_dir.join("vectors.json")).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();

    for name in ["genuine-prod-n1", "test-root-control"] {
        let case = cases.iter().find(|case| case["name"] == name).unwrap();
        let now = case["now"].as_u64().unwrap();
        let document = std::fs::read(fixture_dir.join(case["document"].as_str().unwrap())).unwrap();
        let mut policy = candidate();
        let expected_nitro = policy.nitro.clone().expect("AWS Nitro root");
        policy.nitro = Some(serde_json::from_value(case["policy"].clone()).unwrap());
        let control_policy = policy.nitro.as_ref().unwrap();
        let fixture_pcr = control_policy.pcr0.clone();
        let bytes = serde_json::to_vec(&json!({
            "v": 1,
            "submission": {
                "v": 1,
                "evidence": {
                    "v": 1,
                    "nonce": case["nonce"],
                    "key_manifest": vectors["manifests"][case["manifest"].as_str().unwrap()],
                    "attestation": hex::encode(document),
                },
                "collateral": {"kind": "nitro", "data": {}},
            },
            "policy": policy,
            "expected_nonce": case["expected_nonce"],
        }))
        .unwrap();
        let mut call = decode_call(&bytes).unwrap();
        verify_call(&call, now).expect("authentic fixture under its explicit control policy");

        call.policy.nitro = Some(expected_nitro);
        if name == "genuine-prod-n1" {
            assert_eq!(
                verify_call(&call, now).err(),
                Some(VerifyError::MeasurementRejected)
            );
        }
        // Model the caller's separate K3 admission, keeping the candidate root.
        call.policy.nitro.as_mut().unwrap().pcr0 = fixture_pcr;
        if name == "genuine-prod-n1" {
            verify_call(&call, now).expect("AWS chain under the candidate with a K3 PCR0");
        } else {
            assert_eq!(
                verify_call(&call, now).err(),
                Some(VerifyError::InvalidNitroEvidence),
            );
        }
    }
}

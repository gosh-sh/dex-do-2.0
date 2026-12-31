//! Genuine historical SNP report/chain plus pinned launch-reference tests.
//! The normalized checksum identity and governance policy are reference data,
//! not approved production-release provenance; REPORT_DATA is not miner-bound.
//! Mutated decoded platform facts are F4 policy units only.
use crate::{
    appraisal::{appraise_release, AuthenticatedPlatform},
    evidence::{decode_attestation, DstackEvidence, DstackPlatform},
    *,
};
use serde_json::{json, Value};
use sev::{firmware::guest::AttestationReport, parser::ByteParser};

const NOW: u64 = 1_793_318_400;
const CURRENT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/dstack/snp_v3_current.msgpack");
const INVALID_BOUND: &[u8] = include_bytes!(
    "../../../../tests/tee-verifier/fixtures/dstack/snp_v3_invalid_signature_bound.msgpack"
);
fn fixed<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}
fn reference() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/dstack/snp_v3_launch_reference.json"
    ))
    .unwrap()
}
fn collateral() -> SnpCollateral {
    SnpCollateral {
        ark_der: include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der")
            .to_vec(),
        intermediate_der: include_bytes!(
            "../../../../tests/tee-verifier/fixtures/dstack/snp_v3_ask.der"
        )
        .to_vec(),
        vek_der: include_bytes!("../../../../tests/tee-verifier/fixtures/dstack/snp_v3_vcek.der")
            .to_vec(),
        crls_der: vec![include_bytes!(
            "../../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der"
        )
        .to_vec()],
    }
}
fn policy() -> VerificationPolicy {
    let reference = reference();
    VerificationPolicy {
        releases: vec![ReleasePolicy {
            release_id: fixed(reference["compose_hash"].as_str().unwrap()),
            os_images: vec![OsImagePolicy::Snp {
                os_image_hash: fixed(reference["os_image_hash"].as_str().unwrap()),
            }],
        }],
        tdx: serde_json::from_str(include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_policy.json"
        ))
        .unwrap(),
        snp: serde_json::from_str(include_str!(
            "../../../../tests/tee-verifier/fixtures/dstack/snp_v3_policy.json"
        ))
        .unwrap(),
        tcb: TcbPolicy {
            rules: vec![TcbRule {
                status: GovernedTcbStatus::OutOfDate,
                allowed_advisory_ids: vec![],
                valid_until_seconds: Some(NOW + 3600),
            }],
        },
        provider: ProviderPolicy::A,
        nitro: None,
    }
}
fn specimen() -> (DstackEvidence, AuthenticatedPlatform, VerificationPolicy) {
    let evidence = match decode_attestation(CURRENT) {
        Ok(v) => v,
        Err(e) => panic!("SNP decode:{}", e as u16),
    };
    let DstackPlatform::Snp { report, .. } = &evidence.platform else {
        panic!("SNP expected")
    };
    let policy = policy();
    let verified =
        match crate::snp::verify_quote(report, &collateral(), &policy.snp, NOW, !evidence.uki) {
            Ok(v) => v,
            Err(e) => panic!("genuine SNP platform stage:{}", e as u16),
        };
    (evidence, AuthenticatedPlatform::Snp(verified), policy)
}
fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(e) => e as u16,
        Ok(_) => panic!("invalid SNP appraisal/admission accepted"),
    }
}

#[test]
fn authentic_historical_report_and_pinned_launch_reference_return_exact_identity() {
    let (evidence, platform, policy) = specimen();
    let result = match appraise_release(&evidence, &platform, &policy) {
        Ok(v) => v,
        Err(e) => panic!("SNP launch appraisal:{}", e as u16),
    };
    assert_eq!(
        result.release_id,
        fixed::<32>(reference()["compose_hash"].as_str().unwrap())
    );
    assert_eq!(
        result.os_image_hash,
        fixed::<32>(reference()["os_image_hash"].as_str().unwrap())
    );
}

#[test]
fn snp_launch_host_data_and_report_data_mutations_fail_the_real_appraiser() {
    for changed in 0..3 {
        let (evidence, mut platform, policy) = specimen();
        #[cfg(feature = "tdx")]
        let AuthenticatedPlatform::Snp(verified) = &mut platform
        else {
            unreachable!()
        };
        #[cfg(not(feature = "tdx"))]
        let AuthenticatedPlatform::Snp(verified) = &mut platform;
        match changed {
            0 => verified.report.measurement[0] ^= 1,
            1 => verified.report.host_data[0] ^= 1,
            2 => verified.report.report_data[0] ^= 1,
            _ => unreachable!(),
        }
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    }
    let (mut evidence, platform, policy) = specimen();
    let DstackPlatform::Snp { mr_config, .. } = &mut evidence.platform else {
        unreachable!()
    };
    *mr_config = "{}".into();
    assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    for field in ["measurement", "checksum_file"] {
        let (mut evidence, platform, policy) = specimen();
        let mut config: Value = serde_json::from_str(&evidence.config).unwrap();
        let mut document: Value =
            serde_json::from_str(config["sev_snp_measurement"].as_str().unwrap()).unwrap();
        document[field] = json!("AA==");
        config["sev_snp_measurement"] = json!(document.to_string());
        evidence.config = config.to_string();
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    }
}

/// T §7.3 item 2: a provider CVM's report gives the release of its matched measurement only with
/// zero `HOST_DATA` and `ID_KEY_DIGEST`. The decoded facts of the genuine report are appraised as
/// a measured UKI, an F4 policy unit like the mutations above.
#[test]
fn measured_uki_report_with_nonzero_host_data_or_id_key_digest_is_refused() {
    for changed in 0..3 {
        let (mut evidence, mut platform, mut policy) = specimen();
        evidence.uki = true;
        #[cfg(feature = "tdx")]
        let AuthenticatedPlatform::Snp(verified) = &mut platform
        else {
            unreachable!()
        };
        #[cfg(not(feature = "tdx"))]
        let AuthenticatedPlatform::Snp(verified) = &mut platform;
        verified.report.host_data = [0; 32];
        verified.report.id_key_digest = [0; 48];
        policy.snp.uki = vec![SnpUkiEntry {
            release_id: [0x5a; 32],
            measurement: verified.report.measurement,
            guest_policy: u64::from(verified.report.policy),
            firmware_sha256: [0x5b; 32],
            vcpus: 1,
            vcpu_type: "EPYC-Turin".into(),
            guest_features: 1,
        }];
        match changed {
            0 => {}
            1 => verified.report.host_data[31] = 1,
            2 => verified.report.id_key_digest[47] = 1,
            _ => unreachable!(),
        }
        let result = appraise_release(&evidence, &platform, &policy);
        if changed == 0 {
            match result {
                Ok(facts) => assert_eq!(facts.release_id, [0x5a; 32]),
                Err(e) => panic!("measured UKI appraisal:{}", e as u16),
            }
        } else {
            assert_eq!(code(result), 9, "{changed}");
        }
    }
}

#[test]
fn unmeasured_snp_runtime_events_cannot_replace_the_host_data_bound_compose_hash() {
    let (mut evidence, platform, policy) = specimen();
    evidence.runtime_events = vec![cc_eventlog::RuntimeEvent::new(
        "compose-hash".into(),
        vec![0x99; 32],
        cc_eventlog::EventLogVersion::V1,
    )];
    let result = match appraise_release(&evidence, &platform, &policy) {
        Ok(v) => v,
        Err(e) => panic!("unmeasured display events became authority:{}", e as u16),
    };
    assert_eq!(
        result.release_id,
        fixed::<32>(reference()["compose_hash"].as_str().unwrap())
    );
    for changed in 0..3 {
        let (evidence, platform, mut policy) = specimen();
        match changed {
            0 => policy.releases[0].release_id[0] ^= 1,
            1 => {
                policy.releases[0].os_images = vec![OsImagePolicy::Snp {
                    os_image_hash: [0; 32],
                }]
            }
            2 => {
                policy.releases[0].os_images = vec![OsImagePolicy::TdxLite {
                    os_image_hash: fixed(reference()["os_image_hash"].as_str().unwrap()),
                }]
            }
            _ => unreachable!(),
        }
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 11);
    }
}

#[test]
fn snp_tcb_status_follows_the_minimum_and_the_floor_including_fmc() {
    // Pure policy decisions on decoded reports, not signed report positives.
    // Milan v3: REPORTED_TCB (4, 0, 23, 213) is below its other three vectors.
    let milan = AttestationReport::from_bytes(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/dstack/snp_v3_report.bin"
    ))
    .unwrap();
    // Turin v5 of case positive_5a: all four vectors (1, 3, 2, 6, 98) with FMC.
    let turin = AttestationReport::from_bytes(
        &hex::decode(
            include_str!(
                "../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/uki2-bound-5a.hex"
            )
            .trim(),
        )
        .unwrap(),
    )
    .unwrap();
    let cases: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/cases.json"
    ))
    .unwrap();
    assert_eq!(cases["cases"][0]["name"], "positive_5a");
    let turin_row = cases["cases"][0]["policy"]["snp"]["platforms"][0].clone();
    let tcb = |tcb: sev::firmware::host::TcbVersion| SnpTcb {
        bootloader: tcb.bootloader,
        tee: tcb.tee,
        snp: tcb.snp,
        microcode: tcb.microcode,
        fmc: tcb.fmc,
    };
    for (report, mut row) in [
        (milan, policy().snp.platforms.remove(0)),
        (turin, serde_json::from_value(turin_row).unwrap()),
    ] {
        let reported = tcb(report.reported_tcb);
        row.min_reported_tcb = reported;
        row.up_to_date_tcb = Some(reported);
        assert!(crate::snp::check_report_policy(&report, &row).is_ok());
        assert_eq!(crate::snp::tcb_status(&report, &row), Ok("UpToDate"));
        for component in 0..5 {
            let mut above = reported;
            match (component, above.fmc.as_mut()) {
                (0, _) => above.bootloader += 1,
                (1, _) => above.tee += 1,
                (2, _) => above.snp += 1,
                (3, _) => above.microcode += 1,
                (_, Some(fmc)) => *fmc += 1,
                (_, None) => continue,
            }
            // Between the floor and the minimum: OutOfDate, graced below.
            let mut out_of_date = row.clone();
            out_of_date.up_to_date_tcb = Some(above);
            assert!(crate::snp::check_report_policy(&report, &out_of_date).is_ok());
            assert_eq!(
                crate::snp::tcb_status(&report, &out_of_date),
                Ok("OutOfDate")
            );
            // Below the floor: refused without grace.
            let mut refused = row.clone();
            refused.min_reported_tcb = above;
            assert_eq!(code(crate::snp::check_report_policy(&report, &refused)), 9);
        }
        // LAUNCH_TCB below the floor is refused although REPORTED_TCB meets it.
        let mut launch = report;
        launch.launch_tcb.microcode = report.reported_tcb.microcode - 1;
        assert_eq!(code(crate::snp::check_report_policy(&launch, &row)), 9);
    }
    // OutOfDate is admitted only before the policy's grace deadline.
    let grace = policy().tcb;
    assert!(crate::check_tcb("OutOfDate", &[], &grace, NOW + 3599).is_ok());
    assert_eq!(
        code(crate::check_tcb("OutOfDate", &[], &grace, NOW + 3600)),
        9
    );
}

fn envelope(attestation: &[u8]) -> (EvidenceEnvelope, VerificationContext) {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/manifest_v2_vectors.json"
    ))
    .unwrap();
    let vector = &vectors["cases"][0];
    let nonce = fixed(vector["nonce"].as_str().unwrap());
    (
        EvidenceEnvelope {
            v: 1,
            nonce,
            key_manifest: vector["manifest"].as_str().unwrap().as_bytes().to_vec(),
            attestation: attestation.to_vec(),
        },
        VerificationContext {
            now_seconds: NOW,
            expected_nonce: nonce,
        },
    )
}

#[test]
fn full_entry_rejects_authentic_unbound_capture_and_bound_but_invalid_signature() {
    let (evidence, context) = envelope(CURRENT);
    assert_eq!(
        code(crate::verify_attestation(
            &evidence,
            &Collateral::Snp(collateral()),
            &policy(),
            &context
        )),
        6
    );
    // This separate negative preserves all launch/HOST_DATA/release data, changes
    // signed REPORT_DATA to the correct miner preimage and updates the display
    // stack field. The unchanged manufacturer signature is INVALID, so skipping
    // cryptographic verification would wrongly admit it.
    let (evidence, context) = envelope(INVALID_BOUND);
    assert_eq!(
        code(crate::verify_attestation(
            &evidence,
            &Collateral::Snp(collateral()),
            &policy(),
            &context
        )),
        8
    );
}

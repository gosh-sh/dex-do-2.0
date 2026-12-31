//! Policy checks of technical specification section 20.2 through the public
//! verifier entry points: the SNP minimum and its grace, the required
//! CURRENT_MIT_VECTOR, LAUNCH_MIT_VECTOR and PLATFORM_INFO bits, and the Intel
//! `tcbEvaluationDataNumber` minimum. Every report and collateral here is
//! genuine and signed. The policy values are test values placed around the
//! fixtures' own signed values; none is a production policy value.
#![cfg(any(feature = "snp", feature = "tdx"))]

use serde_json::{json, Value};
use std::path::PathBuf;

fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures")
            .join(path),
    )
    .unwrap()
}

fn json_fixture(path: &str) -> Value {
    serde_json::from_slice(&fixture(path)).unwrap()
}

fn code<T>(result: &Result<T, tee_miner_verifier::VerifyError>) -> u16 {
    result.as_ref().err().map_or(0, |error| *error as u16)
}

/// The admission matrix with one `OutOfDate` rule ending at `deadline`.
#[cfg(feature = "snp")]
fn grace(deadline: u64) -> Value {
    json!({"rules": [{"status": "OutOfDate", "allowed_advisory_ids": [],
        "valid_until_seconds": deadline}]})
}

#[cfg(feature = "snp")]
mod snp_dstack {
    //! The genuine historical dstack Milan capture of `src/tests/snp_appraisal.rs`:
    //! report version 3, REPORTED_TCB (4, 0, 23, 213) below CURRENT, COMMITTED and
    //! LAUNCH (4, 0, 24, 213), PLATFORM_INFO 0x25 (SMT, ECC, alias check), no
    //! mitigation vectors. Its REPORT_DATA is not miner-bound, so a report that
    //! passes every policy check ends in `invalid_binding` (6), and a refused
    //! policy check gives `policy_rejected` (9) before the binding.
    use super::*;
    use tee_miner_verifier::{
        prepare_collateral, verify_attestation, verify_attestation_cached, Collateral,
        EvidenceEnvelope, SnpCollateral, VerificationContext, VerificationPolicy,
    };

    const NOW: u64 = 1_793_318_400;
    const BINDING: u16 = 6;
    const POLICY: u16 = 9;

    /// The fixture's own platform row (floor zero) with a test minimum equal to
    /// the report's REPORTED_TCB, then `extra` fields set.
    fn row(extra: Value) -> Value {
        let mut row = json_fixture("dstack/snp_v3_policy.json")["platforms"][0].clone();
        row["up_to_date_tcb"] = milan(4, 0, 23, 213);
        for (name, value) in extra.as_object().unwrap() {
            row[name] = value.clone();
        }
        row
    }

    fn verify(row: Value, tcb: Value) -> u16 {
        run(json!([row]), tcb, false)
    }

    /// The same report verified from collateral prepared under the same policy.
    fn verify_cached(row: Value, tcb: Value) -> u16 {
        run(json!([row]), tcb, true)
    }

    fn run(rows: Value, tcb: Value, cached: bool) -> u16 {
        let reference = json_fixture("dstack/snp_v3_launch_reference.json");
        let policy: VerificationPolicy = serde_json::from_value(json!({
            "releases": [{"release_id": reference["compose_hash"],
                "os_images": [{"kind": "snp", "os_image_hash": reference["os_image_hash"]}]}],
            "tdx": json_fixture("dcap07/tdx_quote_policy.json"),
            "snp": {"platforms": rows},
            "tcb": tcb,
            "provider": {"level": "a"},
        }))
        .unwrap();
        let vector = &json_fixture("synthetic-https-v2/manifest_v2_vectors.json")["cases"][0];
        let nonce: [u8; 32] = hex::decode(vector["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let evidence = EvidenceEnvelope {
            v: 1,
            nonce,
            key_manifest: vector["manifest"].as_str().unwrap().as_bytes().to_vec(),
            attestation: fixture("dstack/snp_v3_current.msgpack"),
        };
        let collateral = Collateral::Snp(SnpCollateral {
            ark_der: fixture("sev8/ark_milan.der"),
            intermediate_der: fixture("dstack/snp_v3_ask.der"),
            vek_der: fixture("dstack/snp_v3_vcek.der"),
            crls_der: vec![fixture("sev8/amd_milan_2026_10_27.crl.der")],
        });
        let context = VerificationContext {
            now_seconds: NOW,
            expected_nonce: nonce,
        };
        if !cached {
            return code(&verify_attestation(
                &evidence,
                &collateral,
                &policy,
                &context,
            ));
        }
        let prepared = prepare_collateral(&evidence, &collateral, &policy, NOW).unwrap();
        code(&verify_attestation_cached(
            &evidence,
            &prepared.cache,
            &prepared.cache_hash,
            &policy,
            &context,
        ))
    }

    fn milan(bootloader: u8, tee: u8, snp: u8, microcode: u8) -> Value {
        json!({"bootloader": bootloader, "tee": tee, "snp": snp, "microcode": microcode,
            "fmc": null})
    }

    #[test]
    fn differing_tcb_vectors_at_or_above_the_minimum_are_up_to_date() {
        // "equality of CURRENT, REPORTED, COMMITTED and LAUNCH TCB vectors alone
        // is insufficient": the status follows the minimum, not vector equality.
        // No admission rule exists, so only `UpToDate` reaches the binding.
        for minimum in [
            milan(4, 0, 23, 213),
            milan(0, 0, 0, 0),
            milan(3, 0, 23, 200),
        ] {
            let row = row(json!({ "up_to_date_tcb": minimum }));
            assert_eq!(verify(row, json!({"rules": []})), BINDING);
        }
    }

    #[test]
    fn reported_tcb_below_the_minimum_in_any_component_is_out_of_date() {
        for minimum in [
            milan(5, 0, 23, 213),
            milan(4, 1, 23, 213),
            milan(4, 0, 24, 213),
            milan(4, 0, 23, 214),
        ] {
            let below = row(json!({ "up_to_date_tcb": minimum }));
            assert_eq!(verify(below.clone(), json!({"rules": []})), POLICY);
            assert_eq!(verify(below.clone(), grace(NOW + 1)), BINDING);
            assert_eq!(verify(below.clone(), grace(NOW)), POLICY);
            assert_eq!(verify(below, grace(NOW - 1)), POLICY);
        }
    }

    #[test]
    fn report_version_without_mitigation_vectors_cannot_meet_a_required_bit() {
        for field in ["required_current_mit_vector", "required_launch_mit_vector"] {
            assert_eq!(verify(row(json!({ field: 0 })), grace(NOW + 1)), BINDING);
            assert_eq!(verify(row(json!({ field: 1 })), grace(NOW + 1)), POLICY);
        }
    }

    #[test]
    fn present_ecc_and_alias_check_bits_meet_the_requirement() {
        assert_eq!(
            verify(
                row(json!({"required_platform_info": 0x24})),
                json!({"rules": []})
            ),
            BINDING
        );
        // TSME_EN (bit 1) is clear in this report.
        assert_eq!(
            verify(
                row(json!({"required_platform_info": 0x26})),
                json!({"rules": []})
            ),
            POLICY
        );
    }

    #[test]
    fn the_report_policy_equals_the_value_recorded_for_its_platform() {
        // "the other `POLICY` bits (including SMT) equal the value recorded in the
        // policy for this provider". The fixture row records this report's POLICY
        // 0x30000 (SMT allowed): the current record, pending the pre-release
        // security audit. One bit off, or no recorded value, admits no report: SMT
        // (bit 16), and ABI_MINOR (bit 0) and SINGLE_SOCKET (bit 20), which a
        // comparison of the SMT bit alone would admit.
        let recorded = row(json!({}));
        assert_eq!(recorded["guest_policy"], json!(0x3_0000));
        let mut bare = recorded.clone();
        bare.as_object_mut().unwrap().remove("guest_policy");
        for run in [verify, verify_cached] {
            assert_eq!(run(recorded.clone(), json!({"rules": []})), BINDING);
            for value in [0x2_0000, 0x3_0001, 0x13_0000] {
                let mut off = recorded.clone();
                off["guest_policy"] = json!(value);
                assert_eq!(run(off, json!({"rules": []})), POLICY, "{value:#x}");
            }
            assert_eq!(run(bare.clone(), json!({"rules": []})), POLICY);
        }
    }

    #[test]
    fn the_row_that_records_the_report_policy_admits_it_in_either_order() {
        // The POLICY equals "the value recorded in the policy for this provider": a row that
        // records no value neither admits the report nor hides a row that records its value.
        let recorded = row(json!({}));
        let mut smt_off = recorded.clone();
        smt_off["guest_policy"] = json!(0x2_0000);
        let mut bare = recorded.clone();
        bare.as_object_mut().unwrap().remove("guest_policy");
        for cached in [false, true] {
            for (rows, expected) in [
                (json!([bare, recorded]), BINDING),
                (json!([recorded, bare]), BINDING),
                (json!([bare, smt_off]), POLICY),
                (json!([smt_off, bare]), POLICY),
            ] {
                assert_eq!(run(rows, json!({"rules": []}), cached), expected);
            }
        }
    }

    #[test]
    fn rows_of_one_product_that_name_different_minimums_admit_no_report_in_either_order() {
        // "every component of `REPORTED_TCB` meets or exceeds the policy minimum for that CPU
        // product"; "A policy that names no SNP minimum for a CPU product admits no report of
        // that product (`policy_rejected`)". Rows of one product that name different minimums,
        // or a minimum in some rows only, name no minimum for it, whatever their order. A row of
        // another product names that product's minimum and leaves this one's alone.
        let minimum = row(json!({}));
        let higher = row(json!({"up_to_date_tcb": milan(4, 0, 24, 213)}));
        let mut bare = minimum.clone();
        bare.as_object_mut().unwrap().remove("up_to_date_tcb");
        let other = row(json!({"product": "genoa", "up_to_date_tcb": milan(9, 9, 9, 9)}));
        for cached in [false, true] {
            let same = json!([minimum, minimum]);
            assert_eq!(run(same, json!({"rules": []}), cached), BINDING);
            for rows in [json!([minimum, other]), json!([other, minimum])] {
                assert_eq!(
                    run(rows.clone(), json!({"rules": []}), cached),
                    BINDING,
                    "{rows}"
                );
            }
            for (first, second) in [(&bare, &minimum), (&minimum, &higher)] {
                for rows in [json!([first, second]), json!([second, first])] {
                    assert_eq!(
                        run(rows.clone(), json!({"rules": []}), cached),
                        POLICY,
                        "{rows}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_row_without_a_minimum_admits_no_report() {
        // "A policy that names no SNP minimum for a CPU product admits no
        // report of that product (`policy_rejected`)", whatever the floor and
        // the admission matrix.
        let mut bare = row(json!({}));
        bare.as_object_mut().unwrap().remove("up_to_date_tcb");
        assert_eq!(verify(bare.clone(), json!({"rules": []})), POLICY);
        assert_eq!(verify(bare.clone(), grace(NOW + 1)), POLICY);
        bare["min_reported_tcb"] = milan(4, 0, 23, 213);
        assert_eq!(verify(bare.clone(), json!({"rules": []})), POLICY);
        assert_eq!(verify(bare, grace(NOW + 1)), POLICY);
    }

    #[test]
    fn a_row_without_a_minimum_admits_no_report_from_the_cache() {
        // The preparation does not read the minimum, so the refusal must come
        // from the cached verification itself.
        assert_eq!(verify_cached(row(json!({})), json!({"rules": []})), BINDING);
        let mut bare = row(json!({}));
        bare.as_object_mut().unwrap().remove("up_to_date_tcb");
        assert_eq!(verify_cached(bare.clone(), json!({"rules": []})), POLICY);
        assert_eq!(verify_cached(bare, grace(NOW + 1)), POLICY);
    }
}

#[cfg(feature = "snp")]
mod snp_uki {
    //! The genuine miner-bound VPSBG Turin report 5a: report version 5, all four
    //! TCB vectors (FMC 1, bootloader 3, TEE 2, SNP 6, microcode 98) equal to the
    //! test policy floor, CURRENT_MIT_VECTOR and LAUNCH_MIT_VECTOR 0xfff,
    //! PLATFORM_INFO 0x65 (SMT, ECC, alias check, bit 6).
    use super::*;
    use tee_miner_verifier::{decode_call, verify_call, VerifiedTee, VerifyError};

    const POLICY: u16 = 9;

    fn turin(fmc: u8, bootloader: u8, tee: u8, snp: u8, microcode: u8) -> Value {
        json!({"bootloader": bootloader, "tee": tee, "snp": snp, "microcode": microcode,
            "fmc": fmc})
    }

    /// Case 5a with a test minimum equal to the report's REPORTED_TCB, then
    /// `extra` fields set in its platform row and the admission matrix `tcb`.
    fn verify(extra: Value, tcb: Value) -> Result<VerifiedTee, VerifyError> {
        let corpus = json_fixture("vpsbg-turin-2026-10-31/cases.json");
        let case = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "positive_5a")
            .unwrap();
        let mut call = corpus["base_call"].clone();
        call["submission"]["evidence"] = case["evidence"].clone();
        call["policy"] = case["policy"].clone();
        call["expected_nonce"] = case["expected_nonce"].clone();
        let row = &mut call["policy"]["snp"]["platforms"][0];
        row["up_to_date_tcb"] = turin(1, 3, 2, 6, 98);
        for (name, value) in extra.as_object().unwrap() {
            row[name] = value.clone();
        }
        call["policy"]["tcb"] = tcb;
        let call = decode_call(&serde_json::to_vec(&call).unwrap()).unwrap();
        verify_call(&call, now())
    }

    fn now() -> u64 {
        json_fixture("vpsbg-turin-2026-10-31/cases.json")["now_seconds"]
            .as_u64()
            .unwrap()
    }

    // Passing platform checks reaches the mandatory v1 refusal. The genuine
    // signed captures stay unchanged; they are not current v2 admissions.
    fn current_manifest_refused(result: Result<VerifiedTee, VerifyError>) {
        assert_eq!(code(&result), VerifyError::InvalidManifest as u16);
    }

    #[test]
    fn minimum_decides_up_to_date_and_out_of_date_including_fmc() {
        let no_rules = json!({"rules": []});
        current_manifest_refused(verify(json!({}), no_rules.clone()));
        for minimum in [
            turin(2, 3, 2, 6, 98),
            turin(1, 4, 2, 6, 98),
            turin(1, 3, 3, 6, 98),
            turin(1, 3, 2, 7, 98),
            turin(1, 3, 2, 6, 99),
        ] {
            let below = json!({ "up_to_date_tcb": minimum });
            assert_eq!(code(&verify(below.clone(), no_rules.clone())), POLICY);
            current_manifest_refused(verify(below.clone(), grace(now() + 1)));
            assert_eq!(code(&verify(below, grace(now()))), POLICY);
        }
    }

    #[test]
    fn a_minimum_without_the_turin_fmc_is_refused() {
        let minimum = json!({"up_to_date_tcb": {"bootloader": 3, "tee": 2, "snp": 6,
            "microcode": 98, "fmc": null}});
        assert_eq!(code(&verify(minimum, grace(now() + 1))), POLICY);
    }

    #[test]
    fn required_mitigation_bits_must_be_set_in_both_vectors() {
        let no_rules = json!({"rules": []});
        let present = json!({"required_current_mit_vector": 0xfff,
            "required_launch_mit_vector": 0xfff});
        current_manifest_refused(verify(present, no_rules.clone()));
        for field in ["required_current_mit_vector", "required_launch_mit_vector"] {
            assert_eq!(
                code(&verify(json!({ field: 0x1000 }), no_rules.clone())),
                POLICY
            );
            assert_eq!(
                code(&verify(json!({ field: 0x1001 }), no_rules.clone())),
                POLICY
            );
        }
    }

    #[test]
    fn required_platform_info_bits_must_be_set() {
        let no_rules = json!({"rules": []});
        let ecc_and_alias_check = json!({"required_platform_info": 0x24});
        current_manifest_refused(verify(ecc_and_alias_check, no_rules.clone()));
        // TSME_EN (bit 1) is clear in this report.
        assert_eq!(
            code(&verify(json!({"required_platform_info": 0x02}), no_rules)),
            POLICY
        );
    }
}

#[cfg(feature = "tdx")]
mod tdx_legacy {
    //! The reconstructed Legacy TD10 carrier of `tests/legacy_fixture.rs`. Its
    //! signed TCB Info and QE Identity both carry `tcbEvaluationDataNumber` 18;
    //! its REPORT_DATA is not miner-bound, so a quote that passes every policy
    //! check ends in `invalid_manifest` (5), since its key manifest is v1.
    use super::*;
    use tee_miner_verifier::{
        prepare_collateral, verify_attestation, verify_attestation_cached, Collateral,
        CollateralPreparationCall, VerificationContext,
    };

    const NOW: u64 = 1_771_459_200;
    const BINDING: u16 = 5;
    const POLICY: u16 = 9;

    fn call(minimum: u32) -> CollateralPreparationCall {
        let mut call = json_fixture("legacy/derived/preparation-call.json");
        call["policy"]["tdx"]["min_tcb_evaluation_data_number"] = json!(minimum);
        serde_json::from_value(call).unwrap()
    }

    fn context(call: &CollateralPreparationCall) -> VerificationContext {
        VerificationContext {
            now_seconds: NOW,
            expected_nonce: call.submission.evidence.nonce,
        }
    }

    #[test]
    fn evaluation_data_number_below_the_minimum_is_refused_cold() {
        for (minimum, expected) in [(0, POLICY), (18, BINDING), (19, POLICY), (u32::MAX, POLICY)] {
            let call = call(minimum);
            let result = verify_attestation(
                &call.submission.evidence,
                &call.submission.collateral,
                &call.policy,
                &context(&call),
            );
            assert_eq!(code(&result), expected, "minimum {minimum}");
        }
    }

    /// The PEM chain the quote carries, as `tests/tdx_pck_chain_contract.rs`
    /// gives it to the preparation.
    fn pem_chain(bytes: &[u8]) -> String {
        let begin = b"-----BEGIN CERTIFICATE-----";
        let end = b"-----END CERTIFICATE-----";
        let start = bytes.windows(begin.len()).position(|w| w == begin).unwrap();
        let finish = bytes.windows(end.len()).rposition(|w| w == end).unwrap() + end.len();
        format!("{}\n", std::str::from_utf8(&bytes[start..finish]).unwrap())
    }

    #[test]
    fn evaluation_data_number_below_the_minimum_is_refused_from_the_cache() {
        for (minimum, expected) in [(0, POLICY), (18, BINDING), (19, POLICY)] {
            let call = call(minimum);
            let Collateral::Tdx(mut collateral) = call.submission.collateral.clone() else {
                panic!("the Legacy fixture carries TDX collateral");
            };
            collateral.pck_certificate_chain =
                Some(pem_chain(&call.submission.evidence.attestation));
            let prepared = prepare_collateral(
                &call.submission.evidence,
                &Collateral::Tdx(collateral),
                &call.policy,
                NOW,
            )
            .unwrap();
            let result = verify_attestation_cached(
                &call.submission.evidence,
                &prepared.cache,
                &prepared.cache_hash,
                &call.policy,
                &context(&call),
            );
            assert_eq!(code(&result), expected, "minimum {minimum}");
        }
    }
}

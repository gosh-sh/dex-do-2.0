//! Technical specification section 20.2 policy checks on the private stages:
//! the refusal of an empty advisory list, the floor on LAUNCH_TCB, the launch
//! and current mitigation-vector requirements, PLATFORM_INFO on a report
//! version that cannot attest a bit, and the Intel `tcbEvaluationDataNumber`
//! minimum. Decoded-report cases are policy units, not signed report
//! positives. Policy values are test values placed around the fixtures' own
//! values; none is a production policy value.

mod tcb {
    use crate::{GovernedTcbStatus, TcbPolicy, TcbRule};

    const NOW: u64 = 1_800_000_000;
    const LISTED: &str = "INTEL-SA-00001";
    const HARDENING_AND_CONFIGURATION: [(&str, GovernedTcbStatus); 4] = [
        ("SWHardeningNeeded", GovernedTcbStatus::SWHardeningNeeded),
        (
            "ConfigurationNeeded",
            GovernedTcbStatus::ConfigurationNeeded,
        ),
        (
            "ConfigurationAndSWHardeningNeeded",
            GovernedTcbStatus::ConfigurationAndSWHardeningNeeded,
        ),
        (
            "OutOfDateConfigurationNeeded",
            GovernedTcbStatus::OutOfDateConfigurationNeeded,
        ),
    ];

    /// Every governed status admitted with the listed advisory until `NOW + 60`.
    fn matrix() -> TcbPolicy {
        TcbPolicy {
            rules: [
                GovernedTcbStatus::SWHardeningNeeded,
                GovernedTcbStatus::ConfigurationNeeded,
                GovernedTcbStatus::ConfigurationAndSWHardeningNeeded,
                GovernedTcbStatus::OutOfDate,
                GovernedTcbStatus::OutOfDateConfigurationNeeded,
            ]
            .map(|status| TcbRule {
                status,
                allowed_advisory_ids: vec![LISTED.into()],
                valid_until_seconds: Some(NOW + 60),
            })
            .into(),
        }
    }

    fn check(status: &str, advisories: &[&str], policy: &TcbPolicy, now: u64) -> u16 {
        let advisories: Vec<String> = advisories.iter().map(|id| id.to_string()).collect();
        crate::check_tcb(status, &advisories, policy, now)
            .err()
            .map_or(0, |error| error as u16)
    }

    #[test]
    fn hardening_and_configuration_statuses_refuse_an_empty_advisory_list() {
        for (status, _) in HARDENING_AND_CONFIGURATION {
            assert_eq!(check(status, &[], &matrix(), NOW), 9, "{status}");
            assert_eq!(check(status, &[LISTED], &matrix(), NOW), 0, "{status}");
        }
        // `OutOfDate` alone is a grace case without an advisory exception.
        assert_eq!(check("OutOfDate", &[], &matrix(), NOW), 0);
        assert_eq!(check("UpToDate", &[], &TcbPolicy { rules: vec![] }, NOW), 0);
    }

    #[test]
    fn a_listed_advisory_still_needs_its_own_status_rule_and_deadline() {
        for (status, governed) in HARDENING_AND_CONFIGURATION {
            let deny = TcbPolicy { rules: vec![] };
            assert_eq!(check(status, &[LISTED], &deny, NOW), 9, "{status}");
            let mut others = matrix();
            others.rules.retain(|rule| rule.status != governed);
            assert_eq!(check(status, &[LISTED], &others, NOW), 9, "{status}");
            assert_eq!(check(status, &[LISTED], &matrix(), NOW + 59), 0);
            assert_eq!(check(status, &[LISTED], &matrix(), NOW + 60), 9);
            let unlisted = [LISTED, "INTEL-SA-00002"];
            assert_eq!(check(status, &unlisted, &matrix(), NOW), 9, "{status}");
        }
        let mut timeless = matrix();
        for rule in &mut timeless.rules {
            rule.valid_until_seconds = None;
        }
        assert_eq!(check("SWHardeningNeeded", &[LISTED], &timeless, NOW), 0);
        let out_of_date = "OutOfDateConfigurationNeeded";
        assert_eq!(check(out_of_date, &[LISTED], &timeless, NOW), 9);
    }

    #[test]
    fn unknown_revoked_and_relaunch_statuses_are_refused_under_the_full_matrix() {
        for status in [
            "Revoked",
            "TDRelaunchAdvised",
            "TDRelaunchAdvisedConfigurationNeeded",
            "Unknown",
            "",
        ] {
            assert_eq!(check(status, &[], &matrix(), NOW), 9, "{status}");
            assert_eq!(check(status, &[LISTED], &matrix(), NOW), 9, "{status}");
        }
    }
}

#[cfg(feature = "snp")]
mod snp {
    use crate::SnpPlatformPolicy;
    use serde_json::{json, Value};
    use sev::{firmware::guest::AttestationReport, parser::ByteParser};

    /// The sev8 Milan report version 2: all four TCB vectors (3, 0, 8, 115),
    /// PLATFORM_INFO 0x1 (SMT), no mitigation vectors; its fixture row has
    /// exactly this floor.
    fn milan() -> (AttestationReport, Value) {
        let report = AttestationReport::from_bytes(include_bytes!(
            "../../../../tests/tee-verifier/fixtures/sev8/report_milan.bin"
        ))
        .unwrap();
        let policy: Value = serde_json::from_str(include_str!(
            "../../../../tests/tee-verifier/fixtures/sev8/milan_policy.json"
        ))
        .unwrap();
        (report, policy["platforms"][0].clone())
    }

    /// The VPSBG Turin report version 5 of case 5a: all four TCB vectors
    /// (FMC 1, bootloader 3, TEE 2, SNP 6, microcode 98), both mitigation
    /// vectors 0xfff, PLATFORM_INFO 0x65; the case row has exactly this floor.
    fn turin() -> (AttestationReport, Value) {
        let raw = include_str!(
            "../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/uki2-bound-5a.hex"
        );
        let report = AttestationReport::from_bytes(&hex::decode(raw.trim()).unwrap()).unwrap();
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/cases.json"
        ))
        .unwrap();
        let case = corpus["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "positive_5a")
            .unwrap();
        (report, case["policy"]["snp"]["platforms"][0].clone())
    }

    fn with(row: &Value, extra: Value) -> SnpPlatformPolicy {
        let mut row = row.clone();
        for (name, value) in extra.as_object().unwrap() {
            row[name] = value.clone();
        }
        serde_json::from_value(row).unwrap()
    }

    fn code(report: &AttestationReport, row: &SnpPlatformPolicy) -> u16 {
        crate::snp::check_report_policy(report, row)
            .err()
            .map_or(0, |error| error as u16)
    }

    #[test]
    fn launch_tcb_below_the_floor_is_refused_in_each_component() {
        let (report, row) = milan();
        let row = with(&row, json!({}));
        assert_eq!(code(&report, &row), 0);
        for component in 0..3 {
            let mut below = report;
            match component {
                0 => below.launch_tcb.bootloader -= 1,
                1 => below.launch_tcb.snp -= 1,
                _ => below.launch_tcb.microcode -= 1,
            }
            assert_eq!(code(&below, &row), 9, "Milan component {component}");
        }
        let (report, row) = turin();
        let row = with(&row, json!({}));
        assert_eq!(code(&report, &row), 0);
        for component in 0..5 {
            let mut below = report;
            match component {
                0 => below.launch_tcb.fmc = Some(0),
                1 => below.launch_tcb.bootloader -= 1,
                2 => below.launch_tcb.tee -= 1,
                3 => below.launch_tcb.snp -= 1,
                _ => below.launch_tcb.microcode -= 1,
            }
            assert_eq!(code(&below, &row), 9, "Turin component {component}");
        }
        // A LAUNCH_TCB above the floor is no refusal by itself.
        let mut above = report;
        above.launch_tcb.microcode += 1;
        assert_eq!(code(&above, &row), 0);
    }

    #[test]
    fn launch_and_current_mitigation_vectors_are_required_separately() {
        let (report, row) = turin();
        let both = with(
            &row,
            json!({"required_current_mit_vector": 1, "required_launch_mit_vector": 1}),
        );
        assert_eq!(code(&report, &both), 0);
        let mut launch_without = report;
        launch_without.launch_mit_vector = Some(0xffe);
        assert_eq!(code(&launch_without, &both), 9);
        let mut current_without = report;
        current_without.current_mit_vector = Some(0xffe);
        assert_eq!(code(&current_without, &both), 9);
        let current_only = with(&row, json!({"required_current_mit_vector": 1}));
        let mut no_launch_bits = report;
        no_launch_bits.launch_mit_vector = Some(0);
        assert_eq!(code(&no_launch_bits, &current_only), 0);
        let launch_only = with(&row, json!({"required_launch_mit_vector": 1}));
        let mut no_current_bits = report;
        no_current_bits.current_mit_vector = Some(0);
        assert_eq!(code(&no_current_bits, &launch_only), 0);
        assert_eq!(code(&no_launch_bits, &launch_only), 9);
        assert_eq!(code(&no_current_bits, &current_only), 9);
    }

    #[test]
    fn report_version_2_lacks_mitigation_vectors_and_alias_check_and_its_ecc_bit_is_clear() {
        let (report, row) = milan();
        assert_eq!(code(&report, &with(&row, json!({}))), 0);
        for (field, required, expected) in [
            ("required_current_mit_vector", 0, 0),
            ("required_launch_mit_vector", 0, 0),
            ("required_platform_info", 0x1, 0),
            ("required_current_mit_vector", 1, 9),
            ("required_launch_mit_vector", 1, 9),
            // ECC_EN is attestable in version 2 but clear in this report.
            ("required_platform_info", 0x4, 9),
            ("required_platform_info", 0x20, 9),
        ] {
            let row = with(&row, json!({ field: required }));
            assert_eq!(code(&report, &row), expected, "{field} {required:#x}");
        }
    }

    #[test]
    fn required_platform_info_bits_must_all_be_set() {
        let (report, row) = turin();
        for (required, expected) in [(0x24, 0), (0x65, 0), (0x26, 9), (0x80, 9)] {
            let row = with(&row, json!({ "required_platform_info": required }));
            assert_eq!(code(&report, &row), expected, "{required:#x}");
        }
    }
}

#[cfg(feature = "tdx")]
mod tdx {
    use crate::TcbPolicy;
    use dcap_qvl::QuoteCollateralV3;
    use serde_json::Value;

    struct Fixture {
        quote: &'static [u8],
        collateral: &'static str,
        policy: &'static str,
        /// The `tcbEvaluationDataNumber` of both its TCB Info and QE Identity.
        number: u32,
        now: u64,
    }

    const FIXTURES: [Fixture; 2] = [
        Fixture {
            quote: include_bytes!("../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote"),
            collateral: include_str!(
                "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
            ),
            policy: include_str!(
                "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_policy.json"
            ),
            number: 17,
            now: 1_752_919_234,
        },
        Fixture {
            quote: include_bytes!(
                "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex"
            ),
            collateral: include_str!(
                "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_collateral.json"
            ),
            policy: include_str!(
                "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_policy.json"
            ),
            number: 20,
            now: 1_794_008_710,
        },
    ];

    fn verify(fixture: &Fixture, minimum: Option<u32>) -> u16 {
        let mut policy: Value = serde_json::from_str(fixture.policy).unwrap();
        if let Some(minimum) = minimum {
            policy["min_tcb_evaluation_data_number"] = minimum.into();
        }
        let collateral: QuoteCollateralV3 = serde_json::from_str(fixture.collateral).unwrap();
        crate::tdx::verify_quote(
            fixture.quote,
            &collateral,
            &serde_json::from_value(policy).unwrap(),
            &TcbPolicy { rules: vec![] },
            fixture.now,
        )
        .err()
        .map_or(0, |error| error as u16)
    }

    #[test]
    fn collateral_below_the_evaluation_data_number_minimum_is_refused() {
        for fixture in &FIXTURES {
            assert_eq!(verify(fixture, Some(fixture.number)), 0);
            assert_eq!(verify(fixture, Some(fixture.number + 1)), 9);
        }
    }

    /// T 20.2 makes the Intel minimum mandatory: a TDX policy without it,
    /// or with zero, admits no quote.
    #[test]
    fn a_policy_without_an_evaluation_data_number_minimum_is_refused() {
        for fixture in &FIXTURES {
            let mut policy: Value = serde_json::from_str(fixture.policy).unwrap();
            policy
                .as_object_mut()
                .unwrap()
                .remove("min_tcb_evaluation_data_number");
            let without: crate::types::TdxPolicy = serde_json::from_value(policy).unwrap();
            assert_eq!(without.min_tcb_evaluation_data_number, 0);
            assert_eq!(verify(fixture, Some(0)), 9);
            let collateral: QuoteCollateralV3 = serde_json::from_str(fixture.collateral).unwrap();
            let result = crate::tdx::verify_quote(
                fixture.quote,
                &collateral,
                &without,
                &TcbPolicy { rules: vec![] },
                fixture.now,
            );
            assert_eq!(result.err().map_or(0, |error| error as u16), 9);
        }
    }
}

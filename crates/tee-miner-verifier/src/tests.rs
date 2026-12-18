//! Frozen acceptance of actual private verification stages. These tests do not
//! bypass full miner binding and do not qualify complete admission by themselves.
#[cfg(feature = "snp")]
use sev::{certs::snp::Certificate, parser::ByteParser};

#[path = "tests/binding.rs"]
mod binding;
#[path = "tests/manifest_v2.rs"]
mod manifest_v2;

#[path = "tests/appraisal.rs"]
#[cfg(feature = "tdx")]
mod appraisal;
#[path = "tests/cache_snp.rs"]
#[cfg(feature = "snp")]
mod cache_snp;
#[path = "tests/cache_tdx.rs"]
#[cfg(feature = "tdx")]
mod cache_tdx;
#[path = "tests/crl_decisions.rs"]
#[cfg(feature = "snp")]
mod crl_decisions;
#[path = "tests/evidence.rs"]
mod evidence;
#[path = "tests/provider.rs"]
mod provider;
#[path = "../../../tests/tee-verifier/sev-api/generation_contract.rs"]
#[cfg(feature = "snp")]
mod sev_generation;
#[path = "tests/snp_appraisal.rs"]
#[cfg(feature = "snp")]
mod snp_appraisal;
#[path = "tests/snp_profiles.rs"]
#[cfg(feature = "snp")]
mod snp_profiles;
#[path = "tests/snp_steppings.rs"]
#[cfg(feature = "snp")]
mod snp_steppings;
#[path = "tests/trustee_matrix.rs"]
#[cfg(feature = "snp")]
mod trustee_matrix;

#[cfg(feature = "snp")]
const MILAN_REPORT: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/sev8/report_milan.bin");
const MILAN_VCEK: &[u8] =
    include_bytes!("../../../tests/tee-verifier/fixtures/sev8/vcek_milan.der");

#[cfg(feature = "snp")]
fn assert_snp_signature_rejected(raw: &[u8]) {
    let vek = Certificate::from_der(MILAN_VCEK).unwrap();
    match crate::snp::verify_report_signature(raw, &vek) {
        Err(error) => assert_eq!(error as u16, 8),
        Ok(_) => panic!("malformed or unauthentic signed report was accepted"),
    }
}

#[test]
#[cfg(feature = "snp")]
fn genuine_milan_report_signature_preserves_the_exact_authenticated_bytes() {
    let vek = Certificate::from_der(MILAN_VCEK).unwrap();
    let report = match crate::snp::verify_report_signature(MILAN_REPORT, &vek) {
        Ok(report) => report,
        Err(error) => panic!("genuine report rejected with error code {}", error as u16),
    };
    assert_eq!(report.version, 2);
    assert_eq!(report.vmpl, 0);
    assert_eq!(report.to_bytes().unwrap().as_slice(), MILAN_REPORT);
    assert_eq!(hex::encode(report.report_data), "d447b55d197491bfe15cf298f9de9986b7a7c4be2468b4f6e2d53b71d7c645810b0f2cdfca0040433be063fc1a8293f0f3f8dae7b79fecb3d1cd82bd6a93ebfd");
    assert_eq!(hex::encode(report.measurement), "7a1e5c266c0108dbc9bb94fa926951320940915d0aafb42464bd88b579ea158d3e1a0dc39b2c60bd95b9c480cd81841f");
}

#[test]
#[cfg(feature = "snp")]
fn signed_report_data_and_current_tcb_reserved_mutations_are_rejected() {
    // 0x3a is the reproduced sev8 normalization case: the underlying library
    // parses it and verifies reserialized bytes. Our real stage must reject it.
    for offset in [0x50, 0x3a, 0x4c, 0x2a0] {
        let mut mutated = MILAN_REPORT.to_vec();
        mutated[offset] ^= 1;
        assert_snp_signature_rejected(&mutated);
    }
}

#[test]
#[cfg(feature = "snp")]
fn report_signature_scalar_padding_and_reserved_storage_are_not_ignored() {
    for offset in [0x2a0 + 48, 0x2a0 + 72 + 48, 0x2a0 + 144] {
        let mut mutated = MILAN_REPORT.to_vec();
        mutated[offset] ^= 1;
        assert_snp_signature_rejected(&mutated);
    }
    let mut zero_signature = MILAN_REPORT.to_vec();
    zero_signature[0x2a0..].fill(0);
    assert_snp_signature_rejected(&zero_signature);
}

#[test]
#[cfg(feature = "snp")]
fn report_signature_stage_rejects_truncation_and_trailing_bytes() {
    assert_snp_signature_rejected(&MILAN_REPORT[..MILAN_REPORT.len() - 1]);
    let mut trailing = MILAN_REPORT.to_vec();
    trailing.push(0);
    assert_snp_signature_rejected(&trailing);
}

#[cfg(feature = "snp")]
mod snp_chain_stage {
    use crate::{SnpCollateral, SnpPolicy, VerifyError};
    use sev::parser::ByteParser;

    const NOW: u64 = 1_793_318_400;
    const CRL_THIS_UPDATE: u64 = 1_793_082_435;
    const CRL_NEXT_UPDATE: u64 = 1_796_778_000;

    fn collateral() -> SnpCollateral {
        SnpCollateral {
            ark_der: include_bytes!("../../../tests/tee-verifier/fixtures/sev8/ark_milan.der")
                .to_vec(),
            intermediate_der: include_bytes!(
                "../../../tests/tee-verifier/fixtures/sev8/ask_milan.der"
            )
            .to_vec(),
            vek_der: super::MILAN_VCEK.to_vec(),
            crls_der: vec![include_bytes!(
                "../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der"
            )
            .to_vec()],
        }
    }

    fn policy() -> SnpPolicy {
        serde_json::from_str(include_str!(
            "../../../tests/tee-verifier/fixtures/sev8/milan_policy.json"
        ))
        .unwrap()
    }

    fn code<T>(result: Result<T, VerifyError>) -> u16 {
        match result {
            Err(error) => error as u16,
            Ok(_) => panic!("unauthentic or unapproved SNP platform evidence was accepted"),
        }
    }

    #[test]
    fn genuine_milan_chain_report_and_current_ark_crl_return_authenticated_facts() {
        // The real manufacturer chain and ARK CRL signature were independently
        // verified by OpenSSL. This stage does not establish miner binding.
        for now in [CRL_THIS_UPDATE, NOW, CRL_NEXT_UPDATE - 1] {
            let verified = match crate::snp::verify_quote(
                super::MILAN_REPORT,
                &collateral(),
                &policy(),
                now,
                false,
            ) {
                Ok(verified) => verified,
                Err(error) => panic!("genuine SNP platform stage rejected: {}", error as u16),
            };
            assert_eq!(
                verified.report.to_bytes().unwrap().as_slice(),
                super::MILAN_REPORT
            );
            assert_eq!(serde_json::to_value(verified.product).unwrap(), "milan");
            assert_eq!(serde_json::to_value(verified.key_type).unwrap(), "vcek");
            assert_eq!(verified.collateral_expires_at, CRL_NEXT_UPDATE);
        }
    }

    #[test]
    fn snp_crl_freshness_is_authenticated_and_next_update_is_exclusive() {
        for now in [0, CRL_THIS_UPDATE - 1, CRL_NEXT_UPDATE, CRL_NEXT_UPDATE + 1] {
            assert_eq!(
                code(crate::snp::verify_quote(
                    super::MILAN_REPORT,
                    &collateral(),
                    &policy(),
                    now,
                    false
                )),
                8
            );
        }
        let mut missing = collateral();
        missing.crls_der.clear();
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &missing,
                &policy(),
                NOW,
                false
            )),
            8
        );
        let mut tampered = collateral();
        let last = tampered.crls_der[0].len() - 1;
        tampered.crls_der[0][last] ^= 1;
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &tampered,
                &policy(),
                NOW,
                false
            )),
            8
        );
        // A genuine but unrelated Intel root CRL must not be accepted as AMD
        // revocation authority or silently ignored alongside the AMD CRL.
        let intel: dcap_qvl::QuoteCollateralV3 = serde_json::from_str(include_str!(
            "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
        ))
        .unwrap();
        let mut wrong_issuer = collateral();
        wrong_issuer.crls_der = vec![intel.root_ca_crl.clone()];
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &wrong_issuer,
                &policy(),
                NOW,
                false
            )),
            8
        );
        wrong_issuer.crls_der.push(collateral().crls_der.remove(0));
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &wrong_issuer,
                &policy(),
                NOW,
                false
            )),
            8
        );
    }

    #[test]
    fn snp_root_chain_and_certificate_authentication_cannot_be_substituted() {
        let mut wrong_pin = policy();
        wrong_pin.platforms[0].ark_sha256[0] ^= 1;
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &collateral(),
                &wrong_pin,
                NOW,
                false
            )),
            8
        );
        for component in 0..3 {
            let mut bad = collateral();
            let der = match component {
                0 => &mut bad.ark_der,
                1 => &mut bad.intermediate_der,
                2 => &mut bad.vek_der,
                _ => unreachable!(),
            };
            let last = der.len() - 1;
            der[last] ^= 1;
            assert_eq!(
                code(crate::snp::verify_quote(
                    super::MILAN_REPORT,
                    &bad,
                    &policy(),
                    NOW,
                    false
                )),
                8
            );
        }
        let mut swapped = collateral();
        std::mem::swap(&mut swapped.intermediate_der, &mut swapped.vek_der);
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &swapped,
                &policy(),
                NOW,
                false
            )),
            8
        );
        let mut changed_report = super::MILAN_REPORT.to_vec();
        changed_report[0x50] ^= 1;
        assert_eq!(
            code(crate::snp::verify_quote(
                &changed_report,
                &collateral(),
                &policy(),
                NOW,
                false
            )),
            8
        );
    }

    #[test]
    fn snp_governance_matches_product_key_kind_version_vmpl_and_each_tcb_floor() {
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &collateral(),
                &SnpPolicy {
                    uki: Vec::new(),
                    platforms: vec![]
                },
                NOW,
                false
            )),
            9
        );
        for product in [crate::SnpProduct::Genoa, crate::SnpProduct::Turin] {
            let mut denied = policy();
            denied.platforms[0].product = product;
            assert_eq!(
                code(crate::snp::verify_quote(
                    super::MILAN_REPORT,
                    &collateral(),
                    &denied,
                    NOW,
                    false
                )),
                9
            );
        }
        let mut wrong_kind = policy();
        wrong_kind.platforms[0].key_type = crate::SnpKeyType::Vlek;
        assert_eq!(
            code(crate::snp::verify_quote(
                super::MILAN_REPORT,
                &collateral(),
                &wrong_kind,
                NOW,
                false
            )),
            9
        );
        for changed in 0..6 {
            let mut denied = policy();
            let row = &mut denied.platforms[0];
            match changed {
                0 => row.allowed_report_versions = vec![3],
                1 => row.vmpl = 1,
                2 => row.min_reported_tcb.bootloader += 1,
                3 => row.min_reported_tcb.tee += 1,
                4 => row.min_reported_tcb.snp += 1,
                5 => row.min_reported_tcb.microcode += 1,
                _ => unreachable!(),
            }
            assert_eq!(
                code(crate::snp::verify_quote(
                    super::MILAN_REPORT,
                    &collateral(),
                    &denied,
                    NOW,
                    false
                )),
                9,
                "policy decision {changed}"
            );
        }
    }
}

#[cfg(feature = "snp")]
mod snp_policy_decisions {
    // Mutated decoded reports are synthetic policy-unit cases only. They are
    // never passed off as authentic signed platform positives.
    use crate::{SnpPlatformPolicy, SnpPolicy, VerifyError};
    use sev::{
        firmware::guest::{AttestationReport, KeyInfo},
        parser::ByteParser,
    };

    fn report() -> AttestationReport {
        AttestationReport::from_bytes(super::MILAN_REPORT).unwrap()
    }

    fn policy() -> SnpPlatformPolicy {
        let mut policy: SnpPolicy = serde_json::from_str(include_str!(
            "../../../tests/tee-verifier/fixtures/sev8/milan_policy.json"
        ))
        .unwrap();
        policy.platforms.remove(0)
    }

    fn rejected(result: Result<(), VerifyError>) {
        match result {
            Err(error) => assert_eq!(error as u16, 9),
            Ok(()) => panic!("forbidden decoded SNP policy was accepted"),
        }
    }

    #[test]
    fn debug_and_migration_are_unconditionally_forbidden_policy_decisions() {
        assert!(crate::snp::check_report_policy(&report(), &policy()).is_ok());
        let mut debug = report();
        debug.policy.set_debug_allowed(true);
        rejected(crate::snp::check_report_policy(&debug, &policy()));
        let mut migration = report();
        migration.policy.set_migrate_ma_allowed(true);
        rejected(crate::snp::check_report_policy(&migration, &policy()));
    }

    #[test]
    fn key_kind_unsupported_versions_and_each_tcb_component_fail_closed() {
        let mut wrong_kind = report();
        wrong_kind.key_info = KeyInfo::from(1 << 2); // VLEK, not this VCEK policy.
        rejected(crate::snp::check_report_policy(&wrong_kind, &policy()));
        for encoded in [2, 3, 4, 5, 6, 7] {
            let mut unsupported_key = report();
            unsupported_key.key_info = KeyInfo::from(encoded << 2);
            rejected(crate::snp::check_report_policy(&unsupported_key, &policy()));
        }
        let mut unsupported_version = report();
        unsupported_version.version = u32::MAX;
        let mut allowlisted_but_unsupported = policy();
        allowlisted_but_unsupported.allowed_report_versions = vec![u32::MAX];
        rejected(crate::snp::check_report_policy(
            &unsupported_version,
            &allowlisted_but_unsupported,
        ));
        let mut non_componentwise = report();
        non_componentwise.reported_tcb.bootloader = 2; // Below floor3.
        non_componentwise.reported_tcb.microcode = u8::MAX; // Cannot compensate.
        rejected(crate::snp::check_report_policy(
            &non_componentwise,
            &policy(),
        ));
        let mut turin = policy();
        turin.product = crate::SnpProduct::Turin;
        turin.min_reported_tcb.fmc = Some(1);
        rejected(crate::snp::check_report_policy(&report(), &turin));
    }
}

#[cfg(feature = "tdx")]
mod tdx_stage {
    use crate::{TcbPolicy, TdxPolicy, VerifyError};
    use dcap_qvl::QuoteCollateralV3;
    use serde_json::Value;

    struct Fixture {
        quote: &'static [u8],
        collateral: &'static str,
        policy: &'static str,
        claims: &'static str,
        now: u64,
    }

    const FIXTURES: [Fixture; 2] = [
        Fixture {
            quote: include_bytes!("../../../tests/tee-verifier/fixtures/dcap07/tdx_quote"),
            collateral: include_str!(
                "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
            ),
            policy: include_str!(
                "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_policy.json"
            ),
            claims: include_str!(
                "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_claims.json"
            ),
            now: 1_752_919_234,
        },
        Fixture {
            quote: include_bytes!("../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex"),
            collateral: include_str!(
                "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_collateral.json"
            ),
            policy: include_str!(
                "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_policy.json"
            ),
            claims: include_str!(
                "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_claims.json"
            ),
            now: 1_794_008_710,
        },
    ];

    fn collateral(fixture: &Fixture) -> QuoteCollateralV3 {
        serde_json::from_str(fixture.collateral).unwrap()
    }

    fn policy(fixture: &Fixture) -> TdxPolicy {
        serde_json::from_str(fixture.policy).unwrap()
    }

    fn code<T>(result: Result<T, VerifyError>) -> u16 {
        match result {
            Err(error) => error as u16,
            Ok(_) => panic!("unauthentic or unapproved TDX evidence was accepted"),
        }
    }

    #[test]
    fn genuine_td10_and_td15ex_match_independent_authenticated_claims() {
        // This is the complete real product platform stage, not a full miner
        // admission: these historical quotes have unrelated REPORT_DATA.
        for fixture in &FIXTURES {
            let claims = match crate::tdx::verify_quote(
                fixture.quote,
                &collateral(fixture),
                &policy(fixture),
                &TcbPolicy { rules: vec![] },
                fixture.now,
            ) {
                Ok(claims) => claims,
                Err(error) => panic!("genuine TDX stage rejected: {}", error as u16),
            };
            let expected: Value = serde_json::from_str(fixture.claims).unwrap();
            assert_eq!(serde_json::to_value(&claims).unwrap(), expected);
            assert!(claims.earliest_expiration_date > fixture.now);
            assert_eq!(claims.tee_type, 0x81);
        }
    }

    #[test]
    fn tdx_signature_collateral_root_and_time_failures_are_not_policy_success() {
        let fixture = &FIXTURES[0];
        let tcb = TcbPolicy { rules: vec![] };
        let mut raw = fixture.quote.to_vec();
        raw[60] ^= 1;
        assert_eq!(
            code(crate::tdx::verify_quote(
                &raw,
                &collateral(fixture),
                &policy(fixture),
                &tcb,
                fixture.now
            )),
            7
        );
        let mut wrong_root = policy(fixture);
        wrong_root.root_ca_der = super::MILAN_VCEK.to_vec();
        assert_eq!(
            code(crate::tdx::verify_quote(
                fixture.quote,
                &collateral(fixture),
                &wrong_root,
                &tcb,
                fixture.now
            )),
            7
        );
        for now in [0, fixture.now + 365 * 86_400] {
            assert_eq!(
                code(crate::tdx::verify_quote(
                    fixture.quote,
                    &collateral(fixture),
                    &policy(fixture),
                    &tcb,
                    now
                )),
                7
            );
        }
        let mut bad_tcb = collateral(fixture);
        bad_tcb.tcb_info.replace_range(0..1, "x");
        assert_eq!(
            code(crate::tdx::verify_quote(
                fixture.quote,
                &bad_tcb,
                &policy(fixture),
                &tcb,
                fixture.now
            )),
            7
        );
        let mut bad_crl = collateral(fixture);
        bad_crl.root_ca_crl[0] ^= 1;
        assert_eq!(
            code(crate::tdx::verify_quote(
                fixture.quote,
                &bad_crl,
                &policy(fixture),
                &tcb,
                fixture.now
            )),
            7
        );
        assert_eq!(
            code(crate::tdx::verify_quote(
                fixture.quote,
                &collateral(&FIXTURES[1]),
                &policy(fixture),
                &tcb,
                fixture.now
            )),
            7
        );
    }

    #[test]
    fn tdx_module_xfam_and_all_owner_allowlists_are_mandatory() {
        for fixture in &FIXTURES {
            let tcb = TcbPolicy { rules: vec![] };
            for field in [
                "modules",
                "xfam",
                "mr_config_ids",
                "mr_owners",
                "mr_owner_configs",
            ] {
                let mut encoded: Value = serde_json::from_str(fixture.policy).unwrap();
                encoded[field] = serde_json::json!([]);
                let denied: TdxPolicy = serde_json::from_value(encoded).unwrap();
                assert_eq!(
                    code(crate::tdx::verify_quote(
                        fixture.quote,
                        &collateral(fixture),
                        &denied,
                        &tcb,
                        fixture.now
                    )),
                    9,
                    "empty {field}"
                );
            }
            for changed in 0..6 {
                let mut denied = policy(fixture);
                match changed {
                    0 => denied.modules[0].mr_seam[0] ^= 1,
                    1 => denied.modules[0].tee_tcb_svn[0] ^= 1,
                    2 => denied.xfam[0] ^= 1,
                    3 => denied.mr_config_ids[0][0] ^= 1,
                    4 => denied.mr_owners[0][0] ^= 1,
                    5 => denied.mr_owner_configs[0][0] ^= 1,
                    _ => unreachable!(),
                }
                assert_eq!(
                    code(crate::tdx::verify_quote(
                        fixture.quote,
                        &collateral(fixture),
                        &denied,
                        &tcb,
                        fixture.now
                    )),
                    9,
                    "changed allowlist {changed}"
                );
            }
        }
    }
}

mod governed_tcb {
    // These isolated synthetic strings qualify policy decisions only. Real
    // backends must call this helper on authenticated or derived TCB facts.
    use crate::{GovernedTcbStatus, TcbPolicy, TcbRule, VerifyError};

    const NOW: u64 = 1_800_000_000;

    fn code(result: Result<(), VerifyError>) -> u16 {
        match result {
            Err(error) => error as u16,
            Ok(()) => panic!("ungoverned TCB verdict was accepted"),
        }
    }

    fn rule(status: GovernedTcbStatus, deadline: Option<u64>) -> TcbPolicy {
        TcbPolicy {
            rules: vec![TcbRule {
                status,
                allowed_advisory_ids: vec!["INTEL-SA-00001".into()],
                valid_until_seconds: deadline,
            }],
        }
    }

    #[test]
    fn unknown_revoked_and_ungoverned_statuses_fail_closed() {
        let deny = TcbPolicy { rules: vec![] };
        assert!(crate::check_tcb("UpToDate", &[], &deny, NOW).is_ok());
        for status in [
            "Revoked",
            "Unknown",
            "",
            "up_to_date",
            "UpToDate ",
            "SWHardeningNeeded",
            "ConfigurationNeeded",
            "ConfigurationAndSWHardeningNeeded",
            "OutOfDate",
            "OutOfDateConfigurationNeeded",
        ] {
            assert_eq!(
                code(crate::check_tcb(status, &[], &deny, NOW)),
                9,
                "{status}"
            );
        }
    }

    #[test]
    fn every_governed_status_requires_its_exact_rule_and_advisory_subset() {
        for (status, enum_status) in [
            ("SWHardeningNeeded", GovernedTcbStatus::SWHardeningNeeded),
            (
                "ConfigurationNeeded",
                GovernedTcbStatus::ConfigurationNeeded,
            ),
            (
                "ConfigurationAndSWHardeningNeeded",
                GovernedTcbStatus::ConfigurationAndSWHardeningNeeded,
            ),
            ("OutOfDate", GovernedTcbStatus::OutOfDate),
            (
                "OutOfDateConfigurationNeeded",
                GovernedTcbStatus::OutOfDateConfigurationNeeded,
            ),
        ] {
            let allowed = rule(enum_status, Some(NOW + 60));
            let empty = crate::check_tcb(status, &[], &allowed, NOW);
            if status == "OutOfDate" {
                assert!(empty.is_ok());
            } else {
                assert_eq!(code(empty), 9, "{status}");
            }
            assert!(crate::check_tcb(status, &["INTEL-SA-00001".into()], &allowed, NOW).is_ok());
            for advisories in [
                vec!["INTEL-SA-00002".into()],
                vec!["INTEL-SA-00001".into(), "INTEL-SA-00002".into()],
            ] {
                assert_eq!(
                    code(crate::check_tcb(status, &advisories, &allowed, NOW)),
                    9
                );
            }
            assert_eq!(code(crate::check_tcb("Revoked", &[], &allowed, NOW)), 9);
        }
        let only_hardening = rule(GovernedTcbStatus::SWHardeningNeeded, None);
        assert_eq!(
            code(crate::check_tcb(
                "ConfigurationNeeded",
                &[],
                &only_hardening,
                NOW
            )),
            9
        );
    }

    #[test]
    fn out_of_date_requires_finite_unexpired_governance_grace() {
        for (status, enum_status) in [
            ("OutOfDate", GovernedTcbStatus::OutOfDate),
            (
                "OutOfDateConfigurationNeeded",
                GovernedTcbStatus::OutOfDateConfigurationNeeded,
            ),
        ] {
            assert_eq!(
                code(crate::check_tcb(status, &[], &rule(enum_status, None), NOW)),
                9
            );
        }
        let limited = rule(GovernedTcbStatus::OutOfDate, Some(NOW));
        assert!(crate::check_tcb("OutOfDate", &[], &limited, NOW - 1).is_ok());
        assert_eq!(code(crate::check_tcb("OutOfDate", &[], &limited, NOW)), 9);
        assert_eq!(
            code(crate::check_tcb("OutOfDate", &[], &limited, NOW + 1)),
            9
        );
    }

    #[test]
    fn every_provided_governance_deadline_is_exclusive() {
        let listed = vec!["INTEL-SA-00001".to_owned()];
        let hardening = rule(GovernedTcbStatus::SWHardeningNeeded, Some(NOW));
        assert!(crate::check_tcb("SWHardeningNeeded", &listed, &hardening, NOW - 1).is_ok());
        assert_eq!(
            code(crate::check_tcb(
                "SWHardeningNeeded",
                &[],
                &hardening,
                NOW - 1
            )),
            9
        );
        assert_eq!(
            code(crate::check_tcb(
                "SWHardeningNeeded",
                &listed,
                &hardening,
                NOW
            )),
            9
        );
        assert_eq!(
            code(crate::check_tcb(
                "SWHardeningNeeded",
                &listed,
                &hardening,
                NOW + 1
            )),
            9
        );
        let timeless = rule(GovernedTcbStatus::SWHardeningNeeded, None);
        assert!(crate::check_tcb("SWHardeningNeeded", &listed, &timeless, NOW).is_ok());
    }
}

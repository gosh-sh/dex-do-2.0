//! SNP policy rows by CPU stepping (technical specification section 20.2, with
//! the owner's Milan B1 and B2 rows that the policy build gives a release
//! measured for `EPYC-Milan`). The genuine Milan B1 report of VPSBG server 27799
//! goes through the full platform stage and the cached one. The B2
//! (Milan-X) and report-version-2 cases change decoded reports: they are policy
//! units, never signed positives. Row values changed here are test values.
use crate::{
    SnpCollateral, SnpPlatformPolicy, SnpPolicy, SnpProduct, TcbPolicy, VerificationPolicy,
};
use serde_json::json;
use sev::{firmware::guest::AttestationReport, parser::ByteParser};

/// The `now_seconds` of the certify call that returned the report.
const NOW: u64 = 1_795_361_775;
const REPORT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/vpsbg-milan-2026-11-22/report.bin");
const POLICY: u16 = 9;

fn collateral() -> SnpCollateral {
    SnpCollateral {
        ark_der: include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der")
            .to_vec(),
        intermediate_der: include_bytes!(
            "../../../../tests/tee-verifier/fixtures/sev8/ask_milan.der"
        )
        .to_vec(),
        vek_der: include_bytes!(
            "../../../../tests/tee-verifier/fixtures/vpsbg-milan-2026-11-22/vcek.der"
        )
        .to_vec(),
        crls_der: vec![include_bytes!(
            "../../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der"
        )
        .to_vec()],
    }
}

/// The SNP rows that `tests/hardware/policy/policy.py uki` gives a release
/// measured for `EPYC-Milan`: the template's Turin row and the owner's Milan
/// B1 and B2 rows (`tests/hardware/policy/milan-rows.json`).
fn policy() -> SnpPolicy {
    let mut policy = serde_json::from_str::<VerificationPolicy>(include_str!(
        "../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/policy-uki2-approved.json"
    ))
    .unwrap()
    .snp;
    policy.platforms.extend(
        serde_json::from_str::<Vec<SnpPlatformPolicy>>(include_str!(
            "../../../../tests/hardware/policy/milan-rows.json"
        ))
        .unwrap(),
    );
    policy
}

/// Test values: the floor and minimum of the rows of `stepping` at the
/// report's SNP 0x1D.
fn at_report_level(policy: &mut SnpPolicy, stepping: u8) {
    for row in policy
        .platforms
        .iter_mut()
        .filter(|row| row.stepping == Some(stepping))
    {
        row.min_reported_tcb.snp = 0x1d;
        row.up_to_date_tcb.as_mut().unwrap().snp = 0x1d;
    }
}

/// The one Milan row of `stepping`.
fn milan(policy: &SnpPolicy, stepping: u8) -> SnpPlatformPolicy {
    let mut rows = policy
        .platforms
        .iter()
        .filter(|row| row.product == SnpProduct::Milan && row.stepping == Some(stepping));
    let row = rows.next().unwrap().clone();
    assert!(rows.next().is_none());
    row
}

/// The decoded report of server 27799 with SNP and MICROCODE set in all four
/// TCB vectors and `CPUID_STEP` set to `stepping`.
fn report(snp: u8, microcode: u8, stepping: u8) -> AttestationReport {
    let mut report = AttestationReport::from_bytes(REPORT).unwrap();
    for tcb in [
        &mut report.current_tcb,
        &mut report.reported_tcb,
        &mut report.committed_tcb,
        &mut report.launch_tcb,
    ] {
        tcb.snp = snp;
        tcb.microcode = microcode;
    }
    report.cpuid_step = Some(stepping);
    report
}

fn check(report: &AttestationReport, row: &SnpPlatformPolicy) -> u16 {
    crate::snp::check_report_policy(report, row)
        .err()
        .map_or(0, |error| error as u16)
}

fn verify(policy: &SnpPolicy) -> u16 {
    crate::snp::verify_quote(REPORT, &collateral(), policy, NOW, false)
        .err()
        .map_or(0, |error| error as u16)
}

/// Whether `rows` refuse `report` for the host's own state (proposed technical
/// section 22.2), under an admission matrix without rules.
fn host_refused(report: &AttestationReport, rows: &[&SnpPlatformPolicy]) -> bool {
    crate::snp_host_refused(
        report,
        rows.iter().copied(),
        &TcbPolicy { rules: vec![] },
        NOW,
    )
}

#[test]
fn the_milan_rows_that_the_policy_build_adds_are_the_owners_values() {
    // B1 and B2 differ only in MICROCODE; SNP 28 is the owner's decision of 2026-12-20.
    let policy = policy();
    for (stepping, microcode) in [(1, 0xde), (2, 0x47)] {
        let tcb = json!({"bootloader": 3, "tee": 0, "snp": 0x1c, "microcode": microcode,
            "fmc": null});
        assert_eq!(
            serde_json::to_value(milan(&policy, stepping)).unwrap(),
            json!({"product": "milan", "stepping": stepping, "key_type": "vcek",
                "ark_sha256": "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
                "allowed_report_versions": [5], "vmpl": 0,
                "min_reported_tcb": tcb, "up_to_date_tcb": tcb})
        );
    }
}

#[test]
fn the_b1_report_of_server_27799_is_admitted_by_the_release_rows_down_to_snp_28() {
    let genuine = AttestationReport::from_bytes(REPORT).unwrap();
    assert_eq!(
        (
            genuine.version,
            genuine.cpuid_fam_id,
            genuine.cpuid_mod_id,
            genuine.cpuid_step
        ),
        (5, Some(0x19), Some(0x01), Some(1))
    );
    for tcb in [
        genuine.current_tcb,
        genuine.reported_tcb,
        genuine.committed_tcb,
        genuine.launch_tcb,
    ] {
        assert_eq!(
            (tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode, tcb.fmc),
            (4, 0, 0x1d, 0xde, None)
        );
    }
    let policy = policy();
    let (b1, b2) = (milan(&policy, 1), milan(&policy, 2));
    // The chain, the CRL and the report signature verify; the B1 row admits it.
    assert_eq!(verify(&policy), 0);
    // The floor itself is admitted; SNP 0x1B below it is the only refusal.
    for admitted in [genuine, report(0x1c, 0xde, 1)] {
        assert_eq!(check(&admitted, &b1), 0);
        assert_eq!(crate::snp::tcb_status(&admitted, &b1), Ok("UpToDate"));
        assert!(!host_refused(&admitted, &[&b1, &b2]));
        // The B2 row is another stepping's, although its microcode floor is lower.
        assert_eq!(check(&admitted, &b2), POLICY);
    }
    let below = report(0x1b, 0xde, 1);
    assert_eq!(check(&below, &b1), POLICY);
    assert!(host_refused(&below, &[&b1, &b2]));
}

#[test]
fn candidate_admits_genuine_vpsbg_milan_b1_and_a_higher_snp_floor_rejects_it() {
    let mut policy: VerificationPolicy = serde_json::from_slice(include_bytes!(
        "../../../../contracts/tee-verifier/policy/production.json"
    ))
    .unwrap();
    let report = AttestationReport::from_bytes(REPORT).unwrap();
    assert_eq!(report.cpuid_step, Some(1));
    let tcb = report.reported_tcb;
    assert_eq!(
        (tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode),
        (4, 0, 29, 222)
    );
    let row = policy
        .snp
        .platforms
        .iter()
        .find(|row| {
            row.product == SnpProduct::Milan
                && row.stepping == Some(1)
                && row.key_type == crate::SnpKeyType::Vcek
        })
        .unwrap();
    let floor = row.min_reported_tcb;
    assert_eq!(
        (floor.bootloader, floor.tee, floor.snp, floor.microcode),
        (3, 0, 28, 222)
    );

    let collateral = collateral();
    let verified = crate::snp::verify_quote(REPORT, &collateral, &policy.snp, NOW, false).unwrap();
    assert_eq!(verified.tcb_status, "UpToDate");
    // With the previous floor of 30 the same signed report and collateral are refused.
    for row in policy
        .snp
        .platforms
        .iter_mut()
        .filter(|row| row.product == SnpProduct::Milan)
    {
        row.min_reported_tcb.snp = 30;
        row.up_to_date_tcb.as_mut().unwrap().snp = 30;
    }
    assert_eq!(
        crate::snp::verify_quote(REPORT, &collateral, &policy.snp, NOW, false).err(),
        Some(crate::VerifyError::PolicyRejected)
    );
}

#[test]
fn a_b1_row_at_the_reports_own_level_admits_it_by_the_minimum_of_its_stepping() {
    let mut policy = policy();
    // The B2 row names another minimum, which is not this stepping's.
    at_report_level(&mut policy, 1);
    let verified = crate::snp::verify_quote(REPORT, &collateral(), &policy, NOW, false).unwrap();
    assert_eq!(
        (verified.product, verified.tcb_status),
        (SnpProduct::Milan, "UpToDate")
    );
    // A Milan row for every stepping applies to this report as well: with
    // another minimum, the policy names two minimums for its product and
    // stepping and admits no report of them.
    let mut every = milan(&policy, 1);
    every.stepping = None;
    let mut other = every.clone();
    other.up_to_date_tcb.as_mut().unwrap().microcode += 1;
    for (row, expected) in [(every, 0), (other, POLICY)] {
        let mut policy = policy.clone();
        policy.platforms.push(row);
        assert_eq!(verify(&policy), expected);
    }
}

#[test]
fn a_b2_report_is_judged_by_the_b2_row_and_never_by_the_b1_row() {
    let policy = policy();
    let (b1, b2) = (milan(&policy, 1), milan(&policy, 2));
    // A Milan-X report at the B2 levels: admitted by the B2 row, UpToDate.
    let milan_x = report(0x1e, 0x47, 2);
    assert_eq!(check(&milan_x, &b2), 0);
    assert_eq!(crate::snp::tcb_status(&milan_x, &b2), Ok("UpToDate"));
    assert!(!host_refused(&milan_x, &[&b1, &b2]));
    // The B1 row is not its row: it neither admits it nor refuses its host.
    assert_eq!(check(&milan_x, &b1), POLICY);
    assert!(!host_refused(&milan_x, &[&b1]));
    assert_eq!(check(&report(0x1e, 0xde, 2), &b1), POLICY);
    // As this stepping's row, the B1 row would refuse its microcode 0x47.
    let mut b1_for_b2 = b1.clone();
    b1_for_b2.stepping = Some(2);
    assert_eq!(check(&milan_x, &b1_for_b2), POLICY);
    assert!(host_refused(&milan_x, &[&b1_for_b2]));
    assert_eq!(check(&report(0x1e, 0xde, 2), &b1_for_b2), 0);
}

#[test]
fn a_b2_report_below_the_b2_row_is_a_host_refusal() {
    let policy = policy();
    let (b1, b2) = (milan(&policy, 1), milan(&policy, 2));
    for below in [report(0x1b, 0x47, 2), report(0x1c, 0x46, 2)] {
        assert_eq!(check(&below, &b2), POLICY);
        assert!(host_refused(&below, &[&b1, &b2]));
        assert!(host_refused(&below, &[&b2]));
        assert!(!host_refused(&below, &[&b1]));
    }
}

#[test]
fn a_b1_report_below_microcode_0xde_is_refused_although_it_meets_the_b2_floor() {
    let policy = policy();
    let (b1, b2) = (milan(&policy, 1), milan(&policy, 2));
    let below = report(0x1e, 0xd0, 1);
    assert_eq!(check(&below, &b1), POLICY);
    assert_eq!(check(&below, &b2), POLICY);
    assert!(host_refused(&below, &[&b1, &b2]));
    // Only its stepping keeps the B2 row's lower floor from admitting it.
    let mut b2_for_every = b2.clone();
    b2_for_every.stepping = None;
    assert_eq!(check(&below, &b2_for_every), 0);
}

#[test]
fn a_report_of_version_2_matches_no_row_that_names_a_stepping() {
    // The genuine sev8 Milan report version 2 carries no CPUID; its fixture row
    // admits it, at a time within its chain's CRL.
    const SEV8_REPORT: &[u8] =
        include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/report_milan.bin");
    const SEV8_NOW: u64 = 1_793_318_400;
    let report = AttestationReport::from_bytes(SEV8_REPORT).unwrap();
    assert_eq!(
        (report.version, report.cpuid_fam_id, report.cpuid_step),
        (2, None, None)
    );
    let policy: SnpPolicy = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/sev8/milan_policy.json"
    ))
    .unwrap();
    let row = &policy.platforms[0];
    assert!(crate::snp_row_applies(&report, row));
    assert_eq!(check(&report, row), 0);
    for stepping in [0, 1, 2] {
        let named = SnpPlatformPolicy {
            stepping: Some(stepping),
            ..row.clone()
        };
        assert!(!crate::snp_row_applies(&report, &named));
        assert_eq!(check(&report, &named), POLICY);
    }
    // Through the full platform stage: neither a Milan row of a stepping nor a
    // Turin row is a row of this report, so the other minimum that each names
    // leaves its admission alone.
    let collateral = SnpCollateral {
        ark_der: include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der")
            .to_vec(),
        intermediate_der: include_bytes!(
            "../../../../tests/tee-verifier/fixtures/sev8/ask_milan.der"
        )
        .to_vec(),
        vek_der: include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/vcek_milan.der")
            .to_vec(),
        crls_der: vec![include_bytes!(
            "../../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der"
        )
        .to_vec()],
    };
    let mut stepping = row.clone();
    stepping.stepping = Some(1);
    stepping.up_to_date_tcb.as_mut().unwrap().microcode += 1;
    let mut turin = stepping.clone();
    turin.stepping = None;
    turin.product = SnpProduct::Turin;
    turin.min_reported_tcb.fmc = Some(0);
    turin.up_to_date_tcb.as_mut().unwrap().fmc = Some(0);
    for other in [stepping, turin] {
        let mut policy = policy.clone();
        policy.platforms.push(other);
        let verified =
            crate::snp::verify_quote(SEV8_REPORT, &collateral, &policy, SEV8_NOW, false).unwrap();
        assert_eq!(verified.tcb_status, "UpToDate");
    }
}

#[test]
fn a_report_whose_cpuid_names_no_product_of_the_row_matches_no_row() {
    let policy = policy();
    let (b1, b2) = (milan(&policy, 1), milan(&policy, 2));
    let mut every = b1.clone();
    every.stepping = None;
    let turin = policy
        .platforms
        .iter()
        .find(|row| row.product == SnpProduct::Turin)
        .unwrap();
    let b1_report = report(0x1e, 0xde, 1);
    assert!(crate::snp_row_applies(&b1_report, &b1));
    assert!(crate::snp_row_applies(&b1_report, &every));
    assert!(!crate::snp_row_applies(&b1_report, &b2));
    assert!(!crate::snp_row_applies(&b1_report, turin));
    // Family 0x19 model 0x30 is no processor that the pinned sev identifies;
    // family 0x1A model 0x02 is a Turin.
    for (family, model) in [(0x19, 0x30), (0x1a, 0x02)] {
        let mut other = b1_report;
        other.cpuid_fam_id = Some(family);
        other.cpuid_mod_id = Some(model);
        for row in [&b1, &b2, &every] {
            assert!(!crate::snp_row_applies(&other, row));
            assert_eq!(check(&other, row), POLICY);
        }
        assert_eq!(crate::snp_row_applies(&other, turin), family == 0x1a);
    }
}

/// The cached path, from prepared and from restored collateral, judges the B1
/// report of server 27799 by the rows of its stepping, as the full path does:
/// refused by the owner's rows, admitted by the B1 row at the report's level,
/// never admitted by the B2 row at that level, and refused when a row for every
/// stepping names another minimum.
#[test]
fn the_cached_path_judges_the_b1_report_by_the_rows_of_its_stepping() {
    let owner = policy();
    let mut b1 = owner.clone();
    at_report_level(&mut b1, 1);
    // A B1 floor above the report refuses it, whatever the B2 row admits.
    let mut raised = owner.clone();
    for row in raised
        .platforms
        .iter_mut()
        .filter(|row| row.stepping == Some(1))
    {
        row.min_reported_tcb.snp = 0x1e;
        row.up_to_date_tcb.as_mut().unwrap().snp = 0x1e;
    }
    let mut b2 = raised.clone();
    at_report_level(&mut b2, 2);
    let mut every = b1.clone();
    let mut row = milan(&b1, 1);
    row.stepping = None;
    row.up_to_date_tcb.as_mut().unwrap().microcode += 1;
    every.platforms.push(row);
    for (index, (policy, expected)) in [
        (owner, 0),
        (raised, POLICY),
        (b1, 0),
        (b2, POLICY),
        (every, POLICY),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(verify(&policy), expected, "case {index}");
        let prepared = crate::snp::prepare_collateral(&collateral(), &policy, NOW).unwrap();
        let snapshot = crate::snp::encode_collateral_snapshot(&prepared).unwrap();
        let restored = crate::snp::restore_collateral_snapshot(&snapshot, &policy, NOW).unwrap();
        for prepared in [&prepared, &restored] {
            let cached = crate::snp::verify_quote_cached(REPORT, prepared, &policy, NOW, false);
            assert_eq!(
                cached.err().map_or(0, |error| error as u16),
                expected,
                "case {index}"
            );
        }
    }
}

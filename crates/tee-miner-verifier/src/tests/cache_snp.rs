//! Real SNP collateral cache stages. Trusted snapshot restoration is conditional
//! on the public caller-state/hash guards, not a submitter authentication API.
use crate::{snp, SnpCollateral, SnpKeyType, SnpPolicy, SnpProduct, VerifyError};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sev::parser::ByteParser;

const NOW: u64 = 1_793_318_400;
const EXPIRES: u64 = 1_796_778_000;
const REPORT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/dstack/snp_v3_report.bin");

fn input() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap()
}
fn collateral() -> SnpCollateral {
    serde_json::from_value(input()["submission"]["collateral"]["data"].clone()).unwrap()
}
fn policy() -> SnpPolicy {
    serde_json::from_value(input()["policy"]["snp"].clone()).unwrap()
}
fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/cache_snp_vectors.json"
    ))
    .unwrap()
}
fn snapshot() -> Vec<u8> {
    vectors()["snapshot_utf8"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec()
}
fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("invalid SNP snapshot/report or forbidden current policy accepted"),
    }
}
fn exact_facts(verified: &snp::VerifiedSnp) {
    assert_eq!(verified.report.to_bytes().unwrap().as_slice(), REPORT);
    assert_eq!(verified.product, SnpProduct::Milan);
    assert_eq!(verified.key_type, SnpKeyType::Vcek);
    assert_eq!(verified.collateral_expires_at, EXPIRES);
}

#[test]
#[allow(
    clippy::type_complexity,
    reason = "Explicit types freeze the private SNP cache-stage seam."
)]
fn private_snp_preparation_restore_and_warm_signatures_are_exact() {
    let _: fn(&SnpCollateral, &SnpPolicy, u64) -> Result<snp::PreparedSnpCollateral, VerifyError> =
        snp::prepare_collateral;
    let _: fn(&snp::PreparedSnpCollateral) -> Result<Vec<u8>, VerifyError> =
        snp::encode_collateral_snapshot;
    let _: fn(&[u8], &SnpPolicy, u64) -> Result<snp::PreparedSnpCollateral, VerifyError> =
        snp::restore_collateral_snapshot;
    let _: fn(
        &[u8],
        &snp::PreparedSnpCollateral,
        &SnpPolicy,
        u64,
        bool,
    ) -> Result<snp::VerifiedSnp, VerifyError> = snp::verify_quote_cached;
}

#[test]
fn genuine_snp_factory_restore_and_warm_match_fixed_snapshot_and_cold_facts() {
    let policy = policy();
    let prepared = snp::prepare_collateral(&collateral(), &policy, NOW).unwrap();
    assert_eq!(
        snp::encode_collateral_snapshot(&prepared).unwrap(),
        snapshot()
    );
    let restored = snp::restore_collateral_snapshot(&snapshot(), &policy, NOW).unwrap();
    assert_eq!(
        snp::encode_collateral_snapshot(&restored).unwrap(),
        snapshot()
    );
    exact_facts(&snp::verify_quote(REPORT, &collateral(), &policy, NOW, false).unwrap());
    exact_facts(&snp::verify_quote_cached(REPORT, &prepared, &policy, NOW, false).unwrap());
    exact_facts(&snp::verify_quote_cached(REPORT, &restored, &policy, NOW, false).unwrap());
    // The complete public cache preimage is independently fixed too; it is
    // manufacturer-collateral material, never a successful miner admission.
    let call: crate::CollateralPreparationCall = serde_json::from_value(input()).unwrap();
    let public = crate::prepare_call(&call, NOW).unwrap();
    let expected = vectors();
    assert_eq!(
        public.cache,
        expected["cache_utf8"].as_str().unwrap().as_bytes()
    );
    assert_eq!(
        hex::encode(public.cache_hash),
        expected["cache_hash"].as_str().unwrap()
    );
}

#[test]
fn factory_ignores_report_decisions_but_never_skips_manufacturer_authority() {
    let mut denied = policy();
    denied.platforms[0].vmpl = 1;
    denied.platforms[0].allowed_report_versions.clear();
    denied.platforms[0].min_reported_tcb.bootloader = u8::MAX;
    let prepared = snp::prepare_collateral(&collateral(), &denied, NOW).unwrap();
    assert_eq!(
        snp::encode_collateral_snapshot(&prepared).unwrap(),
        snapshot()
    );
    assert_eq!(
        code(snp::verify_quote_cached(
            REPORT, &prepared, &denied, NOW, false
        )),
        9
    );
    assert_eq!(
        code(snp::prepare_collateral(
            &collateral(),
            &SnpPolicy {
                uki: Vec::new(),
                platforms: vec![]
            },
            NOW
        )),
        9
    );
    let mut wrong_root = policy();
    wrong_root.platforms[0].ark_sha256[0] ^= 1;
    assert_eq!(
        code(snp::prepare_collateral(&collateral(), &wrong_root, NOW)),
        8
    );
    let mut no_crl = collateral();
    no_crl.crls_der.clear();
    assert_eq!(code(snp::prepare_collateral(&no_crl, &policy(), NOW)), 8);
    assert_eq!(
        code(snp::prepare_collateral(&collateral(), &policy(), EXPIRES)),
        8
    );
}

#[test]
fn restored_and_already_prepared_objects_recheck_the_interval_on_every_report() {
    let policy = policy();
    let prepared = snp::prepare_collateral(&collateral(), &policy, NOW).unwrap();
    let restored = snp::restore_collateral_snapshot(&snapshot(), &policy, NOW).unwrap();
    for now in [NOW - 1, EXPIRES, EXPIRES + 1] {
        assert_eq!(
            code(snp::restore_collateral_snapshot(&snapshot(), &policy, now)),
            8
        );
        assert_eq!(
            code(snp::verify_quote_cached(
                REPORT, &prepared, &policy, now, false
            )),
            8
        );
        assert_eq!(
            code(snp::verify_quote_cached(
                REPORT, &restored, &policy, now, false
            )),
            8
        );
    }
    exact_facts(&snp::verify_quote_cached(REPORT, &prepared, &policy, EXPIRES - 1, false).unwrap());
}

#[test]
fn every_warm_report_still_authenticates_raw_bytes_and_the_actual_endorsement_key() {
    let policy = policy();
    let prepared = snp::prepare_collateral(&collateral(), &policy, NOW).unwrap();
    for offset in [0x50, 0x90, 0x3a, 0x2a0, 0x2a0 + 48] {
        let mut raw = REPORT.to_vec();
        raw[offset] ^= 1;
        assert_eq!(
            code(snp::verify_quote_cached(
                &raw, &prepared, &policy, NOW, false
            )),
            8
        );
    }
    let mut trailing = REPORT.to_vec();
    trailing.push(0);
    assert_eq!(
        code(snp::verify_quote_cached(
            &trailing, &prepared, &policy, NOW, false
        )),
        8
    );
    assert_eq!(
        code(snp::verify_quote_cached(
            &REPORT[..REPORT.len() - 1],
            &prepared,
            &policy,
            NOW,
            false
        )),
        8
    );
    // This other genuine Milan report has a different endorsement key. It may
    // not inherit this authenticated VEK merely because its product matches.
    let different_key =
        include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/report_milan.bin");
    assert_eq!(
        code(snp::verify_quote_cached(
            different_key,
            &prepared,
            &policy,
            NOW,
            false
        )),
        8
    );
}

#[test]
fn warm_calls_reapply_each_current_report_floor_vmpl_and_version_decision() {
    let prepared = snp::prepare_collateral(&collateral(), &policy(), NOW).unwrap();
    for field in 0..6 {
        let mut denied = policy();
        let row = &mut denied.platforms[0];
        match field {
            0 => row.vmpl = 1,
            1 => row.allowed_report_versions = vec![2],
            2 => row.min_reported_tcb.bootloader = u8::MAX,
            3 => row.min_reported_tcb.tee = u8::MAX,
            4 => row.min_reported_tcb.snp = u8::MAX,
            5 => row.min_reported_tcb.microcode = u8::MAX,
            _ => unreachable!(),
        }
        assert_eq!(
            code(snp::verify_quote_cached(
                REPORT, &prepared, &denied, NOW, false
            )),
            9,
            "report decision {field}"
        );
    }
}

#[test]
fn snapshot_parser_rejects_malformed_version_bounds_and_untrusted_extra_facts() {
    let original = String::from_utf8(snapshot()).unwrap();
    for raw in [
        Vec::new(),
        b"not json".to_vec(),
        format!("{original} trailing").into_bytes(),
        format!("{{\"v\":1,{}", &original[1..]).into_bytes(),
    ] {
        assert_eq!(
            code(snp::restore_collateral_snapshot(&raw, &policy(), NOW)),
            1
        );
    }
    for name in [
        "report",
        "report_data",
        "measurement",
        "chip_id",
        "signature_valid",
    ] {
        let mut value: Value = serde_json::from_str(&original).unwrap();
        value[name] = json!(true);
        assert_eq!(
            code(snp::restore_collateral_snapshot(
                &serde_json::to_vec(&value).unwrap(),
                &policy(),
                NOW
            )),
            1
        );
    }
    let mut value: Value = serde_json::from_str(&original).unwrap();
    value["v"] = json!(2);
    assert_eq!(
        code(snp::restore_collateral_snapshot(
            &serde_json::to_vec(&value).unwrap(),
            &policy(),
            NOW
        )),
        3
    );
    assert_eq!(
        code(snp::restore_collateral_snapshot(
            &vec![b'!'; crate::MAX_CACHE_BYTES + 1],
            &policy(),
            NOW
        )),
        2
    );
    value["v"] = json!(1);
    value["vek_der"] = json!(STANDARD.encode(vec![0; crate::MAX_CERT_BYTES + 1]));
    assert_eq!(
        code(snp::restore_collateral_snapshot(
            &serde_json::to_vec(&value).unwrap(),
            &policy(),
            NOW
        )),
        2
    );
}

#[test]
fn restore_checks_current_root_rows_and_cannot_relabel_the_authenticated_leaf() {
    let mut wrong_root = policy();
    wrong_root.platforms[0].ark_sha256[0] ^= 1;
    assert_eq!(
        code(snp::restore_collateral_snapshot(
            &snapshot(),
            &wrong_root,
            NOW
        )),
        8
    );
    assert_eq!(
        code(snp::restore_collateral_snapshot(
            &snapshot(),
            &SnpPolicy {
                uki: Vec::new(),
                platforms: vec![]
            },
            NOW
        )),
        9
    );
    for field in ["product", "key_type", "vek_der"] {
        let mut value: Value = serde_json::from_slice(&snapshot()).unwrap();
        let mut selected = policy();
        match field {
            "product" => {
                value[field] = json!("genoa");
                selected.platforms[0].product = SnpProduct::Genoa;
            }
            "key_type" => {
                value[field] = json!("vlek");
                selected.platforms[0].key_type = SnpKeyType::Vlek;
            }
            "vek_der" => value[field] = json!("AA=="),
            _ => unreachable!(),
        }
        assert_eq!(
            code(snp::restore_collateral_snapshot(
                &serde_json::to_vec(&value).unwrap(),
                &selected,
                NOW
            )),
            8,
            "leaf/profile mutation {field}"
        );
    }
}

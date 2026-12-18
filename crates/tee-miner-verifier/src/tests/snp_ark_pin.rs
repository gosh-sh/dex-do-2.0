//! The caller-authorized exact ARK pin supplies root authority; changing only
//! the root's self-signature must not alter issuer, CRL or report authentication.
use super::*;
use serde_json::Value;

const NOW: u64 = 1_793_318_400;
const REPORT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/dstack/snp_v3_report.bin");

fn inputs() -> (SnpCollateral, SnpPolicy) {
    let value: Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/cache_preparation_call.json"
    ))
    .unwrap();
    (
        serde_json::from_value(value["submission"]["collateral"]["data"].clone()).unwrap(),
        serde_json::from_value(value["policy"]["snp"].clone()).unwrap(),
    )
}

fn mutate_certificate_signature(der: &mut [u8]) {
    let before = X509Certificate::from_der(der).unwrap();
    *der.last_mut().unwrap() ^= 1;
    let after = X509Certificate::from_der(der).unwrap();
    assert_eq!(before.tbs_certificate, after.tbs_certificate);
    assert_eq!(before.signature_algorithm, after.signature_algorithm);
    assert_ne!(before.signature, after.signature);
    assert_eq!(after.to_der().unwrap().as_slice(), &*der);
}

fn repin_changed_signature(collateral: &mut SnpCollateral, policy: &mut SnpPolicy) {
    mutate_certificate_signature(&mut collateral.ark_der);
    // This is an independently authorized test caller's exact root pin, never
    // a policy accepted from the evidence submitter.
    policy.platforms[0].ark_sha256 = Sha256::digest(&collateral.ark_der).into();
}

fn invalid<T>(result: Result<T, VerifyError>) {
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("unauthenticated SNP input accepted"),
    };
    assert_eq!(error, VerifyError::InvalidSnpEvidence);
    assert_eq!(error as u16, 8);
}

fn same_facts(actual: &VerifiedSnp, expected: &VerifiedSnp) {
    assert_eq!(
        actual.report.to_bytes().unwrap(),
        expected.report.to_bytes().unwrap()
    );
    assert_eq!(actual.product, expected.product);
    assert_eq!(actual.key_type, expected.key_type);
    assert_eq!(actual.collateral_expires_at, expected.collateral_expires_at);
}

#[test]
fn one_byte_ark_signature_change_is_rejected_by_the_original_policy_pin() {
    let (mut collateral, policy) = inputs();
    mutate_certificate_signature(&mut collateral.ark_der);
    assert_ne!(
        <[u8; 32]>::from(Sha256::digest(&collateral.ark_der)),
        policy.platforms[0].ark_sha256
    );
    invalid(prepare_collateral(&collateral, &policy, NOW));
    invalid(verify_quote(REPORT, &collateral, &policy, NOW, false));
}

#[test]
fn caller_repinned_ark_signature_preserves_issuer_crl_and_report_facts() {
    let (original, original_policy) = inputs();
    let (mut changed, mut policy) = inputs();
    repin_changed_signature(&mut changed, &mut policy);
    assert_eq!(
        original
            .ark_der
            .iter()
            .zip(&changed.ark_der)
            .filter(|(a, b)| a != b)
            .count(),
        1
    );
    let original_ark = Certificate::from_der(&original.ark_der).unwrap();
    let ark = Certificate::from_der(&changed.ark_der).unwrap();
    let intermediate = Certificate::from_der(&changed.intermediate_der).unwrap();
    let vek = Certificate::from_der(&changed.vek_der).unwrap();
    (&original_ark, &original_ark).verify().unwrap();
    assert!((&ark, &ark).verify().is_err());
    let legacy = sev::certs::snp::Chain::from((&intermediate, &ark, &vek));
    assert!((&legacy).verify().is_err());
    (&ark, &intermediate).verify().unwrap();
    (&intermediate, &vek).verify().unwrap();
    let original_ark = parse_certificate(&original.ark_der, NOW).unwrap();
    let changed_ark = parse_certificate(&changed.ark_der, NOW).unwrap();
    let intermediate_x509 = parse_certificate(&changed.intermediate_der, NOW).unwrap();
    for crl in &changed.crls_der {
        assert_eq!(
            verify_ark_crl(crl, &changed_ark, &intermediate_x509, NOW).unwrap(),
            verify_ark_crl(crl, &original_ark, &intermediate_x509, NOW).unwrap()
        );
    }
    let expected = verify_quote(REPORT, &original, &original_policy, NOW, false).unwrap();
    let original_prepared = prepare_collateral(&original, &original_policy, NOW).unwrap();
    let prepared = prepare_collateral(&changed, &policy, NOW).unwrap();
    let mut expected_snapshot: Value =
        serde_json::from_slice(&encode_collateral_snapshot(&original_prepared).unwrap()).unwrap();
    expected_snapshot["ark_sha256"] = Value::String(hex::encode(policy.platforms[0].ark_sha256));
    assert_eq!(
        serde_json::from_slice::<Value>(&encode_collateral_snapshot(&prepared).unwrap()).unwrap(),
        expected_snapshot
    );
    same_facts(
        &verify_quote(REPORT, &changed, &policy, NOW, false).unwrap(),
        &expected,
    );
    same_facts(
        &verify_quote_cached(REPORT, &prepared, &policy, NOW, false).unwrap(),
        &expected,
    );
    policy.platforms[0].vmpl = 1;
    assert_eq!(
        verify_quote(REPORT, &changed, &policy, NOW, false).err(),
        Some(POLICY)
    );
    assert_eq!(
        verify_quote_cached(REPORT, &prepared, &policy, NOW, false).err(),
        Some(POLICY)
    );
}

#[test]
fn caller_repinned_root_still_requires_each_issuer_crl_and_report_signature() {
    for target in ["intermediate", "vek", "crl"] {
        let (mut collateral, mut policy) = inputs();
        repin_changed_signature(&mut collateral, &mut policy);
        match target {
            "intermediate" => mutate_certificate_signature(&mut collateral.intermediate_der),
            "vek" => mutate_certificate_signature(&mut collateral.vek_der),
            "crl" => *collateral.crls_der[0].last_mut().unwrap() ^= 1,
            _ => unreachable!(),
        }
        invalid(prepare_collateral(&collateral, &policy, NOW));
        invalid(verify_quote(REPORT, &collateral, &policy, NOW, false));
    }
    let (mut collateral, mut policy) = inputs();
    repin_changed_signature(&mut collateral, &mut policy);
    let prepared = prepare_collateral(&collateral, &policy, NOW).unwrap();
    let mut report = REPORT.to_vec();
    report[0x2a0] ^= 1;
    invalid(verify_quote(&report, &collateral, &policy, NOW, false));
    invalid(verify_quote_cached(&report, &prepared, &policy, NOW, false));
}

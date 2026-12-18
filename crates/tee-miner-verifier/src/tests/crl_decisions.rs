//! Pure post-authentication revocation decisions. Modified decoded CRLs are
//! synthetic unit inputs with invalid original signatures, never AMD positives.
use crate::VerifyError;
use der::Decode;
use x509_cert::{
    crl::{CertificateList, RevokedCert},
    Certificate,
};

fn crl() -> CertificateList {
    CertificateList::from_der(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der"
    ))
    .unwrap()
}
fn intermediate() -> Certificate {
    Certificate::from_der(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/sev8/ask_milan.der"
    ))
    .unwrap()
}
fn leaf() -> Certificate {
    Certificate::from_der(super::MILAN_VCEK).unwrap()
}
fn entry(crl: &CertificateList, certificate: &Certificate) -> RevokedCert {
    RevokedCert {
        serial_number: certificate.tbs_certificate.serial_number.clone(),
        revocation_date: crl.tbs_cert_list.this_update,
        crl_entry_extensions: None,
    }
}
fn rejected(result: Result<(), VerifyError>) {
    match result {
        Err(error) => assert_eq!(error as u16, 8),
        Ok(()) => panic!("revoked or wrong-issuer intermediate admitted"),
    }
}

#[test]
fn authenticated_issuer_matching_intermediate_serial_is_rejected_in_either_entry_order() {
    let original = crl();
    let intermediate = intermediate();
    assert!(crate::snp::check_crl_revocations(&original, &intermediate).is_ok());
    for first in [false, true] {
        let mut changed = original.clone();
        let unrelated = entry(&changed, &leaf());
        let revoked = entry(&changed, &intermediate);
        changed.tbs_cert_list.revoked_certificates = Some(if first {
            vec![revoked, unrelated]
        } else {
            vec![unrelated, revoked]
        });
        rejected(crate::snp::check_crl_revocations(&changed, &intermediate));
    }
}

#[test]
fn leaf_serial_in_ark_crl_namespace_does_not_revoke_a_different_intermediate_serial() {
    let mut changed = crl();
    let intermediate = intermediate();
    assert_ne!(
        intermediate.tbs_certificate.serial_number,
        leaf().tbs_certificate.serial_number
    );
    changed.tbs_cert_list.revoked_certificates = Some(vec![entry(&changed, &leaf())]);
    assert!(crate::snp::check_crl_revocations(&changed, &intermediate).is_ok());
}

#[test]
fn issuer_mismatch_never_confers_revocation_authority() {
    let mut changed = crl();
    let intermediate = intermediate();
    changed.tbs_cert_list.issuer = leaf().tbs_certificate.subject;
    rejected(crate::snp::check_crl_revocations(&changed, &intermediate));
}

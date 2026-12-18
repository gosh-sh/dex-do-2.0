//! Genuine manufacturer certificate-profile regressions. Neither a chain-role
//! check nor a product selector qualifies a VLEK/Turin report or full admission.
use crate::{SnpKeyType, SnpProduct, VerifyError};
use der::Decode;
use x509_cert::Certificate;

fn ark() -> Certificate {
    Certificate::from_der(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der"
    ))
    .unwrap()
}

fn rejected(result: Result<(), VerifyError>) {
    match result {
        Err(error) => assert_eq!(error as u16, 8),
        Ok(()) => panic!("wrong CA role/product/key-kind profile accepted"),
    }
}

#[test]
fn authentic_amd_asvk_milan_has_its_generation_qualified_name() {
    // The actual ARK->ASVK signature is independently checked with OpenSSL;
    // this helper checks the same real profile used by the product wrapper.
    let asvk = Certificate::from_der(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/sev8/asvk_milan.der"
    ))
    .unwrap();
    assert!(
        crate::snp::check_ca_profile(&ark(), &asvk, SnpProduct::Milan, SnpKeyType::Vlek).is_ok()
    );
    rejected(crate::snp::check_ca_profile(
        &ark(),
        &asvk,
        SnpProduct::Milan,
        SnpKeyType::Vcek,
    ));
    rejected(crate::snp::check_ca_profile(
        &ark(),
        &asvk,
        SnpProduct::Genoa,
        SnpKeyType::Vlek,
    ));
    let ask = Certificate::from_der(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/sev8/ask_milan.der"
    ))
    .unwrap();
    assert!(
        crate::snp::check_ca_profile(&ark(), &ask, SnpProduct::Milan, SnpKeyType::Vcek).is_ok()
    );
    rejected(crate::snp::check_ca_profile(
        &ark(),
        &ask,
        SnpProduct::Milan,
        SnpKeyType::Vlek,
    ));
}

#[test]
fn genuine_turin_product_name_does_not_require_a_stepping_suffix() {
    let turin = Certificate::from_der(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/sev8/vcek_turin.der"
    ))
    .unwrap();
    let product = match crate::snp::certificate_product(&turin) {
        Ok(product) => product,
        Err(error) => panic!("genuine Turin product rejected:{}", error as u16),
    };
    assert_eq!(serde_json::to_value(product).unwrap(), "turin");
    let milan = Certificate::from_der(super::MILAN_VCEK).unwrap();
    let product = match crate::snp::certificate_product(&milan) {
        Ok(product) => product,
        Err(error) => panic!("genuine Milan product rejected:{}", error as u16),
    };
    assert_eq!(serde_json::to_value(product).unwrap(), "milan");
}

#[test]
fn masked_report_identity_is_not_replaced_by_the_certificate_hwid() {
    // Synthetic decoded metadata decisions only: the modified report has no
    // valid signature and is never a full verifier or masked-hardware positive.
    use sev::{firmware::guest::AttestationReport, parser::ByteParser};
    let certificate = Certificate::from_der(super::MILAN_VCEK).unwrap();
    let mut report = AttestationReport::from_bytes(super::MILAN_REPORT).unwrap();
    assert!(crate::snp::check_certificate_report_binding(
        &certificate,
        &report,
        SnpProduct::Milan,
        SnpKeyType::Vcek
    )
    .is_ok());
    report.chip_id[0] ^= 1;
    rejected(crate::snp::check_certificate_report_binding(
        &certificate,
        &report,
        SnpProduct::Milan,
        SnpKeyType::Vcek,
    ));
    report.chip_id = [0; 64];
    assert!(crate::snp::check_certificate_report_binding(
        &certificate,
        &report,
        SnpProduct::Milan,
        SnpKeyType::Vcek
    )
    .is_ok());
    assert_eq!(report.chip_id, [0; 64]);
    let permit_zero = crate::ProviderPolicy::B {
        tdx_ppid_sha256: vec![],
        snp_chip_ids: vec![[0; 64]],
    };
    let identity = crate::HardwareIdentity::Snp {
        chip_id: report.chip_id,
        key_type: SnpKeyType::Vcek,
    };
    match crate::check_provider(&identity, &permit_zero) {
        Err(error) => assert_eq!(error as u16, 12),
        Ok(()) => panic!("provider B admitted a masked hardware identity"),
    }
}

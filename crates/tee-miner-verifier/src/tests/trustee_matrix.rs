//! Authentic Trustee captures extend platform-stage coverage only. Their
//! REPORT_DATA and launch inputs do not establish miner or dstack admission.
use crate::{
    SnpCollateral, SnpKeyType, SnpPlatformPolicy, SnpPolicy, SnpProduct, SnpTcb, VerifyError,
};
use der::Decode;
use sev::{
    certs::snp::{Certificate, Chain, Verifiable},
    firmware::guest::AttestationReport,
    parser::ByteParser,
};
use x509_cert::{crl::CertificateList, Certificate as X509Certificate};

const NOW: u64 = 1_793_366_621;
const GENOA_CRL_THIS: u64 = 1_793_082_166;
const GENOA_CRL_NEXT: u64 = 1_796_778_000;
const GENOA_REPORT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/genoa_report.bin");
const GENOA_VCEK: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/genoa_vcek.der");
const GENOA_ARK: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/genoa_ark.der");
const GENOA_ASK: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/genoa_ask.der");
const GENOA_CRL: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/amd_genoa_2026_10_27.crl.der");
const VLEK_REPORT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/milan_vlek_report.bin");
const VLEK: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/milan_vlek.der");
const MILAN_ARK: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der");
const MILAN_ASVK: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/asvk_milan.der");
const MILAN_CRL: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der");

fn genoa_collateral() -> SnpCollateral {
    SnpCollateral {
        ark_der: GENOA_ARK.to_vec(),
        intermediate_der: GENOA_ASK.to_vec(),
        vek_der: GENOA_VCEK.to_vec(),
        crls_der: vec![GENOA_CRL.to_vec()],
    }
}

fn genoa_policy() -> SnpPolicy {
    SnpPolicy {
        uki: Vec::new(),
        platforms: vec![SnpPlatformPolicy {
            product: SnpProduct::Genoa,
            stepping: None,
            key_type: SnpKeyType::Vcek,
            ark_sha256: hex::decode(
                "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
            )
            .unwrap()
            .try_into()
            .unwrap(),
            allowed_report_versions: vec![3],
            vmpl: 0,
            min_reported_tcb: SnpTcb {
                bootloader: 10,
                tee: 0,
                snp: 23,
                microcode: 84,
                fmc: None,
            },
            up_to_date_tcb: Some(SnpTcb {
                bootloader: 10,
                tee: 0,
                snp: 23,
                microcode: 84,
                fmc: None,
            }),
            required_current_mit_vector: 0,
            required_launch_mit_vector: 0,
            required_platform_info: 0,
            guest_policy: None,
        }],
    }
}

fn vlek_policy() -> SnpPolicy {
    SnpPolicy {
        uki: Vec::new(),
        platforms: vec![SnpPlatformPolicy {
            product: SnpProduct::Milan,
            stepping: None,
            key_type: SnpKeyType::Vlek,
            ark_sha256: hex::decode(
                "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
            )
            .unwrap()
            .try_into()
            .unwrap(),
            allowed_report_versions: vec![3],
            vmpl: 1,
            min_reported_tcb: SnpTcb {
                bootloader: 4,
                tee: 0,
                snp: 24,
                microcode: 217,
                fmc: None,
            },
            up_to_date_tcb: Some(SnpTcb {
                bootloader: 4,
                tee: 0,
                snp: 24,
                microcode: 217,
                fmc: None,
            }),
            required_current_mit_vector: 0,
            required_launch_mit_vector: 0,
            required_platform_info: 0,
            guest_policy: None,
        }],
    }
}

fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("forbidden or unauthentic platform evidence accepted"),
    }
}

fn authenticated_vlek_signature() -> AttestationReport {
    // This prescribed chain/signature stage deliberately makes no claim about
    // dates or CRLs. Full verify_quote below must still reject freshness.
    let chain = Chain::from((
        Certificate::from_der(MILAN_ASVK).unwrap(),
        Certificate::from_der(MILAN_ARK).unwrap(),
        Certificate::from_der(VLEK).unwrap(),
    ));
    let key = (&chain)
        .verify()
        .expect("authentic AMD VLEK chain signature");
    crate::snp::verify_report_signature(VLEK_REPORT, key)
        .expect("authentic masked VLEK report signature")
}

#[test]
fn original_genoa_wrapper_contains_the_exact_unmodified_snp_slice() {
    // This checks extraction, not Azure/vTPM/provider authentication.
    let original: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/trustee/original/evidence-genoa.json"
    ))
    .unwrap();
    let hcl: Vec<u8> = original["report"]
        .as_array()
        .unwrap()
        .iter()
        .map(|byte| u8::try_from(byte.as_u64().unwrap()).unwrap())
        .collect();
    assert_eq!(hcl.len(), 2600);
    assert_eq!(&hcl[..4], b"HCLA");
    assert_eq!(&hcl[32..32 + 1184], GENOA_REPORT);
    assert_eq!(
        Certificate::from_pem(original["vcek"].as_str().unwrap().as_bytes())
            .unwrap()
            .to_der()
            .unwrap(),
        GENOA_VCEK
    );
}

#[test]
fn genuine_genoa_v3_full_backend_returns_exact_signed_claims_and_expiry() {
    for now in [GENOA_CRL_THIS, NOW, GENOA_CRL_NEXT - 1] {
        let verified = crate::snp::verify_quote(
            GENOA_REPORT,
            &genoa_collateral(),
            &genoa_policy(),
            now,
            false,
        )
        .expect("genuine Genoa backend capture");
        assert_eq!(verified.product, SnpProduct::Genoa);
        assert_eq!(verified.key_type, SnpKeyType::Vcek);
        assert_eq!(verified.collateral_expires_at, GENOA_CRL_NEXT);
        let report = verified.report;
        assert_eq!(report.to_bytes().unwrap().as_slice(), GENOA_REPORT);
        assert_eq!(report.version, 3);
        assert_eq!(report.vmpl, 0);
        assert_eq!(report.key_info.signing_key(), 0);
        assert_eq!(report.cpuid_fam_id, Some(25));
        assert_eq!(report.cpuid_mod_id, Some(17));
        assert_eq!(hex::encode(report.chip_id), "0506ffba875e939c2729d20c74eb72b4c5ba6bf7ea1faaa640141f12c6d64782fb487f68ce69dcd021e914cc0d9244327bc121f0242d6470903ad1d4aaea4ad1");
        assert_eq!(hex::encode(report.report_data), "b581f12e29a2d7d64e5e0b738d563879a78b51c644d0fa0cce02b48699f6bf5f0000000000000000000000000000000000000000000000000000000000000000");
        assert_eq!(hex::encode(report.measurement), "f57dc09a507c6ecd82369bffb600f0003792f4d99bc26e985ec0c266fc34faf3706faf814c9e61065768a6ff917c89ae");
        assert_eq!(report.host_data, [0; 32]);
        for tcb in [
            report.current_tcb,
            report.reported_tcb,
            report.committed_tcb,
            report.launch_tcb,
        ] {
            assert_eq!(
                (tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode, tcb.fmc),
                (10, 0, 23, 84, None)
            );
        }
        assert_eq!(verified.tcb_status, "UpToDate");
    }
}

#[test]
fn genoa_nonempty_ark_crl_keeps_revocation_in_the_intermediate_issuer_scope() {
    // The positive backend test authenticates this exact CRL and selected ASK.
    // Its real revoked serial is not the selected ASK, nor the VCEK serial.
    let crl = CertificateList::from_der(GENOA_CRL).unwrap();
    let ask = X509Certificate::from_der(GENOA_ASK).unwrap();
    let entries = crl.tbs_cert_list.revoked_certificates.as_ref().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(hex::encode(entries[0].serial_number.as_bytes()), "020001");
    assert_eq!(
        hex::encode(ask.tbs_certificate.serial_number.as_bytes()),
        "020002"
    );
    assert_eq!(crl.tbs_cert_list.issuer, ask.tbs_certificate.issuer);
    assert!(crate::snp::check_crl_revocations(&crl, &ask).is_ok());
}

#[test]
fn genoa_missing_tampered_unrelated_and_outside_window_crls_reject() {
    for now in [GENOA_CRL_THIS - 1, GENOA_CRL_NEXT, GENOA_CRL_NEXT + 1] {
        assert_eq!(
            code(crate::snp::verify_quote(
                GENOA_REPORT,
                &genoa_collateral(),
                &genoa_policy(),
                now,
                false
            )),
            8
        );
    }
    for change in 0..4 {
        let mut collateral = genoa_collateral();
        match change {
            0 => collateral.crls_der.clear(),
            1 => *collateral.crls_der[0].last_mut().unwrap() ^= 1,
            2 => collateral.crls_der = vec![MILAN_CRL.to_vec()],
            3 => collateral.crls_der.push(MILAN_CRL.to_vec()),
            _ => unreachable!(),
        }
        assert_eq!(
            code(crate::snp::verify_quote(
                GENOA_REPORT,
                &collateral,
                &genoa_policy(),
                NOW,
                false
            )),
            8,
            "CRL change {change}"
        );
    }
}

#[test]
fn genoa_root_leaf_and_each_governed_platform_field_remain_mandatory() {
    let mut wrong_pin = genoa_policy();
    wrong_pin.platforms[0].ark_sha256[0] ^= 1;
    assert_eq!(
        code(crate::snp::verify_quote(
            GENOA_REPORT,
            &genoa_collateral(),
            &wrong_pin,
            NOW,
            false
        )),
        8
    );
    let mut tampered_leaf = genoa_collateral();
    *tampered_leaf.vek_der.last_mut().unwrap() ^= 1;
    assert_eq!(
        code(crate::snp::verify_quote(
            GENOA_REPORT,
            &tampered_leaf,
            &genoa_policy(),
            NOW,
            false
        )),
        8
    );
    for change in 0..8 {
        let mut policy = genoa_policy();
        let row = &mut policy.platforms[0];
        match change {
            0 => row.product = SnpProduct::Milan,
            1 => row.key_type = SnpKeyType::Vlek,
            2 => row.vmpl = 1,
            3 => row.allowed_report_versions = vec![2],
            4 => row.min_reported_tcb.bootloader += 1,
            5 => row.min_reported_tcb.tee += 1,
            6 => row.min_reported_tcb.snp += 1,
            7 => row.min_reported_tcb.microcode += 1,
            _ => unreachable!(),
        }
        assert_eq!(
            code(crate::snp::verify_quote(
                GENOA_REPORT,
                &genoa_collateral(),
                &policy,
                NOW,
                false
            )),
            9,
            "governed field {change}"
        );
    }
}

#[test]
fn genuine_masked_milan_vlek_signature_and_certificate_binding_preserve_zero_identity() {
    let report = authenticated_vlek_signature();
    assert_eq!(report.to_bytes().unwrap().as_slice(), VLEK_REPORT);
    assert_eq!(report.version, 3);
    assert_eq!(report.vmpl, 1);
    assert_eq!(report.key_info.signing_key(), 1);
    assert!(!report.key_info.mask_chip_key());
    assert_eq!(report.chip_id, [0; 64]);
    assert_eq!(hex::encode(report.report_data), "819770b7e6ea6df8dd8fd4dd146b073c0bf4f3ce5b0977ecac486e3a05ed1bd54e2a7ac1f5d1ca02e7d7d5ef9f73b8574fd9359e3a480d741a4478e8a7bc27ca");
    assert_eq!(hex::encode(report.measurement), "8922ebbdd00ec2c541f36a6e7a82a8773a7accb451ed67bc94e740dbe92c93c4e8c9af857f5ceeb5a493df2a570d7bf0");
    let certificate = X509Certificate::from_der(VLEK).unwrap();
    assert!(crate::snp::check_ca_profile(
        &X509Certificate::from_der(MILAN_ARK).unwrap(),
        &X509Certificate::from_der(MILAN_ASVK).unwrap(),
        SnpProduct::Milan,
        SnpKeyType::Vlek,
    )
    .is_ok());
    assert!(crate::snp::check_certificate_report_binding(
        &certificate,
        &report,
        SnpProduct::Milan,
        SnpKeyType::Vlek,
    )
    .is_ok());
    assert!(crate::snp::check_report_policy(&report, &vlek_policy().platforms[0]).is_ok());
    assert_eq!(
        certificate
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs(),
        1_765_404_861
    );
}

#[test]
fn real_vlek_expiry_nonoverlapping_crl_vmpl_and_provider_rejections_are_retained() {
    let collateral = SnpCollateral {
        ark_der: MILAN_ARK.to_vec(),
        intermediate_der: MILAN_ASVK.to_vec(),
        vek_der: VLEK.to_vec(),
        crls_der: vec![MILAN_CRL.to_vec()],
    };
    for now in [NOW, 1_748_736_000] {
        assert_eq!(
            code(crate::snp::verify_quote(
                VLEK_REPORT,
                &collateral,
                &vlek_policy(),
                now,
                false
            )),
            8
        );
    }
    let report = authenticated_vlek_signature();
    let mut vmpl0 = vlek_policy().platforms.remove(0);
    vmpl0.vmpl = 0;
    assert_eq!(code(crate::snp::check_report_policy(&report, &vmpl0)), 9);
    // REPORTED_TCB (4, 0, 24, 217) meets the minimum although the vectors differ.
    let mut row = vlek_policy().platforms.remove(0);
    row.up_to_date_tcb = Some(row.min_reported_tcb);
    assert_eq!(crate::snp::tcb_status(&report, &row), Ok("UpToDate"));
    row.up_to_date_tcb = Some(SnpTcb {
        microcode: 220,
        ..row.min_reported_tcb
    });
    assert_eq!(crate::snp::tcb_status(&report, &row), Ok("OutOfDate"));
    assert_eq!(
        code(crate::check_tcb(
            "OutOfDate",
            &[],
            &crate::TcbPolicy { rules: vec![] },
            NOW
        )),
        9
    );
    let identity = crate::HardwareIdentity::Snp {
        chip_id: report.chip_id,
        key_type: SnpKeyType::Vlek,
    };
    assert!(crate::check_provider(&identity, &crate::ProviderPolicy::A).is_ok());
    assert_eq!(
        code(crate::check_provider(
            &identity,
            &crate::ProviderPolicy::B {
                tdx_ppid_sha256: vec![],
                snp_chip_ids: vec![[0; 64]],
            }
        )),
        12
    );
}

#[test]
fn both_genuine_v3_captures_reject_signed_byte_and_signature_storage_mutations() {
    for (original, der) in [(GENOA_REPORT, GENOA_VCEK), (VLEK_REPORT, VLEK)] {
        let vek = Certificate::from_der(der).unwrap();
        crate::snp::verify_report_signature(original, &vek).expect("original report signature");
        for offset in [0x50, 0x90, 0x3a, 0x2a0, 0x2a0 + 48] {
            let mut changed = original.to_vec();
            changed[offset] ^= 1;
            assert_eq!(
                code(crate::snp::verify_report_signature(&changed, &vek)),
                8,
                "signed report mutation at {offset:#x}"
            );
        }
    }
}

/// T section 20.3: the core requires a nonempty `CSP_ID` in the VLEK certificate itself.
#[test]
fn a_vlek_without_a_csp_id_is_refused() {
    use der::Encode;
    let report = authenticated_vlek_signature();
    let genuine = X509Certificate::from_der(VLEK).unwrap();
    let check = |certificate: &X509Certificate| {
        crate::snp::check_certificate_report_binding(
            certificate,
            &report,
            SnpProduct::Milan,
            SnpKeyType::Vlek,
        )
    };
    assert_eq!(check(&genuine), Ok(()));
    let csp_id = der::oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.3704.1.5");
    let changed = |change: &dyn Fn(&mut Vec<x509_cert::ext::Extension>, usize)| {
        let mut certificate = genuine.clone();
        let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
        let at = extensions.iter().position(|e| e.extn_id == csp_id).unwrap();
        change(extensions, at);
        certificate
    };
    let value = |bytes: &[u8]| der::asn1::OctetString::new(bytes).unwrap();
    let another = der::asn1::Ia5StringRef::new("another").unwrap();
    let named = changed(&|e, i| e[i].extn_value = value(&another.to_der().unwrap()));
    assert_eq!(check(&named), Ok(()));
    let absent = changed(&|e, i| {
        e.remove(i);
    });
    // The IA5String of no characters.
    let empty = changed(&|e, i| e[i].extn_value = value(&[0x16, 0]));
    let no_string = changed(&|e, i| e[i].extn_value = value(&[]));
    for certificate in [absent, empty, no_string] {
        assert_eq!(code(check(&certificate)), 8);
    }
}

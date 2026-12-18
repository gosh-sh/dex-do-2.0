//! Compare the report-signature path with sev's original verifier on genuine
//! reports and mutations that preserve report encoding and all pre-checks.
use super::*;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/tee-verifier/fixtures"
);

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}

fn legacy(raw: &[u8], vek: &Certificate, generation: Generation) -> Result<Vec<u8>, u16> {
    let report = AttestationReport::from_bytes_with_generation(raw, generation).unwrap();
    (vek, &report).verify().map_err(|_| INVALID as u16)?;
    Ok(report.to_bytes().unwrap().to_vec())
}

#[test]
fn fixtures_and_single_bit_mutations_match_sev_report_verification() {
    let mut cases = vec![
        (
            "sev8/report_milan.bin",
            "sev8/vcek_milan.der",
            Generation::Milan,
        ),
        (
            "trustee/genoa_report.bin",
            "trustee/genoa_vcek.der",
            Generation::Genoa,
        ),
        (
            "trustee/milan_vlek_report.bin",
            "trustee/milan_vlek.der",
            Generation::Milan,
        ),
    ]
    .into_iter()
    .map(|(report, vek, generation)| (fixture(report), fixture(vek), generation, true))
    .collect::<Vec<_>>();
    for (name, valid) in [
        ("dstack/snp_v3_current.msgpack", true),
        ("dstack/snp_v3_invalid_signature_bound.msgpack", false),
    ] {
        let evidence = crate::evidence::decode_attestation(&fixture(name)).unwrap();
        let crate::evidence::DstackPlatform::Snp { report, .. } = evidence.platform else {
            panic!("expected SNP fixture")
        };
        cases.push((
            report,
            fixture("dstack/snp_v3_vcek.der"),
            Generation::Milan,
            valid,
        ));
    }
    for (raw, der, generation, valid) in cases {
        let vek = Certificate::from_der(&der).unwrap();
        let expected = if valid { Ok(raw.clone()) } else { Err(8) };
        assert_eq!(legacy(&raw, &vek, generation), expected);
        assert_eq!(
            verify_report_signature(&raw, &vek)
                .map(|report| report.to_bytes().unwrap().to_vec())
                .map_err(|error| error as u16),
            expected
        );
        if valid {
            for offset in [0x50, 0x2a0] {
                let mut changed = raw.clone();
                changed[offset] ^= 1;
                assert_eq!(legacy(&changed, &vek, generation), Err(8));
                assert_eq!(
                    verify_report_signature(&changed, &vek).err(),
                    Some(VerifyError::InvalidSnpEvidence)
                );
            }
        }
    }
}

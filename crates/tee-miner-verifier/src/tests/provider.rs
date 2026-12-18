//! Pure provider-membership decisions over presumed authenticated identities.
//! Only production backend verification is allowed to construct admission facts.
use crate::{HardwareIdentity, ProviderPolicy, SnpKeyType, VerifyError};

fn code(result: Result<(), VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(()) => panic!("unapproved identity admitted"),
    }
}

#[test]
fn level_a_still_depends_on_surrounding_authenticity_and_unsupported_levels_never_admit() {
    let identity = HardwareIdentity::Tdx {
        ppid: [0x11; 16],
        fmspc: [0x22; 6],
    };
    assert!(crate::check_provider(&identity, &ProviderPolicy::A).is_ok());
    for policy in [
        ProviderPolicy::UnsupportedC,
        ProviderPolicy::UnsupportedDcea,
    ] {
        assert_eq!(code(crate::check_provider(&identity, &policy)), 3);
    }
}

#[test]
fn provider_b_uses_exact_authenticated_ppid_sha256_not_other_identity_fields() {
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/provider_vector.json"
    ))
    .unwrap();
    let expected = hex::decode(vector["ppid_sha256"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let allowed = ProviderPolicy::B {
        tdx_ppid_sha256: vec![expected],
        snp_chip_ids: vec![],
    };
    assert!(crate::check_provider(
        &HardwareIdentity::Tdx {
            ppid: [0x11; 16],
            fmspc: [0x22; 6]
        },
        &allowed
    )
    .is_ok());
    assert!(crate::check_provider(
        &HardwareIdentity::Tdx {
            ppid: [0x11; 16],
            fmspc: [0x33; 6]
        },
        &allowed
    )
    .is_ok());
    for offset in 0..16 {
        let mut ppid = [0x11; 16];
        ppid[offset] ^= 1;
        assert_eq!(
            code(crate::check_provider(
                &HardwareIdentity::Tdx {
                    ppid,
                    fmspc: [0x22; 6]
                },
                &allowed
            )),
            12
        );
    }
    let empty = ProviderPolicy::B {
        tdx_ppid_sha256: vec![],
        snp_chip_ids: vec![],
    };
    assert_eq!(
        code(crate::check_provider(
            &HardwareIdentity::Tdx {
                ppid: [0x11; 16],
                fmspc: [0x22; 6]
            },
            &empty
        )),
        12
    );
}

#[test]
fn provider_b_rejects_zero_masked_unknown_and_cross_platform_chip_id_membership() {
    for key_type in [SnpKeyType::Vcek, SnpKeyType::Vlek] {
        let allowed = ProviderPolicy::B {
            tdx_ppid_sha256: vec![[0x55; 32]],
            snp_chip_ids: vec![[0x44; 64]],
        };
        assert!(crate::check_provider(
            &HardwareIdentity::Snp {
                chip_id: [0x44; 64],
                key_type
            },
            &allowed
        )
        .is_ok());
        assert_eq!(
            code(crate::check_provider(
                &HardwareIdentity::Snp {
                    chip_id: [0x45; 64],
                    key_type
                },
                &allowed
            )),
            12
        );
        let zero_allowlisted = ProviderPolicy::B {
            tdx_ppid_sha256: vec![],
            snp_chip_ids: vec![[0; 64]],
        };
        assert_eq!(
            code(crate::check_provider(
                &HardwareIdentity::Snp {
                    chip_id: [0; 64],
                    key_type
                },
                &zero_allowlisted
            )),
            12
        );
    }
    let only_tdx = ProviderPolicy::B {
        tdx_ppid_sha256: vec![[0x44; 32]],
        snp_chip_ids: vec![],
    };
    assert_eq!(
        code(crate::check_provider(
            &HardwareIdentity::Snp {
                chip_id: [0x44; 64],
                key_type: SnpKeyType::Vcek
            },
            &only_tdx
        )),
        12
    );
}

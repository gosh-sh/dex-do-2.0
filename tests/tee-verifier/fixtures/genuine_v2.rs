use tee_miner_verifier::{Collateral, SnpCollateral, Submission, VerificationCall};

pub const RECORDED: u32 = 1_798_409_617;
pub const ANSWER: &[u8] = include_bytes!("snp-v2-2026-12-27/turin.json");

pub fn turin() -> VerificationCall {
    let nonce = include_str!("snp-v2-2026-12-27/nonce.txt").trim();
    assert_eq!(nonce.len(), 64);
    VerificationCall {
        v: 1,
        expected_nonce: std::array::from_fn(|i| u8::from_str_radix(&nonce[2*i..2*i+2],16).unwrap()),
        policy: serde_json::from_slice(include_bytes!("snp-v2-2026-12-27/miner-policy.json")).unwrap(),
        submission: Submission {
            v: 1,
            evidence: serde_json::from_slice(ANSWER).unwrap(),
            collateral: Collateral::Snp(SnpCollateral {
                ark_der: include_bytes!("snp-v2-2026-12-27/ark.der").to_vec(),
                intermediate_der: include_bytes!("snp-v2-2026-12-27/ask.der").to_vec(),
                vek_der: include_bytes!("snp-v2-2026-12-27/vcek-8ed9024dce2736a0d0b99955eff2077c7bfe7f31e96b3bd72c6a1cc22502ae5f.der").to_vec(),
                crls_der: vec![include_bytes!("snp-v2-2026-12-27/vcek-Turin.crl").to_vec()],
            }),
        },
    }
}

pub const MILAN: &[u8] = include_bytes!("snp-v2-2026-12-27/milan.json");

pub fn milan() -> VerificationCall {
    let mut call = turin();
    call.submission = Submission {
        v: 1,
        evidence: serde_json::from_slice(MILAN).unwrap(),
        collateral: Collateral::Snp(SnpCollateral {
            ark_der: include_bytes!("snp-v2-2026-12-27/ark-milan.der").to_vec(),
            intermediate_der: include_bytes!("snp-v2-2026-12-27/ask-milan.der").to_vec(),
            vek_der: include_bytes!("snp-v2-2026-12-27/vcek-280ba7f331c60ab6bc1e9bf9c6c0caf3c11993662c28a4c6992019e9241bd2c1.der").to_vec(),
            crls_der: vec![include_bytes!("snp-v2-2026-12-27/vcek-Milan.crl").to_vec()],
        }),
    };
    call
}

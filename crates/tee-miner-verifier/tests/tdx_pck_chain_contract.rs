//! Frozen tests for the TDX rule of `TEE_Market.md` V4: a TDX collateral given
//! to `prepare_collateral` carries `pck_certificate_chain`. The entry keeps one
//! machine's PCK certificate, and the chain inside the collateral hash gives each
//! machine its own key. Full verification without a cache keeps taking the chain
//! from the quote. The carrier is the historical Legacy fixture, whose original
//! REPORT_DATA ends a full verification with `invalid_binding` after the
//! platform appraisal.
#![cfg(feature = "tdx")]

use tee_miner_verifier::{
    prepare_collateral, verify_attestation, Collateral, CollateralPreparationCall,
    VerificationContext, VerifyError,
};

const NOW: u64 = 1_771_459_200;

fn call() -> CollateralPreparationCall {
    serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
    ))
    .unwrap()
}

/// The PEM chain the quote carries, taken from the signed carrier bytes.
fn pem_chain(bytes: &[u8]) -> String {
    let begin = b"-----BEGIN CERTIFICATE-----";
    let end = b"-----END CERTIFICATE-----";
    let start = bytes.windows(begin.len()).position(|w| w == begin).unwrap();
    let finish = bytes.windows(end.len()).rposition(|w| w == end).unwrap() + end.len();
    format!("{}\n", std::str::from_utf8(&bytes[start..finish]).unwrap())
}

fn with_chain(call: &CollateralPreparationCall, chain: Option<String>) -> Collateral {
    let Collateral::Tdx(mut material) = call.submission.collateral.clone() else {
        panic!("the Legacy fixture carries TDX collateral");
    };
    material.pck_certificate_chain = chain;
    Collateral::Tdx(material)
}

fn cold_code(call: &CollateralPreparationCall, collateral: &Collateral) -> VerifyError {
    let context = VerificationContext {
        now_seconds: NOW,
        expected_nonce: call.submission.evidence.nonce,
    };
    verify_attestation(
        &call.submission.evidence,
        collateral,
        &call.policy,
        &context,
    )
    .expect_err("historical REPORT_DATA is not a miner positive")
}

#[test]
fn v4_tdx_preparation_without_the_pck_chain_is_refused() {
    let call = call();
    let collateral = with_chain(&call, None);
    assert_eq!(
        prepare_collateral(&call.submission.evidence, &collateral, &call.policy, NOW).err(),
        Some(VerifyError::InvalidTdxEvidence),
        "V4: a TDX collateral without pck_certificate_chain must not make a cache entry"
    );
}

#[test]
fn v4_tdx_preparation_with_the_pck_chain_keys_the_entry_by_that_chain() {
    let call = call();
    let chain = pem_chain(&call.submission.evidence.attestation);
    let prepare = |chain: String| {
        prepare_collateral(
            &call.submission.evidence,
            &with_chain(&call, Some(chain)),
            &call.policy,
            NOW,
        )
        .expect("genuine Legacy collateral with the quote's own PCK chain")
    };
    let first = prepare(chain.clone());
    assert_eq!(prepare(chain.clone()).cache_hash, first.cache_hash);
    // The genuine dcap07 quote comes from another machine whose PCK chain
    // authenticates under the same issuer/TCB collateral.
    let other_machine = pem_chain(include_bytes!(
        "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote"
    ));
    assert_ne!(other_machine, chain);
    let other = prepare(other_machine);
    assert_ne!(other.cache, first.cache, "each entry keeps its own machine");
    assert_ne!(
        hex::encode(other.cache_hash),
        hex::encode(first.cache_hash),
        "V4: the PCK chain is part of the collateral hash and so of the key"
    );
}

#[test]
fn full_tdx_verification_still_takes_the_chain_from_the_quote() {
    let call = call();
    let chain = pem_chain(&call.submission.evidence.attestation);
    for collateral in [with_chain(&call, None), with_chain(&call, Some(chain))] {
        assert_eq!(cold_code(&call, &collateral), VerifyError::InvalidManifest);
    }
}

//! Historical dev-image Legacy acceptance; current reconstructed carrier is not
//! a fresh hardware quote or a manufactured miner-bound admission positive.
use serde_json::Value;
use sha2::{Digest, Sha256};
use tee_miner_verifier::CollateralPreparationCall;
#[cfg(feature = "tdx")]
use tee_miner_verifier::{verify_attestation, VerificationContext, VerifyError};

#[cfg(feature = "tdx")]
const NOW: u64 = 1_771_459_200;
const CARRIER: &[u8] = include_bytes!(
    "../../../tests/tee-verifier/fixtures/legacy/derived/reconstructed-test-carrier.msgpack"
);

fn call() -> CollateralPreparationCall {
    serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/legacy/derived/preparation-call.json"
    ))
    .unwrap()
}

fn original() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/legacy/original/quote-report.json"
    ))
    .unwrap()
}

#[cfg(feature = "tdx")]
fn code(attestation: &[u8]) -> u16 {
    let mut call = call();
    call.submission.evidence.attestation = attestation.to_vec();
    let context = VerificationContext {
        now_seconds: NOW,
        expected_nonce: call.submission.evidence.nonce,
    };
    match verify_attestation(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        &context,
    ) {
        Err(error) => error as u16,
        Ok(_) => panic!("historical unrelated REPORT_DATA became a miner positive"),
    }
}

fn unique_offset(bytes: &[u8], needle: &[u8]) -> usize {
    let locations = bytes
        .windows(needle.len())
        .enumerate()
        .filter_map(|(index, value)| (value == needle).then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(locations.len(), 1);
    locations[0]
}

#[test]
fn original_quote_and_config_survive_the_pinned_producer_normalization() {
    let original = original();
    let quote = hex::decode(original["quote"].as_str().unwrap()).unwrap();
    let config = original["vm_config"].as_str().unwrap().as_bytes();
    assert_eq!(quote.len(), 5006);
    assert_eq!(config.len(), 337);
    assert_eq!(
        hex::encode(Sha256::digest(&quote)),
        "731063646444b20ded6c258e1e541431e8a47d716fcafe10f77b1778f2ff0a9a"
    );
    assert_eq!(
        hex::encode(Sha256::digest(config)),
        "36f09608e0b345138e8f1f06b167cb7daa760d57300da3c2df2abe9e0ade1d2f"
    );
    // The pinned V1 type serializes this Vec as a MessagePack numeric array.
    let encoded_quote = rmp_serde::to_vec(&quote).unwrap();
    unique_offset(CARRIER, &encoded_quote);
    unique_offset(CARRIER, config);
    assert_eq!(CARRIER.len(), 10212);
    assert_eq!(
        hex::encode(Sha256::digest(CARRIER)),
        "2a3f7be32afa65f88ec4c3065b34d7d0eae79f0ca864a39c6fa9cf06987a1aa8"
    );
    assert_eq!(call().submission.evidence.attestation.as_slice(), CARRIER);
}

#[test]
#[cfg(feature = "tdx")]
fn ordinary_current_core_authenticates_historical_legacy_before_rejecting_miner_binding() {
    assert_eq!(code(CARRIER), VerifyError::InvalidBinding as u16);
}

#[test]
#[cfg(feature = "tdx")]
fn current_core_still_rejects_the_quote_signature_and_changed_vm_shape() {
    let original = original();
    let quote = hex::decode(original["quote"].as_str().unwrap()).unwrap();
    assert_eq!(&quote[..2], &4_u16.to_le_bytes());
    // TD10 header+body is 632 bytes, then the u32 auth-data length and quote
    // signature. The original also retains 70 zero bytes beyond that length.
    assert_eq!(
        u32::from_le_bytes(quote[632..636].try_into().unwrap()) as usize,
        4300
    );
    assert_eq!(&quote[636 + 4300..], &[0; 70]);
    let encoded_quote = rmp_serde::to_vec(&quote).unwrap();
    let quote_offset = unique_offset(CARRIER, &encoded_quote);
    let mut changed_quote = quote.clone();
    changed_quote[636] ^= 1;
    let changed_encoded_quote = rmp_serde::to_vec(&changed_quote).unwrap();
    assert_eq!(changed_encoded_quote.len(), encoded_quote.len());
    let mut invalid = CARRIER.to_vec();
    invalid[quote_offset..quote_offset + encoded_quote.len()]
        .copy_from_slice(&changed_encoded_quote);
    assert_eq!(code(&invalid), VerifyError::InvalidTdxEvidence as u16);

    let config = original["vm_config"].as_str().unwrap().as_bytes();
    let config_offset = unique_offset(CARRIER, config);
    let cpu = b"\"cpu_count\": 16";
    let digit = unique_offset(config, cpu) + cpu.len() - 1;
    let mut changed_shape = CARRIER.to_vec();
    changed_shape[config_offset + digit] = b'7';
    assert_eq!(changed_shape.len(), CARRIER.len());
    assert_eq!(
        code(&changed_shape),
        VerifyError::MeasurementRejected as u16
    );
}

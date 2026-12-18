#![cfg(feature = "nitro")]
//! V12 success answers contain a canonically encoded DeployCert v1 signed body.
mod support;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::*;

fn answer(sample: &Value, provider: [u8; 16]) -> Value {
    let signing = SigningKey::from_bytes(&[0x11; 32]);
    let public = signing.verifying_key().to_bytes();
    let release = hex::decode(sample["admit"]["release_id"].as_str().unwrap()).unwrap();
    let mut certificate = b"TDC1".to_vec();
    certificate.extend_from_slice(&public);
    certificate.extend_from_slice(&release);
    certificate.extend_from_slice(&provider);
    certificate.extend_from_slice(&Sha256::digest(b"machine"));
    certificate.extend_from_slice(&[0x56; 32]);
    certificate.extend_from_slice(&(NOW as u64).to_be_bytes());
    assert_eq!(certificate.len(), 156);
    let certificate_sig = signing.sign(&Sha256::digest(&certificate));

    let mut bytes = b"TDA1".to_vec();
    bytes.extend_from_slice(&public);
    bytes.extend_from_slice(&release);
    bytes.extend_from_slice(&address_bytes(WALLET));
    bytes.extend_from_slice(&7u64.to_be_bytes());
    bytes.extend_from_slice(&1u32.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]); // No deletion entries; success body.
    bytes.extend_from_slice(&certificate);
    bytes.extend_from_slice(&certificate_sig.to_bytes());
    for value in ["machine", "8.8.8.8", "image"] {
        bytes.push(value.len() as u8);
        bytes.extend_from_slice(value.as_bytes());
    }
    json!({"answer":hex::encode(&bytes),"answer_sig":hex::encode(signing.sign(&Sha256::digest(&bytes)).to_bytes())})
}

fn refuse_provider(malformed: [u8; 16]) {
    let mut f = Fixture::new();
    let nonce = f.challenge(OWNER, 0);
    let sample = nitro_fixture(nonce, OWNER);
    assert_eq!(
        f.call(store(), "tee.admit", &sample["admit"]).status_code,
        0
    );
    result(&f.call(OWNER, "tee.verify", &sample["verify"]), OWNER, 0);
    let public = SigningKey::from_bytes(&[0x11; 32])
        .verifying_key()
        .to_bytes();
    let sender = wallet_address(&public);

    let mut provider = [0; 16];
    provider[..5].copy_from_slice(b"dummy");
    let valid = answer(&sample, provider);
    let output = f.deploy_answer(sender, &registration(&sample, 0), &valid);
    let forwarded = routed(&output, "deploy.order.success", WALLET);
    // G6: #33 carries the measured reserve of the seller wallet's handler.
    assert_eq!(
        output.outbound_intents[0].fuel_fee_shells,
        tee_verifier_contract::DEPLOY_ORDER_RESERVE
    );
    assert_eq!(tee_verifier_contract::DEPLOY_ORDER_RESERVE, 12);
    assert_eq!(forwarded["answer"], valid["answer"]);
    assert_eq!(forwarded["answer_sig"], valid["answer_sig"]);

    let saved = f.state.clone();
    refused(
        &f.deploy_answer(
            sender,
            &registration(&sample, 0),
            &answer(&sample, malformed),
        ),
        1002,
    );
    assert_eq!(
        f.state, saved,
        "malformed embedded certificate has no state effect"
    );
}

#[test]
fn v12_embedded_deploy_certificate_provider_refuses_non_ascii() {
    let mut provider = [0; 16];
    provider[..5].copy_from_slice(b"dummy");
    provider[0] = 0x80;
    refuse_provider(provider);
}

#[test]
fn v12_embedded_deploy_certificate_provider_refuses_nonzero_padding() {
    let mut provider = [0; 16];
    provider[..5].copy_from_slice(b"dummy");
    provider[6] = b'x';
    refuse_provider(provider);
}

//! The client of a module's operator: the owner binding and the sealed credential. The module's
//! own tests and the double that runs the module in a test process use it.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub fn decode<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}

/// The binding request of `owner` to its contract at `[dapp_id, account_id]`.
pub fn binding_request_to(
    owner: &SigningKey,
    status: &Value,
    network: [u8; 32],
    [dapp, account]: [[u8; 32]; 2],
) -> Value {
    let public = owner.verifying_key().to_bytes();
    let sign = decode::<32>(status["key_manifest"]["sign"].as_str().unwrap());
    let nonce = decode::<32>(status["bootstrap_nonce"].as_str().unwrap());
    let mut preimage = b"tee-miner/v1/owner-binding\0".to_vec();
    preimage.push(1);
    for part in [&network, &dapp, &account, &public, &sign, &nonce] {
        preimage.extend_from_slice(part);
    }
    assert_eq!(preimage.len(), 220);
    json!({
        "v":1,"network":hex::encode(network),
        "owner_contract":{"dapp_id":hex::encode(dapp),"account_id":hex::encode(account)},
        "owner_pubkey":hex::encode(public),"miner_pubkey":hex::encode(sign),"nonce":hex::encode(nonce),
        "owner_sig":hex::encode(owner.sign(&Sha256::digest(preimage)).to_bytes())
    })
}

pub fn secret_request(
    owner: &SigningKey,
    status: &Value,
    kind: &str,
    target: &str,
    seq: u64,
    plaintext: &[u8],
) -> Value {
    let public = decode::<32>(status["key_manifest"]["kem"].as_str().unwrap());
    let recipient = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&public).unwrap();
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &recipient,
            b"tee-miner/v1/secret",
            &mut rand_core::OsRng,
        )
        .unwrap();
    let ciphertext = sender.seal(plaintext, b"").unwrap();
    let enc = enc.to_bytes();
    let mut preimage = b"tee-miner/v1/secret\0".to_vec();
    preimage.extend_from_slice(&decode::<32>(
        status["key_manifest"]["sign"].as_str().unwrap(),
    ));
    preimage.push(kind.len().try_into().unwrap());
    preimage.extend_from_slice(kind.as_bytes());
    preimage.push(target.len().try_into().unwrap());
    preimage.extend_from_slice(target.as_bytes());
    preimage.extend_from_slice(&seq.to_be_bytes());
    preimage.extend_from_slice(&enc);
    preimage.extend_from_slice(&ciphertext);
    json!({"kind":kind,"target":target,"seq":seq,"enc":hex::encode(enc),
        "ct":STANDARD.encode(ciphertext),"sig":hex::encode(owner.sign(&Sha256::digest(preimage)).to_bytes())})
}

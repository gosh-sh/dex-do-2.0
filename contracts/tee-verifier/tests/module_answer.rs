//! V10, V12: `tee.deploy_answer_v2` is a method of the Nitro verifier contract alone.
mod support;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use support::*;

/// V10: one complete signed answer, from the wallet of the module's key and behind the registration
/// that the wallet writes, is published and forwarded by the Nitro verifier contract and malformed
/// to the SNP and TDX ones.
#[test]
fn v10_v12_only_the_nitro_verifier_takes_a_complete_module_answer() {
    let module = SigningKey::from_bytes(&[0x11; 32]);
    let key = module.verifying_key().to_bytes();
    let mut code = [0; 32];
    code[..9].copy_from_slice(b"restarted");
    // TDA1: order 7, attempt 1, no deletion entry, a failure at step 0 without machine and image.
    let answer = [
        b"TDA1".as_slice(),
        &key,
        &RELEASE,
        &address_bytes(WALLET),
        &7u64.to_be_bytes(),
        &1u32.to_be_bytes(),
        &[0, 1],
        &code,
        &[0, 0, 0],
    ]
    .concat();
    let call = json!({"answer":hex::encode(&answer),
        "answer_sig":hex::encode(module.sign(&owner::digest(&answer)).to_bytes())});
    let registration = owner::stamp(OPERATOR, RELEASE, 0);
    let mut f = Fixture::new();
    let before = f.state.clone();
    let output = f.deploy_answer(module_address(), &registration, &call);
    if cfg!(feature = "nitro") {
        let sent = routed(&output, "deploy.order.failure", WALLET);
        assert_eq!(sent["answer"], call["answer"]);
        signed_answer_parts(&output, &call, 1);
    } else {
        refused(&output, 1002);
    }
    assert_eq!(f.state, before);
}

#![cfg(feature = "nitro")]
//! V5, V6, V8: a `verify` of an admitted module release registers the module in the wallet of its key,
//! for any module operator and without a list; the contract keeps nothing of it.
mod support;

use avm_contract_sdk::{AccountAddress, EventValue};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::*;

fn pubkey(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// A Nitro report of module key `seed` for the caller's challenge `counter`, bound to the caller.
fn report(f: &mut Fixture, caller: AccountAddress, counter: u64, seed: u8) -> Value {
    let nonce = f.challenge(caller, counter);
    nitro_request(
        json!({"nonce":hex::encode(nonce),"owner_contract":address(caller),
        "module_pubkey":hex::encode(pubkey(seed)),"block_time":f.now}),
    )
}

fn admit(f: &mut Fixture, sample: &Value, module: bool) {
    let mut body = sample["admit"].clone();
    body["module"] = json!(module);
    assert_eq!(f.call(store(), "tee.admit", &body).status_code, 0);
}

#[test]
fn v6_v8_a_module_registers_in_the_wallet_of_its_key_for_any_operator() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        // The GOSH multisig and a standard wallet are module operators alike; each runs two modules.
        let mut stored = None;
        let mut counter = 0;
        for (operator, seeds) in [(OWNER, [0x11, 0x12]), (OTHER, [0x13, 0x14])] {
            for seed in seeds {
                let sample = report(&mut f, operator, counter, seed);
                if counter == 0 {
                    admit(&mut f, &sample, true);
                }
                counter += 1;
                let before = f.state.clone();
                let output = f.call(operator, "tee.verify", &sample["verify"]);
                result(&output, operator, 0);
                let wallet = wallet_address(&pubkey(seed));
                let sent = routed(&output, "tee.verified", wallet);
                assert_eq!(sent["evidence"], "module");
                assert_eq!(sent["submitter"], address(operator));
                assert_eq!(sent["binding"], sample["verify"]["binding"]);
                assert_eq!(sent["binding"]["owner_contract"], address(operator));
                assert_eq!(sent["tee"]["miner_pubkey"], hex::encode(pubkey(seed)));
                assert_eq!(sent["tee"]["release_id"], sample["admit"]["release_id"]);
                assert_eq!(sent["nitro_epoch"], 0);
                // M 3.1: `tee.verified` names that wallet, and the wallet emits `tee.module.active`.
                let names: Vec<_> = output
                    .event_intents
                    .iter()
                    .map(|event| event.event_name.as_str())
                    .collect();
                assert_eq!(names, ["tee.verify.result", "tee.verified"]);
                event(
                    &output,
                    "tee.verified",
                    vec![
                        ("wallet", EventValue::Data(address_bytes(wallet))),
                        ("miner_pubkey", EventValue::Data(pubkey(seed).to_vec())),
                        ("hw_identity", EventValue::Data(Vec::new())),
                        ("expires_at", EventValue::U64(u64::from(NOW) + 86_400)),
                    ],
                );
                // V8: only the caller's used challenge changes, and the next one replaces it.
                assert_eq!(f.state.len(), before.len());
                let length = *stored.get_or_insert(before.len());
                assert_eq!(
                    before.len() - length,
                    if operator == OWNER {
                        0
                    } else {
                        CHALLENGE_BYTES
                    }
                );
            }
        }
    }
}

#[test]
fn v5_v8_a_miner_release_never_gives_module_evidence() {
    let mut f = Fixture::new();
    let sample = report(&mut f, OWNER, 0, 0x11);
    admit(&mut f, &sample, false);
    let output = f.call(OWNER, "tee.verify", &sample["verify"]);
    result(&output, OWNER, 0);
    assert_eq!(routed(&output, "tee.verified", OWNER)["evidence"], "none");
}

#[test]
fn v8_k4_a_registration_names_the_epoch_of_the_latest_critical_nitro_change() {
    for (now, epoch) in [
        (NITRO_CRITICAL_AT - 1, 0),
        (NITRO_CRITICAL_AT, NITRO_CRITICAL_AT),
        // A later noncritical change keeps the epoch.
        (1_880_000_000, NITRO_CRITICAL_AT),
    ] {
        let mut f = Fixture::new();
        f.now = now as u32;
        let sample = report(&mut f, OTHER, 0, 0x11);
        admit(&mut f, &sample, true);
        let output = f.call(OTHER, "tee.verify", &sample["verify"]);
        result(&output, OTHER, 0);
        let wallet = wallet_address(&pubkey(0x11));
        assert_eq!(
            routed(&output, "tee.verified", wallet)["nitro_epoch"],
            epoch
        );
    }
}

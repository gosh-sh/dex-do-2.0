#![cfg(feature = "nitro")]
//! V5, V6, V8: a `verify` of an admitted module release registers the module in the wallet of its key,
//! for any module operator and without a list; the contract keeps nothing of it.
mod support;

use avm_contract_sdk::{AccountAddress, EventValue};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::*;

fn pubkey(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn account(operator: AccountAddress, seed: u8) -> owner::Module {
    let mut operator = operator;
    operator.dapp_id = operator.account_id;
    owner::Module::with_owner(
        owner::Module::new().shared,
        common::addr(operator),
        [seed; 32],
    )
}
fn report(
    f: &mut Fixture,
    operator: AccountAddress,
    counter: u64,
    seed: u8,
    module: bool,
) -> Value {
    let wallet = account(operator, seed);
    let caller = if module {
        common::avm(wallet.address)
    } else {
        operator
    };
    let nonce = f.challenge(caller, counter);
    nitro_request(
        json!({"nonce":hex::encode(nonce),"owner_contract":address(if module{common::avm(wallet.owner)}else{operator}),"module_pubkey":hex::encode(pubkey(seed)),"block_time":f.now,"network":hex::encode(DAPP)}),
    )
}

fn submit(
    f: &mut Fixture,
    operator: AccountAddress,
    counter: u64,
    seed: u8,
    module: bool,
    sample: &Value,
) -> avm_contract_sdk::MessageOutput {
    if !module {
        let out = f.call(operator, "tee.verify", &sample["verify"]);
        result(&out, operator, 0);
        return out;
    }
    let wallet = account(operator, seed);
    let sender = common::avm(wallet.address);
    let out = owner::verify(
        f,
        &wallet,
        seed,
        challenge_nonce(sender, counter),
        &sample["verify"],
    );
    result(&out, sender, 0);
    out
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
                let sample = report(&mut f, operator, counter, seed, true);
                if counter == 0 {
                    admit(&mut f, &sample, true);
                }
                counter += 1;
                let before = f.state.clone();
                let output = submit(&mut f, operator, counter - 1, seed, true, &sample);

                let wallet = common::avm(account(operator, seed).address);
                let sent = routed(&output, "tee.verified", wallet);
                assert_eq!(sent["evidence"], "module");
                assert_eq!(sent["submitter"], address(wallet));

                let mut expected = sample["verify"].clone();
                owner::bind(
                    &account(operator, seed),
                    seed,
                    challenge_nonce(wallet, counter - 1),
                    &mut expected,
                );

                assert_eq!(sent["binding"], expected["binding"]);
                assert_eq!(
                    sent["binding"]["owner_contract"],
                    address(common::avm(account(operator, seed).owner))
                );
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
                        ("operator", EventValue::Data(operator.account_id.to_vec())),
                        ("expires_at", EventValue::U64(u64::from(NOW) + 86_400)),
                    ],
                );
                // V8: only the caller's used challenge changes, and the next one replaces it.
                assert_eq!(f.state.len(), before.len());
                let length = *stored.get_or_insert(before.len());
                assert_eq!(
                    before.len() - length,
                    if counter == 1 {
                        0
                    } else {
                        CHALLENGE_BYTES * (counter as usize - 1)
                    }
                );
            }
        }
    }
}

#[test]
fn v5_v8_a_miner_release_never_gives_module_evidence() {
    let mut f = Fixture::new();
    let sample = report(&mut f, OWNER, 0, 0x11, false);
    admit(&mut f, &sample, false);
    let output = submit(&mut f, OWNER, 0, 0x11, false, &sample);
    assert_eq!(routed(&output, "tee.verified", OWNER)["evidence"], "none");
}

/// GOSH Sandbox acceptance I11: a report has the role of the admitted row of its own PCR0. A row of
/// the other role, admitted before it or after it, changes nothing, also when it lists this PCR0
/// under a release id that is not the SHA-256 of the PCR0.
#[test]
fn v2_v5_a_report_has_the_role_of_the_row_of_its_own_pcr0() {
    for module in [false, true] {
        for other_first in [false, true] {
            for other_pcr0 in [None, Some("99".repeat(48))] {
                let mut f = Fixture::new();
                let sample = report(&mut f, OWNER, 0, 0x11, module);
                let mut other = sample.clone();
                other["admit"]["release_id"] = json!("99".repeat(32));
                if let Some(pcr0) = &other_pcr0 {
                    other["admit"]["measurements"]["pcr0"] = json!([pcr0]);
                }
                if other_first {
                    admit(&mut f, &other, !module);
                }
                admit(&mut f, &sample, module);
                if !other_first {
                    admit(&mut f, &other, !module);
                }
                let output = submit(&mut f, OWNER, 0, 0x11, module, &sample);
                let (receiver, evidence) = if module {
                    (common::avm(account(OWNER, 0x11).address), "module")
                } else {
                    (OWNER, "none")
                };
                assert_eq!(output.outbound_intents.len(), 1);
                assert_eq!(
                    routed(&output, "tee.verified", receiver)["evidence"],
                    evidence
                );
            }
        }
    }
}

#[test]
fn v8_k4_a_registration_names_the_epoch_of_the_latest_critical_nitro_change() {
    for (now, epoch) in [
        (NITRO_CRITICAL_AT - 1, 0),
        (NITRO_CRITICAL_AT, NITRO_CRITICAL_AT),
        // No other test policy opening changes the epoch.
        (1_880_000_000, NITRO_CRITICAL_AT),
    ] {
        let mut f = Fixture::new();
        f.now = now as u32;
        let sample = report(&mut f, OTHER, 0, 0x11, true);
        admit(&mut f, &sample, true);
        let output = submit(&mut f, OTHER, 0, 0x11, true, &sample);
        let wallet = common::avm(account(OTHER, 0x11).address);
        assert_eq!(
            routed(&output, "tee.verified", wallet)["nitro_epoch"],
            epoch
        );
    }
}

/// V2: a second `admit` replaces `module`, so the same report proves a module no longer.
#[test]
fn v2_a_second_admit_replaces_the_module_flag() {
    let mut f = Fixture::new();
    for (counter, module) in [(0, true), (1, false), (2, true)] {
        let sample = report(&mut f, OTHER, counter, 0x11, module);
        admit(&mut f, &sample, module);
        let output = submit(&mut f, OTHER, counter, 0x11, module, &sample);
        let (evidence, to) = if module {
            ("module", common::avm(account(OTHER, 0x11).address))
        } else {
            ("none", OTHER)
        };
        assert_eq!(routed(&output, "tee.verified", to)["evidence"], evidence);
    }
}

#[test]
fn the_registration_refuses_a_foreign_submitter_and_keeps_the_bound_operator() {
    let mut f = Fixture::new();
    let wallet = owner::Module::new();
    let own = common::avm(wallet.address);
    for (counter, caller) in [operator_address(OPERATOR), OTHER, own]
        .into_iter()
        .enumerate()
    {
        let nonce = f.challenge(caller, counter as u64);
        let sample = module_request(nonce, f.now);
        if counter == 0 {
            admit(&mut f, &sample, true);
        }
        let before = f.state.clone();
        let mut request = sample["verify"].clone();
        owner::bind(&wallet, 0x11, nonce, &mut request);
        let mut input = frame(
            &f.state,
            caller,
            "tee.verify",
            &abi(&json_bytes(&request).unwrap()),
            f.now,
            false,
        );
        owner::attach_event(
            &mut input,
            286 + f.state.len(),
            wallet.address,
            &owner::proof(0x11),
        );
        let out = invoke(&input, false);
        f.state = apply_state(&before, &out);
        if caller != own {
            result(&out, caller, 1206);
            assert!(out.outbound_intents.is_empty());
            continue;
        }
        result(&out, own, 0);
        let sent = routed(&out, "tee.verified", own);
        assert_eq!(sent["submitter"], address(caller));
        assert_eq!(
            sent["binding"]["owner_contract"],
            address(operator_address(OPERATOR))
        );
        assert_eq!(sent["binding"], sample["verify"]["binding"]);
        assert_eq!(sent["evidence"], "module");
        assert_eq!(sent["nitro_epoch"], 0);
        assert_eq!(sent.as_object().unwrap().len(), 7);
        assert_eq!(f.state.len(), before.len());
        assert_eq!(sent["tee"]["release_id"], sample["admit"]["release_id"]);
    }
}

#[test]
fn fresh_module_registration_requires_v2_authority() {
    let mut f = Fixture::new();
    let operator = operator_address(OPERATOR);
    let nonce = f.challenge(operator, 0);
    let sample = module_request(nonce, f.now);
    admit(&mut f, &sample, true);
    let output = f.call(operator, "tee.verify", &sample["verify"]);
    result(&output, operator, 1206);
    assert!(output.outbound_intents.is_empty());
    assert_eq!(output.event_intents.len(), 1);
    refused(&f.call(operator, "tee.verify", &sample["verify"]), 1101);
}

/// V8: the proof is of the operator that owns the Wallet, of the attested key as its current
/// operational key and generation, and signed for this challenge.
#[test]
fn v8_the_wallet_proof_names_the_owner_the_attested_key_and_this_challenge() {
    let wallet = owner::Module::new();
    let own = common::avm(wallet.address);
    for wrong in ["", "owner", "key", "generation", "challenge"] {
        let mut f = Fixture::new();
        let nonce = f.challenge(own, 0);
        let operator = if wrong == "owner" {
            [0x67; 32]
        } else {
            OPERATOR
        };
        let sample = nitro_request(
            json!({"nonce":hex::encode(nonce),"owner_contract":address(operator_address(operator)),
            "module_pubkey":hex::encode(pubkey(0x11)),"block_time":f.now,"network":hex::encode(DAPP)}),
        );
        admit(&mut f, &sample, true);
        let mut request = sample["verify"].clone();
        owner::bind(&wallet, 0x11, nonce, &mut request);
        let mut current = 0x11;
        match wrong {
            "key" => {
                current = 0x12;
                let mut other = request.clone();
                owner::bind(&wallet, current, nonce, &mut other);
                request["module_wallet"] = other["module_wallet"].clone();
            }
            "generation" => {
                let hash = hex::decode(request["binding"]["binding_hash"].as_str().unwrap());
                let context = Sha256::digest([nonce.to_vec(), hash.unwrap()].concat());
                let domain = tee_market_api::module_identity::REGISTRATION;
                let digest = wallet.signed_digest(domain, 2, context.into());
                let signature = SigningKey::from_bytes(&[0x11; 32]).sign(&digest);
                request["module_wallet"]["generation"] = json!(2);
                request["module_wallet"]["signature"] = json!(hex::encode(signature.to_bytes()));
            }
            "challenge" => {
                let mut other = request.clone();
                owner::bind(&wallet, 0x11, [0x99; 32], &mut other);
                request["module_wallet"] = other["module_wallet"].clone();
            }
            _ => {}
        }
        let body = abi(&json_bytes(&request).unwrap());
        let mut input = frame(&f.state, own, "tee.verify", &body, f.now, false);
        let proof = owner::proof(current);
        owner::attach_event(&mut input, 286 + f.state.len(), wallet.address, &proof);
        let output = invoke(&input, false);
        result(&output, own, if wrong.is_empty() { 0 } else { 1206 });
        assert_eq!(output.outbound_intents.is_empty(), !wrong.is_empty());
    }
}

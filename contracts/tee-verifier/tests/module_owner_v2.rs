#![cfg(feature = "nitro")]
//! Ordinary owner-mode module activation, using native Wallet-produced authority
//! events and synthetic signed Nitro attestation documents.
mod support;

use avm_contract_sdk::{Caller, EventIntent, StateOutputMode};
use common::testing::{self, Call};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use support::*;
use tee_market_api::{k1, module_identity, wallet_account as wa};
use tee_verifier_contract::TeeVerifier;

use support::owner::{raw_with_event, Module};
fn pubkey(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn export(name: &str, raw: &[u8], out: &avm_contract_sdk::MessageOutput) {
    let Ok(path) = std::env::var("B_NITRO_VECTORS") else {
        return;
    };
    use std::io::Write;
    let row = json!({"name":name,"entrypoint":"process_message","input":hex::encode(raw),
        "output":hex::encode(avm_contract_sdk::encode_message_output(out).unwrap()),
        "vm_status":0,"fuel_budget":1_031_871_955,"output_cap":1_048_576,"direct":true});
    writeln!(
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap(),
        "{row}"
    )
    .unwrap();
}

fn call(
    f: &mut Fixture,
    sender: avm_contract_sdk::AccountAddress,
    name: &str,
    body: Vec<u8>,
    module: &Module,
    proof: &EventIntent,
) -> avm_contract_sdk::MessageOutput {
    let mut c = Call::new(
        destination(),
        Caller::Internal(sender),
        method(name),
        body,
        f.now,
    );
    c.value = vec![(2, PAID)];
    c.balance = vec![(2, PAID)];
    c.rand = RAND;
    c.mode = if f.patch {
        StateOutputMode::DataPatchList
    } else {
        StateOutputMode::FullReplace
    };
    let raw = raw_with_event(&f.state, &c, module.address, proof);
    let out =
        testing::call_with_events::<TeeVerifier>(&f.state, c, &[(module.address, proof.clone())]);
    export(name, &raw, &out);
    if out.status_code == 0 {
        f.state = apply_state(&f.state, &out);
    }
    out
}

fn notification(
    out: &avm_contract_sdk::MessageOutput,
    name: &str,
    target: avm_contract_sdk::AccountAddress,
) -> serde_json::Value {
    let sent = out
        .outbound_intents
        .iter()
        .find(|m| m.destination == target && m.method_id == method(name))
        .unwrap();
    let delivered = name == "miner.order.daughter_delivered";
    assert_eq!(sent.fuel_fee_shells, tee_market_api::VERIFIER_NOTIFY_FUEL);
    let carried = tee_market_api::MODULE_TERMINAL_ROUTE
        + if delivered {
            tee_market_api::CODE_STORE_DAUGHTER_FORWARD_FUNDING
        } else {
            0
        };
    assert_eq!(sent.extra, common::shell(carried));
    serde_json::from_slice(&sent.body[4..]).unwrap()
}

fn ordinary_answers(module: &Module, signer: &SigningKey, release: &[u8]) -> [Vec<u8>; 2] {
    let key = signer.verifying_key().to_bytes();
    let order_contract = k1::order_of(&module.shared, &OWNER.account_id);
    let daughter = [0xd1; 32];
    let machine = b"machine-1";
    let image = b"image-1";
    let hardware = [0x56; 32];
    let mut provider = [0; 16];
    provider[..5].copy_from_slice(b"dummy");
    let cert = [
        b"TDC1".as_slice(),
        &key,
        release,
        &provider,
        &Sha256::digest(machine),
        &hardware,
        &u64::from(NOW).to_be_bytes(),
    ]
    .concat();
    let cert_sig = signer.sign(&Sha256::digest(&cert)).to_bytes();
    let mut delivered = [
        b"TDA2".as_slice(),
        &key,
        release,
        &address_bytes(WALLET),
        &7u64.to_be_bytes(),
        &1u32.to_be_bytes(),
        &order_contract.0,
        &3u16.to_be_bytes(),
        &daughter,
        &2u64.to_be_bytes(),
        &[0],
        &[0; 32],
        &[0xb0; 32],
        &[0, 0],
        &cert,
        &cert_sig,
    ]
    .concat();
    for field in [machine.as_slice(), &[0xff; 66], image.as_slice()] {
        delivered.push(field.len() as u8);
        delivered.extend_from_slice(field);
    }
    let disposed = [
        b"TDD1".as_slice(),
        &key,
        release,
        &2u64.to_be_bytes(),
        &order_contract.0,
        &address_bytes(WALLET),
        &8u64.to_be_bytes(),
        &3u16.to_be_bytes(),
        &daughter,
        &[0; 32],
        &[0; 32],
        &[0; 32],
        &[0],
    ]
    .concat();
    assert_eq!(disposed.len(), 343);
    [delivered, disposed]
}

fn signed_answer(
    module: &Module,
    signer: &SigningKey,
    generation: u64,
    answer: &[u8],
) -> ([u8; 32], serde_json::Value) {
    let id = module.signed_digest(
        module_identity::ANSWER,
        generation,
        Sha256::digest(answer).into(),
    );
    (
        id,
        json!({"answer":hex::encode(answer),"answer_sig":hex::encode(signer.sign(&id).to_bytes())}),
    )
}

#[test]
fn native_wallet_authority_registers_and_answers_under_each_current_key() {
    let mut module = Module::with_owner(
        k1::shared_from_init(&DAPP, &package_ids()).unwrap(),
        common::addr(OWNER),
        [0x61; 32],
    );
    let mut f = Fixture::patched();
    type AcceptedAnswer = (usize, [u8; 32], Vec<u8>, serde_json::Value);
    let mut pending: Vec<AcceptedAnswer> = Vec::new();
    for (gen, seed) in [(1u64, 0x11u8), (2, 0x12)] {
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let proof = module.rotate(signer.verifying_key().to_bytes(), f.now);
        if gen == 2 {
            use tee_market_api::Decode;
            let account = wa::WalletAccount::from_bytes(&module.state).unwrap();
            let wa::Authority::Multisig(auth) = account.authority() else {
                panic!("owner wallet")
            };
            assert!(!auth.module_current);
            let sender = common::avm(module.address);
            // Legitimate already accepted work needs to survive rotation. The
            // original module signature remains immutable; the newly active
            // working key signs its separate current relay context.
            for (kind, id, answer, original) in &pending {
                let (mode, mode_byte) = if *kind == 0 {
                    ("record", 1u8)
                } else {
                    ("dispose", 2u8)
                };
                let mut relay = original.clone();
                let mut context = Sha256::new();
                context.update(id);
                context.update([mode_byte]);
                context.update(Sha256::digest(answer));
                context.update(hex::decode(original["answer_sig"].as_str().unwrap()).unwrap());
                relay["relay"] = json!(mode);
                relay["receipt_id"] = json!(hex::encode(id));
                relay["relay_sig"] = json!(hex::encode(
                    signer
                        .sign(&module.signed_digest(
                            module_identity::RELAY,
                            gen,
                            context.finalize().into()
                        ))
                        .to_bytes()
                ));
                let stamped = module.send_v2(&signer, &relay, f.now);
                let out = call(
                    &mut f,
                    sender,
                    "tee.deploy_answer_v2",
                    stamped,
                    &module,
                    &proof,
                );
                assert_eq!(out.status_code, 0, "historical daughter {kind}: {out:?}");
                let target = if *kind == 0 {
                    store()
                } else {
                    common::avm(k1::order_of(&module.shared, &OWNER.account_id))
                };
                let method = if *kind == 0 {
                    "miner.order.daughter_delivered"
                } else {
                    "miner.order.confirm_daughter_deletion"
                };
                assert_eq!(
                    notification(&out, method, target)["receipt_id"],
                    hex::encode(id)
                );
            }
        }
        let sender = common::avm(module.address);
        let nonce = f.challenge(sender, gen - 1);
        let sample = nitro_request(
            json!({"nonce":hex::encode(nonce),"owner_contract":address(OWNER),"module_pubkey":hex::encode(pubkey(seed)),"block_time":f.now,"network":hex::encode(DAPP)}),
        );
        if gen == 1 {
            assert_eq!(
                f.call(store(), "tee.admit", &sample["admit"]).status_code,
                0
            );
        }
        let mut request = sample["verify"].clone();
        let binding_hash: [u8; 32] =
            hex::decode(request["binding"]["binding_hash"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
        request["binding"]["miner_sig"] = json!(hex::encode(signer.sign(&binding_hash).to_bytes()));
        request["module_wallet"] = json!({"wallet_id":hex::encode(module.id),"generation":gen,
            "signature":hex::encode(signer.sign(&module.signed_digest(module_identity::REGISTRATION,gen,Sha256::digest([nonce,binding_hash].concat()).into())).to_bytes())});
        let output = call(
            &mut f,
            sender,
            "tee.verify",
            abi(&json_bytes(&request).unwrap()),
            &module,
            &proof,
        );
        assert_eq!(output.status_code, 0, "verification: {output:?}");
        result(&output, sender, 0);
        let reply = routed(&output, "tee.verified", common::avm(module.address));
        assert_eq!(reply["module_wallet"]["wallet_id"], hex::encode(module.id));
        assert_eq!(reply["module_wallet"]["generation"], gen);
        assert_eq!(reply["submitter"], address(sender));
        assert_eq!(reply["binding"]["owner_contract"], address(OWNER));
        module.apply_verified(&output, f.now);

        // Ordinary signed failure answer, no machine deployed and no historic relay.
        let release = hex::decode(reply["tee"]["release_id"].as_str().unwrap()).unwrap();
        let mut code = [0; 32];
        code[..9].copy_from_slice(b"restarted");
        let answer = [
            b"TDA1".as_slice(),
            &pubkey(seed),
            &release,
            &address_bytes(WALLET),
            &gen.to_be_bytes(),
            &1u32.to_be_bytes(),
            &[0, 1],
            &code,
            &[0, 0, 0],
        ]
        .concat();
        let digest: [u8; 32] = Sha256::digest(&answer).into();
        let signed = signer.sign(&module.signed_digest(module_identity::ANSWER, gen, digest));
        let body =
            json!({"answer":hex::encode(&answer),"answer_sig":hex::encode(signed.to_bytes())});
        let sender = common::avm(module.address);
        let stamped = module.send_v2(&signer, &body, f.now);
        let output = call(
            &mut f,
            sender,
            "tee.deploy_answer_v2",
            stamped,
            &module,
            &proof,
        );
        assert_eq!(output.status_code, 0, "answer: {output:?}");
        assert_eq!(
            routed(&output, "deploy.order.failure", WALLET)["answer"],
            body["answer"]
        );
        assert!(output
            .event_intents
            .iter()
            .any(|e| e.event_name == "deploy.answer_v2"));
        if gen == 1 {
            for (kind, answer) in ordinary_answers(&module, &signer, &release)
                .into_iter()
                .enumerate()
            {
                let (id, body) = signed_answer(&module, &signer, gen, &answer);
                let stamped = module.send_v2(&signer, &body, f.now);
                let out = call(
                    &mut f,
                    sender,
                    "tee.deploy_answer_v2",
                    stamped,
                    &module,
                    &proof,
                );
                assert_eq!(out.status_code, 0, "fresh daughter {kind}: {out:?}");
                let target = if kind == 0 {
                    store()
                } else {
                    common::avm(k1::order_of(&module.shared, &OWNER.account_id))
                };
                let method = if kind == 0 {
                    "miner.order.daughter_delivered"
                } else {
                    "miner.order.confirm_daughter_deletion"
                };
                assert_eq!(
                    notification(&out, method, target)["receipt_id"],
                    hex::encode(id)
                );
                pending.push((kind, id, answer, body));
            }
            assert_eq!(&f.state[36..40], b"TVS7");
        } else {
            // One ordinary authorized release configuration with a legitimate
            // larger set of synthetic measurements exercises small-state
            // FullReplace copying without inspecting unrelated admission rows.
            let pcr0 = (0u32..600)
                .map(|i| {
                    let mut row = [0u8; 48];
                    row[..4].copy_from_slice(&i.to_le_bytes());
                    hex::encode(row)
                })
                .collect::<Vec<_>>();
            assert_eq!(f.call(store(),"tee.admit",&json!({
                "release_id":hex::encode([0x99;32]),"measurements":{"pcr0":pcr0},"csp_ids":[],"module":false
            })).status_code,0);
            assert!(f.state.len() < 65_536);

            // Native normal terminal acknowledgements from the canonical R7
            // recipient, not the intermediary CodeStore. Both output modes.
            let order_contract = common::avm(k1::order_of(&module.shared, &OWNER.account_id));
            for (i, (kind, id, _, _)) in pending.iter().enumerate() {
                let body =
                    module_identity::terminal_body(id, 7 + *kind as u64, 2, *kind as u8).to_vec();
                let mut c = Call::new(
                    destination(),
                    Caller::Internal(order_contract),
                    module_identity::TERMINAL_METHOD,
                    body,
                    f.now,
                );
                c.mode = if i == 0 {
                    StateOutputMode::DataPatchList
                } else {
                    StateOutputMode::FullReplace
                };
                let before = f.state.len();
                let out = testing::call::<TeeVerifier>(&f.state, c.clone());
                export(
                    "tee.module.receipt_terminal",
                    &testing::raw_input(&f.state, &c),
                    &out,
                );
                assert_eq!(out.status_code, 0, "terminal {kind}: {out:?}");
                f.state = apply_state(&f.state, &out);
                assert_eq!(before - f.state.len(), 153 + if i == 1 { 4 } else { 0 });
                let repeat = testing::call::<TeeVerifier>(&f.state, c);
                assert_eq!(apply_state(&f.state, &repeat), f.state);
            }
            assert_eq!(&f.state[36..40], b"TVS4");
        }
        f.now += 1;
    }
}

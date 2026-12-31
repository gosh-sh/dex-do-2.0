//! What the wallet records of a paid machine and of a module, which work and which purchase it
//! forwards, and which signature and constructor data it refuses.
use super::*;

/// M W1, G11: a purchase asks for its callback with its own nonce even without a signed reserve;
/// the same send of another method asks for none.
#[test]
fn a_machine_order_without_a_reserve_still_asks_for_its_callback() {
    let ask = |method| {
        let mut args = send_args(order_destination(), method, k1::abi_bytes(b"{}"));
        args.fuel = 0;
        let out = send(&fresh(), Caller::External(key()), 41, &args, NOW);
        assert_eq!(status(&out), 0);
        let [sent] = &out.outbound_intents[..] else {
            panic!("one send: {out:?}")
        };
        assert_eq!((sent.method_id, sent.fuel_fee_shells), (method, 0));
        out.callback_intents
            .iter()
            .map(|c| (c.outbound_index, c.handler_method_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(ask(method::MINER_ORDER), [(0, 41)]);
    assert_eq!(ask(method::MINER_ORDER + 1_000), []);
}

/// M W1: only a second purchase waits for an unresolved one; every ordinary send goes out and
/// leaves the unresolved purchase as it is.
#[test]
fn ordinary_sends_go_out_while_a_purchase_is_unresolved() {
    let pending = testing::state(&buy_machine(&registered(evidence::VLEK), 1));
    let unresolved = wallet(&pending).pending_deployment;
    assert!(unresolved.is_some());
    assert_eq!(status(&buy_machine(&pending, 2)), status::UNAUTHORIZED);
    let mut invoice = vec![0; REGISTRATION_LEN];
    invoice.extend_from_slice(b"certificate");
    for (method, body) in [
        (method::RECEIVE, k1::abi_bytes(b"{}")),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
        ),
        (method::STREAM_INVOICE, common::abi_bytes(&invoice)),
    ] {
        let args = send_args(a(9), method, body);
        let out = send(&pending, Caller::External(key()), 2, &args, NOW);
        assert_eq!(status(&out), 0, "{method}");
        let [sent] = &out.outbound_intents[..] else {
            panic!("one send: {out:?}")
        };
        assert_eq!((sent.destination, sent.method_id), (avm(a(9)), method));
        let after = wallet(&testing::state(&out));
        assert_eq!(after.pending_deployment, unresolved);
    }
}

/// M W3, T §9.2: the miner key's signature must pass the strict check. A key of small order with
/// a zero signature passes the lax check for every message.
#[test]
fn a_binding_signature_that_only_the_lax_check_accepts_is_a_bad_binding() {
    let mut weak = [0; 32];
    weak[0] = 1;
    let mut signature = [0; 64];
    signature[0] = 1;
    for platform in [platform::SNP, platform::NITRO] {
        let mut v = verified_args(platform, evidence::VLEK);
        assert_eq!(status(&verified(&fresh(), verifier(platform), &v)), 0);
        v.tee.miner_pubkey = weak;
        v.binding.miner_pubkey = weak;
        v.binding.miner_sig = signature;
        let digest = sha256(&v.binding.preimage());
        let lax = ed25519_dalek::VerifyingKey::from_bytes(&weak).unwrap();
        let read = ed25519_dalek::Signature::from_bytes(&signature);
        assert!(ed25519_dalek::Verifier::verify(&lax, &digest, &read).is_ok());
        let out = verified(&fresh(), verifier(platform), &v);
        assert_eq!(status(&out), status::BAD_BINDING);
        assert!(out.state_update.is_none() && out.event_intents.is_empty());
    }
}

/// M W3: a module record replaces the earlier one, has no expiry, and its event carries the
/// module key, the operator, the release and the epoch. T §22.1: neither a new module release
/// nor its new epoch-equal record asks the proven machine for a new certificate.
#[test]
fn a_second_module_record_replaces_the_first_and_leaves_the_proven_machine() {
    let epoch = 1_860_000_000;
    let machine = with_machine(&fresh(), proven(HW, platform::SNP), epoch);
    let renewal = verified_args(platform::SNP, evidence::NONE);
    let mut state = testing::state(&verified(&machine, verifier(platform::SNP), &renewal));
    let before = wallet(&state);
    for (operator, release) in [([0x44; 32], [0x52; 32]), ([0x45; 32], [0x53; 32])] {
        let mut v = module_args();
        let owner = Address::new(operator, operator);
        v.submitter = owner;
        v.binding.owner_contract = owner;
        v.tee.release_id = release;
        sign(&mut v.binding, &super::owner());
        let out = verified(&state, verifier(platform::NITRO), &v);
        assert_eq!(status(&out), 0);
        let [event] = &out.event_intents[..] else {
            panic!("one event: {out:?}")
        };
        assert_eq!(event.event_name, event::MODULE_ACTIVE);
        assert_eq!(event.topics, [me().0.to_vec()]);
        assert_eq!(
            event.fields_binary,
            common::event_fields(&[
                ("module_pubkey", EventValue::Data(key().to_vec())),
                ("nitro_epoch", EventValue::U64(epoch)),
                ("operator", EventValue::Data(operator.to_vec())),
                ("release_id", EventValue::Data(release.to_vec())),
            ])
        );
        state = testing::state(&out);
        let after = wallet(&state);
        assert_eq!(
            after.module,
            Some(ModuleRegistration {
                operator,
                release_id: release,
                nitro_epoch: epoch,
            })
        );
        assert_eq!(
            (after.machine, after.proven_hw, after.registration),
            (before.machine, before.proven_hw, before.registration)
        );
        let renewed = verified(&state, verifier(platform::SNP), &renewal);
        assert_eq!(status(&renewed), 0, "no new certificate is asked");
    }
}

/// M W6: before the order callback only the early answer with the largest order number stays, in
/// either arrival order.
#[test]
fn of_two_early_answers_only_the_larger_order_is_kept() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let low = deployment_body(7, [0x31; 32], 17, 10, true);
    let high = deployment_body(8, [0x32; 32], 17, 10, true);
    for arrival in [[&low, &high], [&high, &low]] {
        let mut state = pending.clone();
        for body in arrival {
            let out = nitro_answer(&state, true, body.clone());
            assert!(out.event_intents.is_empty());
            state = testing::state(&out);
        }
        let kept = wallet(&state).pending_deployment.unwrap().early.unwrap();
        assert_eq!((kept.order, kept.hw_identity), (8, [0x32; 32]));
        let numbered = |order: u64| {
            let body = order.to_le_bytes().to_vec();
            wallet(&testing::state(&order_callback(
                &state,
                order_destination(),
                1,
                0,
                body,
            )))
        };
        assert_eq!(numbered(8).machine, Some(([0x32; 32], 17)));
        assert_eq!(numbered(7).machine, None);
    }
}

/// M W6: the record of a paid machine has the values of its certificate, and a delayed answer of
/// an older paid order changes nothing, also while a new purchase waits.
#[test]
fn a_paid_machine_keeps_its_certificates_values_against_a_delayed_older_answer() {
    let buy = |state: &[u8], nonce, order: u64, hw, at| {
        let pending = testing::state(&buy_machine(state, nonce));
        let numbered = testing::state(&order_callback(
            &pending,
            order_destination(),
            nonce,
            0,
            order.to_le_bytes().to_vec(),
        ));
        let body = deployment_body(order, hw, 17, at, true);
        testing::state(&nitro_answer(&numbered, true, body))
    };
    let paid = |order, hw, deployed_at| tee_market_api::PaidDeployment {
        operator: DEPLOY_OPERATOR,
        order,
        provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
        machine_id_sha256: sha256(b"machine"),
        deployed_at,
        hw_identity: hw,
        nitro_epoch: 17,
    };
    let first = buy(&fresh(), 1, 7, HW, 10);
    assert_eq!(wallet(&first).paid_deployment, Some(paid(7, HW, 10)));
    let second = buy(&first, 2, 9, [0x32; 32], 20);
    let newest = Some(paid(9, [0x32; 32], 20));
    assert_eq!(wallet(&second).paid_deployment, newest);
    let waiting = testing::state(&buy_machine(&second, 3));
    for state in [second, waiting] {
        for order in [7, 8, 9] {
            let late = deployment_body(order, [0x33; 32], 17, 30, true);
            let out = nitro_answer(&state, true, late);
            assert_eq!(status(&out), 0);
            assert_eq!(testing::state(&out), state, "order {order}");
            assert!(out.event_intents.is_empty());
        }
    }
}

/// Vote §5: the wallet passes the provider that the Stream named on with the paid work.
#[test]
fn paid_work_keeps_the_provider_that_the_stream_named() {
    let terms = deal_terms(a(50), me());
    for provider in [[0x9d; 32], [0; 32], [0xA7; 32]] {
        let mut work = PaidArgs::from_body(&paid_body(&terms, 500)).unwrap();
        work.provider_id = provider;
        let call = paid_call(
            stream_of(&terms),
            work.to_body(),
            NOW + 10,
            0,
            10u128.pow(12),
        );
        let out = testing::call::<Wallet>(&fresh(), call);
        assert_eq!(status(&out), 0);
        let [sent] = &out.outbound_intents[..] else {
            panic!("one send: {out:?}")
        };
        assert_eq!(sent.method_id, method::BOOSTS_PAID);
        let passed = BoostsPaidArgs::from_body(&sent.body).unwrap();
        assert_eq!((passed.provider_id, passed.totals), (provider, work.totals));
    }
}

/// Migration §3: the opt-in Init needs the same constructor data as the ordinary one.
#[test]
fn an_opt_in_owner_init_creates_the_migration_child() {
    let (address, id, out) = owner_init_for(&shared(), true);
    assert_eq!(out.status_code, 0);
    assert_eq!(wallet(&testing::state(&out)).key, id);
    assert_eq!(
        out.outbound_intents[0].destination,
        avm(k1::boosts(&shared(), &address))
    );
    assert_eq!(
        out.outbound_intents[0].method_id,
        method::INIT_WITH_MIGRATION
    );
}

/// W6: a miner renews against the paid machine alone. Its wallet receives
/// no module message on restart, key replacement or a change of module release.
#[test]
fn miner_renewals_keep_the_paid_machine_without_another_answer() {
    let epoch = 1_860_000_000;
    let mut state = with_machine(&fresh(), proven(HW, platform::SNP), epoch);
    let paid = wallet(&state).paid_deployment.unwrap();
    let mut report = verified_args(platform::SNP, evidence::NONE);
    let mut module = module_args();
    let mut parent = fresh();
    let replacement = miner();
    let public = replacement.verifying_key().to_bytes();
    for lifetime in [600, 1200, 1800, 2400] {
        // The restart at 1200 produces no on-chain change. A different
        // signing key has its own wallet, and can then update its release.
        if lifetime == 1800 {
            // Historical key-derived accounts, not fresh operational deployment.
            parent = historical_wallet(shared(), public, false);
            module.tee.miner_pubkey = public;
            module.binding.miner_pubkey = public;
            sign(&mut module.binding, &replacement);
        }
        if lifetime == 2400 {
            module.tee.release_id = [0x54; 32];
        }
        if lifetime != 1200 {
            let active = testing::call::<Wallet>(
                &parent,
                Call::new(
                    avm(k1::wallet(&shared(), &module.tee.miner_pubkey)),
                    Caller::Internal(avm(verifier(platform::NITRO))),
                    method::TEE_VERIFIED,
                    module.to_bytes(),
                    NOW,
                ),
            );
            assert_eq!(status(&active), 0);
            assert_eq!(names(&active), [event::MODULE_ACTIVE]);
            assert!(active.outbound_intents.is_empty());
            parent = testing::state(&active);
            assert_eq!(
                wallet(&parent).module.unwrap().release_id,
                module.tee.release_id
            );
        }
        report.expires_at = u64::from(NOW) + lifetime;
        let renewed = verified(&state, verifier(platform::SNP), &report);
        assert_eq!(status(&renewed), 0);
        assert_eq!(names(&renewed), [event::REGISTRATION]);
        assert!(renewed.outbound_intents.is_empty());
        state = testing::state(&renewed);
        let after = wallet(&state);
        assert_eq!(after.paid_deployment, Some(paid));
        assert_eq!(after.registration.unwrap().expires_at, report.expires_at);
    }
}

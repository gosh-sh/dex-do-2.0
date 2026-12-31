//! The exact splits, lengths and sums of a Wallet, and its migration mode over an upgrade.
use super::*;

/// W2: one `tee.received` lists at most 16 currencies, in their order; the 17th opens the next.
#[test]
fn a_received_event_lists_sixteen_currencies_in_order() {
    let received = |count: u32| {
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(testing::at(3)),
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            NOW,
        );
        c.value = (1..=count).map(|i| (i, 1_000 + u128::from(i))).collect();
        let out = testing::call::<Wallet>(&fresh(), c);
        assert!(out.event_intents.iter().all(|e| {
            e.event_name == "tee.received" && testing::event_size(e) <= common::MAX_EVENT_BYTES
        }));
        out.event_intents
            .iter()
            .map(|e| {
                let mut fields = testing::fields(e).into_iter();
                fields.find(|f| f.0 == "amounts").unwrap().1
            })
            .collect::<Vec<_>>()
    };
    let amounts = |ids: core::ops::RangeInclusive<u32>| {
        let entry = |i: u32| {
            let amount = 1_000 + u128::from(i);
            [&i.to_le_bytes()[..], &amount.to_le_bytes()].concat()
        };
        ids.flat_map(entry).collect::<Vec<u8>>()
    };
    assert_eq!(received(16), [amounts(1..=16)]);
    assert_eq!(received(17), [amounts(1..=16), amounts(17..=17)]);
}

/// W4: historical module registration still uses the original 72-byte codec.
#[test]
fn a_historical_module_registration_keeps_its_exact_length() {
    let nitro = verifier(platform::NITRO);
    let s = testing::state(&verified(&fresh(), nitro, &module_args()));
    let module = wallet(&s).module.unwrap().to_bytes();
    assert_eq!(module.len(), 72);
    assert_eq!(
        ModuleRegistration::from_bytes(&module).ok(),
        wallet(&s).module
    );
}

/// K4, B §7: an upgrade of the Wallet's code keeps the migration mode, and its next message to
/// Boosts still pays the rent of the 306 migration bytes.
#[test]
fn an_upgraded_migration_wallet_still_pays_for_the_migration_bytes() {
    let rent_after_upgrade = |migrate| {
        let mut w = wallet(&fresh());
        w.migrate_boosts = migrate;
        let s = Account::Wallet(Box::new(w)).to_bytes();
        let mut c = Call::new(
            avm(me()),
            Caller::External(key()),
            method::CODE_UPGRADE,
            acug(9, 7),
            NOW,
        );
        c.nonce = 5;
        let out = testing::call::<Wallet>(&s, c);
        assert!(out.code_upgrade_intent.is_some());
        let s = testing::state(&out);
        assert_eq!(wallet(&s).migrate_boosts, migrate);
        let reward = to_boosts(method::BOOSTS_GET_REWARD, Vec::new());
        let out = owner_call(&s, reward, NOW + 100, 5, 5_000_000_000);
        assert_eq!(status(&out), 0);
        out.outbound_intents
            .iter()
            .map(rent_component)
            .sum::<u128>()
    };
    let ordinary = rent_after_upgrade(false);
    assert_eq!(ordinary, tee_market_api::BOOSTS_RENT_BYTES * 100);
    assert_eq!(rent_after_upgrade(true), ordinary + 306 * 100);
}

/// W1, G6: at the exact u128 sum of the amount and its fuel, and one beyond it, the Wallet forwards
/// what its owner signed; AVM alone settles the debit, and the Wallet keeps no pending record.
#[test]
fn a_send_at_the_u128_boundary_leaves_the_sum_to_avm() {
    let before = wallet(&fresh());
    let mut args = send_args(a(9), 0x1234, Vec::new());
    let boundary = u128::MAX - args.fuel;
    for amount in [boundary, boundary + 1] {
        args.value[0].amount = amount;
        let mut c = Call::new(
            avm(me()),
            Caller::External(key()),
            method::WALLET_SEND,
            args.to_body(),
            NOW,
        );
        c.nonce = 1;
        c.balance = vec![(SHELL_CURRENCY_ID, u128::MAX)];
        let out = testing::call::<Wallet>(&fresh(), c);
        assert_eq!(out.status_code, 0);
        let [sent] = &out.outbound_intents[..] else {
            panic!("one message: {out:?}")
        };
        assert_eq!(sent.extra[0].amount, amount);
        assert_eq!(sent.fuel_fee_shells, args.fuel);
        let after = wallet(&testing::state(&out));
        assert_eq!(WalletState { nonce: 0, ..after }, before);
    }
}

/// G6: refused or surplus money that comes back to the wallet is only balance; the wallet keeps no record of it.
#[test]
fn returned_money_leaves_no_record_in_the_wallet() {
    let s = registered(evidence::VLEK);
    for code in [None, Some(0), Some(1_006)] {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(avm(a(9))),
            method::RECEIVE,
            body,
            NOW,
        );
        c.value = vec![(SHELL_CURRENCY_ID, 77_777)];
        c.balance = c.value.clone();
        c.callback = code.map(|status_code| CallbackHeader {
            cause_msg_hash: [1; 32],
            cause_address: avm(me()),
            status_code,
        });
        let out = testing::call::<Wallet>(&s, c);
        assert_eq!(testing::state(&out), s, "{code:?}");
        assert!(out.outbound_intents.is_empty());
    }
}

/// W3: a purchase is signed with `fuel` 0; any other value is malformed and sends nothing.
#[test]
fn a_purchase_is_signed_with_fuel_zero() {
    let purchase = tee_market_api::BoostsBuyArgs {
        wallet_key: key(),
        levels: 1,
        expected_level: 0,
        expected_generation: 0,
    };
    let to = k1::boosts(&shared(), &me());
    let mut signed = send_args(to, method::BOOSTS_BUY, purchase.to_body());
    signed.value[0].amount = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    for fuel in [0, 1, u128::MAX] {
        signed.fuel = fuel;
        let out = send(&fresh(), Caller::External(key()), 1, &signed, NOW);
        if fuel == 0 {
            assert_eq!(out.status_code, 0);
        } else {
            assert_eq!(refusal(&out, 1), 1002, "{fuel}");
        }
    }
}

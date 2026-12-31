//! The owner's signed sends through the real wallet code to its Boosts.
use super::*;
use tee_market_api::{Amount, SendArgs};

/// The finalized wallet of `KEY` whose Boosts was initialized with `selector`.
fn deployed_wallet(selector: u64) -> OwnerWalletFixture {
    owner_wallet_fixture(
        &shared(),
        &KEY,
        selector == method::INIT_WITH_MIGRATION,
        NOW,
    )
}

fn signed(w: &OwnerWalletFixture, send: &SendArgs) -> MessageOutput {
    let mut c = Call::new(
        avm(w.wallet),
        Caller::External(w.signer),
        method::WALLET_SEND,
        send.to_body(),
        NOW,
    );
    c.nonce = u64::from(NOW) * 1000 + 9;
    c.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    testing::call::<wallet::Wallet>(&w.state, c)
}

/// Boosts section 1: from level 72 upward a purchase is signed with `fuel: 0` and buys one level;
/// the wallet itself attaches the fixed native reserve (M W1).
#[test]
fn a_purchase_from_72_upward_is_signed_without_fuel_and_buys_exactly_one_level() {
    let w = deployed_wallet(0);
    for level in [72, 73, 94, 95] {
        let mut st = state(&installed(level, 100_000_000));
        st.wallet = w.wallet;
        st.wallet_key = Some(w.id);
        let mut s = vec![ROLE_BOOSTS];
        st.encode(&mut s);
        let buy = |levels, fuel| SendArgs {
            to: w.boosts,
            method: method::BOOSTS_BUY,
            value: vec![Amount {
                currency_id: SHELL_CURRENCY_ID,
                amount: tee_market_api::BOOSTS_BUY_ATTACHMENT,
            }],
            fuel,
            body: tee_market_api::BoostsBuyArgs {
                wallet_key: w.id,
                levels,
                expected_level: level,
                expected_generation: 0,
            }
            .to_body(),
        };
        for fuel in [1, 100_000] {
            let out = signed(&w, &buy(1, fuel));
            assert_eq!(out, MessageOutput::failure(status::MALFORMED), "{fuel}");
        }
        for levels in [1, 2] {
            let out = signed(&w, &buy(levels, 0));
            assert_eq!(out.status_code, 0, "{out:?}");
            let [sent] = out.outbound_intents.as_slice() else {
                panic!("one purchase message: {out:?}")
            };
            assert_eq!(
                (sent.destination, sent.method_id, sent.fuel_fee_shells),
                (avm(w.boosts), method::BOOSTS_BUY, MINING_FUEL)
            );
            assert_eq!(
                sent.extra,
                common::shell(tee_market_api::BOOSTS_BUY_ATTACHMENT)
            );
            let mut c = w.credit_call(at(wallet(), sent.method_id, sent.body.clone(), 1, RICH));
            c.value = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_ATTACHMENT)];
            if levels == 1 {
                assert_eq!(state(&ok(&s, c).0).level, level + 1);
            } else {
                assert_eq!(refused(&s, c), status::MALFORMED);
            }
        }
    }
}

/// M W1: the key check goes only to the wallet's own canonical Boosts, and a Boosts takes it only
/// from its own wallet.
#[test]
fn a_migration_key_check_reaches_only_the_wallets_own_boosts() {
    let w = deployed_wallet(method::INIT_WITH_MIGRATION);
    let check = |to| SendArgs {
        to,
        method: method::BOOSTS_MIGRATION_CHECK_KEY,
        value: vec![],
        fuel: 0,
        body: common::abi_bytes(&[]),
    };
    let other_fixture = owner_wallet_fixture(&shared(), &[8; 32], true, NOW);
    let other_wallet = other_fixture.wallet;
    let other_boosts = other_fixture.boosts;
    for to in [
        other_boosts,
        Address::new(other_boosts.dapp_id(), w.boosts.account_id()),
        Address::new(w.boosts.dapp_id(), [9; 32]),
        root(),
        w.wallet,
    ] {
        assert_eq!(
            signed(&w, &check(to)),
            MessageOutput::failure(status::UNAUTHORIZED)
        );
    }
    let out = signed(&w, &check(w.boosts));
    let [sent] = out.outbound_intents.as_slice() else {
        panic!("one key check: {out:?}")
    };
    assert_eq!(
        (sent.destination, sent.method_id),
        (avm(w.boosts), method::BOOSTS_MIGRATION_CHECK_KEY)
    );

    // The same message delivered to the pending Boosts of another wallet.
    let mut init = Call::new(
        avm(other_boosts),
        Caller::Internal(avm(other_wallet)),
        method::INIT_WITH_MIGRATION,
        with_metadata(
            envelope(
                shared().ids.packages.boosts,
                other_wallet.account_id(),
                &k1::boosts_salt(),
                &k1::boosts_init(&shared()),
            ),
            &[("wallet_key", EventValue::Data(other_fixture.id.to_vec()))],
        ),
        NOW,
    );
    init.balance = vec![(SHELL_CURRENCY_ID, RICH)];
    let other = testing::state(&testing::init::<Boosts>(init));
    let mut c = Call::new(
        avm(other_boosts),
        Caller::Internal(avm(w.wallet)),
        sent.method_id,
        sent.body.clone(),
        NOW,
    );
    assert_eq!(refused(&other, c.clone()), status::UNAUTHORIZED);
    c.from = Caller::Internal(avm(other_wallet));
    assert_eq!(testing::state(&testing::call::<Boosts>(&other, c)), other);
}

/// M W1 and Boosts migration: the wallet attaches NACKL to its Boosts only in a migration deposit.
/// Any other method is refused before the wallet sends anything, counts and rent included.
#[test]
fn the_wallet_sends_nackl_to_its_boosts_only_as_a_migration_deposit() {
    let empty = common::abi_bytes(&[]);
    let buy = tee_market_api::BoostsBuyArgs {
        wallet_key: KEY,
        levels: 1,
        expected_level: 0,
        expected_generation: 0,
    };
    let ballot = tee_market_api::BoostsVote {
        id: 1,
        proposal: Address::new(root().dapp_id(), [0xc1; 32]),
        choice: CHOICE_YES,
        amount: tee_market_api::MIN_BALLOT,
        wallet_key: KEY,
    };
    let creation = tee_market_api::Propose {
        endpoint: b"https://provider.example/v1".to_vec(),
        action: tee_market_api::ACTION_ADMIT,
        choice: CHOICE_YES,
        wallet_key: KEY,
        amount: 1,
        request_id: 0,
    };
    let reclaim = tee_market_api::BoostsVoteReclaim {
        id: 1,
        wallet_key: KEY,
    };
    let upgrade = [b"ACUG".as_slice(), &[9; 32], &[7; 32], &[0; 4]].concat();
    // The methods that an owner sends, each with a body the wallet accepts, then those that a
    // Boosts takes only from others, former ones and unknown ones.
    let sendable = [
        (method::RECEIVE, tee_market_api::RECEIVE_BODY.to_vec()),
        (method::BOOSTS_BUY, buy.to_body()),
        (method::BOOSTS_GET_REWARD, empty.clone()),
        (method::BOOSTS_WITHDRAW, empty.clone()),
        (method::BOOSTS_VOTE, ballot.to_body()),
        (method::BOOSTS_VOTE_RECLAIM, reclaim.to_body()),
        (method::BOOSTS_PROPOSE, creation.to_body()),
        (method::BOOSTS_MIGRATION_CHECK_KEY, empty.clone()),
        (method::BOOSTS_MIGRATION_SET, common::abi_bytes(&[0; 429])),
        (method::BOOSTS_MIGRATION_CANCEL, empty.clone()),
        (method::CODE_UPGRADE, upgrade),
    ];
    let others = [
        method::BOOSTS_COUNTS,
        method::BOOSTS_PAID,
        method::BOOSTS_NACKL,
        method::BOOSTS_IDLE_CREDIT,
        method::BOOSTS_INITIAL_VOTE,
        method::BOOSTS_VOTE_RESULT,
        method::BOOSTS_RECLAIM_RESULT,
        0xa9ba7810cd1adb45,
        0xc0717a12019c834d,
        method::INIT_WITH_MIGRATION,
        0,
        method::BOOSTS_MIGRATION_FUND - 1,
        method::BOOSTS_MIGRATION_FUND + 1,
        u64::MAX,
    ];
    let send = |to, method, body, value: &[(u32, u128)]| SendArgs {
        to,
        method,
        value: value
            .iter()
            .map(|&(currency_id, amount)| Amount {
                currency_id,
                amount,
            })
            .collect(),
        fuel: 0,
        body,
    };
    let nackl = (NACKL_CURRENCY_ID, 1);
    let shell = (SHELL_CURRENCY_ID, 2 * tee_market_api::PROPOSAL_CREATION_FEE);
    for selector in [0, method::INIT_WITH_MIGRATION] {
        let w = deployed_wallet(selector);
        let run = |args: &SendArgs| {
            let mut c = Call::new(
                avm(w.wallet),
                Caller::External(w.signer),
                method::WALLET_SEND,
                args.to_body(),
                // Later than the Init, so that the wallet owes its Boosts rent.
                NOW + 100,
            );
            c.nonce = u64::from(c.time) * 1000 + 9;
            c.balance = vec![nackl, (shell.0, 2 * shell.1)];
            testing::call::<wallet::Wallet>(&w.state, c)
        };
        for (method, body) in &sendable {
            let accepted = run(&send(w.boosts, *method, body.clone(), &[shell]));
            assert_eq!(accepted.status_code, 0, "{method:#x} with SHELL");
            for value in [&[nackl][..], &[nackl, shell]] {
                let out = run(&send(w.boosts, *method, body.clone(), value));
                assert_eq!(
                    out,
                    MessageOutput::failure(status::MALFORMED),
                    "{method:#x}"
                );
            }
        }
        for method in others {
            let out = run(&send(w.boosts, method, empty.clone(), &[nackl]));
            assert_ne!(out.status_code, 0, "{method:#x}");
            assert_eq!(out, MessageOutput::failure(out.status_code), "{method:#x}");
        }
        let out = run(&send(
            w.boosts,
            method::BOOSTS_MIGRATION_FUND,
            empty.clone(),
            &[nackl],
        ));
        let sent = out
            .outbound_intents
            .iter()
            .find(|m| m.method_id == method::BOOSTS_MIGRATION_FUND)
            .unwrap();
        assert_eq!(sent.destination, avm(w.boosts));
        assert!(sent.extra.contains(&CurrencyAmount {
            currency_id: NACKL_CURRENCY_ID,
            amount: 1,
        }));
    }
}

#[test]
fn three_levels_at_five_in_generation_two_use_the_wallet_ids_exact_forty_two_bytes() {
    let owner = deployed_wallet(0);
    let mut body = 38u32.to_le_bytes().to_vec();
    body.extend_from_slice(&owner.id);
    body.extend_from_slice(&[3, 5, 2, 0, 0, 0]);
    assert_eq!(body.len(), 42);
    let args = SendArgs {
        to: owner.boosts,
        method: method::BOOSTS_BUY,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: 30_000_000,
        }],
        fuel: 0,
        body: tee_market_api::BoostsBuyArgs {
            wallet_key: owner.id,
            levels: 3,
            expected_level: 5,
            expected_generation: 2,
        }
        .to_body(),
    };
    let out = signed(&owner, &args);
    let [message] = &out.outbound_intents[..] else {
        panic!("one buy")
    };
    assert_eq!(message.destination, avm(owner.boosts));
    assert_eq!(message.method_id, method::BOOSTS_BUY);
    assert_eq!(message.body, body);
}

//! What a pending Boosts accepts and refuses while it awaits its key, its record or its funds.
use super::*;
use tee_market_api::mamaboard::{pack_series, CHANCE_ONE};

/// SHELL one activation sends: the Root's tariff, the paid route and the Root's answer.
const ACTIVATION: u128 = tee_market_api::BOOSTS_MEMBERSHIP_FUNDING;

/// A Boosts in each pending phase, without deposits. The pending record asks for `STAKE`.
fn phases(m: &Market) -> [(&'static str, Vec<u8>); 3] {
    let awaiting_key = testing::state(&m.init(None, &[]));
    let awaiting_data = m.fresh();
    let pending = testing::state(&m.set(&awaiting_data, &m.record(1, STAKE), 0));
    for (state, expected) in [(&awaiting_key, 5), (&awaiting_data, 1), (&pending, 2)] {
        let migration = tests::state(state).migration.unwrap().to_bytes();
        assert_eq!(migration[32], expected, "the phase tag");
    }
    [
        ("awaiting_key", awaiting_key),
        ("awaiting_data", awaiting_data),
        ("pending", pending),
    ]
}

fn cancel(m: &Market, state: &[u8], held: u128) -> MessageOutput {
    let call = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_CANCEL,
        common::abi_bytes(&[]),
        0,
        held,
    );
    testing::call::<Boosts>(state, call)
}

#[test]
fn an_invalid_latest_key_event_at_the_check_changes_nothing_and_never_falls_back() {
    let m = Market::new();
    let initial = testing::state(&m.init(None, &[]));
    let valid = m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY);
    let with_fields = |fields: &[(&str, EventValue)]| EventIntent {
        fields_binary: common::event_fields(fields),
        ..valid.clone()
    };
    let bytes = |seed| EventValue::Data(key(seed).to_vec());
    let mut identity = [0; 32];
    identity[0] = 1;
    let invalid = [
        EventIntent {
            event_class: valid.event_class ^ 1,
            ..valid.clone()
        },
        EventIntent {
            event_name: tee_market_api::event::ROOT_REWARD_READY.into(),
            ..valid.clone()
        },
        EventIntent {
            topics: vec![m.wallet.0.to_vec()],
            ..valid.clone()
        },
        EventIntent {
            topics: vec![],
            ..valid.clone()
        },
        with_fields(&[]),
        with_fields(&[("key", bytes(2))]),
        with_fields(&[("public_key", bytes(2)), ("z", EventValue::U64(1))]),
        with_fields(&[("public_key", EventValue::Data(vec![2; 31]))]),
        // 32 bytes that encode no curve point, and the identity point.
        with_fields(&[("public_key", EventValue::Data(vec![2; 32]))]),
        with_fields(&[("public_key", EventValue::Data(identity.to_vec()))]),
    ];
    for (i, latest) in invalid.into_iter().enumerate() {
        for events in [vec![latest.clone()], vec![valid.clone(), latest]] {
            let out = m.check_key(&initial, m.wallet, Some(m.root), &events);
            assert!(testing::state(&out) == initial, "{i}: {}", events.len());
            assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
        }
    }
    // A valid key of another contract's ring.
    let foreign = m.check_key(
        &initial,
        m.wallet,
        Some(testing::a(51)),
        core::slice::from_ref(&valid),
    );
    assert!(testing::state(&foreign) == initial);

    let captured = testing::state(&m.check_key(&initial, m.wallet, Some(m.root), &[valid]));
    let migration = tests::state(&captured).migration.unwrap();
    assert_eq!(
        (migration.phase, migration.key),
        (Phase::AwaitingData, Some(key(1)))
    );
}

#[test]
fn a_key_check_takes_only_an_empty_body_and_shell() {
    let m = Market::new();
    let initial = testing::state(&m.init(None, &[]));
    let published = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    let check = |body: Vec<u8>, value: Vec<(u32, u128)>| {
        let mut call = m.command(m.wallet, method::BOOSTS_MIGRATION_CHECK_KEY, body, 0, 0);
        call.balance = vec![(NACKL_CURRENCY_ID, 1), (SHELL_CURRENCY_ID, SHELL), (3, 1)];
        call.value = value;
        let raw = Market::input_with_key_read(&initial, &call, false, Some(m.root), &published);
        Boosts::process_message(decode_message_input(&raw).unwrap())
    };
    let empty = common::abi_bytes(&[]);
    for body in [
        vec![],
        vec![0; 5],
        common::abi_bytes(&[0]),
        tee_market_api::RECEIVE_BODY.to_vec(),
    ] {
        refused(check(body, vec![]), status::MALFORMED);
    }
    for value in [
        vec![(NACKL_CURRENCY_ID, 1)],
        vec![(3, 1)],
        vec![(NACKL_CURRENCY_ID, 1), (SHELL_CURRENCY_ID, 1)],
        vec![(SHELL_CURRENCY_ID, 1), (3, 1)],
    ] {
        refused(check(empty.clone(), value), status::MALFORMED);
    }
    for value in [vec![], vec![(SHELL_CURRENCY_ID, 1)]] {
        let state = testing::state(&check(empty.clone(), value));
        assert_eq!(tests::state(&state).migration.unwrap().key, Some(key(1)));
    }
}

#[test]
fn a_stored_record_is_never_replaced_by_the_same_or_a_conflicting_one() {
    let m = Market::new();
    let first = m.record(1, STAKE);
    let pending = testing::state(&m.set(&m.fresh(), &first, 0));
    // The same key signs other values for the same destination.
    let conflicting = |change: fn(&mut BoostsMigrationData)| {
        let mut record = first.clone();
        change(&mut record.data);
        let bytes = record.signing_bytes(m.root, m.wallet, m.boosts);
        record.signature = sign(1, &bytes);
        assert_eq!(m.set(&m.fresh(), &record, 0).status_code, 0, "a valid one");
        record
    };
    let records = [
        first.clone(),
        conflicting(|data| data.level = 96),
        conflicting(|data| data.boost_count += 1),
        conflicting(|data| data.required_nackl = 0),
        conflicting(|data| data.required_nackl = STAKE + 1),
        conflicting(|data| data.source_state = [9; 32]),
    ];
    for record in &records {
        refused(m.set(&pending, record, 0), status::NOT_READY);
    }
    let active = testing::state(&m.fund(&pending, STAKE, STAKE));
    let installed = tests::state(&active);
    assert_eq!(
        (installed.level, installed.balance, installed.locked),
        (23, 81, STAKE)
    );
    assert_eq!(
        installed.migration.unwrap().phase,
        Phase::Active(first.data)
    );
    for record in &records {
        refused(m.set(&active, record, STAKE), status::NOT_READY);
    }
}

#[test]
fn only_the_owner_wallet_funds_a_migration_in_every_pending_phase() {
    let m = Market::new();
    let another_owner = k1::wallet(&m.shared, &[8; 32]);
    for (phase, state) in phases(&m) {
        for funder in [
            testing::a(51),
            m.root,
            m.boosts,
            another_owner,
            Address::new(m.wallet.dapp_id(), [1; 32]),
            Address::new([1; 32], m.wallet.account_id()),
        ] {
            let call = m.command(
                funder,
                method::BOOSTS_MIGRATION_FUND,
                common::abi_bytes(&[]),
                STAKE,
                STAKE,
            );
            refused(testing::call::<Boosts>(&state, call), status::UNAUTHORIZED);
        }
        assert_eq!(m.fund(&state, 1, 1).status_code, 0, "{phase}: the owner");
    }
}

#[test]
fn one_unit_below_the_requirement_waits_and_equality_activates() {
    let m = Market::new();
    let short = m.fund(
        &testing::state(&m.set(&m.fresh(), &m.record(1, STAKE), 0)),
        STAKE - 1,
        STAKE - 1,
    );
    assert!(short.outbound_intents.is_empty());
    migration_event(
        &short,
        m.boosts,
        tee_market_api::event::BOOSTS_MIGRATION_PENDING,
        &[
            ("has_record", EventValue::U64(1)),
            ("held", EventValue::U128(STAKE - 1)),
            ("required", EventValue::U128(STAKE)),
        ],
        Some(1),
    );
    let waiting = testing::state(&short);
    let state = tests::state(&waiting);
    assert_eq!((state.level, state.balance, state.locked), (0, 0, 0));
    assert!(matches!(state.migration.unwrap().phase, Phase::Pending(_)));

    let equal = m.fund(&waiting, 1, STAKE);
    let state = tests::state(&testing::state(&equal));
    assert_eq!((state.level, state.balance, state.locked), (23, 81, STAKE));
    assert!(matches!(state.migration.unwrap().phase, Phase::Active(_)));
    assert_eq!(equal.outbound_intents.len(), 1);
}

/// The one Root transition of an activation is paid from the Boosts' own SHELL. Without it the
/// record or the deposit is refused as a whole, and the same step succeeds after a top-up.
#[test]
fn activation_without_its_exact_operation_funding_is_refused_as_a_whole() {
    let m = Market::new();
    let record = m.record(1, STAKE);
    let prefunded = testing::state(&m.fund(&m.fresh(), STAKE, STAKE));
    let pending = testing::state(&m.set(&m.fresh(), &record, 0));
    let last_deposit = m.command(
        m.wallet,
        method::BOOSTS_MIGRATION_FUND,
        common::abi_bytes(&[]),
        STAKE,
        STAKE,
    );
    let submission = m.command(
        testing::a(51),
        method::BOOSTS_MIGRATION_SET,
        record.to_body(),
        0,
        STAKE,
    );
    for (state, call) in [(&pending, last_deposit), (&prefunded, submission)] {
        let with_shell = |shell| {
            let mut call = call.clone();
            call.balance = vec![(NACKL_CURRENCY_ID, STAKE), (SHELL_CURRENCY_ID, shell)];
            testing::call::<Boosts>(state, call)
        };
        refused(with_shell(ACTIVATION - 1), status::NOT_COVERED);
        let active = with_shell(ACTIVATION);
        let state = tests::state(&testing::state(&active));
        assert_eq!((state.level, state.balance, state.locked), (23, 81, STAKE));
        let [transition] = active.outbound_intents.as_slice() else {
            panic!("one Root transition: {active:?}")
        };
        assert_eq!(transition.method_id, method::ROOT_LEVEL_TRANSITION);
        assert_eq!(transition.extra, common::shell(10_000_000));
        assert_eq!(
            transition.fuel_fee_shells,
            tee_market_api::ROOT_LEVEL_TRANSITION_FUEL
        );
    }
}

#[test]
fn every_mining_and_withdrawal_call_is_not_ready_in_each_pending_phase() {
    let m = Market::new();
    let ready = testing::call::<MiningRoot>(
        &m.root_state,
        Call::new(
            avm(m.root),
            Caller::Internal(testing::multisig()),
            method::ROOT_SET_PARAMS,
            tee_market_api::RewardConfig::genesis(NOW).to_body(),
            NOW,
        ),
    )
    .event_intents
    .into_iter()
    .find(|e| e.event_class == tee_market_api::ROOT_REWARD_READY_CLASS)
    .unwrap();
    let catalog = k1::mamaboard_catalog(&m.shared);
    let series: Series = core::array::from_fn(|_| (100, CHANCE_ONE, 0));
    let prices = EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: series_class(1),
        event_name: SERIES_EVENT.into(),
        topics: vec![],
        fields_binary: common::event_fields(&[(
            "levels",
            EventValue::Data(pack_series(&series).to_vec()),
        )]),
    };
    let (proposal, rings) = ballot_rings(&m, 1);
    let funding = if cfg!(feature = "provider-eligibility-prototype") {
        tee_market_api::provider_funding::PROPOSE_ATTACHMENT
    } else {
        tee_market_api::BOOSTS_PROPOSE_ATTACHMENT
    };
    let calls = [
        (
            "purchase",
            m.wallet,
            method::BOOSTS_BUY,
            tee_market_api::BoostsBuyArgs {
                wallet_key: OWNER,
                levels: 1,
                expected_level: 0,
                expected_generation: 0,
            }
            .to_body(),
            vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_BUY_ATTACHMENT)],
            vec![(catalog, prices)],
        ),
        (
            "work",
            m.wallet,
            method::BOOSTS_PAID,
            BoostsPaidArgs {
                stream: testing::a(60),
                model_hash: [5; 32],
                wallet_key: OWNER,
                totals: tee_market_api::EpochTotals {
                    epoch: 1,
                    input: 1,
                    cached: 0,
                    output: 1,
                    amount: 7,
                    commission: 0,
                    paid_n: 1,
                    refused_n: 0,
                },
                provider_id: [0x9d; 32],
            }
            .to_body(),
            vec![],
            vec![(m.root, ready)],
        ),
        (
            "idle grant",
            m.root,
            method::BOOSTS_IDLE_CREDIT,
            IdleCredit {
                earned_from: 10,
                earned_to: 20,
            }
            .to_body(),
            vec![],
            vec![],
        ),
        (
            "reward",
            m.root,
            method::BOOSTS_NACKL,
            NacklReply {
                epoch: 0,
                portions: 0,
            }
            .to_body(),
            vec![(NACKL_CURRENCY_ID, 5)],
            vec![],
        ),
        (
            "reward request",
            m.wallet,
            method::BOOSTS_GET_REWARD,
            common::abi_bytes(&[]),
            vec![],
            vec![],
        ),
        (
            "vote",
            m.wallet,
            method::BOOSTS_VOTE,
            tee_market_api::BoostsVote {
                id: 1,
                proposal,
                choice: CHOICE_YES,
                amount: STAKE,
                wallet_key: OWNER,
            }
            .to_body(),
            vec![],
            rings.to_vec(),
        ),
        (
            "proposal",
            m.wallet,
            method::BOOSTS_PROPOSE,
            tee_market_api::FundedPropose {
                proposal: tee_market_api::Propose {
                    endpoint: b"https://provider.example/v1".to_vec(),
                    action: tee_market_api::ACTION_ADMIT,
                    choice: CHOICE_YES,
                    wallet_key: OWNER,
                    amount: 1,
                    request_id: 0,
                },
                business_funding: funding,
            }
            .to_body(),
            vec![(SHELL_CURRENCY_ID, funding)],
            vec![],
        ),
        (
            "reclaim",
            m.wallet,
            method::BOOSTS_VOTE_RECLAIM,
            tee_market_api::BoostsVoteReclaim {
                id: 1,
                wallet_key: OWNER,
            }
            .to_body(),
            vec![],
            vec![],
        ),
        (
            "withdrawal",
            m.wallet,
            method::BOOSTS_WITHDRAW,
            OWNER.to_body(),
            vec![],
            vec![],
        ),
    ];
    // The control: an ordinary Boosts with a lock, Boosts and a held vote accepts every call.
    let mut open = tests::state(&testing::state(&testing::init::<Boosts>(m.init_call(0))));
    open.wallet_key = Some(OWNER);
    open.locked = 5 * STAKE;
    open.balance = 1_000;
    open.votes.push(VoteRecord {
        id: 1,
        proposal,
        choice: CHOICE_YES,
        locked: STAKE,
        free: 0,
    });
    let mut ordinary = vec![ROLE_BOOSTS];
    open.encode(&mut ordinary);
    let run = |state: &[u8], from, method, body: &Vec<u8>, value: &Vec<_>, events: &Vec<_>| {
        let mut call = m.command(from, method, body.clone(), 0, 10 * STAKE);
        call.value = value.clone();
        call.balance[1].1 = 10 * funding;
        if events.is_empty() {
            testing::call::<Boosts>(state, call)
        } else {
            testing::call_with_events::<Boosts>(state, call, events)
        }
    };
    for (name, from, method, body, value, events) in &calls {
        let out = run(&ordinary, *from, *method, body, value, events);
        assert_eq!(out.status_code, 0, "{name} on an ordinary Boosts");
        for (phase, state) in phases(&m) {
            let out = run(&state, *from, *method, body, value, events);
            if *method == method::BOOSTS_PAID {
                assert_eq!(out.status_code, 0, "{name} in {phase}");
                assert_eq!(testing::applied(&state, &out), state);
                assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
                assert_eq!(out.event_intents.len(), 1);
                assert_eq!(out.event_intents[0].event_name, event::DROPPED);
                assert_eq!(
                    testing::field(&out.event_intents[0], "reason"),
                    Some(dropped::REWARD_NOT_READY.into())
                );
            } else {
                assert_eq!(
                    out,
                    MessageOutput::failure(status::NOT_READY),
                    "{name} in {phase}"
                );
            }
        }
    }
}

#[test]
fn cancellation_is_terminal_and_frees_the_deposit_in_each_pending_phase() {
    let m = Market::new();
    let deposit = STAKE / 2;
    let published = [m.key_event(1, method::ROOT_SET_BOOST_PUBLIC_KEY)];
    for (phase, state) in phases(&m) {
        let funded = testing::state(&m.fund(&state, deposit, deposit));
        for stranger in [testing::a(51), m.root] {
            let call = m.command(
                stranger,
                method::BOOSTS_MIGRATION_CANCEL,
                common::abi_bytes(&[]),
                0,
                deposit,
            );
            refused(testing::call::<Boosts>(&funded, call), status::UNAUTHORIZED);
        }
        let out = cancel(&m, &funded, deposit);
        assert!(out.outbound_intents.is_empty(), "{phase}");
        migration_event(
            &out,
            m.boosts,
            tee_market_api::event::BOOSTS_MIGRATION_CANCELLED,
            &[("held", EventValue::U128(deposit))],
            Some(1),
        );
        let cancelled = testing::state(&out);
        let state = tests::state(&cancelled);
        assert_eq!((state.level, state.balance, state.locked), (0, 0, 0));
        assert_eq!(state.migration.unwrap().phase, Phase::Cancelled);

        for again in [
            cancel(&m, &cancelled, deposit),
            m.set(&cancelled, &m.record(1, 0), deposit),
            m.fund(&cancelled, 1, deposit + 1),
            m.check_key(&cancelled, m.wallet, Some(m.root), &published),
        ] {
            refused(again, status::NOT_READY);
        }
        let withdrawal = m.withdraw(&cancelled, deposit);
        let payout = emitted(&withdrawal, method::RECEIVE);
        assert_eq!(addr(payout.destination), m.wallet);
        assert_eq!(
            payout.extra,
            [CurrencyAmount {
                currency_id: NACKL_CURRENCY_ID,
                amount: deposit,
            }]
        );
    }
}

/// The record names the owner key, the package and the Init hash that K1 turns into the address of
/// the Wallet. A record that opens another address is refused although its signature is valid.
#[test]
fn a_record_that_opens_another_wallet_address_is_refused() {
    let m = Market::new();
    let initial = m.fresh();
    let genuine = m.record(1, STAKE);
    let opening = |change: fn(&mut SignedBoostsMigration)| {
        let mut record = genuine.clone();
        change(&mut record);
        record.signature = sign(1, &record.signing_bytes(m.root, m.wallet, m.boosts));
        record
    };
    for record in [
        opening(|r| r.wallet_key[0] ^= 1),
        opening(|r| r.wallet_package_id[31] ^= 1),
        opening(|r| r.wallet_init_hash[0] ^= 1),
        opening(|r| core::mem::swap(&mut r.wallet_package_id, &mut r.wallet_init_hash)),
    ] {
        assert_ne!(record.signature, genuine.signature);
        refused(m.set(&initial, &record, 0), status::UNAUTHORIZED);
    }
    assert_eq!(m.set(&initial, &genuine, 0).status_code, 0);
}

#[test]
fn a_deposit_is_nackl_with_an_empty_body_in_every_pending_phase() {
    let m = Market::new();
    let deposit = |body: Vec<u8>, value: &[(u32, u128)]| {
        let mut call = m.command(m.wallet, method::BOOSTS_MIGRATION_FUND, body, 0, 0);
        call.balance = vec![
            (NACKL_CURRENCY_ID, STAKE),
            (SHELL_CURRENCY_ID, SHELL),
            (3, 1),
        ];
        call.value = value.to_vec();
        call
    };
    let empty = common::abi_bytes(&[]);
    let nackl = (NACKL_CURRENCY_ID, STAKE / 2);
    for (phase, state) in phases(&m) {
        let run = |call| testing::call::<Boosts>(&state, call);
        for body in [
            vec![],
            vec![0; 5],
            common::abi_bytes(&[0]),
            tee_market_api::RECEIVE_BODY.to_vec(),
        ] {
            refused(run(deposit(body, &[nackl])), status::MALFORMED);
        }
        for value in [
            &[][..],
            &[(SHELL_CURRENCY_ID, 1)],
            &[(3, 1)],
            &[nackl, (3, 1)],
        ] {
            refused(run(deposit(empty.clone(), value)), status::MALFORMED);
        }
        for value in [&[nackl][..], &[nackl, (SHELL_CURRENCY_ID, 1)]] {
            let out = run(deposit(empty.clone(), value));
            assert_eq!(out.status_code, 0, "{phase}");
        }
    }
}

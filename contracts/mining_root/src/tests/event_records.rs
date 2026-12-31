//! Boosts §5 and Vote §5: the whole records that the Root publishes about work it pays, refuses
//! or ignores, and which code of the list earns.
use super::*;

const OTHER: [u8; 32] = [0x0c; 32];

fn joined() -> Vec<u8> {
    effective_population(&configured(1_000), &[(0, 1)])
}

fn tap_of(provider: [u8; 32], code: [u8; 32]) -> Call {
    let mut work = TapInput::from_body(&tap(1, 0, 0, 5)).unwrap();
    (work.provider, work.code) = (provider, code);
    call(boosts(1), method::ROOT_GET_TAP, work.to_body(), 10)
}

fn claim_of(epoch: u64, amount: u128, code: [u8; 32], seq: u32) -> Call {
    let mut reward = TapReward::from_body(&claim(1, epoch, &[(0, amount)])).unwrap();
    reward.code = code;
    funded(call(
        boosts(1),
        method::ROOT_TAP_REWARD,
        reward.to_body(),
        seq,
    ))
}

fn idle_of(code: [u8; 32]) -> Call {
    let body = tee_market_api::Idle {
        wallet_key: key(1),
        endpoint: PROVIDER,
        earned_from: 100,
        earned_to: 160,
        code,
    }
    .to_body();
    funded(call(boosts(1), method::ROOT_IDLE, body, 10))
}

/// The only event of `out`, with the Root as its only topic.
fn one(out: &MessageOutput) -> &EventIntent {
    let [event] = out.event_intents.as_slice() else {
        panic!("one event: {out:?}")
    };
    assert_eq!(event.topics, [me().0.to_vec()]);
    event
}

/// B §5, Vote §5: a tap, a claim and an idle request of a code that is not on the list each
/// publish the whole `outdated` record and earn nothing; an idle interval counts its seconds.
#[test]
fn work_and_idle_time_of_an_unlisted_code_publish_the_whole_outdated_record() {
    let s = ok(&joined(), tap_of(PROVIDER, CODE)).0;
    for (call, amount) in [
        (tap_of(PROVIDER, OTHER), 5),
        (claim_of(0, 7, OTHER, 2_001), 7),
        (idle_of(OTHER), 60),
    ] {
        let (after, out) = ok(&s, call);
        assert_eq!(st(&after), st(&s));
        assert!(out.outbound_intents.is_empty());
        let event = one(&out);
        assert_eq!(event.event_name, event::ROOT_OUTDATED);
        assert_eq!(
            event.fields_binary,
            common::event_fields(&[
                ("amount", EventValue::U128(amount)),
                ("boosts", EventValue::Address(avm(boosts(1)))),
                ("code", EventValue::Data(OTHER.to_vec())),
                ("epoch", EventValue::U64(0)),
            ])
        );
    }
    let (_, credited) = ok(&s, idle_of(CODE));
    assert_eq!(credited.outbound_intents.len(), 1, "the listed code earns");
}

/// Vote §5: the refused portion names the provider that is not eligible.
#[test]
fn an_ineligible_portion_names_its_amount_provider_and_epoch() {
    let s = ok(&joined(), tap_of(PROVIDER, CODE)).0;
    let stranger = [0x5e; 32];
    let (after, out) = ok(&s, tap_of(stranger, CODE));
    assert_eq!(st(&after), st(&s));
    let event = one(&out);
    assert_eq!(event.event_name, event::ROOT_INELIGIBLE);
    assert_eq!(
        event.fields_binary,
        common::event_fields(&[
            ("amount", EventValue::U128(5)),
            ("endpoint", EventValue::Data(stranger.to_vec())),
            ("epoch", EventValue::U64(0)),
        ])
    );
}

/// B §5: while two codes are listed and started, work of either one is tapped and paid in the
/// same epoch.
#[test]
fn two_listed_codes_are_both_tapped_and_paid_in_one_epoch() {
    let mut both = st(&joined());
    both.votes.boosts_codes.push(crate::vote::BoostsCode {
        code: OTHER,
        from_epoch: 0,
        from_time: 0,
    });
    let mut s = both.to_bytes();
    for (n, code) in [(1u64, CODE), (2, OTHER)] {
        let (next, out) = ok(&s, tap_of(PROVIDER, code));
        assert_eq!(st(&next).taps[0].taps[0], 5 * n);
        assert_eq!(
            out.event_intents.last().unwrap().event_name,
            event::ROOT_TAP
        );
        s = next;
    }
    // Each code did half of the work of the epoch.
    for code in [CODE, OTHER] {
        let (_, out) = ok(&s, claim_of(0, 5, code, 2_001));
        assert_eq!(requested_nackl(&out), 165_000, "{code:?}");
    }
}

/// B §5: a tap and an idle interval that name no code earn nothing.
#[test]
fn a_tap_and_an_idle_interval_without_a_code_earn_nothing() {
    let s = joined();
    for (unnamed, expected) in [
        (
            tap_of(PROVIDER, [0; 32]),
            &[event::ROOT_REWARD, event::ROOT_OUTDATED][..],
        ),
        (idle_of([0; 32]), &[event::ROOT_OUTDATED][..]),
    ] {
        let (after, out) = ok(&s, unnamed);
        assert_eq!(st(&after).taps, st(&s).taps);
        assert!(out.outbound_intents.is_empty());
        let names: Vec<_> = out
            .event_intents
            .iter()
            .map(|e| e.event_name.as_str())
            .collect();
        assert_eq!(names, expected);
        for event in &out.event_intents {
            assert_eq!(event.topics, [me().0.to_vec()]);
        }
    }
}

/// B §5 `tee.mining_root.paid`: the minted amount, its Boosts, the claimed epoch, the number of
/// portions and the stored sum.
#[test]
fn a_paid_claim_publishes_the_mint_its_boosts_epoch_and_the_stored_sum() {
    let mut state = st(&ok(&joined(), tap_of(PROVIDER, CODE)).0);
    state.reward.reward_sum = 41;
    state.epoch_start = 1_000;
    state.taps[0].epoch = 1_000;
    let (after, out) = ok(&state.to_bytes(), claim_of(1_000, 5, CODE, 3_001));
    let minted = requested_nackl(&out);
    assert_eq!(minted, 330_000);
    assert_eq!(st(&after).reward.reward_sum, 41 + minted);
    let paid = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ROOT_PAID)
        .unwrap();
    assert_eq!(paid.topics, [me().0.to_vec()]);
    assert_eq!(
        paid.fields_binary,
        common::event_fields(&[
            ("amount", EventValue::U128(minted)),
            ("boosts", EventValue::Address(avm(boosts(1)))),
            ("epoch", EventValue::U64(1_000)),
            ("portions", EventValue::U64(1)),
            ("reward_sum", EventValue::U128(41 + minted)),
        ])
    );
}

#[test]
fn the_root_pays_one_admitted_code_but_never_the_mixed_epoch_marker() {
    let source = ok(&joined(), tap_of(PROVIDER, CODE)).0;
    let (unchanged, rejected) = ok(&source, claim_of(0, 5, [0xff; 32], 2_001));
    assert_eq!(st(&unchanged), st(&source));
    assert!(rejected.outbound_intents.is_empty());
    assert_eq!(one(&rejected).event_name, event::ROOT_OUTDATED);
    let (paid, accepted) = ok(&source, claim_of(0, 5, CODE, 2_001));
    assert_eq!(requested_nackl(&accepted), 330_000);
    assert_eq!(
        st(&paid).reward.reward_sum,
        st(&source).reward.reward_sum + 330_000
    );
    assert!(accepted
        .event_intents
        .iter()
        .any(|e| e.event_name == event::ROOT_PAID));
}

#[test]
fn the_whole_paid_amount_is_reported_once_and_never_joins_the_denominator() {
    for amount in [1, 1_000_000_000, 9_999_999_999] {
        let root = ok(&joined(), tap_of(PROVIDER, CODE)).0;
        let mut req = tap_of([0x53; 32], CODE);
        let mut args = TapInput::from_body(&req.body).unwrap();
        args.amount = amount;
        req.body = args.to_body();
        let (after, out) = ok(&root, req);
        assert_eq!(after, root);
        assert!(out.outbound_intents.is_empty());
        let e = one(&out);
        assert_eq!(e.event_name, event::ROOT_INELIGIBLE);
        assert_eq!(
            e.fields_binary,
            common::event_fields(&[
                ("amount", EventValue::U128(amount)),
                ("endpoint", EventValue::Data(vec![0x53; 32])),
                ("epoch", EventValue::U64(0)),
            ])
        );
    }
}

//! Which request repeats a recorded attempt, and what a fresh purchase reports to the root
//! (`TEE_Boosts_NACKL.md` §4).
use super::*;

/// The single event of a repeat, which names the recorded attempt and sends nothing.
fn repeated(raw: &[u8], out: &MessageOutput) -> Vec<u8> {
    assert_eq!(testing::state(out), raw);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(out), [event::PURCHASE_REPLAYED]);
    out.event_intents[0].fields_binary.clone()
}

/// B §4: a stored failure is found by its generation and level alone, for any positive count of
/// levels. A count of zero is no request.
#[test]
fn a_failed_purchase_is_replayed_for_any_positive_count_of_levels() {
    let class = series_class(4);
    let mut terms = initial_series(4).unwrap();
    terms[1] = (72_000, 500_000_000, 72);
    let snapshots = vec![(class, pack_series(&terms).to_vec())];
    let read = [(catalog(), class, snapshots)];
    let mut losing = buy_at(73, 1, NOW, 1);
    losing.rand = attempt_rand(&losing, 0, 73, 500_000_000, false);
    let lost = with_reads(&installed(73, 1_000_000), &losing, &read);
    let failed = testing::state(&lost);
    let original = lost
        .event_intents
        .iter()
        .find(|e| e.event_name == event::ATTEMPT_FAILED)
        .unwrap();
    for levels in [1, 2, 23] {
        let again = with_reads(&failed, &buy_at(73, levels, NOW, 1), &read);
        assert_eq!(repeated(&failed, &again), original.fields_binary);
    }
    assert_eq!(refused(&failed, buy_at(73, 0, NOW, 1)), status::MALFORMED);
}

/// B §4: from level 72 on the count is one, also for the repeat of a purchase that was won.
#[test]
fn a_won_purchase_is_not_replayed_for_another_count_of_levels() {
    let (won, out) = ok(&installed(72, PRICES[72]), buy_at(72, 1, NOW, 1));
    let original = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::LEVEL)
        .unwrap();
    for levels in [0, 2] {
        let again = buy_at(72, levels, NOW, 1);
        assert_eq!(refused(&won, again), status::MALFORMED);
    }
    let (_, again) = ok(&won, buy_at(72, 1, NOW, 1));
    assert_eq!(repeated(&won, &again), original.fields_binary);
}

/// B §4: a purchase names the present generation; the next one is refused like an old one.
#[test]
fn a_purchase_for_a_coming_generation_is_refused() {
    for generation in [0, 1] {
        let mut boosts = state(&installed(72, PRICES[72]));
        boosts.generation = generation;
        let raw = [&[ROLE_BOOSTS][..], &boosts.to_bytes()].concat();
        let coming = buy_generation(generation + 1, 72, 1, NOW, 1);
        assert_eq!(refused(&raw, coming), status::MALFORMED);
        let (bought, _) = ok(&raw, buy_generation(generation, 72, 1, NOW, 1));
        assert_eq!(state(&bought).level, 73);
    }
}

/// B §4: the root hears of a purchase as `wallet_key, join, old_level, new_level, unlocked`. The
/// constructor's own message was the join, and nothing is unlocked, whatever the lock holds.
#[test]
fn a_purchase_reports_its_levels_and_unlocks_nothing() {
    let mut boosts = state(&fresh());
    boosts.balance = 2_500;
    boosts.locked = 900;
    let raw = [&[ROLE_BOOSTS][..], &boosts.to_bytes()].concat();
    let (bought, out) = ok(&raw, buy_at(0, 2, NOW, 1));
    let [transition] = sent(&out, method::ROOT_LEVEL_TRANSITION)[..] else {
        panic!("one transition: {out:?}")
    };
    let expected = [&KEY[..], &[0, 0, 2], &[0; 16], &[1]].concat();
    assert_eq!(transition.body, common::abi_bytes(&expected));
    assert_eq!((state(&bought).level, state(&bought).locked), (2, 900));
}

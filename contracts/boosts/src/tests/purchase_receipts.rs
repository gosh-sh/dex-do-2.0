//! The receipts of paid attempts from level 72 upward: which request replays an original result,
//! which one is refused and which one is a fresh attempt.
use super::*;

/// The price and the reset level of the catalog's default entries for the attempts at 72, 73 and 74.
const TERMS: [(u8, u128, u8); 3] = [(72, 141_680, 72), (73, 212_520, 72), (74, 708_400, 73)];

fn default_terms() -> Series {
    core::array::from_fn(|i| {
        (
            PRICES[72 + i] as u64,
            CHANCES_PPB[72 + i],
            tee_market_api::mamaboard::initial_reset(73 + i as u8),
        )
    })
}

fn published(terms: &Series) -> Vec<CatalogRead> {
    let class = series_class(4);
    vec![(catalog(), class, vec![(class, pack_series(terms).to_vec())])]
}

fn default_series() -> Vec<CatalogRead> {
    published(&default_terms())
}

/// One fresh attempt at the current level and generation: the signed request, whose draw wins or
/// loses, the state after it and after the root's answer to a changed level, and its output.
fn attempt(s: &[u8], wins: bool) -> (Call, Vec<u8>, MessageOutput) {
    let before = state(s);
    let (_, price, reset) = TERMS[usize::from(before.level - 72)];
    let mut c = buy_generation(before.generation, before.level, 1, NOW, 1);
    let chance = CHANCES_PPB[usize::from(before.level)];
    c.rand = attempt_rand(&c, before.generation, before.level, chance, wins);
    let out = with_reads(s, &c, &default_series());
    let mut raw = testing::state(&out);
    let after = state(&raw);
    assert_eq!(after.balance, before.balance - price, "one exact debit");
    assert_eq!(
        (after.level, after.generation),
        if wins {
            (before.level + 1, before.generation)
        } else {
            (reset, before.generation + 1)
        }
    );
    let told = sent(&out, method::ROOT_LEVEL_TRANSITION).len();
    assert_eq!(told, usize::from(after.level != before.level));
    if told == 1 {
        let next = epoch_of(c.seq_no.into()) + EPOCH_BLOCKS;
        let answer = confirm_level(&raw, next, after.level, c.seq_no, 0);
        raw = testing::applied(&raw, &answer);
    }
    (c, raw, out)
}

/// The same signed request again, with neither funding nor a catalog snapshot, on an account that
/// could not pay for a fresh attempt. A replay answers with the original result and nothing else.
fn replays(s: &[u8], request: &Call, before: u8, after: u8, balance: u128) {
    let mut poor = state(s);
    poor.balance = 0;
    let mut raw = vec![ROLE_BOOSTS];
    poor.encode(&mut raw);
    let mut again = request.clone();
    again.value.clear();
    again.balance.clear();
    again.rand = [0xa5; 32];
    let out = testing::call::<Boosts>(&raw, again);
    assert_eq!(testing::state(&out), raw, "a replay changes nothing");
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    let [receipt] = out.event_intents.as_slice() else {
        panic!("one receipt: {out:?}")
    };
    assert_eq!(receipt.event_name, event::PURCHASE_REPLAYED);
    let price = TERMS[usize::from(before - 72)].1;
    assert_eq!(
        receipt.fields_binary,
        common::event_fields(&[
            ("balance", EventValue::U128(balance)),
            ("level_after", EventValue::U64(after.into())),
            ("level_before", EventValue::U64(before.into())),
            ("price", EventValue::U128(price)),
            // The root hears of a changed level only.
            ("root_sent", EventValue::U64((before != after).into())),
        ])
    );
}

/// A request of a cleared or overwritten receipt is an ordinary stale request.
fn stale(s: &[u8], request: &Call) {
    let out = with_reads(s, request, &default_series());
    assert_eq!(out, MessageOutput::failure(status::MALFORMED));
}

#[test]
fn a_newer_failure_overwrites_the_retained_one() {
    let (first, s, _) = attempt(&installed(73, 1_000_000), false);
    replays(&s, &first, 73, 72, 787_480);
    let (second, s, _) = attempt(&s, false);
    replays(&s, &second, 72, 72, 645_800);
    stale(&s, &first);
}

#[test]
fn an_old_success_replays_its_own_result_after_later_purchases() {
    let (first, s, _) = attempt(&installed(72, 2_000_000), true);
    let (second, s, _) = attempt(&s, true);
    let (third, s, _) = attempt(&s, true);
    assert_eq!(state(&s).level, 75);
    replays(&s, &first, 72, 73, 1_858_320);
    replays(&s, &second, 73, 74, 1_645_800);
    replays(&s, &third, 74, 75, 937_400);
}

#[test]
fn a_failure_replays_after_a_later_purchase_and_clears_the_successes_before_it() {
    let (success, s, _) = attempt(&installed(72, 2_000_000), true);
    let (failure, s, _) = attempt(&s, false);
    // The success belongs to the generation that the failure closed.
    stale(&s, &success);
    let (later, s, _) = attempt(&s, true);
    assert_eq!((state(&s).level, state(&s).generation), (73, 1));
    replays(&s, &failure, 73, 72, 1_645_800);
    replays(&s, &later, 72, 73, 1_504_120);
}

#[test]
fn a_fresh_retry_after_a_failure_pays_and_draws_again() {
    let (lost, s, _) = attempt(&installed(72, 1_000_000), false);
    let (retry, s, out) = attempt(&s, true);
    assert_eq!(
        (state(&s).level, state(&s).generation, state(&s).balance),
        (73, 1, 716_640)
    );
    assert_eq!(sent(&out, method::ROOT_LEVEL_TRANSITION).len(), 1);
    replays(&s, &lost, 72, 72, 858_320);
    replays(&s, &retry, 72, 73, 716_640);
}

#[test]
fn withdrawal_clears_both_receipts_so_that_both_old_requests_are_stale() {
    let (failure, s, _) = attempt(&installed(73, 1_000_000), false);
    let (success, s, _) = attempt(&s, true);
    let before = state(&s);
    assert!(before.failure.is_some() && before.purchases.len() == 1);
    let (s, _) = ok(
        &s,
        at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1, RICH),
    );
    let after = state(&s);
    assert_eq!(
        (after.failure, after.purchases, after.generation),
        (None, vec![], before.generation + 1)
    );
    stale(&s, &failure);
    stale(&s, &success);
}

#[test]
fn the_wallet_is_authenticated_before_a_retained_failure_replays() {
    let (failure, s, _) = attempt(&installed(73, 1_000_000), false);
    for stranger in [a(9), root(), k1::wallet(&shared(), &[8; 32])] {
        let mut c = failure.clone();
        c.from = Caller::Internal(avm(stranger));
        assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    }
    // The wallet's own message with the exact retained request of another key.
    let mut c = failure.clone();
    let mut args = tee_market_api::BoostsBuyArgs::from_body(&c.body).unwrap();
    args.wallet_key = [8; 32];
    c.body = args.to_body();
    assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    replays(&s, &failure, 73, 72, 787_480);
}

/// Boosts section 4: a failure at 72 resets to 72, so the root, which counts the account at 72, hears
/// nothing, and the event says so.
#[test]
fn a_failure_at_72_keeps_the_level_and_sends_the_root_nothing() {
    let s = installed(72, 1_000_000);
    let (_, after, out) = attempt(&s, false);
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    let [failed] = out.event_intents.as_slice() else {
        panic!("one event: {out:?}")
    };
    assert_eq!(failed.event_name, event::ATTEMPT_FAILED);
    assert_eq!(testing::field(failed, "root_sent"), Some(0));
    let (before, after) = (state(&s), state(&after));
    assert_eq!(
        (after.root_level, after.membership),
        (before.root_level, before.membership)
    );
}

/// Boosts section 5: NACKL that comes back from a vote is locked again; the board, its generation
/// and both receipts stay as they were.
#[test]
fn a_returned_ballot_keeps_the_board_and_both_receipts() {
    let (failure, s, _) = attempt(&installed(73, 1_000_000), false);
    let (success, s, _) = attempt(&s, true);
    let proposal = a(77);
    let ballot = VoteRecord {
        id: 1,
        proposal,
        choice: CHOICE_YES,
        locked: 5,
        free: 0,
    };
    let mut voted = state(&s);
    voted.locked = 3;
    voted.votes = vec![ballot];
    let mut raw = vec![ROLE_BOOSTS];
    voted.encode(&mut raw);

    // The requested ballot returns with the proposal's own answer, or stays there after a native
    // refusal of the request.
    let request = at(
        wallet(),
        method::BOOSTS_VOTE_RECLAIM,
        tee_market_api::BoostsVoteReclaim {
            id: 1,
            wallet_key: KEY,
        }
        .to_body(),
        1,
        RICH,
    );
    let (asked, out) = ok(&raw, request);
    assert_eq!(sent(&out, method::MINING_VOTE_RECLAIM).len(), 1);
    let mut returned = at(
        proposal,
        method::BOOSTS_RECLAIM_RESULT,
        VoteResult {
            id: 1,
            choice: CHOICE_YES,
            locked: 5,
            amount: 5,
            accepted: true,
        }
        .to_body(),
        1,
        RICH,
    );
    returned.value = vec![(NACKL_CURRENCY_ID, 5)];
    let mut refusal = at(
        proposal,
        out.callback_intents[0].handler_method_id,
        vec![],
        1,
        RICH,
    );
    refusal.body = vec![];
    refusal.callback = Some(CallbackHeader {
        cause_msg_hash: [9; 32],
        cause_address: avm(me()),
        status_code: status::MALFORMED,
    });
    for (answer, locked, votes) in [(returned, 8, vec![]), (refusal, 3, vec![ballot])] {
        let out = testing::call::<Boosts>(&asked, answer);
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
        let after = testing::applied(&asked, &out);
        let expected = BoostsState {
            locked,
            votes,
            ..voted.clone()
        };
        assert_eq!(state(&after), expected);
        replays(&after, &failure, 73, 72, 787_480);
        replays(&after, &success, 72, 73, 645_800);
    }
}

/// Boosts section 1: the newest catalog entry sets the chance of the attempt, not the default one.
#[test]
fn a_changed_chance_decides_an_attempt_that_the_default_would_decide_otherwise() {
    let s = installed(73, 1_000_000);
    let default = CHANCES_PPB[73];
    for (chance, wins) in [(default / 2, false), (CHANCE_ONE - 1, true)] {
        let mut terms = default_terms();
        terms[1].1 = chance;
        let mut c = buy_generation(0, 73, 1, NOW, 1);
        c.rand = (0u32..)
            .map(|i| {
                let mut rand = [0; 32];
                rand[..4].copy_from_slice(&i.to_le_bytes());
                rand
            })
            .find(|rand| {
                attempt_succeeds(rand, &me(), 0, 73, chance) == wins
                    && attempt_succeeds(rand, &me(), 0, 73, default) != wins
            })
            .unwrap();
        for (series, wins) in [(published(&terms), wins), (default_series(), !wins)] {
            let after = state(&testing::state(&with_reads(&s, &c, &series)));
            assert_eq!(
                (after.level, after.generation, after.balance),
                if wins {
                    (74, 0, 787_480)
                } else {
                    (72, 1, 787_480)
                }
            );
        }
    }
}

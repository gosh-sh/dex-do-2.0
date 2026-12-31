//! Rows of the rule cases that need the exact numbers of `TEE_Boosts_NACKL.md`.
use super::*;

fn idle(who: Address, earned_from: u64, earned_to: u64) -> Call {
    let body = tee_market_api::IdleCredit {
        earned_from,
        earned_to,
    }
    .to_body();
    from(who, method::BOOSTS_IDLE_CREDIT, body, NOW)
}

fn credited_up_to(mark: u64) -> Vec<u8> {
    let mut s = state(&installed(0, 0));
    s.credited_through = mark;
    [vec![ROLE_BOOSTS], s.to_bytes()].concat()
}

/// B §2: an interval counts from the watermark on and up to the block time.
#[test]
fn an_idle_interval_is_cut_at_the_watermark_and_at_the_block_time() {
    let (n, c) = (u64::from(NOW), 6_500);
    let mut s = credited_up_to(c);
    let mut balance = 0;
    for (start, end, more, mark) in [
        (c - 50, c + 10, 10, c + 10),
        (c - 90, c - 20, 0, c + 10),
        (c + 30, c + 40, 10, c + 40),
        (c + 5, c + 35, 0, c + 40),
        (n - 5, n + 100, 5, n),
    ] {
        let (next, out) = ok(&s, idle(root(), start, end));
        balance += more;
        assert_eq!(state(&next).balance, balance, "[{start}, {end})");
        assert_eq!(state(&next).credited_through, mark);
        assert_eq!(names(&out).contains(&event::CREDITED), more > 0);
        s = next;
    }
    // Nine offers and no deal for a day earn nothing without an interval.
    let day = from(wallet(), method::BOOSTS_COUNTS, counts(9, 0), NOW + 86_400);
    let (s, out) = ok(&s, day);
    assert!(sent(&out, method::ROOT_IDLE).is_empty());
    assert_eq!((state(&s).offers, state(&s).balance), (9, balance));
}

/// B §2: only the mining root credits, and one interval once.
#[test]
fn only_the_root_credits_an_idle_interval_and_once() {
    let w = 6_500;
    let s = credited_up_to(w);
    let (s, _) = ok(&s, idle(root(), w - 10, w + 20));
    assert_eq!(
        (state(&s).balance, state(&s).credited_through),
        (20, w + 20)
    );
    let (s, out) = ok(&s, idle(root(), w - 10, w + 20));
    assert_eq!(
        (state(&s).balance, state(&s).credited_through),
        (20, w + 20)
    );
    assert!(out.event_intents.is_empty());
    for who in [wallet(), a(0x66), catalog()] {
        assert_eq!(refused(&s, idle(who, w, w + 40)), status::UNAUTHORIZED);
    }
}

/// B §5: NACKL of a reward come from the mining root alone.
#[test]
fn only_the_root_pays_nackl_into_the_lock() {
    let s = installed(0, 0);
    for who in [wallet(), a(0x66), catalog()] {
        let mut c = reply(1_000, 1, 900);
        c.from = Caller::Internal(avm(who));
        assert_eq!(refused(&s, c), status::UNAUTHORIZED);
    }
    assert_eq!(state(&ok(&s, reply(1_000, 1, 900)).0).locked, 900);
}

/// B §3: the last two fixed levels with exactly their price.
#[test]
fn the_levels_71_and_72_cost_exactly_their_two_prices() {
    let price = PRICES[70] + PRICES[71];
    let exact = installed(70, price);
    assert_eq!(refused(&exact, buy_at(70, 0, NOW, 1)), status::MALFORMED);
    assert_ne!(refused(&exact, buy_at(69, 1, NOW, 1)), 0);
    assert_eq!(refused(&exact, buy_at(70, 3, NOW, 1)), status::MALFORMED);
    assert_ne!(refused(&installed(70, price - 1), buy_at(70, 2, NOW, 1)), 0);
    let (s, _) = ok(&exact, buy_at(70, 2, NOW, 1));
    assert_eq!((state(&s).level, state(&s).balance), (72, 0));
    let rich = installed(72, 10 * price);
    assert_eq!(refused(&rich, buy_at(72, 2, NOW, 1)), status::MALFORMED);
}

/// B §3: the 42 bytes of a purchase, written out by hand.
#[test]
fn a_purchase_has_42_bytes_with_the_level_and_the_generation() {
    let mut s = state(&installed(5, PRICES[5] + PRICES[6] + PRICES[7]));
    s.generation = 2;
    let s = [vec![ROLE_BOOSTS], s.to_bytes()].concat();
    let mut body = vec![38, 0, 0, 0];
    body.extend_from_slice(&KEY);
    body.extend_from_slice(&[3, 5, 2, 0, 0, 0]);
    assert_eq!(body.len(), 42);
    let mut c = buy_generation(2, 5, 3, NOW, 1);
    assert_eq!(c.body, body);
    c.body = body;
    let (s, _) = ok(&s, c.clone());
    let bought = state(&s);
    assert_eq!((bought.level, bought.balance, bought.generation), (8, 0, 2));
    // The same message again buys nothing and tells the root nothing.
    assert_ne!(refused(&s, c), 0);
}

/// B §4: a level counts from the next epoch, whatever happens inside this one.
#[test]
fn the_level_of_an_epoch_stays_through_a_purchase_and_a_withdrawal() {
    let s = installed(2, PRICES[2] + PRICES[3]);
    let (s, _) = deliver(&s, 1, 3, 1_100);
    let (s, _) = ok(&s, buy_at(2, 1, NOW, 1_200));
    let (s, _) = deliver(&s, 1, 5, 1_300);
    let (s, _) = ok(&s, buy_at(3, 1, NOW, 1_400));
    assert_eq!(state(&s).level, 4);
    let withdrawal = at(wallet(), method::BOOSTS_WITHDRAW, Vec::new(), 1_500, RICH);
    let (s, _) = ok(&s, withdrawal);
    assert_eq!(state(&s).level, 0);
    let (s, _) = deliver(&s, 1, 7, 1_600);
    assert_eq!(amounts(&state(&s).taps), [(2, 3), (2, 5), (2, 7)]);
    let (s, _) = deliver(&s, 1, 9, 2_000);
    let s = state(&s);
    assert_eq!(amounts(&s.old_taps), [(2, 3), (2, 5), (2, 7)]);
    assert_eq!(amounts(&s.taps), [(0, 9)]);
}

/// B §4: an epoch is claimed from the second epoch after it on, and two at once after a pause.
#[test]
fn a_claim_leaves_in_the_first_action_two_epochs_later() {
    let s = installed(0, 0);
    let (s, _) = deliver(&s, 1, 3, 1_100);
    let (before, out) = get_reward(&s, 2_999);
    assert!(requests(&out).is_empty());
    let (after, out) = get_reward(&before, 3_000);
    let claims = requests(&out);
    assert_eq!((claims.len(), claims[0].epoch), (1, 1_000));
    assert_eq!(state(&after).portions(), 0);
    assert!(requests(&get_reward(&after, 3_001).1).is_empty());

    let (s, _) = deliver(&s, 2, 5, 2_100);
    let (s, out) = get_reward(&s, 6_000);
    let claims: Vec<_> = requests(&out)
        .iter()
        .map(|r| (r.epoch, r.portions.iter().map(|p| p.amount).sum::<u128>()))
        .collect();
    assert_eq!(claims, [(1_000, 3), (2_000, 5)]);
    assert_eq!(state(&s).portions(), 0);
}

/// B §2: with one base unit too little for the root's call the counts are stored alone.
#[test]
fn counts_are_stored_when_the_idle_request_is_not_covered() {
    let need = tee_market_api::BOOSTS_IDLE_FUNDING;
    assert_eq!(need, tee_market_api::BOOSTS_IDLE_FUNDING);
    let s = credited_up_to(6_500);
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let cases = [(need, 1), (need - 1, 0)];
    #[cfg(feature = "provider-eligibility-prototype")]
    let cases = [(0, 1), (need - 1, 1)];
    for (balance, asked) in cases {
        let mut c = from(
            wallet(),
            method::BOOSTS_COUNTS,
            earned_counts(4, 0, 6_400, 6_900),
            NOW,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        let out = call(&s, c);
        assert_eq!(out.status_code, 0);
        let kept = state(&testing::state(&out));
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            assert_eq!((kept.offers, kept.balance), (4, 0));
            let idle = sent(&out, method::ROOT_IDLE);
            assert_eq!(idle.len(), asked);
            for request in idle {
                assert_eq!(
                    request.extra,
                    common::shell(tee_market_api::ROOT_IDLE_REPLY_FUNDING)
                );
                let body = tee_market_api::Idle::from_body(&request.body).unwrap();
                assert_eq!((body.wallet_key, body.endpoint), (KEY, PROVIDER));
                assert_eq!((body.earned_from, body.earned_to), (6_400, 6_900));
            }
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        {
            assert_eq!(
                (kept.offers, kept.balance),
                (4, if asked == 1 { 400 } else { 0 })
            );
            assert!(sent(&out, method::ROOT_IDLE).is_empty());
        }
    }
}

/// M §3: the fields of the events of one Boosts, by name and in their order.
#[test]
fn a_delivery_a_claim_and_a_credit_emit_their_named_fields() {
    let fields = |out: &MessageOutput, name: &str| {
        let events: Vec<_> = out
            .event_intents
            .iter()
            .filter(|e| e.event_name == name)
            .collect();
        assert_eq!(events.len(), 1, "{name}");
        decode_event_fields(&events[0].fields_binary)
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect::<Vec<_>>()
    };
    let created = deploy_by(Caller::Internal(avm(wallet())));
    assert_eq!(fields(&created, event::CREATED), ["wallet"]);
    assert_eq!(state(&testing::state(&created)).wallet_key, Some(KEY));
    let (s, out) = deliver(&installed(0, 0), 1, 3, 1_100);
    assert_eq!(
        fields(&out, event::PAID),
        [
            "amount",
            "cached",
            "commission",
            "free_shell",
            "input",
            "mining_epoch",
            "model_hash",
            "output",
            "paid_n",
            "refused_n",
            "stream",
        ]
    );
    let (_, out) = get_reward(&s, 3_000);
    assert_eq!(fields(&out, event::CLAIM), ["amount", "epoch", "portions"]);
    let (_, out) = ok(&credited_up_to(6_500), idle(root(), 6_500, 6_600));
    assert_eq!(fields(&out, event::CREDITED), ["balance", "seconds"]);
}

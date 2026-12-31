//! What earns Boosts, and that only the owner's command turns them into a level
//! (`TEE_Boosts_NACKL.md` §2, §4).
use super::*;

/// Sandbox X13: SHELL sent to a Boosts is its rent and nothing else, whoever sends it. The counts of
/// its own wallet earn.
#[test]
fn a_top_up_earns_nothing_whoever_sends_it() {
    let (s, _) = signal(&fresh(), OFFER_ON, NOW, None);
    let (s, _) = deliver(&s, 1, 5, 1_100);
    let shell = tee_market_api::BOOSTS_IDLE_FUNDING;
    for sender in [
        Caller::Internal(avm(a(9))),
        Caller::Internal(avm(wallet())),
        Caller::External(KEY),
    ] {
        let body = tee_market_api::RECEIVE_BODY.to_vec();
        let mut top_up = Call::new(avm(me()), sender, method::RECEIVE, body, NOW + 60);
        top_up.seq_no = 1_100;
        top_up.value = vec![(SHELL_CURRENCY_ID, shell)];
        let (after, out) = ok(&s, top_up);
        assert_eq!(after, s);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    }
    let earned = earned_counts(1, 0, NOW.into(), u64::from(NOW) + 60);
    let counts = from(wallet(), method::BOOSTS_COUNTS, earned, NOW + 60);
    #[cfg(feature = "provider-eligibility-prototype")]
    let counts = Call {
        seq_no: 1100,
        ..counts
    };
    assert_eq!(state(&ok(&s, counts).0).balance, 60);
}

/// B §2: one second earns one Boost for a wallet, however many of its offers were idle in it.
#[test]
fn a_second_idle_at_two_endpoints_earns_one_boost() {
    const OTHER: [u8; 32] = [0x5e; 32];
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let mut root_state = fresh_root();
    #[cfg(not(feature = "provider-eligibility-prototype"))]
    let root_state = {
        root_state.votes.listed.push(mining_root::vote::Listed {
            endpoint: OTHER,
            admitted_epoch: 0,
            admitted_at: 0,
            removed: None,
        });
        root_state.to_bytes()
    };
    let shell = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_IDLE_FUNDING)];
    let start = u64::from(NOW);
    let mut s = fresh();
    for (endpoint, earned_from, earned_to, balance) in [
        (PROVIDER, start + 10, start + 50, 40),
        (OTHER, start + 30, start + 80, 70),
    ] {
        let body = BoostsCounts {
            offers: 2,
            deals: 0,
            earned_from,
            earned_to,
            endpoint,
            wallet_key: KEY,
        }
        .to_body();
        let mut counts = from(wallet(), method::BOOSTS_COUNTS, body, NOW + 100);
        counts.value = shell.clone();
        counts.balance = shell.clone();
        let out = call(&s, counts);
        s = testing::state(&out);
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            let [idle] = sent(&out, method::ROOT_IDLE)[..] else {
                panic!("one request: {out:?}")
            };
            let sender = Caller::Internal(avm(me()));
            let body = idle.body.clone();
            let asked = Call::new(avm(root()), sender, method::ROOT_IDLE, body, NOW + 100);
            let clipped =
                testing::call::<mining_root::MiningRoot>(&root_state, paying(asked, &idle.extra));
            for credit in clipped.outbound_intents {
                let credit = from(root(), credit.method_id, credit.body, NOW + 100);
                s = testing::state(&call(&s, credit));
            }
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        assert!(sent(&out, method::ROOT_IDLE).is_empty());
        assert_eq!(state(&s).balance, balance);
    }
}

/// B §2: earned Boosts stay a balance. No count, no paid work and no reward raises the level; the
/// owner's `boosts.buy` does.
#[test]
fn a_full_balance_raises_no_level_without_a_purchase() {
    let start = u64::from(NOW);
    let earned = earned_counts(1, 0, start, start + 5_000);
    let counts = from(wallet(), method::BOOSTS_COUNTS, earned, NOW + 5_000);
    let paid = at(
        wallet(),
        method::BOOSTS_PAID,
        delivery_body(1, 5),
        1_100,
        RICH,
    );
    // The root counts this Boosts at level zero already.
    let mut s = installed(0, 0);
    for message in [counts, paid, reply(0, 1, 7)] {
        let (next, out) = ok(&s, message);
        s = next;
        assert_eq!((state(&s).level, state(&s).balance), (0, 5_000));
        assert!(!names(&out).contains(&event::LEVEL));
        assert!(sent(&out, method::ROOT_LEVEL_TRANSITION).is_empty());
    }
    let (s, _) = ok(&s, buy_at(0, 1, NOW + 5_000, 1_100));
    assert_eq!((state(&s).level, state(&s).balance), (1, 4_000));
}

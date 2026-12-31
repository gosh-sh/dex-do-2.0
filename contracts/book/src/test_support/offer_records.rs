//! What a sale publishes, what an earned interval is made of, which money a sold slot takes, and
//! which Root changes a sale and an order apply.
use super::*;
use market_ring::tests::{eligibility_event, input_reads, ring_part, with_market_and_eligibility};
use tee_market_api::EligibilityWindow;

fn one<'a>(out: &'a MessageOutput, name: &str) -> &'a EventIntent {
    let found: Vec<_> = out
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    let [event] = found[..] else {
        panic!("one {name}: {out:?}")
    };
    assert_eq!(event.topics, [me().0.to_vec()]);
    assert!(testing::event_size(event) <= 500);
    event
}

/// M §3 `tee.offer.stored`: every field is the value of the signed offer.
#[test]
fn the_stored_offer_event_carries_each_value_of_the_signed_offer() {
    let args = sell_args(SELLER, NOW.into());
    let sale = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        NOW + 3,
    );
    let (_, out) = ok(&ready(), sale);
    // The fixed record publishes the digest; numbered list opens the exact signed rates and text.
    let mut list = args.offer.rates.to_bytes();
    list.extend_from_slice(&args.offer.text);
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "tee.offer.list", "data"),
        list
    );
    assert_eq!(
        one(&out, event::OFFER_STORED).fields_binary,
        common::event_fields(&[
            ("expires_at", EventValue::U64(u64::from(NOW) + 300)),
            (
                "miner_pubkey",
                EventValue::Data(miner(SELLER).verifying_key().to_bytes().to_vec())
            ),
            ("provider", EventValue::Data(sha256(ENDPOINT).to_vec())),
            (
                "rates_sha256",
                EventValue::Data(args.offer.rates.digest().to_vec())
            ),
            ("seller_wallet", EventValue::Address(avm(wallet(SELLER)))),
            ("signed_at", EventValue::U64(NOW.into())),
            ("tls_spki_sha256", EventValue::Data(vec![7; 32])),
        ])
    );
}

/// M G6: withdraw, next and reclaim pay `BOOK_FEE` too; one unit less is refused whole.
#[test]
fn a_withdrawal_a_top_up_and_a_reclaim_need_the_whole_book_fee() {
    let (failed, deal) = failed_deal();
    let withdrawal = to(
        wallet(SELLER),
        method::MARKET_WITHDRAW,
        Vec::new(),
        0,
        NOW + 4,
    );
    let next = to(
        wallet(BUYER),
        method::MARKET_NEXT,
        next_body(&deal),
        0,
        NOW + 4,
    );
    for (state, mut call) in [
        (&listed(), withdrawal),
        (&ready(), next),
        (&failed, reclaim_by(&deal, 0)),
    ] {
        let funding = tee_market_api::book_call_funding(call.method);
        assert_eq!(call.value, [(SHELL_CURRENCY_ID, funding)]);
        ok(state, call.clone());
        call.value = vec![(SHELL_CURRENCY_ID, funding - 1)];
        assert_eq!(refused(state, call), status::NOT_COVERED);
    }
}

const STORED: u32 = 7_020;

/// An eligible offer that `STORED` holds, signed at 7000, with its registration expiry.
fn eligible_offer(registration: u64) -> Vec<u8> {
    let mut args = sell_args(SELLER, 7_000);
    args.registration.expires_at = registration;
    args.expires_at = registration.min(7_300);
    sign_sell_args(&mut args, &miner(SELLER));
    let sale = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        STORED,
    );
    let state = ok(&boost_ready(), sale).0;
    assert!(book(&state).offers[0].eligible);
    state
}

/// The next version, signed and executed at `at`, that claims `[previous, through)`.
fn renewal(at: u32, previous: u64, through: u64, change: &dyn Fn(&mut SellArgs)) -> Call {
    let mut args = sell_args(SELLER, at.into());
    args.boost_previous_signed_at = previous;
    args.boost_through = through;
    change(&mut args);
    sign_sell_args(&mut args, &miner(SELLER));
    to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        u128::from(args.add_slots) * OFFER_DEAL_FEE,
        at,
    )
}

fn earned(state: &[u8], call: Call) -> (u64, u64, [u8; 32]) {
    let (_, out) = ok(state, holding(state, call, 10 * ROUTE));
    let notices: Vec<_> = out
        .outbound_intents
        .iter()
        .filter(|m| m.method_id == method::WALLET_OFFER_ON)
        .map(|m| OfferNotice::from_body(&m.body).unwrap())
        .collect();
    let [notice] = &notices[..] else {
        panic!("one offer_on: {notices:?}")
    };
    (notice.earned_from, notice.earned_to, notice.endpoint)
}

/// B §2, Vote §5: the interval starts when the old version was stored and ends at the smallest of
/// the claimed end, the old expiry, the registration expiry, the benchmark hour and now. The
/// notice names the provider of the stored offer.
#[test]
fn an_earned_interval_ends_at_the_smallest_of_its_five_bounds() {
    let same = |_: &mut SellArgs| {};
    let provider = sha256(ENDPOINT);
    let from = u64::from(STORED);
    let long = 100_000;
    // The claimed end.
    let state = eligible_offer(long);
    let claimed = renewal(7_150, 7_000, 7_100, &same);
    assert_eq!(earned(&state, claimed), (from, 7_100, provider));
    // The time of the renewal.
    let now = renewal(7_150, 7_000, 7_190, &same);
    assert_eq!(earned(&state, now), (from, 7_150, provider));
    // The end of the hour in which the old version was eligible.
    let hour = renewal(7_250, 7_000, 7_240, &same);
    assert_eq!(earned(&state, hour), (from, 7_200, provider));
    // A stored registration, and separately a stored offer, that ended earlier.
    let mut raw = book(&state);
    raw.offers[0].registration.expires_at = 7_110;
    let mut ended = vec![ROLE_BOOK];
    raw.encode(&mut ended);
    let after = renewal(7_150, 7_000, 7_140, &same);
    assert_eq!(earned(&ended, after.clone()), (from, 7_110, provider));
    let expired = eligible_offer(7_120);
    assert_eq!(book(&expired).offers[0].expires_at, 7_120);
    let mut raw = book(&expired);
    raw.offers[0].registration.expires_at = long;
    let mut expired = vec![ROLE_BOOK];
    raw.encode(&mut expired);
    assert_eq!(earned(&expired, after), (from, 7_120, provider));
}

/// B §2: only the exact stored version of the same registered miner earns. A claim of another or
/// of a missing version is refused; another miner key earns nothing.
#[test]
fn only_the_exact_stored_version_of_the_same_miner_earns() {
    let same = |_: &mut SellArgs| {};
    let state = eligible_offer(100_000);
    for (previous, through) in [(6_999, 7_100), (7_001, 7_100), (7_000, 0), (7_000, 7_000)] {
        let call = renewal(7_150, previous, through, &same);
        assert_eq!(refused(&state, call), status::BAD_OFFER, "{previous}");
    }
    let first = renewal(7_150, 7_000, 7_100, &same);
    assert_eq!(refused(&boost_ready(), first.clone()), status::BAD_OFFER);
    // The last slot was sold, so no stored version is left.
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        7_050,
    );
    let sold = ok(&state, order).0;
    assert!(book(&sold).offers.is_empty());
    assert_eq!(refused(&sold, first), status::BAD_OFFER);

    let mut args = sell_args(SELLER, 7_150);
    args.boost_previous_signed_at = 7_000;
    args.boost_through = 7_100;
    args.registration.miner_pubkey = miner(STRANGER).verifying_key().to_bytes();
    sign_sell_args(&mut args, &miner(STRANGER));
    let other = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        7_150,
    );
    let (from, until, _) = earned(&state, other);
    assert_eq!((from, until), (0, 0));
}

/// M B2, B4: an order takes one whole frozen slot backing and one slot; excess
/// over the fixed fee never turns the rest of the money into further slots.
#[test]
fn an_order_takes_exactly_one_frozen_backing_above_the_fixed_fee() {
    let backing = OFFER_DEAL_FEE + 777;
    let mut args = sell_args(SELLER, NOW.into());
    args.add_slots = 3;
    args.slot_backing = backing;
    sign_sell_args(&mut args, &miner(SELLER));
    let sale = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        3 * backing,
        NOW,
    );
    let mut state = ok(&ready(), sale).0;
    let market = values();
    assert!(economics::offer_deal_fee() < backing);
    for left in [2, 1] {
        let order = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            order_body(PRICES, CTX),
            money(),
            NOW + 1,
        );
        let read = with_market_and_eligibility(&state, &order, &market, &[]);
        let out = Book::process_message(decode_message_input(&read).unwrap());
        let next = testing::applied(&state, &out);
        let terms = dealt(&out).terms;
        assert_eq!(terms.handover_backing, backing);
        let offer = &book(&next).offers[0];
        assert_eq!(offer.remaining_slots, left);
        assert_eq!(offer.funds, u128::from(left) * backing);
        assert_eq!(offer.slot_backing, backing);
        state = next;
    }
}

/// M B10, Sandbox X7.2: the retained return of a failed deploy is owed money. Neither a top-up
/// of a shared contract nor a referral takes it.
#[test]
fn the_return_of_a_failed_deploy_pays_no_top_up_and_no_referral() {
    let (state, covered) = covered_deal();
    let state = x7_snapshot(&state, SellerClass::Multiple);
    // The expired offer leaves first.
    let state = ok(&state, receive(0, X7_AT)).0;
    let mut held = book(&state);
    held.failed.0.push(FailedDeploy {
        stream: Address::new(me().dapp_id(), [0x6f; 32]),
        amount: 90_000_000_000,
    });
    let mut raw = vec![ROLE_BOOK];
    held.encode(&mut raw);
    let owed = |s: &[u8]| State::open(s).unwrap().liabilities;
    assert_eq!(owed(&raw), owed(&state) + 90_000_000_000);
    let keep = u128::from(values().book_keep);
    let top_up = u128::from(values().top_up);
    for (free, topped, referral) in [
        (keep + top_up + ROUTE, vec![], top_up),
        (keep + top_up + ROUTE + 1, vec![top_up], 0),
        (keep + top_up + 2 * ROUTE + 7, vec![top_up], 7),
    ] {
        let mut report = funded_closed(&covered, 17, 1_000_000_000_000);
        report.balance = vec![(SHELL_CURRENCY_ID, owed(&raw) + free)];
        let (after, out) = ok(&raw, report);
        let paid = referral_amount(&out);
        assert_eq!(paid.iter().sum::<u128>(), referral, "{free}");
        let other: Vec<_> = out
            .outbound_intents
            .iter()
            .filter(|m| m.destination != avm(wallet(42)))
            .map(|m| m.extra[0].amount)
            .collect();
        assert_eq!(other, topped, "{free}");
        assert_eq!(book(&after).failed, held.failed);
    }
}

/// Vote §5: a sale and an order apply the visible changes after the Book's `seq`, in order. The
/// same events from any other source change nothing.
#[test]
fn a_sale_and_an_order_apply_the_changes_of_the_deployments_root_only() {
    let window = |endpoint, removed_epoch| EligibilityWindow {
        endpoint,
        admitted_epoch: 0,
        removed_epoch,
    };
    let changes = [
        (1, window(sha256(ENDPOINT), u64::MAX)),
        (2, window([2; 32], u64::MAX)),
        (3, window([2; 32], 0)),
    ];
    // The Book's last applied change and its number of open windows.
    let known = |bytes: &[u8]| {
        let out = Book::process_message(decode_message_input(bytes).unwrap());
        let mut seen = (None, 0);
        for record in book(&testing::state(&out)).retained {
            match record {
                RetainedBookRecord::EligibilitySync { seq, stale, .. } => {
                    seen.0 = Some((seq, stale));
                }
                RetainedBookRecord::MiningEligibility { .. } => seen.1 += 1,
                _ => {}
            }
        }
        seen
    };
    let sale = to(
        wallet(STRANGER),
        method::MARKET_SELL,
        sell(STRANGER, NOW.into()),
        OFFER_DEAL_FEE,
        NOW + 1,
    );
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW + 1,
    );
    let state = listed();
    for call in [sale, order] {
        for (seen, open) in [(1, 1), (2, 2), (3, 1)] {
            let read = with_market_and_eligibility(&state, &call, &values(), &changes[..seen]);
            #[cfg(not(feature = "provider-eligibility-prototype"))]
            assert_eq!(known(&read), (Some((seen as u64, false)), open), "{seen}");
            #[cfg(feature = "provider-eligibility-prototype")]
            {
                let _ = open;
                assert_eq!(known(&read), (Some((0, false)), 0), "{seen}");
            }
        }
        // The Root of another deployment.
        let other = wallet(STRANGER);
        let class = tee_market_api::ELIGIBILITY_EVENT_CLASS;
        let events: Vec<_> = changes
            .iter()
            .map(|(seq, w)| eligibility_event(*seq, w))
            .collect();
        let market_class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
        let market_class = u64::from_le_bytes(market_class[..8].try_into().unwrap());
        let market = encode_event_fields(&[EventField {
            name: "market".into(),
            value: EventValue::Data(market_json(&values())),
        }])
        .unwrap();
        let read = input_reads(
            &state,
            &call,
            &[
                (
                    avm(params()),
                    market_class,
                    ring_part(market_class, event::PARAMS_MARKET, params(), &[market]),
                ),
                (
                    avm(other),
                    class,
                    ring_part(class, event::ROOT_ELIGIBILITY, other, &events),
                ),
            ],
        );
        assert_eq!(known(&read), (Some((0, false)), 0));
    }
}

/// Sandbox X11.1: the event of a protected offer has exactly its four fields and one topic, and
/// opens the exact sell payload. The event of an extended deal has exactly its four fields.
#[test]
fn the_extended_events_have_exactly_their_fields_and_fit_the_event_limit() {
    let evidence = b"offer evidence".to_vec();
    let protected = tee_market_api::Protected {
        tee_profile_sha256: [0xA1; 32],
        offer_evidence_sha256: sha256(&evidence),
    };
    let mut args = sell_args(SELLER, NOW.into());
    args.protected = Some(tee_market_api::ProtectedSell {
        protected,
        evidence,
    });
    let preimage = tee_market_api::protected_offer_preimage(&args, &me()).unwrap();
    args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    let sale = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        NOW,
    );
    let (state, out) = ok(&ready(), sale);
    assert_eq!(
        one(&out, event::OFFER_PROTECTED).fields_binary,
        common::event_fields(&[
            (
                "offer_evidence_sha256",
                EventValue::Data(protected.offer_evidence_sha256.to_vec())
            ),
            (
                "offer_sha256",
                EventValue::Data(sha256(&args.to_bytes()).to_vec())
            ),
            ("provider", EventValue::Data(sha256(ENDPOINT).to_vec())),
            ("seller_wallet", EventValue::Address(avm(wallet(SELLER)))),
            ("signed_at", EventValue::U64(NOW.into())),
            (
                "tee_profile_sha256",
                EventValue::Data(protected.tee_profile_sha256.to_vec())
            ),
        ])
    );
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "tee.offer.evidence", "data"),
        b"offer evidence"
    );

    let mut order = OrderArgs::from_body(&order_body(PRICES, CTX)).unwrap();
    order.protected = Some(protected);
    let order = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order.to_body(),
        money(),
        NOW + 1,
    );
    let (covered, referral) = covered_order(1, covered_money(), 5, wallet(42));
    for (state, order, mask) in [(state, order, 1), (with_referral(&referral), covered, 2)] {
        let (_, out) = ok(&state, order);
        let deal = dealt(&out);
        let init = tee_market_api::blake3::hash(&k1::stream_init(&deal.terms));
        assert_eq!(
            one(&out, event::STREAM_EXTENDED).fields_binary,
            common::event_fields(&[
                (
                    "buyer_pubkey",
                    EventValue::Data(deal.terms.buyer_pubkey.to_vec())
                ),
                ("counter", EventValue::U64(deal.counter)),
                ("init_data_hash", EventValue::Data(init.to_vec())),
                ("mask", EventValue::U64(mask)),
                ("stream", EventValue::Address(avm(deal.stream))),
            ])
        );
    }
}

#[test]
fn the_earned_interval_adds_only_its_two_times_and_the_stored_provider_to_the_wallet_body() {
    let source = eligible_offer(100_000);
    let init = book(&source).init;
    let from = u64::from(STORED);
    for (through, expected) in [
        (0, 0),
        (from, 0),
        (from + 1, from + 1),
        (7_140, 7_140),
        (7_151, 7_150),
    ] {
        let request = if through == 0 {
            renewal(7_150, 0, 0, &|_| {})
        } else {
            renewal(7_150, 7_000, through, &|_| {})
        };
        let (_, out) = ok(&source, holding(&source, request, 10 * ROUTE));
        let note = out
            .outbound_intents
            .iter()
            .find(|m| m.method_id == method::WALLET_OFFER_ON)
            .unwrap();
        assert_eq!(note.destination, avm(wallet(SELLER)));
        let mut wire = init.model_hash.to_vec();
        let name = init.model_name.as_bytes();
        wire.extend_from_slice(name);
        wire.resize(160, 0);
        wire.extend_from_slice(&init.flags.to_le_bytes());
        if expected > 0 {
            wire.extend_from_slice(&from.to_le_bytes());
            wire.extend_from_slice(&expected.to_le_bytes());
            wire.extend_from_slice(&sha256(ENDPOINT));
        }
        assert_eq!(wire.len(), if expected > 0 { 216 } else { 168 });
        assert_eq!(note.body, common::abi_bytes(&wire), "through {through}");
    }
}

use std::collections::BTreeMap;

use common::avm;
use common::testing::{a, values};
use proptest::prelude::*;
use tee_market_api::{Offer, Prices, OFFER_DEAL_FEE};

use super::tests::{book, dealt, me, miner, ready, sell_body, to, wallet, CTX, NOW};
use super::*;

#[derive(Clone, Debug)]
enum Op {
    Sell {
        seller: u8,
        prices: (u64, u64, u64),
        ctx: u32,
        registration_left: i64,
        signed_delta: i64,
        bad_sig: bool,
        forged: bool,
    },
    Withdraw {
        seller: u8,
    },
    Order {
        buyer: u8,
        seller: u8,
        changed: bool,
        money_delta: i128,
    },
    Callback {
        deal: usize,
        status: u32,
        value: u128,
    },
    Wait(u32),
    Garbage {
        method: u64,
        from: u8,
        body: Vec<u8>,
    },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => (10u8..14, (0u64..5_000_000, 0u64..5_000_000, 0u64..20_000_000), prop_oneof![1 => Just(0u32), 9 => 1u32..200_000],
              prop_oneof![1 => -1_000i64..=0, 6 => 1i64..100_000], prop_oneof![1 => -400i64..-300, 6 => -299i64..=5],
              prop_oneof![9 => Just(false), 1 => Just(true)], prop_oneof![9 => Just(false), 1 => Just(true)])
            .prop_map(|(seller, prices, ctx, registration_left, signed_delta, bad_sig, forged)|
                Op::Sell { seller, prices, ctx, registration_left, signed_delta, bad_sig, forged }),
        1 => (10u8..14).prop_map(|seller| Op::Withdraw { seller }),
        5 => (20u8..23, 10u8..15, prop_oneof![9 => Just(false), 1 => Just(true)], -3i128..1_000_000)
            .prop_map(|(buyer, seller, changed, money_delta)| Op::Order { buyer, seller, changed, money_delta }),
        3 => (0usize..50, prop_oneof![3 => Just(0u32), 1 => 1u32..100], 0u128..1_000)
            .prop_map(|(deal, status, value)| Op::Callback { deal, status, value }),
        2 => (0u32..400).prop_map(Op::Wait),
        1 => (any::<u64>(), 0u8..30, proptest::collection::vec(any::<u8>(), 0..300))
            .prop_map(|(method, from, body)| Op::Garbage { method, from, body }),
    ]
}

#[derive(Clone, Debug)]
struct ModelOffer {
    signed_at: u64,
    expires_at: u64,
    prices: Prices,
    ctx: u32,
    funds: u128,
}

#[derive(Clone, Debug)]
struct ModelDeal {
    stream: Address,
    terms: StreamTerms,
}

fn offer(prices: Prices, ctx: u32) -> Offer {
    Offer {
        rates: crate::tests::single_rates(prices, ctx),
        provider: crate::tests::ENDPOINT.to_vec(),
        text: Vec::new(),
    }
}

fn outgoing(out: &MessageOutput) -> u128 {
    out.outbound_intents
        .iter()
        .flat_map(|o| o.extra.iter())
        .map(|c| c.amount)
        .sum()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn any_call_sequence_keeps_the_book_consistent(ops in proptest::collection::vec(op(), 1..50)) {
        let mut s = ready();
        let mut now = u64::from(NOW);
        let mut offers: BTreeMap<u8, ModelOffer> = BTreeMap::new();
        let mut replay = BTreeMap::<u8, (u64, u64)>::new();
        let mut deals: Vec<ModelDeal> = Vec::new();
        let mut counter = 0u64;
        let fund_next = 0u8;
        let v = values();
        for o in ops {
            now += 1;
            let t = now as u32;
            let pick = |i: usize| if deals.is_empty() { None } else { Some(i % deals.len()) };
            let (c, expect): (_, Option<u32>) = match &o {
                Op::Sell { seller, prices: (x, y, z), ctx, registration_left, signed_delta, bad_sig, forged } => {
                    let prices = Prices { input: *x, cached: *y, write_short: *x, write_long: *x, output: *z };
                    let signed_at = (now as i64 + signed_delta).max(0) as u64;
                    let reg = (now as i64 + registration_left).max(0) as u64;
                    let signer = if *bad_sig { miner(99) } else { miner(*seller) };
                    let body = sell_body(*seller, &signer, offer(prices, *ctx), signed_at, reg);
                    let from = if *forged { wallet(seller + 1) } else { wallet(*seller) };
                    let expect = if *forged { Some(1001) } else if prices.cached > prices.input { Some(1002) }
                        else if reg <= now { Some(1003) }
                    else if *bad_sig || signed_at + 300 > reg
                        || signed_at + u64::from(v.offer_lifetime_s) <= now
                            || offers.get(seller).is_some_and(|m| m.signed_at >= signed_at)
                            || replay.get(seller).is_some_and(|&(stamp, horizon)| horizon > now && stamp >= signed_at) { Some(1303) }
                        else { None };
                    (to(from, method::MARKET_SELL, body, OFFER_DEAL_FEE, t), expect)
                }
                Op::Withdraw { seller } => (to(wallet(*seller), method::MARKET_WITHDRAW, Vec::new(), 0, t), None),
                Op::Order { buyer, seller, changed, money_delta } => {
                    let m = offers.get(seller).filter(|m| m.expires_at > now).cloned();
                    let (prices, ctx) = m.as_ref().map_or((Prices { input: 1, cached: 1, write_short: 1, write_long: 1, output: 1 }, CTX), |m| (m.prices, m.ctx));
                    let mut asked = prices;
                    if *changed { asked.output = asked.output.wrapping_add(1); }
                    let rates = crate::tests::single_rates(prices, ctx);
                    let worst = rates.reserve(None).unwrap();
                    let min = economics::checked_min_manual_order_money_for_rates(&rates, worst, v.commission_bp, 0).unwrap();
                    let money = (min as i128 + money_delta).max(0) as u128;
                    let body = OrderArgs { seller_wallet: wallet(*seller), provider: sha256(crate::tests::ENDPOINT).to_vec(), buyer_pubkey: [*buyer; 32],
                        buyer_box_pubkey: [0xbc; 32], rates: crate::tests::single_rates(asked, ctx), covered: None, protected: None, }.to_body();
                    let expect = if m.is_none() { Some(1301) } else if *changed { Some(1302) }
                        else if money < min { Some(1007) }
                        else { None };
                    (to(wallet(*buyer), method::MARKET_ORDER, body, money, t), expect)
                }
                Op::Callback { deal, status, value } => {
                    let Some(i) = pick(*deal) else { continue };
                    if *status == 0 {
                        // Owner decision 22.11: there is no deal list to consult; K1
                        // (24.11): a stream's report is proven by the sender's DApp.
                        let d = &deals[i];
                        let entry = tee_market_api::ClosedEntry { status: 4, code: 429, input: 0, cached: 0, output: 0,
                            write_short: 0, write_long: 0, first_token_ms: 0, generation_ms: 0, amount: 0 };
                        let body = crate::tests::closed_report(1, entry, d.terms.seller.wallet, d.terms.seller.rates.clone(), common::crypto::sha256(&d.terms.seller.provider)).to_body();
                        (to(d.stream, method::MARKET_CLOSED, body, 0, t), None)
                    } else {
                        // A callback other than a failed stream deploy's changes nothing (24.11).
                        let mut c = to(deals[i].stream, method::MARKET_FUNDED, Vec::new(), *value, t);
                        c.callback = Some(CallbackHeader { status_code: *status, cause_address: avm(me()), cause_msg_hash: [1; 32] });
                        let out = super::tests::call(&s, c);
                        prop_assert_eq!(out.status_code, 0);
                        prop_assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
                        prop_assert_eq!(common::testing::state(&out), s.clone());
                        continue;
                    }
                }
                Op::Wait(w) => { now += u64::from(*w); continue; }
                Op::Garbage { method, from, body } => (to(a(*from), *method, body.clone(), 0, t), Some(u32::MAX)),
            };
            // Native reserves and the tariff are separate from the carried principal.
            let value = c.value.first().map_or(0, |v| v.1);
            let value = if crate::charged(c.method) {
                value.saturating_sub(tee_market_api::book_call_funding(c.method))
            } else {
                value
            };
            let sender = match c.from { Caller::Internal(a) => Some(addr(a)), _ => None };
            let expired = offers.iter().filter(|(k, m)| m.expires_at <= now && Some(wallet(**k)) != sender)
                .min_by_key(|(k, m)| (m.expires_at, wallet(**k))).map(|(k, _)| *k);
            let return_cost = PAYOUT_FEE;
            let mut expected_out = expired.map_or(0, |k| offers[&k].funds.saturating_sub(return_cost));
            let removed = match &o {
                Op::Withdraw { seller } => offers.get(seller),
                Op::Sell { seller, .. } => offers.get(seller).filter(|m| m.expires_at <= now),
                _ => None,
            };
            expected_out += removed.map_or(0, |m| if matches!(o, Op::Withdraw{..}) {m.funds} else {m.funds.saturating_sub(return_cost)});
            if let Op::Order { .. } = &o { expected_out += value - CALLBACK_FEE - tee_market_api::STREAM_DEPLOY_ROUTE + OFFER_DEAL_FEE; }
            let out = super::tests::call(&s, c);
            match expect {
                Some(u32::MAX) => {
                    prop_assert_ne!(out.status_code, 0);
                }
                Some(code) => prop_assert_eq!(out.status_code, code, "{:?}", o),
                None => prop_assert_eq!(out.status_code, 0, "{:?}", o),
            }
            if out.status_code != 0 {
                prop_assert!(out.state_update.is_none() && out.outbound_intents.is_empty() && out.event_intents.is_empty() && out.callback_intents.is_empty() && out.callback_result_body.is_empty());
                continue;
            }
            prop_assert_eq!(outgoing(&out), expected_out, "{:?}", o);
            // B5: the Book deploys nothing but the Stream of an order; `dealt` below opens its code.
            let deploys = out.outbound_intents.iter()
                .filter(|o| [0, tee_market_api::method::INIT_WITH_MIGRATION].contains(&o.method_id)).count();
            prop_assert_eq!(deploys, usize::from(matches!(o, Op::Order { .. })), "{:?}", o);
            s = common::testing::state(&out);
            let b = book(&s);
            if let Some(expired) = expired { offers.remove(&expired); }
            match &o {
                Op::Sell { seller, prices: (x, y, z), ctx, signed_delta, .. } => {
                    let signed_at = (now as i64 + signed_delta).max(0) as u64;
                    let funds = offers.get(seller).filter(|m| m.expires_at > now).map_or(0, |m| m.funds)
                        + value.saturating_sub(
                            tee_market_api::book::offer_rent(v.offer_lifetime_s),
                        );
                    replay.remove(seller);
                    offers.insert(*seller, ModelOffer { signed_at, expires_at: signed_at + u64::from(v.offer_lifetime_s),
                        prices: Prices { input: *x, cached: *y, write_short: *x, write_long: *x, output: *z }, ctx: *ctx, funds });
                }
                Op::Withdraw { seller } => {
                    if let Some(old) = offers.remove(seller) {
                        replay.insert(*seller, (old.signed_at, old.expires_at));
                    }
                }
                Op::Order { seller, .. } => {
                    let offer = offers.get_mut(seller).unwrap();
                    offer.funds -= OFFER_DEAL_FEE;
                    if offer.funds == 0 {
                        replay.insert(*seller, (offer.signed_at, offer.expires_at));
                        offers.remove(seller);
                    }
                    counter += 1;
                    let p = dealt(&out);
                    prop_assert_eq!(p.counter, counter);
                    prop_assert_eq!(p.stream, k1::stream(&me(), &stream_code().package_id, counter, &p.terms));
                    prop_assert!(out.event_intents.iter().any(|e| e.event_name == event::STREAM_DEPLOYED));
                    deals.push(ModelDeal { stream: p.stream, terms: p.terms });
                }
                Op::Callback { status, .. } => {
                    prop_assert_eq!(*status, 0);
                    prop_assert!(out.event_intents.iter().any(|e| e.event_name == event::REQUEST_CLOSED));
                }
                _ => {}
            }
            let stored: BTreeMap<_, _> = b.offers.iter().map(|x| (x.seller_wallet, (x.signed_at, x.funds))).collect();
            let model: BTreeMap<_, _> = offers.iter().map(|(k, m)| (wallet(*k), (m.signed_at, m.funds))).collect();
            prop_assert_eq!(stored, model);
            let streams: std::collections::BTreeSet<_> = deals.iter().map(|d| d.stream.0).collect();
            prop_assert_eq!(streams.len(), deals.len());
            prop_assert_eq!((b.order_counter, b.fund_next), (counter, fund_next));
        }
    }
}

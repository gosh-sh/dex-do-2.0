use std::collections::BTreeSet;

use common::testing::{at, call, shared, Call};
use proptest::prelude::*;
use tee_market_api::{cert_status, k1, Prices, PAYOUT_FEE};

use super::tests::{book, fixture_amount, one_row_rates, terms, BUYER, NOW, SELLER, STREAM};
use super::*;

const STRANGER: u8 = 9;

fn state_of(s: StreamState) -> Vec<u8> {
    let mut out = vec![ROLE_STREAM];
    s.encode(&mut out);
    out
}

fn decode(raw: &[u8]) -> StreamState {
    StreamState::from_bytes(&raw[1..]).unwrap()
}

fn fresh(prices: Prices) -> StreamState {
    let mut t = terms();
    t.seller.rates = one_row_rates(prices, 4096);
    StreamState {
        terms: t,
        low: 1,
        window: [0; tee_market_api::WINDOW_BYTES],
        remaining_allocations: None,
        last_activity: NOW.into(),
        ends_at: 0,
        done: false,
        handover_sent: true,
        funded: 0,
        paid: 0,
        epoch: tee_market_api::EpochTotals {
            epoch: tee_market_api::mining_epoch(NOW.into()),
            ..Default::default()
        },
    }
}

fn certificate(n: u64, status: u8, input: u32, cached: u32, output: u32) -> Certificate {
    super::tests::cert(n, status, input, cached, output)
}

fn send(
    s: &[u8],
    from: Caller,
    method: u64,
    body: Vec<u8>,
    value: u128,
    balance: u128,
    time: u64,
) -> MessageOutput {
    let body = if method == method::STREAM_CLOSE {
        common::abi_bytes(&body)
    } else {
        body
    };
    let mut c = Call::new(at(STREAM), from, method, body, time as u32);
    c.value = vec![(2, value)];
    c.balance = vec![(2, balance)];
    // Keep only the test-only fund return route convenience. Invoices and
    // refusals truly spend the existing deal balance in this property.
    if method == method::STREAM_FUND {
        c = super::tests::funded_example(s, c);
    }
    call::<Stream>(s, c)
}

fn paid(out: &MessageOutput) -> u128 {
    out.outbound_intents
        .iter()
        .filter(|o| o.method_id == method::RECEIVE)
        .flat_map(|o| o.extra.iter())
        .map(|c| c.amount)
        .sum()
}

fn prices() -> impl Strategy<Value = Prices> {
    (0u64..50_000_000, 0u64..50_000_000, 0u64..50_000_000).prop_map(|(x, y, z)| Prices {
        input: x.max(y),
        cached: x.min(y),
        write_short: x.max(y),
        write_long: x.max(y),
        output: z,
    })
}

#[derive(Clone, Debug)]
enum Op {
    Invoice {
        from: u8,
        n: u64,
        cert_n: u64,
        status: u8,
        tokens: (u32, u32, u32),
    },
    Refusal {
        from: u8,
        n: u64,
        status: u8,
    },
    Fund {
        from_book: bool,
        money: u128,
    },
    Close {
        from: u8,
    },
    Wait(u64),
    Garbage {
        method: u64,
        from: u8,
        body: Vec<u8>,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let who = prop_oneof![Just(SELLER), Just(BUYER), Just(STRANGER)];
    prop_oneof![
        6 => (who.clone(), 1u64..7, 1u64..7, prop_oneof![4 => Just(1u8), 2 => Just(6u8), 1 => 0u8..8],
              (0u32..5_000, 0u32..5_000, 0u32..5_000))
            .prop_map(|(from, n, cert_n, status, tokens)| Op::Invoice { from, n, cert_n, status, tokens }),
        2 => (who.clone(), 1u64..7, 0u8..8).prop_map(|(from, n, status)| Op::Refusal { from, n, status }),
        2 => (any::<bool>(), 0u128..10_000_000).prop_map(|(from_book, money)| Op::Fund { from_book, money }),
        2 => who.prop_map(|from| Op::Close { from }),
        2 => prop_oneof![0u64..100, 1_000u64..5_000].prop_map(Op::Wait),
        1 => (any::<u64>(), 0u8..10, proptest::collection::vec(any::<u8>(), 0..400))
            .prop_map(|(method, from, body)| Op::Garbage { method, from, body }),
    ]
}

fn caller(n: u8) -> Caller {
    Caller::Internal(if n == SELLER {
        common::avm(k1::wallet(&shared(), &[SELLER; 32]))
    } else if n == BUYER {
        common::avm(k1::wallet(&shared(), &[BUYER; 32]))
    } else {
        at(n)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn any_byte_flip_of_a_valid_certificate_is_not_paid(at_byte in 0usize..195, bit in 0u8..8) {
        let s = state_of(fresh(Prices { input: 1_000_000, cached: 1_000_000, write_short: 1_000_000, write_long: 1_000_000, output: 1_000_000 }));
        let mut c = certificate(1, 1, 100, 10, 50);
        let len=c.0.len();
        c.0[at_byte % len] ^= 1 << bit;
        let out = send(&s, caller(SELLER), method::STREAM_INVOICE, super::tests::invoice(1, c), 0, 10_000_000, u64::from(NOW) + 1);
        prop_assert_eq!(out.status_code, 1401);
    }

    #[test]
    fn a_deal_pays_each_request_once_and_never_more_than_it_holds(p in prices(), ops in proptest::collection::vec(op(), 1..40)) {
        let mut s = state_of(fresh(p));
        let mut now = u64::from(NOW);
        let mut balance: u128 = 400 * tee_market_api::FEE_UNIT;
        let keep = economics::invoice_keep();
        let mut settled = BTreeSet::new();
        let mut ends_at: Option<u64> = None;
        let mut last = now;
        let mut done = false;
        for o in ops {
            now += 1;
            let before = s.clone();
            let epoch = decode(&before).epoch;
            let rolled = ROUTE * u128::from(epoch.epoch != tee_market_api::mining_epoch(now)
                && epoch.paid_n > 0 && epoch.amount > 0 && balance >= ROUTE);
            let expected_report = match &o {
                Op::Invoice { n, cert_n, status, tokens: (i,c,o), .. } => {
                    let body = super::tests::invoice(*n, certificate(*cert_n,*status,*i,*c,*o));
                    StreamInvoice::from_body(&body).ok().map_or(0,|i|economics::book_report_funding(&decode(&before).terms.seller.rates,&i.invoice.list))
                },
                Op::Refusal { n,status,.. } => {
                    let cert = certificate(*n,*status,0,0,0);
                    cert.fields().map_or(0,|t|economics::book_report_funding(&decode(&before).terms.seller.rates,&InvoiceList {rows:vec![InvoiceRow::from_tmu5(*n,&t)]}))
                },
                _=>0,
            };
            let out = match &o {
                Op::Invoice { from, n, cert_n, status, tokens: (i, c, out) } => {
                    let body = super::tests::invoice(*n, certificate(*cert_n, *status, *i, *c, *out));
                    send(&s, caller(*from), method::STREAM_INVOICE, body, 0, balance, now)
                }
                Op::Refusal { from, n, status } => {
                    let body = RefusalArgs { n: *n, cert: certificate(*n, *status, 0, 0, 0) }.to_body();
                    send(&s, caller(*from), method::STREAM_REFUSAL, body, 0, balance, now)
                }
                Op::Fund { from_book, money } => {
                    let from = if *from_book { Caller::Internal(common::avm(book())) } else { caller(BUYER) };
                    send(&s, from, method::STREAM_FUND, FundArgs { payer: terms().buyer_wallet }.to_body(), *money, balance + money, now)
                }
                Op::Close { from } => send(&s, caller(*from), method::STREAM_CLOSE, Vec::new(), 0, balance, now),
                Op::Wait(t) => { now += t; continue; }
                Op::Garbage { method, from, body } => send(&s, caller(*from), *method, body.clone(), 0, balance, now),
            };
            let open = |n: u64| !done && !settled.contains(&n);
            if out.status_code != 0 {
                prop_assert!(out.state_update.is_none() && out.outbound_intents.is_empty() && out.event_intents.is_empty());
                match &o {
                    Op::Invoice { from, n, cert_n, status, tokens: (i, c, _) } if *from == SELLER && open(*n) && now < 100_000
                        && cert_n == n && cert_status::is_paid(*status) && c <= i => {
                        prop_assert_eq!(out.status_code, status::NOT_COVERED);
                        prop_assert!(balance < rolled + keep + expected_report);
                    }
                    Op::Fund { from_book: true, .. } if !done && ends_at.is_none() => {
                        prop_assert!(false, "a book fund was refused");
                    }
                    _ => {}
                }
                s = before;
                continue;
            }
            s = testing_state(&out);
            // S1: a Stream deploys nothing.
            prop_assert!(!out.outbound_intents.iter()
                .any(|o| [0, method::INIT_WITH_MIGRATION].contains(&o.method_id)));
            let d = decode(&s);
            match &o {
                Op::Invoice { from, n, cert_n, status, tokens: (i, c, out_t) } => {
                    prop_assert_eq!(*from, SELLER);
                    prop_assert!(open(*n) && cert_n == n && cert_status::is_paid(*status) && c <= i);
                    let amount = paid(&out);
                    let due = fixture_amount(&p, (*i).into(), (*c).into(), (*out_t).into()).unwrap();
                    prop_assert!(balance >= rolled + keep + expected_report);
                    let free = balance.saturating_sub(rolled + keep + expected_report + PAYOUT_FEE);
                    prop_assert_eq!(amount, due.min(free));
                    let mut notices = out.outbound_intents.iter().filter(|o| o.method_id == method::MARKET_CLOSED);
                    let notice = notices.next().unwrap();
                    prop_assert!(notices.next().is_none());
                    let report=ClosedArgs::from_body(&notice.body).unwrap();
                    prop_assert_eq!(notice.fuel_fee_shells, economics::book_report_fuel(&report.rates, &report.list));
                    let commission: u128 = notice.extra.iter().map(|x| x.amount).sum();
                    prop_assert_eq!(commission, economics::commission(amount).min(free - amount));
                    let payout_route = PAYOUT_FEE * u128::from(amount > 0);
                    balance -= rolled + expected_report + payout_route + amount + commission;
                    settled.insert(*n);
                    last = now;
                }
                Op::Refusal { from, n, status } => {
                    prop_assert_eq!(*from, BUYER);
                    prop_assert!(open(*n) && cert_status::is_refusal(*status));
                    prop_assert_eq!(paid(&out), 0);
                    settled.insert(*n);
                    balance -= rolled + expected_report;
                }
                Op::Fund { from_book, money } => {
                    prop_assert!(*from_book);
                    if !done && ends_at.is_none() {
                        let commission = 0;
                        let to_book: u128 = out.outbound_intents.iter().filter(|o| o.method_id == method::MARKET_CLOSED)
                            .map(|o| o.extra[0].amount).sum();
                        prop_assert_eq!(to_book, commission);
                        balance += money + tee_market_api::STREAM_FUND_RETURN_FUNDING - commission - rolled;
                    } else {
                        let back: u128 = out.outbound_intents.iter().filter(|o| o.destination == common::avm(k1::wallet(&shared(),&[BUYER;32]))).flat_map(|o| o.extra.iter()).map(|c| c.amount).sum();
                        prop_assert_eq!(back, *money);
                        if back == 0 {
                            balance += tee_market_api::STREAM_FUND_RETURN_FUNDING;
                        }
                        if back > 0 {
                            prop_assert!(out.outbound_intents.iter().any(|o| o.destination == common::avm(k1::wallet(&shared(),&[BUYER;32]))));
                        }
                    }
                }
                Op::Close { from } => {
                    if now <= last + 1_200 {
                        prop_assert_eq!(*from, BUYER);
                        prop_assert!(ends_at.is_none() && !done);
                        ends_at = Some(now);
                        balance -= rolled;
                    } else {
                        prop_assert!(!done);
                        let to_buyer: u128 = out.outbound_intents.iter()
                            .filter(|i| i.destination == common::avm(k1::wallet(&shared(),&[BUYER;32]))).flat_map(|i| i.extra.iter()).map(|c| c.amount).sum();
                        // B12: the stream emits no tee.stream.ended; it tells its book.
                        prop_assert!(out.event_intents.iter().all(|e| e.event_name != event::STREAM_ENDED));
                        let ended = out.outbound_intents.iter().filter(|o| o.method_id == method::MARKET_ENDED).count();
                        prop_assert_eq!(ended, usize::from(!done));
                        let report: u128 = out.outbound_intents.iter()
                            .filter(|i| i.method_id == method::WALLET_PAID)
                            .map(|i| i.extra.iter().map(|c| c.amount).sum::<u128>() + common::FUEL + common::DELIVERY_FEE)
                            .sum();
                        // G8: all terminal notices are mandatory, once; payout costs its route.
                        let after = balance.saturating_sub(report).saturating_sub(economics::stream_close_notice_routes());
                        prop_assert_eq!(to_buyer, after.saturating_sub(PAYOUT_FEE));
                        done = true;
                        balance -= to_buyer;
                    }
                },
                Op::Garbage { .. } => prop_assert!(false, "garbage accepted"),
                Op::Wait(_) => {}
            }
            prop_assert_eq!(d.closed_numbers().into_iter().collect::<BTreeSet<_>>(), settled.clone());
            prop_assert_eq!(d.closed_numbers().len(), settled.len());
            prop_assert_eq!((d.ends_at, d.done, d.last_activity), (ends_at.unwrap_or(0), done, last));
        }
    }
}

fn testing_state(out: &MessageOutput) -> Vec<u8> {
    common::testing::state(out)
}

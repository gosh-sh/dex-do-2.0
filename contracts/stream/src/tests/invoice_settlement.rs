//! S2 to S4: which certificate settles a request, once, and what an invoice then takes from the
//! deal. The expected amounts are counted here from G3, G6 and S3, not by the stream's helpers.
use super::*;
use tee_market_api::EpochTotals;

/// G6: an ordinary output reserves native receiver FUEL and delivery.
const SEND: u128 = ROUTE;
/// S3, S5: an invoice leaves the deal what its final close sends: the last work report,
/// `market.ended`, the notices to both wallets and one payout.
const CLOSE: u128 = PAYOUT_FEE + tee_market_api::STREAM_TERMINAL_ROUTES;

/// Every request here has 600 input tokens, 200 of them cached, and 90 output tokens.
const TOKENS: (u32, u32, u32) = (600, 200, 90);
const DEAL_PRICES: Prices = Prices {
    input: 1_234_567,
    cached: 765_432,
    write_short: 1_543_209,
    write_long: 2_469_134,
    output: 3_456_789,
};
/// G3: (400 * 1,234,567 + 200 * 765,432 + 90 * 3,456,789) / 1,000,000 = 958.02.
const DUE: u128 = 958;
/// S3: 50 basis points of it are 4.79.
const COMMISSION: u128 = 5;

/// A later epoch than that of `NOW`, which is 3 (S10).
const LATER: u32 = 2_705;

fn deal_with(change: impl FnOnce(&mut StreamState)) -> Vec<u8> {
    let mut s = deal(&open());
    s.terms.seller.rates = one_row_rates(DEAL_PRICES, 4096);
    change(&mut s);
    raw(s)
}

fn answer(n: u64) -> Certificate {
    cert(n, cert_status::ANSWER, TOKENS.0, TOKENS.1, TOKENS.2)
}

fn invoiced(who: AccountAddress, n: u64, time: u32, balance: u128) -> Call {
    let mut c = from(who, method::STREAM_INVOICE, invoice(n, answer(n)), time);
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c
}

/// The outputs of an invoice of `n`: the seller's payment, if any, and the one report to the Book.
fn settlement(terms: &StreamTerms, n: u64, pay: u128, commission: u128) -> Vec<OutboundIntent> {
    let send = |destination: Address, amount, method_id, body| OutboundIntent {
        input_index: 0,
        destination: common::avm(destination),
        fuel_fee_shells: FUEL,
        extra: if amount == 0 {
            vec![]
        } else {
            vec![CurrencyAmount {
                currency_id: SHELL_CURRENCY_ID,
                amount,
            }]
        },
        method_id,
        body,
    };
    let body = invoice(n, answer(n));
    let args = InvoiceArgs::from_body(&body).unwrap();
    let report_fuel = economics::book_report_fuel(&terms.seller.rates, &args.list);
    let closed = ClosedArgs {
        report_hash: sha256(tee_market_api::codec::body_bytes(&body).unwrap()),
        amount: pay,
        commission_bp: terms.commission_bp,
        list: args.list,
        seller_wallet: terms.seller.wallet,
        rates: terms.seller.rates.clone(),
        provider_id: sha256(&terms.seller.provider),
    };
    let mut sent = vec![send(
        book(),
        commission,
        method::MARKET_CLOSED,
        closed.to_body(),
    )];
    sent[0].fuel_fee_shells = report_fuel;
    if pay > 0 {
        let body = b"\x02\0\0\0{}".to_vec();
        sent.insert(0, send(terms.seller.wallet, pay, method::RECEIVE, body));
    }
    sent
}

/// S3: the seller gets the most that the deal can fund beside its own sends and the final close,
/// the commission gets what is left up to its rate, and each send is charged once, also next to the
/// report of an earlier epoch's work that the same call sends first. What was not paid is no debt:
/// the number is closed with the payment that the report names.
#[test]
fn s3_an_invoice_pays_the_seller_first_and_the_commission_from_the_rest() {
    let fresh = deal_with(|s| s.epoch.epoch = LATER / 300);
    let owing = deal_with(|s| {
        s.epoch.amount = 7;
        s.epoch.paid_n = 1;
    });
    for (state, reported) in [(fresh, 0), (owing, 1)] {
        let least = (reported + 1) * SEND + CLOSE;
        assert_eq!(
            refused(&state, invoiced(seller_at(), 1, LATER, least - 1)),
            status::NOT_COVERED
        );
        for (more, pay, commission) in [
            (0, 0, 0),
            (SEND, 0, 0),
            (SEND + 1, 1, 0),
            (SEND + DUE - 1, DUE - 1, 0),
            (SEND + DUE, DUE, 0),
            (SEND + DUE + 1, DUE, 1),
            (SEND + DUE + COMMISSION - 1, DUE, COMMISSION - 1),
            (SEND + DUE + COMMISSION, DUE, COMMISSION),
            (SEND + DUE + COMMISSION + 1, DUE, COMMISSION),
        ] {
            let balance = least + more;
            let (after, out) = ok(&state, invoiced(seller_at(), 1, LATER, balance));
            let (work, sent) = out.outbound_intents.split_at(reported as usize);
            assert_eq!(reports(&out).len(), work.len());
            let before = deal(&state);
            assert_eq!(
                sent,
                settlement(&before.terms, 1, pay, commission),
                "{more}"
            );
            let taken = out.outbound_intents.len() as u128 * SEND + pay + commission;
            assert!(balance - taken >= CLOSE, "{more}");

            let mut expected = before;
            expected.close(1);
            expected.last_activity = LATER.into();
            expected.paid = pay;
            expected.epoch = EpochTotals {
                epoch: LATER / 300,
                input: 600,
                cached: 200,
                output: 90,
                amount: pay,
                commission,
                paid_n: 1,
                refused_n: 0,
            };
            assert_eq!(deal(&after), expected, "{more}");
            assert_eq!(
                refused(&after, invoiced(seller_at(), 1, LATER, BALANCE)),
                status::CLOSED
            );
        }
    }
}

/// G3, S3: each of the deal's three prices counts for its own tokens, and only the seller wallet of
/// the deal is paid, whatever the invoice says about the seller.
#[test]
fn s3_the_price_and_the_recipient_are_those_of_the_deal() {
    for (input, cached, output, due, commission) in [
        (1_234_567, 765_432, 3_456_789, 958, 5),
        (2_234_567, 765_432, 3_456_789, 1_358, 7),
        (1_234_567, 265_432, 3_456_789, 858, 5),
        (1_234_567, 765_432, 4_456_789, 1_048, 6),
    ] {
        for owner in [SELLER, 9] {
            let state = deal_with(|s| {
                s.terms.seller.rates = one_row_rates(
                    Prices {
                        input,
                        cached,
                        output,
                        ..DEAL_PRICES
                    },
                    4096,
                );
                s.terms.seller.wallet = k1::wallet(&shared(), &[owner; 32]);
            });
            let terms = deal(&state).terms;
            let wallet = common::avm(terms.seller.wallet);
            let mut args = InvoiceArgs::from_body(&invoice(1, answer(1))).unwrap();
            args.registration.tls_spki_sha256 = [0xee; 32];
            args.registration.release_id = [0xee; 32];
            let body = args.to_body();
            let c = from(wallet, method::STREAM_INVOICE, body.clone(), NOW);
            let (_, out) = ok(&state, c);
            let mut expected = settlement(&terms, 1, due, commission);
            let report = expected.last_mut().unwrap();
            let mut report_args = ClosedArgs::from_body(&report.body).unwrap();
            report_args.report_hash = sha256(&body[4..]);
            report.body = report_args.to_body();
            assert_eq!(out.outbound_intents, expected, "{due}");
        }
    }
}

/// S2, S4: a number is settled once, by whichever valid report comes first. A repeated or another
/// report of it is `closed` and takes nothing; the next number pays only for itself.
#[test]
fn s2_s4_one_number_is_debited_once() {
    let refusal_of = |who, n| {
        let body = refusal(n, cert(n, cert_status::REFUSED, 0, 0, 0));
        from(who, method::STREAM_REFUSAL, body, NOW)
    };
    let another = {
        let body = invoice(1, cert(1, cert_status::ANSWER_MALFORMED_TOOL_CALL, 7, 0, 7));
        from(seller_at(), method::STREAM_INVOICE, body, NOW)
    };
    let of_one = [
        invoiced(seller_at(), 1, NOW, BALANCE),
        another,
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(1, cert(1, cert_status::REFUSED, 0, 0, 0)),
            NOW,
        ),
        refusal_of(buyer_at(), 1),
    ];
    let state = deal_with(|_| {});
    let terms = deal(&state).terms;
    for first in &of_one {
        let (settled, _) = ok(&state, first.clone());
        for second in &of_one {
            assert_eq!(refused(&settled, second.clone()), status::CLOSED);
        }
        let (after, out) = ok(&settled, invoiced(seller_at(), 2, NOW, BALANCE));
        assert_eq!(out.outbound_intents, settlement(&terms, 2, DUE, COMMISSION));
        assert_eq!(deal(&after).closed_numbers(), [1, 2]);
        assert_eq!(deal(&after).paid, deal(&settled).paid + DUE);
    }
}

/// S2, S4 and T 12.1: a certificate with any other byte, or one that the seller's miner or another
/// key signed for another number, stream, model or outcome, settles nothing in either call.
#[test]
fn s2_s4_an_altered_or_foreign_certificate_is_bad_cert_without_effects() {
    let state = deal_with(|_| {});
    let calls = |cert: Certificate| {
        [
            from(
                seller_at(),
                method::STREAM_INVOICE,
                invoice(1, cert.clone()),
                NOW,
            ),
            from(buyer_at(), method::STREAM_REFUSAL, refusal(1, cert), NOW),
        ]
    };
    let answered = answer(1);
    let declined = cert(1, cert_status::REFUSED, 0, 0, 0);
    // Unaltered, each settles its own call and is a false claim in the other.
    for (certificate, settles) in [(answered, [true, false]), (declined, [true, true])] {
        for (c, settles) in calls(certificate.clone()).into_iter().zip(settles) {
            if settles {
                assert_eq!(deal(&ok(&state, c).0).closed_numbers(), [1]);
            } else {
                assert_eq!(refused(&state, c), status::BAD_CERT);
            }
        }
        for at in 0..certificate.0.len() {
            let mut altered = certificate.clone();
            altered.0[at] ^= 1;
            for c in calls(altered) {
                assert_eq!(refused(&state, c), status::BAD_CERT, "byte {at}");
            }
        }
        let good = Tmu5::parse(certificate.preimage()).unwrap();
        type Change = fn(&mut Tmu5);
        let foreign: [(&str, Change); 3] = [
            ("another number", |t| {
                t.context = sha256(&context_preimage(&a(STREAM), 2))
            }),
            ("another stream", |t| {
                t.context = sha256(&context_preimage(&a(STREAM + 1), 1))
            }),
            ("another model", |t| t.model_hash = [6; 32]),
        ];
        for (name, change) in foreign {
            let mut t = good.clone();
            change(&mut t);
            for c in calls(signed(&t)) {
                assert_eq!(refused(&state, c), status::BAD_CERT, "{name}");
            }
        }
        // The same statement signed by another miner under its own key.
        let other = SigningKey::from_bytes(&[43; 32]);
        let mut t = good.clone();
        t.miner_pubkey = other.verifying_key().to_bytes();
        let mut raw = t.preimage();
        raw.extend_from_slice(&other.sign(&sha256(&raw)).to_bytes());
        for c in calls(Certificate(raw)) {
            assert_eq!(refused(&state, c), status::BAD_CERT, "another miner");
        }
    }
}

/// S2, S4 and T 10.9: a probe's certificate, status 2, is neither an invoice nor a refusal. It
/// leaves its number open, and the epoch's report holds only the work of the real request.
#[test]
fn s2_s4_a_probe_certificate_settles_nothing_and_earns_nothing() {
    let (state, _) = ok(&deal_with(|_| {}), invoiced(seller_at(), 1, NOW, BALANCE));
    let probe = cert(2, cert_status::PROBE, TOKENS.0, TOKENS.1, TOKENS.2);
    assert_eq!(cert_status::PROBE, 2);
    for c in [
        from(
            seller_at(),
            method::STREAM_INVOICE,
            invoice(2, probe.clone()),
            NOW,
        ),
        from(buyer_at(), method::STREAM_REFUSAL, refusal(2, probe), NOW),
    ] {
        assert_eq!(refused(&state, c), status::BAD_CERT);
    }
    let (after, out) = ok(&state, invoiced(seller_at(), 2, LATER, BALANCE));
    let worked = EpochTotals {
        epoch: 3,
        input: 600,
        cached: 200,
        output: 90,
        amount: DUE,
        commission: COMMISSION,
        paid_n: 1,
        refused_n: 0,
    };
    let reported: Vec<_> = reports(&out).into_iter().map(|r| r.totals).collect();
    assert_eq!(reported, [worked]);
    assert_eq!(deal(&after).closed_numbers(), [1, 2]);
}

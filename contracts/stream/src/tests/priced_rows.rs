//! TEE_Market.md G3, G12, S2 to S4: what an invoice pays by the two rows of the worked example, which
//! certificates pay nothing, and the bytes that the deal then sends to its Book. Every expected amount and
//! every byte is written here, not taken from the stream.
use super::*;

/// The rates of the example in G3.
fn example_rates() -> tee_market_api::Rates {
    let row = |up_to, [input, cached, write_short, write_long, output]: [u64; 5]| {
        tee_market_api::RateRow {
            up_to,
            prices: Prices {
                input,
                cached,
                write_short,
                write_long,
                output,
            },
        }
    };
    tee_market_api::Rates::from_chat(vec![
        row(1_000, [1_000_000, 100_000, 1_250_000, 2_000_000, 4_000_000]),
        row(3_000, [2_000_000, 200_000, 2_500_000, 4_000_000, 6_000_000]),
    ])
}

type Change<'a> = (&'a str, &'a dyn Fn(&mut Tmu5));

fn priced() -> Vec<u8> {
    let mut s = deal(&open());
    s.terms.seller.rates = example_rates();
    raw(s)
}

/// The certificate of request `n`: input, cached, short writes, long writes, output.
fn usage(n: u64, [input, cached, short, long, output]: [u32; 5]) -> Tmu5 {
    cert_tiers(n, input, cached, short, long, output, &example_rates())
        .fields()
        .unwrap()
}

fn invoiced(n: u64, cert: Certificate) -> Call {
    from(seller_at(), method::STREAM_INVOICE, invoice(n, cert), NOW)
}

fn refusing(n: u64, cert: Certificate) -> Call {
    from(buyer_at(), method::STREAM_REFUSAL, refusal(n, cert), NOW)
}

/// What each output carries: its receiver, its method and its SHELL.
fn sent(out: &MessageOutput) -> Vec<(AccountAddress, u64, u128)> {
    out.outbound_intents
        .iter()
        .map(|o| {
            let shell = o.extra.iter().map(|c| c.amount).sum();
            (o.destination, o.method_id, shell)
        })
        .collect()
}

#[test]
fn g3_each_request_is_paid_by_the_row_of_its_input() {
    let book = common::avm(book());
    for (tokens, status, due, commission) in [
        ([1_000, 400, 200, 100, 10], 6, 830, 5),
        ([1_000, 400, 200, 100, 10], 1, 830, 5),
        ([1_001, 400, 200, 100, 10], 1, 1_642, 9),
        ([3_001, 400, 200, 100, 10], 1, 5_642, 29),
        ([0, 0, 0, 0, 10], 1, 40, 1),
        // V4: due is actual usage price, independent of deposit.
        ([3_000, 0, 0, 0, 3_000], 1, 24_000, 120),
    ] {
        let mut t = usage(1, tokens);
        t.status = status;
        let (next, out) = ok(&priced(), invoiced(1, signed(&t)));
        assert_eq!(
            sent(&out),
            [
                (seller_at(), method::RECEIVE, due),
                (book, method::MARKET_CLOSED, commission)
            ],
            "{tokens:?}"
        );
        assert!(out.callback_intents.is_empty());
        assert_eq!(deal(&next).paid, due);
        // The number is used: neither a second invoice nor a refusal of it is taken.
        assert_eq!(refused(&next, invoiced(1, signed(&t))), status::CLOSED);
        let refusal = cert(1, cert_status::REFUSED, 0, 0, 0);
        assert_eq!(refused(&next, refusing(1, refusal)), status::CLOSED);
    }
}

/// S2 and S4: each condition of a certificate alone, at both calls. `refused` holds that nothing changes.
#[test]
fn a_certificate_with_one_wrong_part_settles_nothing() {
    let foreign = SigningKey::from_bytes(&[43; 32]);
    let context = |stream, n| sha256(&context_preimage(&a(stream), n));
    let state = priced();
    for (name, good, call) in [
        (
            "invoice",
            usage(1, [1_000, 400, 200, 100, 10]),
            invoiced as fn(u64, Certificate) -> Call,
        ),
        (
            "refusal",
            cert(1, cert_status::REFUSED, 0, 0, 0).fields().unwrap(),
            refusing,
        ),
    ] {
        let cases: [Change; 7] = [
            ("a foreign miner key", &|t| {
                t.miner_pubkey = foreign.verifying_key().to_bytes()
            }),
            ("another model", &|t| t.model_hash[31] ^= 1),
            ("the next request", &|t| t.context = context(STREAM, 2)),
            ("another deal", &|t| t.context = context(STRANGER, 1)),
            ("status 2", &|t| t.status = 2),
            ("unknown rate index", &|t| {
                t.usage.push(LineCount {
                    line: u16::MAX,
                    count: 1,
                });
            }),
            ("duplicated rate index", &|t| {
                t.usage = vec![
                    LineCount { line: 0, count: 1 },
                    LineCount { line: 0, count: 1 },
                ];
            }),
        ];
        for (what, change) in cases {
            let mut t = good.clone();
            change(&mut t);
            let answer = refused(&state, call(1, signed(&t)));
            assert_eq!(answer, status::BAD_CERT, "{name}: {what}");
        }
        let mut other_signer = signed(&good);
        let preimage = good.preimage();
        other_signer.0[preimage.len()..]
            .copy_from_slice(&foreign.sign(&sha256(&preimage)).to_bytes());
        assert_eq!(refused(&state, call(1, other_signer)), status::BAD_CERT);
        let mut changed = signed(&good);
        changed.0[108] ^= 1;
        assert_eq!(refused(&state, call(1, changed)), status::BAD_CERT);
        ok(&state, call(1, signed(&good)));
    }
}

/// S2: only `TMU5` is a certificate; even a same-length retired marker is refused.
#[test]
fn a_certificate_of_the_former_form_pays_nothing() {
    let mut renamed = usage(1, [1_000, 400, 0, 0, 10]).preimage();
    renamed[..4].copy_from_slice(b"TMU4");
    let signature = miner().sign(&sha256(&renamed)).to_bytes();
    renamed.extend(signature);
    let renamed = Certificate(renamed);
    assert_eq!(
        refused(&priced(), invoiced(1, renamed.clone())),
        status::BAD_CERT
    );
    // The old fixed-width 195-byte certificate even fits a TMU5 length
    // with three lines. Its marker must still be rejected.
    let mut old = vec![0u8; 195];
    old[..4].copy_from_slice(b"TMU4");
    assert_eq!(
        refused(&priced(), refusing(1, Certificate(old))),
        status::BAD_CERT
    );
    let mut call = invoiced(1, renamed);
    call.body.pop();
    assert_eq!(refused(&priced(), call), status::MALFORMED);
}

/// G12: the report of a paid request and the end of the deal, read without the program's decoders. The
/// form is the same for an ordinary and for a covered deal.
#[test]
fn g12_the_book_gets_the_request_and_the_end_in_their_exact_bytes() {
    let mut first = usage(5, [900, 400, 200, 100, 10]);
    (first.first_token_ms, first.generation_ms, first.code) = (201, 3_001, 203);
    for (state, bounds) in [
        (open(), &[1_000][..]),
        (open(), &[1_000, 3_000][..]),
        (covered_open(), &[1_000, 3_000, 9_000][..]),
    ] {
        let mut s = deal(&state);
        let row = Prices {
            input: 1_000_000,
            cached: 100_000,
            write_short: 1_250_000,
            write_long: 2_000_000,
            output: 4_000_000,
        };
        s.terms.seller.rates = tee_market_api::Rates::from_chat(
            bounds
                .iter()
                .map(|&up_to| tee_market_api::RateRow { up_to, prices: row })
                .collect(),
        );
        first.usage = [200, 400, 200, 100, 10]
            .into_iter()
            .enumerate()
            .map(|(i, count)| LineCount {
                line: (i * bounds.len()) as u16,
                count,
            })
            .collect();
        let (paid, out) = ok(&raw(s), invoiced(5, signed(&first)));
        let mut rates = sha256(&[]).to_vec();
        rates.extend((5 * bounds.len() as u16).to_be_bytes());
        for (kind, price) in [1_000_000u64, 100_000, 1_250_000, 2_000_000, 4_000_000]
            .into_iter()
            .enumerate()
        {
            for up_to in bounds {
                rates.extend([kind as u8, 0, 0]);
                rates.extend(up_to.to_be_bytes());
                rates.extend(price.to_be_bytes());
            }
        }
        // (200 * 1,000,000 + 400 * 100,000 + 200 * 1,250,000 + 100 * 2,000,000 + 10 * 4,000,000) / 10^6
        let amount = 730u128;
        let body = invoice(5, signed(&first));
        let mut report = sha256(&body[4..]).to_vec();
        report.extend(amount.to_le_bytes());
        report.extend(50u32.to_le_bytes());
        report.extend(1u16.to_le_bytes());
        report.extend(5u64.to_le_bytes());
        report.extend(201u32.to_be_bytes());
        report.extend(3001u32.to_be_bytes());
        report.push(1);
        report.extend(203u16.to_be_bytes());
        report.extend(5u16.to_be_bytes());
        for (i, count) in [200u32, 400, 200, 100, 10].into_iter().enumerate() {
            report.extend(((i * bounds.len()) as u16).to_be_bytes());
            report.extend(count.to_be_bytes());
        }
        report.extend(terms().seller.wallet.0);
        report.extend(&rates);
        report.extend(sha256(b"https://openrouter.ai/api/v1"));
        assert_eq!(report.len(), 148 + 2 + 51 + 34 + 75 * bounds.len());
        let sent = |out: &MessageOutput, method| {
            let mut of = out
                .outbound_intents
                .iter()
                .filter(|o| o.method_id == method);
            let body = of.next().unwrap().body.clone();
            assert!(of.next().is_none());
            body
        };
        let with_length = |b: &[u8]| [&(b.len() as u32).to_le_bytes(), b].concat();
        assert_eq!(sent(&out, method::MARKET_CLOSED), with_length(&report));

        let mut s = deal(&paid);
        s.ends_at = NOW.into();
        let out = done_close(&raw(s), BALANCE);
        let ended = [&[1], &terms().seller.wallet.0[..]].concat();
        assert_eq!(ended.len(), 65);
        assert_eq!(sent(&out, method::MARKET_ENDED), with_length(&ended));
    }
}

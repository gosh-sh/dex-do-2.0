//! Independent #332 G4/G12/S2/S3/B6 wire and allocation vectors.
use tee_market_api::*;

fn row(n: u64, input: u32, status: u8) -> InvoiceRow {
    InvoiceRow::chat(n, input, 0, 0, 0, 0, 45, 46, status, 503)
}

fn rates() -> Rates {
    Rates::from_chat(vec![RateRow {
        up_to: 100,
        prices: Prices {
            input: 1_000_000,
            cached: 500_000,
            write_short: 2_000_000,
            write_long: 3_000_000,
            output: 4_000_000,
        },
    }])
}

fn registration() -> Registration {
    Registration {
        miner_pubkey: [1; 32],
        tls_spki_sha256: [2; 32],
        platform: 2,
        release_id: [3; 32],
        issued_at: 4,
        expires_at: 5,
    }
}

#[test]
fn exact_list_wire_and_signature_order() {
    let list = InvoiceList {
        rows: vec![
            InvoiceRow::chat(
                2, 0x0102, 0x0304, 0x10, 0x20, 0x30, 0x0506, 0x0708, 1, 0x090a,
            ),
            row(1, 0, 3),
        ],
    };
    let expected = hex::decode(concat!(
        "02000200000000000000000005060000070801090a00050000000000a2000100000010000200000020000300000030000400000304",
        "01000000000000000000002d0000002e0301f70000"
    ))
    .unwrap();
    assert_eq!(expected.len(), 2 + 51 + 21);
    assert_eq!(list.to_bytes(), expected);
    assert_eq!(InvoiceList::from_bytes(&expected).unwrap(), list);
    let stream = Address([0xab; 64]);
    let model = [0xcd; 32];
    assert_eq!(
        invoice_preimage(&stream, &model, &list),
        [
            b"tee-market/v1/invoice\0".as_slice(),
            &stream.0,
            &model,
            &expected
        ]
        .concat()
    );
    let digest = invoice_digest(&stream, &model, &list);
    assert_eq!(
        hex::encode(digest),
        "a29fc813a1e0f382abbf9fa7a25f7cb6d0d830d097240fdadecebceb0d9ec30b"
    );
    let mut reordered = list.clone();
    reordered.rows.reverse();
    assert_ne!(invoice_digest(&stream, &model, &reordered), digest);
    assert_ne!(invoice_digest(&Address([2; 64]), &model, &list), digest);
    assert_ne!(invoice_digest(&stream, &[3; 32], &list), digest);

    let r = list.rows[0].clone();
    let t = Tmu5 {
        miner_pubkey: [1; 32],
        context: [2; 32],
        model_hash: [3; 32],
        usage: r.usage.clone(),
        first_token_ms: r.first_token_ms,
        generation_ms: r.generation_ms,
        status: r.status,
        code: r.code,
    };
    assert_eq!(InvoiceRow::from_tmu5(2, &t), r);
    assert_eq!(&r.to_bytes()[8..], &t.preimage()[100..]);
}

#[test]
fn max_batch_has_one_exact_frame_and_rejects_old_single_certificate_forms() {
    let list = InvoiceList {
        rows: (1..=1024).map(|n| row(n, 1, 1)).collect(),
    };
    assert_eq!(list.to_bytes().len(), 27_650);
    assert_eq!(InvoiceList::MAX_LEN, 65_536);
    assert_eq!(&list.to_bytes()[..2], &[0, 4]);
    assert!(list.valid_numbers());
    let invoice = InvoiceArgs {
        registration: registration(),
        list: list.clone(),
        signature: [4; 64],
    };
    assert_eq!(invoice.to_bytes().len(), 27_827);
    assert_eq!(invoice.to_body().len(), 27_831);
    assert_eq!(InvoiceArgs::from_body(&invoice.to_body()).unwrap(), invoice);
    let mut three = rates();
    three.lines = three
        .lines
        .iter()
        .flat_map(|l| {
            [
                *l,
                RateLine { up_to: 200, ..*l },
                RateLine { up_to: 300, ..*l },
            ]
        })
        .collect();
    let report = ClosedArgs {
        report_hash: [5; 32],
        amount: 1024,
        commission_bp: 50,
        list,
        seller_wallet: Address([6; 64]),
        rates: three,
        provider_id: [7; 32],
    };
    assert_eq!(report.to_bytes().len(), 28_057);
    assert_eq!(report.to_body().len(), 28_061);
    assert_eq!(ClosedArgs::from_body(&report.to_body()).unwrap(), report);

    let mut bad = invoice.to_bytes();
    for count in [0u16, 1025, u16::MAX] {
        bad[113..115].copy_from_slice(&count.to_le_bytes());
        assert!(InvoiceArgs::from_bytes(&bad).is_err());
    }
    assert!(InvoiceArgs::from_bytes(&invoice.to_bytes()[..27_826]).is_err());
    assert!(ClosedArgs::from_bytes(&report.to_bytes()[..28_056]).is_err());
    let mut trailing = report.to_bytes();
    trailing.push(0);
    assert!(ClosedArgs::from_bytes(&trailing).is_err());

    let old_invoice = [
        registration().to_bytes(),
        1u64.to_le_bytes().to_vec(),
        vec![0; 195],
    ]
    .concat();
    assert!(InvoiceArgs::from_bytes(&old_invoice).is_err());
    let old_report = vec![0; 8 + 67 + 64 + 141 + 32];
    assert!(ClosedArgs::from_bytes(&old_report).is_err());
}

#[test]
fn row_semantics_number_window_and_ordered_allocation() {
    let list = InvoiceList {
        rows: vec![row(10, 5, 1), row(8, 0, 3), row(9, 9, 6)],
    };
    let r = rates();
    assert!(list.valid_numbers());
    assert_eq!(
        list.allocate(&r, 50, 8, 1),
        Some(vec![(5, 1), (0, 0), (3, 0)])
    );
    assert_eq!(
        list.allocate(&r, 50, 8, 2),
        Some(vec![(5, 1), (0, 0), (3, 1)])
    );
    assert_eq!(
        list.allocate(&r, 50, 14, 2),
        Some(vec![(5, 1), (0, 0), (9, 1)])
    );
    assert_eq!(list.allocate(&r, 50, 0, 0), Some(vec![(0, 0); 3]));
    for (bp, amount, cut) in [(50, 15, 2), (50, 8, 3), (50, 0, 1), (10001, 1, 1)] {
        assert_eq!(list.allocate(&r, bp, amount, cut), None);
    }
    assert_eq!(row(1, u32::MAX, 1).due(&r), Some(u128::from(u32::MAX)));
    for status in 0..=u8::MAX {
        assert_eq!(row(1, 0, status).valid_usage(), matches!(status, 1 | 3..=6));
    }
    let mut invalid = row(1, 1, 1);
    invalid.usage.push(LineCount { line: 0, count: 1 });
    assert!(!invalid.valid_usage());
    assert!(invalid.due(&r).is_none());
    assert!(!row(1, 1, 3).valid_usage());
    assert_eq!(row(1, 0, 4).due(&r), Some(0));

    for numbers in [vec![0], vec![1, 1], vec![1, 1025], vec![1025, 1]] {
        let list = InvoiceList {
            rows: numbers.into_iter().map(|n| row(n, 1, 1)).collect(),
        };
        assert!(!list.valid_numbers());
        assert!(list.allocate(&r, 50, 0, 0).is_none());
    }
    let upper = InvoiceList {
        rows: vec![row(u64::MAX, 1, 1), row(u64::MAX - 1023, 1, 1)],
    };
    assert!(upper.valid_numbers());
    assert!(upper.allocate(&r, 10_000, 2, 2).is_some());
}

#[test]
fn invoice_period_uses_only_existing_book_header_padding() {
    let hourly = HourTotals::default();
    let max = BookBoosts {
        first_paid: Some(1),
        hour: 24,
        current: hourly.clone(),
        buckets: (0..24)
            .map(|hour| HourBucket {
                hour,
                totals: hourly.clone(),
            })
            .collect(),
        snapshot: hourly,
    };
    assert_eq!(max.to_bytes().len(), 2995);
    assert!(max.to_bytes().len() <= book::BOOSTS_CAPACITY);
    assert!(book::HEADER_LEN >= max.to_bytes().len());
}

#[test]
fn v4_maximum_wire_vectors_match_the_report_and_wallet_body_bounds() {
    // 17 independently distinct film size/variant keys, no length tiers.
    let rates = Rates {
        text_sha256: [0; 32],
        lines: (0u8..17)
            .map(|i| RateLine {
                kind: 17,
                size: i / 11 + 1,
                variant: i % 11,
                up_to: u32::MAX,
                price: 1_000_000,
            })
            .collect(),
    };
    assert!(rates.valid());
    assert_eq!(rates.method(), Some(2));
    assert_eq!(rates.to_bytes().len(), 289);
    for (used, count, invoice_bytes, report_bytes) in
        [(7, 1024, 64_691, 64_951), (17, 529, 65_246, 65_506)]
    {
        let list = InvoiceList {
            rows: (1..=count)
                .map(|n| InvoiceRow {
                    n,
                    first_token_ms: 0,
                    generation_ms: 1,
                    status: 1,
                    code: 200,
                    usage: (0..used).map(|line| LineCount { line, count: 1 }).collect(),
                })
                .collect(),
        };
        let invoice = InvoiceArgs {
            registration: registration(),
            list: list.clone(),
            signature: [1; 64],
        };
        let report = ClosedArgs {
            report_hash: [2; 32],
            amount: 0,
            commission_bp: 50,
            list: list.clone(),
            seller_wallet: Address([3; 64]),
            rates: rates.clone(),
            provider_id: [4; 32],
        };
        assert_eq!(invoice.to_bytes().len(), invoice_bytes);
        assert_eq!(report.to_bytes().len(), report_bytes);
        assert!(list.report_fits(&rates));
        assert!(list.valid_for(&rates));
        assert_eq!(InvoiceArgs::from_body(&invoice.to_body()).unwrap(), invoice);
        assert_eq!(ClosedArgs::from_body(&report.to_body()).unwrap(), report);
        let mut too_big = list;
        too_big.rows.push(InvoiceRow {
            n: count + 1,
            ..too_big.rows[0].clone()
        });
        assert!(!too_big.valid_for(&rates));
    }
}

#[test]
fn fresh_stream_invoice_wire_and_signature_domains() {
    // Same independent G12 vector as the historical nonempty wire test above.
    let rows = hex::decode(concat!(
        "02000200000000000000000005060000070801090a00050000000000a2000100000010000200000020000300000030000400000304",
        "01000000000000000000002d0000002e0301f70000"
    ))
    .unwrap();
    let stream = Address([0xab; 64]);
    let model = [0xcd; 32];
    for (list, list_bytes, normal_hash, last_hash) in [
        (
            InvoiceList::from_bytes(&rows).unwrap(),
            rows,
            "a29fc813a1e0f382abbf9fa7a25f7cb6d0d830d097240fdadecebceb0d9ec30b",
            "2a5d79b5c0856cca153a0d2da2c49467fcd21a1a6bba42dffb9cfef67e8c72f9",
        ),
        (
            InvoiceList { rows: vec![] },
            vec![0, 0],
            "12901f41187ffd23f39eeebffe16724d0f1c59da6e034cdb90f132ef3013ffcb",
            "81e2663ad877439b7ba8bfc553bae2e3352366a442c11c521fbd36346cbe97ae",
        ),
    ] {
        let invoice = InvoiceArgs {
            registration: registration(),
            list: list.clone(),
            signature: [4; 64],
        };
        let mut exact = registration().to_bytes();
        assert_eq!(exact.len(), 113);
        exact.extend_from_slice(&list_bytes);
        exact.extend_from_slice(&[4; 64]);
        let ordinary = StreamInvoice {
            invoice: invoice.clone(),
            last: false,
        };
        let final_invoice = StreamInvoice {
            invoice: invoice.clone(),
            last: true,
        };
        assert_eq!(ordinary.to_bytes(), exact);
        assert_eq!(invoice.to_bytes(), exact);
        assert_eq!(StreamInvoice::from_bytes(&exact).unwrap(), ordinary);
        assert_eq!(
            StreamInvoice::from_body(&ordinary.to_body()).unwrap(),
            ordinary
        );
        assert_eq!(
            &ordinary.to_body()[..4],
            &(exact.len() as u32).to_le_bytes()
        );
        assert_eq!(
            InvoiceArgs::from_bytes(&exact).is_ok(),
            !list.rows.is_empty()
        );
        assert_eq!(
            InvoiceList::from_bytes(&list_bytes).is_ok(),
            !list.rows.is_empty()
        );
        exact.push(1);
        assert_eq!(final_invoice.to_bytes(), exact);
        assert_eq!(StreamInvoice::from_bytes(&exact).unwrap(), final_invoice);
        assert_eq!(
            StreamInvoice::from_body(&final_invoice.to_body()).unwrap(),
            final_invoice
        );
        assert_eq!(
            &final_invoice.to_body()[..4],
            &(exact.len() as u32).to_le_bytes()
        );
        assert!(InvoiceArgs::from_bytes(&exact).is_err());
        for (last, domain, expected_hash) in [
            (false, b"tee-market/v1/invoice\0".as_slice(), normal_hash),
            (true, b"tee-market/v1/invoice-last\0".as_slice(), last_hash),
        ] {
            assert_eq!(
                stream_invoice_preimage(&stream, &model, &list, last),
                [domain, &stream.0, &model, &list_bytes].concat()
            );
            assert_eq!(
                hex::encode(stream_invoice_digest(&stream, &model, &list, last)),
                expected_hash
            );
        }
        assert_eq!(
            stream_invoice_digest(&stream, &model, &list, false),
            invoice_digest(&stream, &model, &list)
        );
        assert_ne!(
            stream_invoice_digest(&stream, &model, &list, true),
            invoice_digest(&stream, &model, &list)
        );
        // Every one-byte marker except 1 and every multi-byte trailer rejects.
        for marker in 0..=u8::MAX {
            *exact.last_mut().unwrap() = marker;
            assert_eq!(StreamInvoice::from_bytes(&exact).is_ok(), marker == 1);
        }
        *exact.last_mut().unwrap() = 1;
        exact.push(1);
        assert!(StreamInvoice::from_bytes(&exact).is_err());
        exact.truncate(exact.len() - 3);
        assert!(StreamInvoice::from_bytes(&exact).is_err());
        let mut trailing = final_invoice.to_body();
        trailing.push(0);
        assert!(StreamInvoice::from_body(&trailing).is_err());
        // Book validation remains nonempty, even though fresh Stream heartbeats
        // and final declarations may use a zero-row list.
        if list.rows.is_empty() {
            assert!(!list.valid_numbers());
            let report = ClosedArgs {
                report_hash: [5; 32],
                amount: 0,
                commission_bp: 50,
                list: list.clone(),
                seller_wallet: stream,
                rates: rates(),
                provider_id: [7; 32],
            };
            assert!(ClosedArgs::from_bytes(&report.to_bytes()).is_err());
        }
    }
}

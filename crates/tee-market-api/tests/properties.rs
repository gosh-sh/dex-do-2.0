use proptest::prelude::*;
use tee_market_api::economics::*;
use tee_market_api::*;

fn prices() -> impl Strategy<Value = Prices> {
    (0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX).prop_map(|(a, b, c)| {
        let (input, cached) = if b <= a { (a, b) } else { (b, a) };
        Prices {
            input,
            cached,
            write_short: input,
            write_long: input,
            output: c,
        }
    })
}

fn small_prices() -> impl Strategy<Value = Prices> {
    (
        0u64..10_000_000_000,
        0u64..10_000_000_000,
        0u64..10_000_000_000,
    )
        .prop_map(|(a, b, c)| {
            let (input, cached) = if b <= a { (a, b) } else { (b, a) };
            Prices {
                input,
                cached,
                write_short: input,
                write_long: input,
                output: c,
            }
        })
}

fn rates(p: Prices, context: u32) -> Rates {
    Rates::from_chat(vec![RateRow {
        up_to: context.max(1),
        prices: p,
    }])
}
fn address() -> impl Strategy<Value = Address> {
    proptest::array::uniform32(any::<u8>()).prop_flat_map(|d| {
        proptest::array::uniform32(any::<u8>()).prop_map(move |a| Address::new(d, a))
    })
}

fn registration() -> impl Strategy<Value = Registration> {
    (
        any::<[u8; 32]>(),
        any::<[u8; 32]>(),
        1u8..=3,
        any::<[u8; 32]>(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(|(m, t, p, r, i, e)| Registration {
            miner_pubkey: m,
            tls_spki_sha256: t,
            platform: p,
            release_id: r,
            issued_at: i,
            expires_at: e,
        })
}

fn terms() -> impl Strategy<Value = StreamTerms> {
    (
        (
            any::<[u8; 32]>(),
            address(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
        ),
        (
            address(),
            any::<[u8; 32]>(),
            any::<[u8; 32]>(),
            prices(),
            any::<u32>(),
        ),
        any::<u128>(),
    )
        .prop_map(
            |(
                (model_hash, buyer_wallet, buyer_pubkey, buyer_box_pubkey),
                (wallet, mk, tls, p, ctx),
                deal_money,
            )| {
                StreamTerms {
                    model_hash,
                    model_name: tee_market_api::ModelName::new(b"model").unwrap(),
                    flags: 0,
                    buyer_wallet,
                    buyer_pubkey,
                    buyer_box_pubkey,
                    seller: Seller {
                        wallet,
                        miner_pubkey: mk,
                        tls_spki_sha256: tls,
                        rates: rates(p, ctx),
                        provider: b"https://openrouter.ai/api/v1".to_vec(),
                    },
                    commission_bp: 50,
                    deal_money,
                    handover_backing: deal_money,
                    covered: None,
                    protected: None,
                }
            },
        )
}

fn check_roundtrip<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: &T) {
    let raw = v.to_bytes();
    assert_eq!(&T::from_bytes(&raw).unwrap(), v);
    for cut in [0, raw.len() / 2, raw.len().saturating_sub(1)] {
        if cut < raw.len() {
            assert!(T::from_bytes(&raw[..cut]).is_err());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn records_roundtrip(t in terms(), r in registration(), provider in "[a-z][a-z0-9]{0,31}",
                         ctx in any::<u32>(), recv in any::<u64>(), p in prices(), done in any::<bool>(),
                         seller in address(), key in any::<[u8; 32]>(), used in any::<[u8; 32]>(),
                         ends in any::<u64>()) {
        prop_assert_eq!(t.to_bytes().len(), 562 + t.seller.provider.len());
        check_roundtrip(&t);
        check_roundtrip(&StreamState { terms: t, window: { let mut w = [0u8; WINDOW_BYTES]; w[..32].copy_from_slice(&used); w }, remaining_allocations: None, low: recv, last_activity: recv, ends_at: ends, done, handover_sent: true, funded: u128::from(ends) << 64, paid: u128::from(recv),
        epoch: EpochTotals { epoch: ctx, input: recv, cached: ends, output: recv, amount: u128::from(recv) << 3, commission: u128::from(ends), paid_n: ctx, refused_n: ctx ^ 7 } });
        check_roundtrip(&SellArgs { wallet_pubkey: key, registration: r, offer: Offer { rates: rates(p,ctx), provider: format!("https://{provider}.example.com/v1").into_bytes(), text: vec![] }, signed_at: recv, boost_previous_signed_at: 0, boost_through: 0, add_slots: 1, slot_backing: 1, expires_at: recv + 300, offer_sig: [7; 64], protected: None, });
        check_roundtrip(&OrderArgs { seller_wallet: seller, provider: used.to_vec(), buyer_pubkey: key,
        buyer_box_pubkey: [0xbc; 32], rates: rates(p,ctx), covered: None, protected: None, });
        check_roundtrip(&SendArgs { to: seller, method: recv, value: vec![Amount { currency_id: ctx, amount: u128::from(recv) }], fuel: 1, body: key.to_vec() });
    }

    #[test]
    fn decoders_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..2_048)) {
        let _ = StreamState::from_bytes(&raw);
        let _ = StreamTerms::from_bytes(&raw);
        let _ = Shared::from_bytes(&raw);
        let _ = Ids::from_bytes(&raw);
        let _ = EndedArgs::from_bytes(&raw);
        let _ = DealOpenedArgs::from_bytes(&raw);
        let _ = DealEndedArgs::from_bytes(&raw);
        let _ = BoostsPaidArgs::from_bytes(&raw);
        let _ = BookState::from_bytes(&raw);
        let _ = SellArgs::from_bytes(&raw);
        let _ = OrderArgs::from_bytes(&raw);
        let _ = Address::from_bytes(&raw);
        let _ = ClosedArgs::from_bytes(&raw);
        let _ = RefusalArgs::from_bytes(&raw);
        let _ = BookInit::from_bytes(&raw);
        let _ = Tmu5::parse(&raw);
        let _ = WalletState::from_bytes(&raw);
        let _ = SendArgs::from_bytes(&raw);
        let _ = InvoiceArgs::from_bytes(&raw);
        let _ = StreamInvoice::from_bytes(&raw);
        let _ = PaidArgs::from_bytes(&raw);
        let _ = AddArgs::from_bytes(&raw);
        let _ = CodeStoreState::from_bytes(&raw);
        let _ = VerifierState::from_bytes(&raw);
        let _ = VerifyArgs::from_bytes(&raw);
        let _ = StubEvidence::from_bytes(&raw);
    }

    #[test]
    fn huge_vec_counts_fail_without_allocating(count in 1_000_000u32..=u32::MAX) {
        let mut raw = book::Header {
            init: BookInit { shared: test_shared(), model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(), model_name: tee_market_api::ModelName::new(b"model").unwrap(), flags: 0 },
            order_counter: 0, fund_next: 0, market: None,
            boosts: BookBoosts::default(), deploying: 0, offers: 0,
            seller_root: book::NONE, expiry_root: book::NONE, liabilities: 0, failed: 0,
            retained_count: 0, group_count: 0,

        }.encode();
        raw[book::OFFER_COUNT..book::OFFER_COUNT + 4].copy_from_slice(&count.to_le_bytes());
        raw[book::SELLER_ROOT..book::SELLER_ROOT + 4].copy_from_slice(&0u32.to_le_bytes());
        raw[book::EXPIRY_ROOT..book::EXPIRY_ROOT + 4].copy_from_slice(&0u32.to_le_bytes());
        prop_assert!(BookState::from_bytes(&raw).is_err());
    }

    #[test]
    fn amount_matches_the_formula(p in prices(), input in any::<u32>(), cached in any::<u32>(), output in any::<u32>()) {
        let (input, cached) = (u64::from(input), u64::from(cached));
        let got = amount(&rates(p,u32::MAX), input, cached,0,0,u64::from(output));
        if cached > input {
            prop_assert_eq!(got, None);
        } else {
            let exact = u128::from(input - cached) * u128::from(p.input)
                + u128::from(cached) * u128::from(p.cached)
                + u128::from(output) * u128::from(p.output);
            prop_assert_eq!(got, Some(exact / 1_000_000));
        }
    }

    #[test]
    fn the_reserve_covers_every_request_that_fits(p in small_prices(), l in 1u32..2_000_000,
                                                 frac_out in 0.0f64..=1.0, frac_cached in 0.0f64..=1.0,
                                                 limit in proptest::option::of(1u32..2_000_000)) {
        let max_tokens = limit.map(|m| m.min(l));
        let rates=rates(p,l);
        let r = reserve(&rates, max_tokens).unwrap();
        let cap_out = max_tokens.unwrap_or(l);
        let output = ((f64::from(cap_out) * frac_out) as u32).min(cap_out).min(1_000_000);
        let input = 1_000_000u32.saturating_sub(output);
        let cached = ((f64::from(input) * frac_cached) as u32).min(input);
        let due = amount(&rates,input.into(),cached.into(),0,0,output.into()).unwrap();
        prop_assert!(due <= r, "due {} reserve {}", due, r);
        prop_assert!(r <= worst_reserve(&rates).unwrap());
        prop_assert!(invoice_payout(&rates, u128::MAX, input.into(),cached.into(),0,0,output.into()).unwrap() <= worst_reserve(&rates).unwrap());
        prop_assert_eq!(reserve(&rates, Some(l + 1)), Some(r));
        prop_assert_eq!(r, u128::from(p.input.max(p.output)));
    }

    #[test]
    fn min_order_money_is_the_smallest_covered(reserve_v in 0u128..1u128 << 100) {
        let m = min_order_money(reserve_v);
        prop_assert!(order_covered(m, reserve_v));
        prop_assert!(!order_covered(m - 1, reserve_v));
        let c = commission(m);
        prop_assert!(c * 1_000 >= m * 5 && (c == 0 || (c - 1) * 1_000 < m * 5));
    }

    #[test]
    fn tmu5_roundtrip(m in any::<[u8; 32]>(), c in any::<[u8; 32]>(), h in any::<[u8; 32]>(),
                      v in any::<[u32; 2]>(), status in any::<u8>(), code in any::<u16>(), usage in proptest::collection::vec((any::<u16>(),any::<u32>()),0..20)) {
        let t = Tmu5 { miner_pubkey: m, context: c, model_hash: h, first_token_ms: v[0], generation_ms: v[1], status, code, usage: usage.into_iter().map(|(line,count)|LineCount{line,count}).collect() };
        let expected = t.valid_usage().then_some(t.clone());
        prop_assert_eq!(Tmu5::parse(&t.preimage()), expected);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn the_highest_request_bounds_the_replay_window(t in terms(), ns in proptest::collection::vec(1u64..3 * WINDOW, 0..3_000)) {
        let mut s = StreamState { terms: t, last_activity: 0,
                                  ends_at: 0, done: false, handover_sent: true, funded: 0, paid: 0,
        epoch: EpochTotals::default(), low: 1,
                                  window: [0; WINDOW_BYTES], remaining_allocations: None };
        let mut settled = std::collections::BTreeSet::new();
        let mut highest = 0u64;
        for n in ns {
            let floor = highest.saturating_sub(WINDOW - 1).max(1);
            let closed = n < floor || settled.contains(&n);
            prop_assert_eq!(s.is_closed(n), closed);
            s.close(n);
            if !closed {
                settled.insert(n);
                highest = highest.max(n);
            }
            let floor = highest.saturating_sub(WINDOW - 1).max(1);
            prop_assert_eq!(s.low, floor);
            for probe in [0, 1, n, floor - 1, floor, highest, highest + 1] {
                prop_assert_eq!(s.is_closed(probe), probe < floor || settled.contains(&probe));
            }
        }
        let floor = highest.saturating_sub(WINDOW - 1).max(1);
        let all: Vec<u64> = settled.into_iter().filter(|n| *n >= floor).collect();
        prop_assert_eq!(s.closed_numbers(), all);
    }

    #[test]
    fn shifting_the_highest_request_preserves_each_retained_bit(t in terms(), jump in prop::sample::select(vec![1u64, 7, 8, 9, 511, 512, 1_023, 1_024, 1_025, u64::MAX - WINDOW])) {
        let mut s = StreamState { terms: t, last_activity: 0,
                                  ends_at: 0, done: false, handover_sent: true, funded: 0, paid: 0,
        epoch: EpochTotals::default(), low: 1,
                                  window: [0; WINDOW_BYTES], remaining_allocations: None };
        let settled: std::collections::BTreeSet<_> = (1..=WINDOW).filter(|n| n % 3 == 0 || *n == WINDOW).collect();
        for &n in &settled {
            s.close(n);
        }
        let highest = WINDOW + jump;
        s.close(highest);
        let floor = highest - WINDOW + 1;
        prop_assert_eq!(s.low, floor);
        prop_assert!(s.is_closed(floor - 1));
        for n in floor..=highest {
            prop_assert_eq!(s.is_closed(n), n == highest || settled.contains(&n));
        }
        // Neither a replay nor a now-expired number can change retained bits.
        let saved = s.clone();
        for n in [0, floor - 1, highest] {
            s.close(n);
            prop_assert_eq!(&s, &saved);
        }
        s.close(u64::MAX);
        prop_assert_eq!(s.low, u64::MAX - WINDOW + 1);
        prop_assert!(s.is_closed(u64::MAX));
        prop_assert!(s.is_closed(u64::MAX - WINDOW));
        s.close(u64::MAX - 1);
        prop_assert!(s.is_closed(u64::MAX - 1));
        let retained = s.closed_numbers();
        prop_assert!(retained.contains(&u64::MAX));
        prop_assert!(retained.contains(&(u64::MAX - 1)));
        prop_assert!(retained.len() <= WINDOW as usize);
        let saved = s.clone();
        s.close(u64::MAX);
        prop_assert_eq!(s, saved);
    }
}

fn test_shared() -> Shared {
    Shared {
        gosh: [0; 32],
        root_account: [0; 32],
        ids: Ids::from_bytes(&[0; <Ids as codec::Fixed>::LEN]).unwrap(),
    }
}

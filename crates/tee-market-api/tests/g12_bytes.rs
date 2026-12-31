//! G12 and Sandbox X11.1: the bytes of the market calls, put together here field by field in the order of
//! the canon's tables, without the encoders of the crate. Every field has its own value, so two fields
//! of one width cannot change places unseen.
use tee_market_api::*;

/// The bytes of one call before its outer length; integers are little-endian.
#[derive(Clone, Default)]
struct Bytes(Vec<u8>);

impl Bytes {
    fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn int(self, value: u128, width: usize) -> Self {
        self.raw(&value.to_le_bytes()[..width])
    }

    /// An integer of `rates`: big-endian.
    fn big(self, value: u128, width: usize) -> Self {
        self.raw(&value.to_be_bytes()[16 - width..])
    }

    /// A value marked * in the table: its byte length (u32) before it.
    fn sized(self, bytes: &[u8]) -> Self {
        self.int(bytes.len() as u128, 4).raw(bytes)
    }
}

/// The value has exactly these bytes, its call has their length (u32) before them once, and the bytes
/// are read back as the same value.
fn same<T: Encode + Decode + PartialEq + core::fmt::Debug>(call: &str, value: T, bytes: Bytes) {
    assert_eq!(value.to_bytes(), bytes.0, "{call}");
    assert_eq!(
        value.to_body(),
        Bytes::default().sized(&bytes.0).0,
        "{call}"
    );
    assert_eq!(T::from_bytes(&bytes.0).unwrap(), value, "{call}");
}

fn registration() -> (Registration, Bytes) {
    (
        Registration {
            miner_pubkey: [0x11; 32],
            tls_spki_sha256: [0x12; 32],
            platform: 2,
            release_id: [0x13; 32],
            issued_at: 0x14_0000_0001,
            expires_at: 0x15_0000_0002,
        },
        Bytes::default()
            .raw(&[0x11; 32])
            .raw(&[0x12; 32])
            .int(2, 1)
            .raw(&[0x13; 32])
            .int(0x14_0000_0001, 8)
            .int(0x15_0000_0002, 8),
    )
}

/// G12: `rates` with this many rows; its integers are big-endian.
fn rates(rows: u8) -> (Rates, Bytes) {
    let text_sha256: [u8; 32] =
        hex::decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap()
            .try_into()
            .unwrap();
    let mut bytes = Bytes::default()
        .raw(&text_sha256)
        .big(u128::from(rows) * 5, 2);
    let mut lines = Vec::new();
    for (kind, base) in [0x25u64, 0x24, 0x26, 0x27, 0x28].into_iter().enumerate() {
        for n in 0..rows {
            let line = RateLine {
                kind: kind as u8,
                size: 0,
                variant: 0,
                up_to: 0x2300 + u32::from(n),
                price: (base << 32) + u64::from(n),
            };
            // Independent, literal field order and widths, not Rates::encode.
            bytes = bytes
                .big(kind as u128, 1)
                .big(0, 1)
                .big(0, 1)
                .big(0x2300 + u128::from(n), 4)
                .big((u128::from(base) << 32) + u128::from(n), 8);
            lines.push(line);
        }
    }
    (Rates { text_sha256, lines }, bytes)
}

fn totals() -> (EpochTotals, Bytes) {
    (
        EpochTotals {
            epoch: 0x31,
            input: 0x32,
            cached: 0x33,
            output: 0x34,
            amount: 0x35,
            commission: 0x36,
            paid_n: 0x37,
            refused_n: 0x38,
        },
        Bytes::default()
            .int(0x31, 4)
            .int(0x32, 8)
            .int(0x33, 8)
            .int(0x34, 8)
            .int(0x35, 16)
            .int(0x36, 16)
            .int(0x37, 4)
            .int(0x38, 4),
    )
}

/// A model name as the calls hold it: 128 bytes, zeros after the name.
fn name_bytes(name: &str) -> [u8; 128] {
    let mut bytes = [0; 128];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    bytes
}

/// The longest endpoint of T §4.
fn longest() -> Vec<u8> {
    let url = [b"https://api.example/".to_vec(), vec![b'a'; 235]].concat();
    assert_eq!(url.len(), 255);
    url
}

const SELLER: Address = Address([0x41; 64]);
const STREAM: Address = Address([0x42; 64]);

fn certificate() -> Certificate {
    Certificate(
        Tmu5 {
            miner_pubkey: [1; 32],
            context: [2; 32],
            model_hash: [3; 32],
            first_token_ms: 4,
            generation_ms: 5,
            status: 3,
            code: 503,
            usage: vec![],
        }
        .preimage()
        .into_iter()
        .chain([0x66; 64])
        .collect(),
    )
}

fn sell(provider: &[u8], rows: u8) -> (SellArgs, Bytes) {
    let (r, r_bytes) = registration();
    let (p, p_bytes) = rates(rows);
    (
        SellArgs {
            wallet_pubkey: [0x51; 32],
            registration: r,
            offer: Offer {
                rates: p,
                provider: provider.to_vec(),
                text: vec![],
            },
            signed_at: 0x58,
            boost_previous_signed_at: 0x56,
            boost_through: 0x57,
            add_slots: 0x53,
            slot_backing: 0x54,
            expires_at: 0x55,
            offer_sig: [0x59; 64],
            protected: None,
        },
        Bytes::default()
            .raw(&[0x51; 32])
            .raw(&r_bytes.0)
            .raw(&p_bytes.0)
            .sized(provider)
            .sized(b"")
            .int(0x53, 4)
            .int(0x54, 16)
            .int(0x55, 8)
            .int(0x56, 8)
            .int(0x57, 8)
            .int(0x58, 8)
            .raw(&[0x59; 64]),
    )
}

fn order(rows: u8) -> (OrderArgs, Bytes) {
    let (p, p_bytes) = rates(rows);
    (
        OrderArgs {
            seller_wallet: SELLER,
            provider: vec![0x61; 32],
            buyer_pubkey: [0x62; 32],
            buyer_box_pubkey: [0x63; 32],
            rates: p,
            protected: None,
            covered: None,
        },
        Bytes::default()
            .raw(&SELLER.0)
            .sized(&[0x61; 32])
            .raw(&[0x62; 32])
            .raw(&[0x63; 32])
            .raw(&p_bytes.0),
    )
}

fn list(n: u64) -> (InvoiceList, Bytes) {
    (
        InvoiceList {
            rows: vec![InvoiceRow::chat(
                n, 0x70123, 0x75001, 0x741, 0x791, 0x7a1, 0x76123, 0x77123, 1, 0x172,
            )],
        },
        Bytes::default()
            .int(1, 2)
            .int(n.into(), 8)
            .big(0x76123, 4)
            .big(0x77123, 4)
            .int(1, 1)
            .big(0x172, 2)
            .big(5, 2)
            .big(0, 2)
            .big(0x70123 - 0x741 - 0x791 - 0x7a1, 4)
            .big(1, 2)
            .big(0x741, 4)
            .big(2, 2)
            .big(0x791, 4)
            .big(3, 2)
            .big(0x7a1, 4)
            .big(4, 2)
            .big(0x75001, 4),
    )
}

fn closed(rows: u8) -> (ClosedArgs, Bytes) {
    let (p, p_bytes) = rates(rows);
    let (list, list_bytes) = list(0x71);
    (
        ClosedArgs {
            report_hash: [0x73; 32],
            amount: 0x78,
            commission_bp: 0x50,
            list,
            seller_wallet: SELLER,
            rates: p,
            provider_id: [0; 32],
        },
        Bytes::default()
            .raw(&[0x73; 32])
            .int(0x78, 16)
            .int(0x50, 4)
            .raw(&list_bytes.0)
            .raw(&SELLER.0)
            .raw(&p_bytes.0),
    )
}

/// The deal's terms; `length` is the width of the endpoint's length: one byte in S1, four in B14.
fn terms(provider: &[u8], length: usize, rows: u8) -> (StreamTerms, Bytes) {
    let (p, p_bytes) = rates(rows);
    (
        StreamTerms {
            model_hash: [0x81; 32],
            model_name: ModelName::new(b"a/model").unwrap(),
            flags: 0,
            buyer_wallet: Address([0x82; 64]),
            buyer_pubkey: [0x83; 32],
            buyer_box_pubkey: [0x84; 32],
            seller: Seller {
                wallet: SELLER,
                miner_pubkey: [0x85; 32],
                tls_spki_sha256: [0x86; 32],
                rates: p,
                provider: provider.to_vec(),
            },
            commission_bp: 0x8a,
            deal_money: 0x8b,
            handover_backing: 0x8c,
            protected: None,
            covered: None,
        },
        Bytes::default()
            .raw(&[0x81; 32])
            .raw(&name_bytes("a/model"))
            .raw(&[0x82; 64])
            .raw(&[0x83; 32])
            .raw(&[0x84; 32])
            .raw(&SELLER.0)
            .raw(&[0x85; 32])
            .raw(&[0x86; 32])
            .raw(&p_bytes.0)
            .int(provider.len() as u128, length)
            .raw(provider)
            .int(0x8a, 4)
            .int(0x8b, 16)
            .int(0x8c, 16),
    )
}

/// G12: each call of the table holds its fields in the table's order and widths.
#[test]
fn g12_each_call_has_the_fields_of_the_table_in_their_order() {
    let (r, r_bytes) = registration();
    let (t, t_bytes) = totals();
    let release = |id: u8, measurements: &str| Release {
        release_id: [id; 32],
        measurements: measurements.as_bytes().to_vec(),
    };
    same(
        "add",
        AddArgs {
            snapshot_hash: [1; 32],
            module: release(2, r#"{"pcr0":[]}"#),
            miner_releases: vec![
                MinerRelease {
                    platform: 1,
                    release: release(3, r#"{"os":1}"#),
                },
                MinerRelease {
                    platform: 2,
                    release: release(4, "{}"),
                },
            ],
            csp_ids: br#"["cloud-a"]"#.to_vec(),
            adapter_digests: vec![[5; 32], [6; 32]],
        },
        Bytes::default()
            .raw(&[1; 32])
            .raw(&[2; 32])
            .sized(br#"{"pcr0":[]}"#)
            .int(2, 4)
            .int(1, 1)
            .raw(&[3; 32])
            .sized(br#"{"os":1}"#)
            .int(2, 1)
            .raw(&[4; 32])
            .sized(b"{}")
            .sized(br#"["cloud-a"]"#)
            .int(2, 4)
            .raw(&[5; 32])
            .raw(&[6; 32]),
    );
    same(
        "retire",
        RetireArgs {
            release_id: [3; 32],
            retire_at: 0x91,
        },
        Bytes::default().raw(&[3; 32]).int(0x91, 8),
    );
    let (value, bytes) = sell(b"https://api.example/v1", 3);
    same("sell", value, bytes);
    same(
        "withdraw",
        WithdrawArgs {
            provider: vec![0x61; 32],
        },
        Bytes::default().sized(&[0x61; 32]),
    );
    let (value, bytes) = order(3);
    same("order", value, bytes);
    let (list, list_bytes) = list(0x92);
    same(
        "invoice",
        InvoiceArgs {
            registration: r,
            list,
            signature: [0x93; 64],
        },
        r_bytes.raw(&list_bytes.0).raw(&[0x93; 64]),
    );
    same(
        "refusal",
        RefusalArgs {
            n: 0x93,
            cert: certificate(),
        },
        Bytes::default().int(0x93, 8).raw(&certificate().0),
    );
    let (mut value, bytes) = closed(3);
    value.provider_id = [0x94; 32];
    same("closed", value, bytes.raw(&[0x94; 32]));
    same(
        "send",
        SendArgs {
            to: STREAM,
            method: 0x95,
            value: vec![
                Amount {
                    currency_id: 2,
                    amount: 0x96,
                },
                Amount {
                    currency_id: 7,
                    amount: 0x97,
                },
            ],
            fuel: 0x98,
            body: b"body".to_vec(),
        },
        Bytes::default()
            .raw(&STREAM.0)
            .int(0x95, 8)
            .int(2, 4)
            .int(2, 4)
            .int(0x96, 16)
            .int(7, 4)
            .int(0x97, 16)
            .int(0x98, 16)
            .sized(b"body"),
    );
    same(
        "fund",
        FundArgs { payer: STREAM },
        Bytes::default().raw(&STREAM.0),
    );
    same(
        "ended",
        EndedArgs {
            handover: true,
            seller_wallet: SELLER,
        },
        Bytes::default().int(1, 1).raw(&SELLER.0),
    );
    let (deal, bytes) = terms(b"https://api.example/v1", 4, 3);
    same(
        "reclaim",
        ReclaimArgs {
            counter: 0x99,
            terms: deal,
        },
        Bytes::default().int(0x99, 8).raw(&bytes.0),
    );
    // Vote §5: the work of a stream names the endpoint of its seller after the G12 fields.
    same(
        "paid",
        PaidArgs {
            model_hash: [0x9a; 32],
            model_name: ModelName::new(b"b/model").unwrap(),
            flags: 0,
            totals: t,
            provider_id: [0x9b; 32],
        },
        Bytes::default()
            .raw(&[0x9a; 32])
            .raw(&name_bytes("b/model"))
            .int(0, 8)
            .raw(&t_bytes.0)
            .raw(&[0x9b; 32]),
    );
    same(
        "boosts.paid",
        BoostsPaidArgs {
            stream: STREAM,
            model_hash: [0x9a; 32],
            wallet_key: [0x9c; 32],
            totals: t,
            provider_id: [0x9b; 32],
        },
        Bytes::default()
            .raw(&STREAM.0)
            .raw(&[0x9a; 32])
            .raw(&[0x9c; 32])
            .raw(&t_bytes.0)
            .raw(&[0x9b; 32]),
    );
}

/// NACKL §2 and Vote §5: the interval that a renewed offer earned, from the book to the wallet and from
/// the wallet to its Boosts.
#[test]
fn the_earned_interval_goes_in_the_stated_order() {
    let notice = OfferNotice {
        model_hash: [0xa1; 32],
        model_name: ModelName::new(b"c/model").unwrap(),
        flags: 0xa2,
        earned_from: 0xa3,
        earned_to: 0xa4,
        endpoint: [0xa5; 32],
    };
    same(
        "wallet.offer_on",
        notice,
        Bytes::default()
            .raw(&[0xa1; 32])
            .raw(&name_bytes("c/model"))
            .int(0xa2, 8)
            .int(0xa3, 8)
            .int(0xa4, 8)
            .raw(&[0xa5; 32]),
    );
    same(
        "boosts.counts",
        BoostsCounts {
            offers: 0xa6,
            deals: 0xa7,
            earned_from: 0xa8,
            earned_to: 0xa9,
            endpoint: [0xaa; 32],
            wallet_key: [0xab; 32],
        },
        Bytes::default()
            .int(0xa6, 4)
            .int(0xa7, 4)
            .int(0xa8, 8)
            .int(0xa9, 8)
            .raw(&[0xaa; 32])
            .raw(&[0xab; 32]),
    );
}

/// X11.1: the payload lengths at the longest endpoint, and the suffix `version = 1`, mask and fields in bit
/// order behind the ordinary fields of `sell`, `order`, S1 and B14.
#[test]
fn x11_the_longest_endpoint_gives_the_stated_lengths_and_the_suffix_follows() {
    for rows in 1..=3 {
        lengths(rows, usize::from(rows - 1) * 75);
    }
    let withdraw = WithdrawArgs {
        provider: vec![0x61; 32],
    };
    assert_eq!(withdraw.to_bytes().len(), 36);
    let ended = EndedArgs {
        handover: false,
        seller_wallet: SELLER,
    };
    assert_eq!(ended.to_bytes().len(), 65);
}

/// S1: the init data for the shortest and the longest name and endpoint, with one to three rows.
#[test]
fn s1_the_init_data_have_the_stated_lengths() {
    for rows in 1..=3 {
        for (endpoint, length) in [(b"x".to_vec(), 563), (longest(), 817)] {
            for name in ["a/model".to_string(), "n".repeat(128)] {
                let (mut deal, bytes) = terms(&endpoint, 1, rows);
                deal.model_name = ModelName::new(name.as_bytes()).unwrap();
                let mut bytes = bytes.0;
                bytes[32..160].fill(0);
                bytes[32..32 + name.len()].copy_from_slice(name.as_bytes());
                assert_eq!(bytes.len(), length + usize::from(rows - 1) * 75);
                assert_eq!(deal.to_bytes(), bytes, "{rows} rows, {name}");
            }
        }
    }
}

/// G10: what the miner signs for an offer, with one and with three rows and both ends of the endpoint's length.
#[test]
fn g10_the_signed_bytes_of_an_offer_hold_each_row() {
    for (rows, endpoint) in [(1, longest()), (3, longest()), (3, b"https://a.b".to_vec())] {
        let (rates, rate_bytes) = rates(rows);
        let offer = Offer {
            rates,
            provider: endpoint.clone(),
            text: vec![],
        };
        let signed = offer_preimage_with_boost(
            &Address([0xc1; 64]),
            &[0xc2; 32],
            &offer,
            u64::MAX,
            u32::MAX,
            u128::MAX,
            0xc3,
            0xc4,
            0xc5,
        );
        let expected = Bytes::default()
            .raw(b"tee-market/v5/offer\0")
            .raw(&[0xc1; 64])
            .raw(&[0xc2; 32])
            .raw(&rate_bytes.0)
            .big(endpoint.len() as u128, 1)
            .raw(&endpoint)
            .raw(&[0xff; 4 + 16 + 8])
            .big(0xc3, 8)
            .big(0xc4, 8)
            .big(0xc5, 8);
        assert_eq!(signed.unwrap().to_vec(), expected.0, "{rows} rows");
    }
}

/// The lengths with this many rows; `more` is what the second and the third row add.
fn lengths(rows: u8, more: usize) {
    let protected = Protected {
        tee_profile_sha256: [0xb1; 32],
        offer_evidence_sha256: [0xb2; 32],
    };
    let flags = [[0xb1; 32], [0xb2; 32]].concat();
    assert_eq!(rates(rows).1 .0.len(), 109 + more);

    let (mut value, bytes) = sell(&longest(), rows);
    assert_eq!(bytes.0.len(), 633 + more);
    same("sell", value.clone(), bytes.clone());
    value.protected = Some(ProtectedSell {
        protected,
        evidence: b"evidence".to_vec(),
    });
    let bytes = bytes.raw(&[1, 1]).raw(&flags).sized(b"evidence");
    assert_eq!(bytes.0.len(), 703 + more + b"evidence".len());
    same("protected sell", value, bytes);

    let (mut value, bytes) = order(rows);
    assert_eq!(bytes.0.len(), 273 + more);
    value.protected = Some(protected);
    value.covered = Some(CoveredOrder {
        authorization_id: [0xb3; 32],
        expected_w1_nonce: 0xb4,
    });
    let mut one = value.clone();
    one.covered = None;
    let alone = bytes.clone().raw(&[1, 1]).raw(&flags);
    assert_eq!(alone.0.len(), 339 + more);
    same("protected order", one, alone);
    let mut one = value.clone();
    one.protected = None;
    let alone = bytes.clone().raw(&[1, 2]).raw(&[0xb3; 32]).int(0xb4, 8);
    assert_eq!(alone.0.len(), 315 + more);
    same("covered order", one, alone);
    let bytes = bytes.raw(&[1, 3]).raw(&flags).raw(&[0xb3; 32]).int(0xb4, 8);
    assert_eq!(bytes.0.len(), 379 + more);
    same("protected covered order", value, bytes);

    let covered = CoveredTerms {
        lease: Address([0xb5; 64]),
        beneficiary: Address([0xb6; 64]),
        authorization_id: [0xb7; 32],
        referral_bp: 0xb8,
        lease_ends_at: 0xb9,
    };
    let covered_bytes = Bytes::default()
        .raw(&[0xb5; 64])
        .raw(&[0xb6; 64])
        .raw(&[0xb7; 32])
        .int(0xb8, 4)
        .int(0xb9, 8);
    for (mask, s1, b14) in [
        (0, 817, 828),
        (1, 883, 894),
        (2, 991, 1002),
        (3, 1055, 1066),
    ] {
        let extended = |length: usize| {
            let (mut deal, mut bytes) = terms(&longest(), length, rows);
            if mask != 0 {
                bytes = bytes.raw(&[1, mask]);
            }
            if mask & 1 != 0 {
                deal.protected = Some(protected);
                bytes = bytes.raw(&flags);
            }
            if mask & 2 != 0 {
                deal.covered = Some(covered);
                bytes = bytes.raw(&covered_bytes.0);
            }
            (deal, bytes)
        };
        let (deal, bytes) = extended(1);
        assert_eq!(bytes.0.len(), s1 + more, "S1 with mask {mask}");
        same("S1", deal, bytes);
        let (deal, bytes) = extended(4);
        let bytes = Bytes::default().int(0x99, 8).raw(&bytes.0);
        assert_eq!(bytes.0.len(), b14 + more, "B14 with mask {mask}");
        same(
            "B14",
            ReclaimArgs {
                counter: 0x99,
                terms: deal,
            },
            bytes,
        );
    }

    let (mut value, bytes) = closed(rows);
    value.provider_id = [0x94; 32];
    let bytes = bytes.raw(&[0x94; 32]);
    assert_eq!(bytes.0.len(), 310 + more);
    same("closed", value, bytes);
}

/// Sandbox Interfaces §2 (Market identity): the vector of eleven package ids in their order; a new
/// deployment has a catalog, and a vector of ten ids is no deployment vector.
#[test]
fn k1_a_deployment_names_eleven_packages_and_the_last_is_never_zero() {
    let id = |n: u8| [n; 32];
    let ids = Ids {
        packages: Packages {
            book: id(1),
            boosts: id(2),
            code_store: id(3),
            order: id(4),
            mining_root: id(5),
            parameters: id(6),
            nitro: id(7),
            snp: id(8),
            tdx: id(9),
            wallet: id(10),
            mamaboard_catalog: id(11),
        },
    };
    let vector: Vec<u8> = (1..=11).flat_map(id).collect();
    assert_eq!(vector.len(), 352);
    assert_eq!(k1::ids_bytes(&ids), vector);
    assert_eq!(k1::ids_of(&vector), Some(ids));
    let mut without = vector.clone();
    without[320..].fill(0);
    assert_eq!(k1::ids_of(&without), None);
    assert_eq!(k1::ids_of(&vector[..320]), None);
}

/// G12: the envelope carries exactly one little-endian length and one complete call.
#[test]
fn six_calls_reject_a_wrong_missing_or_repeated_length() {
    fn check<T: Encode + Decode + PartialEq + core::fmt::Debug>(value: T) {
        let bytes = value.to_bytes();
        let size = u32::try_from(bytes.len()).unwrap();
        let frame = |n: u32| [&n.to_le_bytes()[..], &bytes].concat();
        assert_eq!(frame(size), value.to_body());
        let good = frame(size);
        assert_eq!(T::from_body(&good), Ok(value));
        for bad in [
            frame(size - 1),
            frame(size + 1),
            k1::abi_bytes(&good),
            bytes,
        ] {
            assert!(T::from_body(&bad).is_err());
        }
    }
    check(sell(&longest(), 3).0);
    check(order(1).0);
    check(WithdrawArgs {
        provider: vec![0x61; 32],
    });
    check(ReclaimArgs {
        counter: 7,
        terms: terms(&longest(), 4, 3).0,
    });
    check(closed(1).0);
    check(EndedArgs {
        handover: false,
        seller_wallet: SELLER,
    });
}

#[test]
fn the_row_count_must_match_the_payload_in_both_calls() {
    let bad_counts = |mut bytes: Vec<u8>, at: usize, decode: fn(&[u8]) -> bool| {
        assert_eq!(&bytes[at..at + 2], &[0, 5]);
        assert!(decode(&bytes));
        for n in [0u16, 4, 6, u16::MAX] {
            bytes[at..at + 2].copy_from_slice(&n.to_be_bytes());
            assert!(!decode(&bytes), "{n}");
        }
    };
    bad_counts(
        sell(&longest(), 1).1 .0,
        32 + registration().1 .0.len() + 32,
        |b| SellArgs::from_bytes(b).is_ok(),
    );
    bad_counts(order(1).1 .0, 64 + 4 + 32 + 64 + 32, |b| {
        OrderArgs::from_bytes(b).is_ok()
    });
}

/// G12: distinguish the URL from its digest even when both are given as byte strings.
#[test]
fn the_endpoint_and_its_digest_have_different_forms() {
    for size in [1, 255, 256] {
        let mut provider = longest();
        provider.resize(size, b'a');
        let (_, sale) = sell(&provider, 1);
        let (deal, payload) = terms(&provider, 4, 1);
        let reclaim = Bytes::default().int(7, 8).raw(&payload.0);
        assert_eq!(SellArgs::from_bytes(&sale.0).is_ok(), size == 255);
        assert_eq!(ReclaimArgs::from_bytes(&reclaim.0).is_ok(), size == 255);
        if size == 255 {
            assert_eq!(deal.to_bytes(), terms(&provider, 1, 1).1 .0);
        }
    }
    for size in [0, 31, 32, 33, 255] {
        let mut call = order(1).0;
        call.provider = vec![b'a'; size];
        let raw = Bytes::default().sized(&call.provider).0;
        assert_eq!(WithdrawArgs::from_bytes(&raw).is_ok(), size == 32);
        assert_eq!(OrderArgs::from_bytes(&call.to_bytes()).is_ok(), size == 32);
    }
    assert!(WithdrawArgs::from_bytes(&Bytes::default().sized(b"https://example.org").0).is_err());
}

/// S1 and K1 use the unframed bytes even though calls use a u32 length.
#[test]
fn the_init_hash_binds_the_stream_without_a_second_length() {
    let owner = Address::new([0x21; 32], [0x22; 32]);
    let code = k1::child_code(&[0x71; 32], &[0x72; 32]);
    let package = code.package_id;
    let medium = b"https://a.test/ab".to_vec();
    assert_eq!(medium.len(), 17);
    for url in [medium, longest()] {
        for rows in [1, 3] {
            let (deal, bytes) = terms(&url, 1, rows);
            let id = |init: &[u8]| {
                k1::account_id(&package, &owner.account_id(), &7u64.to_le_bytes(), init)
            };
            let stream = k1::stream(&owner, &package, 7, &deal);
            assert_ne!(stream, k1::stream(&owner, &package, 8, &deal));
            let mut changed = deal.clone();
            changed.buyer_pubkey[0] ^= 1;
            assert_ne!(stream, k1::stream(&owner, &package, 7, &changed));
            let envelope = k1::deploy_envelope(
                &code,
                &owner.account_id(),
                &7u64.to_le_bytes(),
                &k1::stream_init(&deal),
            );
            assert_eq!(&envelope[..4], b"ACDP");
            assert_eq!(&envelope[268..272], &(bytes.0.len() as u32).to_le_bytes());
            assert_eq!(&envelope[288..296], &7u64.to_le_bytes());
            assert_eq!(&envelope[296..], bytes.0);
            assert_eq!(stream, Address::new(owner.dapp_id(), id(&bytes.0)));
            assert_ne!(stream.account_id(), id(&k1::abi_bytes(&bytes.0)));
            let mut other = package;
            other[31] ^= 1;
            assert_ne!(stream, k1::stream(&owner, &other, 7, &deal));
        }
    }
}

/// G12: hand-written rate bytes for each supported row count.
#[test]
fn the_rate_vector_ends_after_its_last_complete_price() {
    for count in 1..=3 {
        let (r, raw) = rates(count);
        assert_eq!(raw.0.len(), 34 + 75 * usize::from(count));
        assert_eq!(Rates::from_bytes(&raw.0), Ok(r));
        for n in 0..raw.0.len() {
            assert!(Rates::from_bytes(&raw.0[..n]).is_err());
        }
        let mut extra = raw.0;
        extra.push(0);
        assert!(Rates::from_bytes(&extra).is_err());
    }
}

/// A pair of valid rates ceases to be ordered when its complete rows trade places.
#[test]
fn the_two_calls_refuse_reversed_rate_steps() {
    fn reverse(mut raw: Vec<u8>, at: usize) -> Vec<u8> {
        assert_eq!(&raw[at..at + 2], &[0, 10]);
        raw[at + 2..at + 32].rotate_left(15);
        raw
    }
    let (_, a) = sell(&longest(), 2);
    let (_, b) = order(2);
    assert!(SellArgs::from_bytes(&a.0).is_ok());
    assert!(OrderArgs::from_bytes(&b.0).is_ok());
    let sale = reverse(a.0, 32 + registration().1 .0.len() + 32);
    let call = reverse(b.0, 64 + 4 + 32 + 64 + 32);
    assert!(SellArgs::from_bytes(&sale).is_err());
    assert!(OrderArgs::from_bytes(&call).is_err());
}

/// B5: try corruptions against an accepted request, leaving its rates and masks intact.
#[test]
fn order_and_reclaim_check_the_keys_and_endpoint_length_before_execution() {
    let request = order(2).0;
    let mut digest = request.clone();
    digest.provider.truncate(31);
    assert!(OrderArgs::from_body(&digest.to_body()).is_err());
    let mut short = request.to_bytes();
    short.remove(64 + 4 + 32 + 32);
    assert!(OrderArgs::from_body(&k1::abi_bytes(&short)).is_err());

    let (deal, bytes) = terms(&longest(), 4, 2);
    let mut raw = Bytes::default().int(7, 8).raw(&bytes.0).0;
    assert_eq!(ReclaimArgs::from_bytes(&raw).unwrap().terms, deal);
    let offset = raw.windows(255).position(|w| w == longest()).unwrap() - 4;
    for count in [0u32, 256] {
        let mut changed = raw.clone();
        changed[offset..offset + 4].copy_from_slice(&count.to_le_bytes());
        assert!(ReclaimArgs::from_bytes(&changed).is_err());
    }
    assert!(ReclaimArgs::from_bytes(&raw[..raw.len() - 1]).is_err());
    raw.push(0);
    assert!(ReclaimArgs::from_bytes(&raw).is_err());
}

/// B5: the hash is over the exact model name. Hashing the padded field or
/// a different name changes the deployed account even under the same counter.
#[test]
fn an_endpoint_and_a_name_bind_both_the_init_and_the_account() {
    use sha2::{Digest, Sha256};
    let owner = Address::new([7; 32], [8; 32]);
    let package = [9; 32];
    let url = b"https://a.test/ab";
    let (mut deal, wire) = terms(url, 1, 1);
    let mut raw = wire.0;
    let name = b"a/model";
    let hash: Hash = Sha256::digest(name).into();
    raw[..32].copy_from_slice(&hash);
    deal.model_hash = hash;
    assert_eq!(k1::stream_init(&deal), raw);
    let id = k1::stream(&owner, &package, 1, &deal);
    for other in [Sha256::digest(&raw[32..160]), Sha256::digest(b"A/model")] {
        let mut changed = deal.clone();
        changed.model_hash = other.into();
        assert_ne!(id, k1::stream(&owner, &package, 1, &changed));
    }
    let foreign = Address::new(owner.dapp_id(), [0x12; 32]);
    assert_ne!(id, k1::stream(&foreign, &package, 1, &deal));
    assert_ne!(id, k1::stream(&owner, &package, 2, &deal));
    let first = Sha256::digest(url);
    deal.seller.provider = b"https://b.test/ab".to_vec();
    assert_ne!(first, Sha256::digest(&deal.seller.provider));
    assert_ne!(id, k1::stream(&owner, &package, 1, &deal));
}

/// G10: an unprotected offer binds the endpoint and each of the five prices,
/// including writes when no token has yet been billed.
#[test]
fn the_ordinary_offer_binds_the_endpoint_and_each_price_separately() {
    let (sale, _) = sell(b"https://a.test/ab", 3);
    let signed = sale.preimage(&SELLER).unwrap();
    assert_eq!(&signed[..20], b"tee-market/v5/offer\0");
    let mut other = sale.clone();
    other.offer.provider = b"https://b.test/ab".to_vec();
    assert_ne!(other.preimage(&SELLER).unwrap(), signed);
    other.offer.provider = b"HTTPS://a.test/ab".to_vec();
    assert!(other.preimage(&SELLER).is_none());
    for row in 0..3 {
        for column in 0..5 {
            let mut other = sale.clone();
            let line = column * 3 + row;
            other.offer.rates.lines[line].price ^= 1;
            let moved = other.preimage(&SELLER).unwrap();
            let offset = 20 + 64 + 32 + 34 + 15 * line + 14;
            let mut expected = signed.clone();
            expected[offset] ^= 1;
            assert_eq!(moved, expected);
        }
    }
}

/// S1: recover retained bytes independently of record order. A gap or a
/// substituted owner must never yield a partial constructor.
#[test]
fn the_counter_selects_one_complete_set_of_constructor_parts() {
    use tee_market_api::book::{stream_init, stream_init_records};
    let (a, bytes) = terms(&longest(), 1, 3);
    let account = [0x33; 32];
    let mut records = stream_init_records(account, 7, &a.to_bytes());
    assert!(records.len() > 1);
    let mut foreign = stream_init_records([0x44; 32], 7, &bytes.0);
    records.reverse();
    let mut all = records.clone();
    all.extend(stream_init_records([0x55; 32], 8, &[0x01; 501]));
    let (found, init) = stream_init(&all, 7).unwrap();
    assert_eq!(found, account);
    assert_eq!(init, bytes.0);
    assert_eq!(
        StreamTerms::from_bytes(&init).unwrap().seller.provider,
        longest()
    );
    assert_eq!(stream_init(&all, 9), None);
    for index in 0..records.len() {
        let mut gap = records.clone();
        let removed = gap.remove(index);
        if index > 0 {
            assert!(stream_init(&gap, 7).is_none());
        }
        let mut doubled = records.clone();
        doubled.push(removed);
        assert!(stream_init(&doubled, 7).is_none());
    }
    records[0] = foreign.pop().unwrap();
    assert!(stream_init(&records, 7).is_none());
}

#[test]
fn absent_extensions_have_no_version_or_zero_mask() {
    fn check<T: Encode + Decode + PartialEq + core::fmt::Debug>(call: T) {
        let bytes = call.to_bytes();
        assert_eq!(T::from_bytes(&bytes), Ok(call));
        for suffix in [
            [0, 1],
            [2, 1],
            [1, 0],
            [1, 4],
            [1, 255],
            [1, 1],
            [1, 2],
            [1, 3],
        ] {
            let extended = [bytes.as_slice(), &suffix].concat();
            assert!(T::from_bytes(&extended).is_err(), "{suffix:?}");
        }
    }
    check(sell(&longest(), 1).0);
    check(order(1).0);
    check(terms(&longest(), 1, 1).0);
    check(ReclaimArgs {
        counter: 9,
        terms: terms(&longest(), 4, 1).0,
    });
}

/// G10: every component of the admitted seller identity is serialized into
/// the order terms. Both the counter and the concrete terms bind the stream id.
#[test]
fn changing_an_ordered_offer_moves_the_stream_of_the_same_counter() {
    let (s, _) = terms(&longest(), 1, 3);
    let owner = Address::new([1; 32], [2; 32]);
    let key = [3; 32];
    let id = |v: &StreamTerms| k1::stream(&owner, &key, 4, v);
    let address = id(&s);
    assert_ne!(
        address,
        k1::stream(&Address::new([1; 32], [3; 32]), &key, 4, &s)
    );
    for field in 0..7 {
        let mut changed = s.clone();
        match field {
            0 => changed.seller.wallet = Address([0x91; 64]),
            1 => changed.seller.miner_pubkey[0] ^= 1,
            2 => changed.seller.tls_spki_sha256[31] ^= 1,
            3 => {
                changed
                    .seller
                    .rates
                    .lines
                    .iter_mut()
                    .find(|l| l.kind == 3)
                    .unwrap()
                    .price ^= 1
            }
            4 => changed.seller.provider[20] = b'b',
            5 => changed.buyer_pubkey[12] ^= 1,
            _ => changed.buyer_box_pubkey[12] ^= 1,
        }
        let bytes = k1::stream_init(&changed);
        assert_eq!(StreamTerms::from_bytes(&bytes).unwrap(), changed);
        assert_ne!(id(&changed), address);
    }
}

/// X6: a protected offer signs exactly the two hashes after the ordinary
/// fields and in a separate domain. The evidence still travels in the call.
#[test]
fn the_two_hashes_of_a_protected_offer_follow_the_last_time() {
    let (mut value, _) = sell(b"https://api.example/q", 1);
    let ordinary = value.preimage(&SELLER).unwrap();
    let evidence = b"evidence".to_vec();
    let hashes = Protected {
        tee_profile_sha256: [0xb1; 32],
        offer_evidence_sha256: [0xb2; 32],
    };
    value.protected = Some(ProtectedSell {
        protected: hashes,
        evidence: evidence.clone(),
    });
    let mut expected = b"tee-market/v5/tee-offer\0".to_vec();
    expected.extend_from_slice(ordinary.strip_prefix(b"tee-market/v5/offer\0").unwrap());
    expected.extend([0xb1; 32]);
    expected.extend([0xb2; 32]);
    assert_eq!(value.preimage(&SELLER).unwrap(), expected);
    assert_eq!(SellArgs::from_body(&value.to_body()).unwrap(), value);
    let mut altered = value.clone();
    altered
        .protected
        .as_mut()
        .unwrap()
        .protected
        .offer_evidence_sha256[30] ^= 1;
    assert_ne!(altered.preimage(&SELLER).unwrap(), expected);
    let mut altered = value.clone();
    altered
        .protected
        .as_mut()
        .unwrap()
        .protected
        .tee_profile_sha256[31] ^= 1;
    assert_ne!(altered.preimage(&SELLER).unwrap(), expected);
    let raw = value.to_bytes();
    let end = raw.len() - evidence.len();
    assert_eq!(&raw[end..], evidence);
    assert_eq!(&raw[end - 4..end], &(evidence.len() as u32).to_le_bytes());
    assert!(SellArgs::from_bytes(&raw[..raw.len() - 1]).is_err());
}

/// X11: recover the protected and covered fields at both endpoint lengths.
/// Neither the retained counter nor the owner's DApp is part of the S1 bytes.
#[test]
fn the_buyer_recovers_each_extension_mask_from_exact_init_parts() {
    use tee_market_api::book::{stream_init, stream_init_records};
    let secure = Protected {
        tee_profile_sha256: [0xb1; 32],
        offer_evidence_sha256: [0xb2; 32],
    };
    let covered = CoveredTerms {
        lease: Address([0xb3; 64]),
        beneficiary: Address([0xb4; 64]),
        authorization_id: [0xb5; 32],
        referral_bp: 100,
        lease_ends_at: 300,
    };
    let owner = Address::new([0x21; 32], [0x22; 32]);
    let package = [0x23; 32];
    for endpoint in [b"https://a.test/ab".to_vec(), longest()] {
        for mask in 0..=3 {
            let (mut deal, wire) = terms(&endpoint, 1, 1);
            let mut raw = wire.0;
            if mask != 0 {
                raw.extend([1, mask]);
            }
            if mask & 1 != 0 {
                deal.protected = Some(secure);
                raw.extend([0xb1; 32]);
                raw.extend([0xb2; 32]);
            }
            if mask & 2 != 0 {
                deal.covered = Some(covered);
                raw.extend([0xb3; 64]);
                raw.extend([0xb4; 64]);
                raw.extend([0xb5; 32]);
                raw.extend(100u32.to_le_bytes());
                raw.extend(300u64.to_le_bytes());
            }
            assert_eq!(deal.to_bytes(), raw);
            let stream = k1::stream(&owner, &package, 7, &deal);
            let parts = stream_init_records(stream.account_id(), 7, &raw);
            let (id, init) = stream_init(&parts, 7).unwrap();
            let recovered = StreamTerms::from_bytes(&init).unwrap();
            assert_eq!(recovered, deal);
            assert_eq!(recovered.extension_mask(), mask);
            assert_eq!(id, k1::stream(&owner, &package, 7, &recovered).account_id());
            assert_ne!(id, k1::stream(&owner, &package, 8, &recovered).account_id());
            let mut forged = deal.clone();
            forged.protected = if mask & 1 == 0 { Some(secure) } else { None };
            assert_ne!(id, k1::stream(&owner, &package, 7, &forged).account_id());
        }
    }
}

/// G12: pin all fields on retrieval without consulting the index by provider.
/// A change of URL must not alter a previously retained row.
#[test]
fn storage_under_two_digests_does_not_exchange_prices_or_keys() {
    use sha2::{Digest, Sha256};
    let mut first = terms(b"https://a.test/v1", 1, 1).0;
    let mut second = terms(b"https://b.test/v1", 1, 3).0;
    second.seller.miner_pubkey[0] ^= 1;
    second.seller.tls_spki_sha256[1] ^= 1;
    let id = |deal: &StreamTerms| -> Hash { Sha256::digest(&deal.seller.provider).into() };
    assert_ne!(id(&first), id(&second));
    let saved = k1::stream_init(&first);
    let also = k1::stream_init(&second);
    core::mem::swap(&mut first.seller, &mut second.seller);
    let before = StreamTerms::from_bytes(&saved).unwrap();
    let other = StreamTerms::from_bytes(&also).unwrap();
    assert_eq!(before.seller, second.seller);
    assert_eq!(other.seller, first.seller);
    assert_ne!(id(&before), id(&other));
    assert_ne!(before.seller.rates, other.seller.rates);
    let written = before.seller.rates.amount(9, 0, 1, 1, 1).unwrap();
    let mut changed = before.clone();
    changed
        .seller
        .rates
        .lines
        .iter_mut()
        .find(|l| l.kind == 3)
        .unwrap()
        .price += 1_000_000;
    assert_eq!(
        changed.seller.rates.amount(9, 0, 1, 1, 1),
        Some(written + 1)
    );
}

#[test]
fn v5_offer_signs_text_hash_but_does_not_parse_the_text() {
    use sha2::{Digest, Sha256};
    let (mut value, _) = sell(b"https://a.example/v1", 1);
    let text = b"arbitrary display bytes \x00\xff".to_vec();
    let digest: Hash = Sha256::digest(&text).into();
    value.offer.text = text.clone();
    value.offer.rates.text_sha256 = digest;
    let encoded = value.to_bytes();
    let offset = 32 + 113 + 109 + 4 + value.offer.provider.len();
    assert_eq!(
        &encoded[offset..offset + 4],
        &(text.len() as u32).to_le_bytes()
    );
    assert_eq!(&encoded[offset + 4..offset + 4 + text.len()], &text);
    let p = value.preimage(&SELLER).unwrap();
    assert_eq!(&p[116..148], &digest);
    let mut changed = value.clone();
    changed.offer.text[0] ^= 1;
    assert!(changed.preimage(&SELLER).is_none());
    changed.offer.rates.text_sha256 = Sha256::digest(&changed.offer.text).into();
    let q = changed.preimage(&SELLER).unwrap();
    assert_ne!(q, p);
    assert_eq!(&q[..116], &p[..116]);
    assert_eq!(&q[148..], &p[148..]);
    assert_eq!(SellArgs::from_bytes(&encoded).unwrap(), value);
}

use tee_market_api::*;

fn reg() -> Registration {
    Registration {
        miner_pubkey: [1; 32],
        tls_spki_sha256: [2; 32],
        platform: 1,
        release_id: [3; 32],
        issued_at: 10,
        expires_at: 86_410,
    }
}

fn book_round(v: BookState) {
    let raw = v.to_bytes();
    let at = book::DEPLOYING;
    let named = v
        .retained
        .iter()
        .filter(|record| matches!(record, book::RetainedBookRecord::Deploy { .. }))
        .count() as u32;
    assert_eq!(v.deploying, named);
    assert_eq!(&raw[at..at + 4], &named.to_le_bytes());
    let at = book::FAILED_COUNT;
    assert_eq!(&raw[at..at + 4], &(v.failed.0.len() as u32).to_le_bytes());
    assert_eq!(BookState::from_bytes(&raw).unwrap(), v);
    let mut longer = raw.clone();
    longer.push(0);
    assert!(BookState::from_bytes(&longer).is_err());
    assert!(BookState::from_bytes(&raw[..raw.len() - 1]).is_err());
}

fn round<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: T) {
    round_legacy(v, usize::MAX);
}

/// `round`, where the body of a sender built before B §5 (`legacy` bytes,
/// without the new trailing ids) also decodes.
fn round_legacy<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: T, legacy: usize) {
    round_legacies(v, &[legacy]);
}

/// `round_legacy` for a body with several older layouts.
fn round_legacies<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: T, legacy: &[usize]) {
    let raw = v.to_bytes();
    assert_eq!(T::from_bytes(&raw).unwrap(), v);
    let mut longer = raw.clone();
    longer.push(0);
    assert!(T::from_bytes(&longer).is_err());
    // G12 has exactly one length prefix. Test every truncated prefix so
    // nested variable-length values cannot silently consume a short body.
    let body = v.to_body();
    assert_eq!(T::from_body(&body).unwrap(), v);
    for cut in 0..body.len() {
        assert!(T::from_body(&body[..cut]).is_err(), "body cut {cut}");
    }
    for cut in 0..raw.len() {
        if legacy.contains(&cut) {
            assert!(T::from_bytes(&raw[..cut]).is_ok(), "legacy {cut}");
        } else {
            assert!(T::from_bytes(&raw[..cut]).is_err(), "raw cut {cut}");
        }
    }
    for suffix in [&[0][..], &[0xff, 0xff][..]] {
        assert!(T::from_body(&[body.as_slice(), suffix].concat()).is_err());
    }
    for len in [0, raw.len() as u32 + 1, u32::MAX] {
        if len as usize != raw.len() {
            let mut wrong = body.clone();
            wrong[..4].copy_from_slice(&len.to_le_bytes());
            assert!(T::from_body(&wrong).is_err());
        }
    }
}

#[test]
fn g12_calls_have_one_exact_length_and_no_signal_tag() {
    let seller_wallet = Address([0x66; 64]);
    let closed = ClosedArgs {
        report_hash: [0xa1; 32],
        amount: 42,
        commission_bp: 50,
        list: invoice_list(0x0102_0304_0506_0708),
        seller_wallet,
        rates: offer().rates,
        provider_id: [0x9d; 32],
    };
    let mut fields = closed.report_hash.to_vec();
    fields.extend_from_slice(&closed.amount.to_le_bytes());
    fields.extend_from_slice(&closed.commission_bp.to_le_bytes());
    fields.extend_from_slice(&closed.list.to_bytes());
    fields.extend_from_slice(&seller_wallet.0);
    fields.extend_from_slice(&closed.rates.to_bytes());
    fields.extend_from_slice(&closed.provider_id);
    assert_eq!(fields.len(), 32 + 16 + 4 + 2 + 51 + 64 + 109 + 32);
    assert_eq!(closed.to_bytes(), fields);
    assert_eq!(closed.to_body(), k1::abi_bytes(&fields));
    assert_eq!(ClosedArgs::from_body(&closed.to_body()).unwrap(), closed);

    let paid = PaidArgs {
        model_hash: [0xac; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        totals: EpochTotals::default(),
        provider_id: [0xbd; 32],
    };
    assert_eq!(paid.to_body().len(), 4 + 32 + 128 + 8 + 68 + 32);
    assert_eq!(&paid.to_body()[240..], &paid.provider_id);
    assert_eq!(&paid.to_body()[4..36], &paid.model_hash);
    let ended = EndedArgs {
        handover: true,
        seller_wallet,
    };
    assert_eq!(ended.to_body().len(), 4 + 1 + 64);
    assert_eq!(
        &ended.to_body()[4..],
        &[&[1][..], &seller_wallet.0].concat()
    );
    assert_eq!(
        FundArgs {
            payer: seller_wallet
        }
        .to_body(),
        k1::abi_bytes(&seller_wallet.0)
    );

    let correct = closed.to_body();
    for bad in [
        fields,
        correct[..3].to_vec(),
        correct[..correct.len() - 1].to_vec(),
        k1::abi_bytes(&correct[4..4 + 8 + 51 + 64]),
        [correct.as_slice(), &[0]].concat(),
        k1::abi_bytes(&[&[1][..], &closed.to_bytes()].concat()),
    ] {
        assert!(ClosedArgs::from_body(&bad).is_err());
    }
}

pub fn ids() -> Ids {
    Ids {
        packages: Packages {
            code_store: [11; 32],
            snp: [12; 32],
            tdx: [13; 32],
            nitro: [14; 32],
            parameters: [18; 32],
            order: [19; 32],
            book: [16; 32],
            wallet: [17; 32],
            mining_root: [0; 32],
            boosts: [42; 32],
            mamaboard_catalog: [43; 32],
        },
    }
}

const DAPP: [u8; 32] = [0x11; 32];

fn shared() -> Shared {
    k1::shared(&DAPP, &ids())
}

fn values() -> MarketValues {
    MarketValues {
        offer_lifetime_s: 300,
        invoice_s: 60,
        book_keep: 7,
        top_up: 3,
        commission_bp: 50,
        referral_bp: 0,
    }
}

fn binding() -> OwnerBinding {
    OwnerBinding {
        network: [1; 32],
        owner_contract: Address([2; 64]),
        owner_pubkey: [3; 32],
        miner_pubkey: [4; 32],
        nonce: [5; 32],
        owner_sig: [6; 64],
        miner_sig: [7; 64],
    }
}

fn tee() -> TeeResult {
    TeeResult {
        platform: platform::SNP,
        hw_identity: [1; 32],
        release_id: [2; 32],
        miner_pubkey: [3; 32],
        collateral_expires_at: 99,
        wallet_ed25519: Some([4; 32]),
        tls_spki_sha256: None,
    }
}

fn one_row(input: u64, cached: u64, output: u64, up_to: u32) -> Rates {
    Rates::from_chat(vec![RateRow {
        up_to,
        prices: Prices {
            input,
            cached,
            write_short: input,
            write_long: input,
            output,
        },
    }])
}
fn offer() -> Offer {
    Offer {
        rates: one_row(3, 1, 9, 131_072),
        provider: b"https://api.example.com/v1".to_vec(),
        text: vec![],
    }
}

fn invoice_list(n: u64) -> InvoiceList {
    InvoiceList {
        rows: vec![InvoiceRow::chat(n, 10, 7, 2, 3, 4, 300, 900, 1, 200)],
    }
}

fn terms() -> StreamTerms {
    StreamTerms {
        model_hash: [7; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        buyer_wallet: Address([8; 64]),
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: Seller {
            wallet: Address([2; 64]),
            miner_pubkey: [3; 32],
            tls_spki_sha256: [4; 32],
            rates: one_row(1, 1, 1, 4096),
            provider: b"https://openrouter.ai/api/v1".to_vec(),
        },
        commission_bp: 50,
        deal_money: 50_000_000,
        handover_backing: 50_000_000,
        covered: None,
        protected: None,
    }
}

#[test]
fn market_next_is_exactly_one_address() {
    let stream = Address::new([1; 32], [2; 32]);
    assert_eq!(stream.to_bytes(), stream.0);
    let body = stream.to_body();
    assert_eq!(body.len(), 4 + 64);
    assert_eq!(&body[4..], &stream.0);
    assert_eq!(Address::from_body(&body).unwrap(), stream);
    for size in [0, 63, 65, 360] {
        assert!(Address::from_bytes(&vec![0; size]).is_err());
    }
}

#[test]
fn book_records_roundtrip() {
    let sell = SellArgs {
        wallet_pubkey: [9; 32],
        registration: reg(),
        offer: Offer {
            provider: b"https://openrouter.ai/api/v1".to_vec(),
            ..offer()
        },
        signed_at: 77,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: DEAL_NETWORK_FEE,
        expires_at: 300,
        offer_sig: [5; 64],
        protected: None,
    };
    assert_eq!(SellArgs::from_bytes(&sell.to_bytes()).unwrap(), sell);
    assert_eq!(SellArgs::from_body(&sell.to_body()).unwrap(), sell);
    round(OrderArgs {
        seller_wallet: Address([4; 64]),
        provider: vec![0xD1; 32],
        buyer_pubkey: [5; 32],
        buyer_box_pubkey: [0xbc; 32],
        rates: one_row(3, 1, 9, 8),
        covered: None,
        protected: None,
    });
    round(ClosedArgs {
        report_hash: [0xa1; 32],
        amount: 42,
        commission_bp: 50,
        list: invoice_list(3),
        seller_wallet: Address([2; 64]),
        rates: offer().rates,
        provider_id: [0x9d; 32],
    });
    round(EndedArgs {
        handover: true,
        seller_wallet: Address([2; 64]),
    });
    round(BookInit {
        shared: shared(),
        model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(),
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
    });
    book_round(BookState {
        init: BookInit {
            shared: shared(),
            model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(),
            model_name: tee_market_api::ModelName::new(b"model").unwrap(),
            flags: 0,
        },
        offers: vec![StoredOffer {
            seller_wallet: Address([1; 64]),
            provider_id: [9; 32],
            wallet_pubkey: [2; 32],
            registration: reg(),
            provider: offer().provider,
            rates_sha256: offer().rates.digest(),
            signed_at: 5,
            offer_sig: [6; 64],
            expires_at: 305,
            funds: DEAL_NETWORK_FEE,
            eligible: true,
            stored_at: 5,
            slot_backing: DEAL_NETWORK_FEE,
            remaining_slots: 1,
            replay_horizon: 305,
            protected: None,
        }],
        order_counter: 1,
        fund_next: 2,
        market: Some(values()),
        boosts: BookBoosts::default(),
        deploying: 1,
        retained: [
            vec![
                book::RetainedBookRecord::OfferReplay {
                    key: [7; 32],
                    signed_at: 5,
                    expires_at: 305,
                },
                book::RetainedBookRecord::ReferralPurchase {
                    binding: [11; 32],
                    lease: [12; 32],
                    ends_at: 3600,
                    consumed: true,
                },
                book::RetainedBookRecord::ReferralAuthorization {
                    key: [13; 32],
                    beneficiary: [14; 32],
                    ends_at: 3600,
                },
                book::RetainedBookRecord::CoveredStream {
                    account: [15; 32],
                    beneficiary: [16; 32],
                    referral_bp: 25,
                },
                book::RetainedBookRecord::Deploy {
                    account: [8; 32],
                    counter: 1,
                    handover_backing: 6,
                },
            ],
            book::stream_init_records([8; 32], 1, &terms().to_bytes()),
            vec![book::RetainedBookRecord::FailedBacking {
                account: [10; 32],
                handover_backing: 7,
            }],
            book::stream_init_records([10; 32], 2, &terms().to_bytes()),
        ]
        .concat(),
        failed: FailedDeploys(vec![FailedDeploy {
            stream: Address([3; 64]),
            amount: 7,
        }]),
    });
    round(shared());
    round(ids());
}

#[test]
fn stream_records_roundtrip() {
    let stream_terms = terms();
    assert_eq!(
        StreamTerms::from_bytes(&stream_terms.to_bytes()).unwrap(),
        stream_terms
    );
    assert_eq!(
        StreamTerms::from_body(&stream_terms.to_body()).unwrap(),
        stream_terms
    );
    assert_eq!(
        terms().to_bytes().len(),
        562 + terms().seller.provider.len()
    );
    assert_eq!(k1::stream_init(&terms()), terms().to_bytes());
    let mut t = terms();
    t.deal_money = (1u128 << 120) + 123;
    let init = k1::stream_init(&t);
    assert_eq!(&init[init.len() - 16..], &t.handover_backing.to_le_bytes());
    assert_eq!(
        ReclaimArgs {
            counter: 7,
            terms: t.clone()
        }
        .to_bytes()
        .len(),
        573 + t.seller.provider.len()
    );
    let state = StreamState {
        terms: terms(),
        low: 3,
        window: {
            let mut w = [0u8; WINDOW_BYTES];
            w[0] = 0b1010_0100;
            w[WINDOW_BYTES - 1] = 0x80;
            w
        },
        remaining_allocations: None,
        last_activity: 9,
        ends_at: 1_209,
        done: false,
        handover_sent: true,
        funded: 77,
        paid: 66,
        epoch: EpochTotals {
            epoch: 5_000_000,
            input: 11,
            cached: 7,
            output: 13,
            amount: 99,
            commission: 1,
            paid_n: 2,
            refused_n: 1,
        },
    };
    let mut legacy = state.to_bytes();
    let end = 526 + state.terms.seller.provider.len();
    legacy.drain(525..end);
    assert!(StreamState::from_bytes(&legacy).is_err());
    let remaining = RemainingAllocations {
        buyer: 11,
        seller: 12,
    };
    let closed = StreamState {
        done: true,
        handover_sent: false,
        remaining_allocations: Some(remaining),
        ..state.clone()
    };
    let tail = state.to_bytes().len();
    assert_eq!(
        &closed.to_bytes()[tail..],
        [&[1, 8][..], &11u128.to_le_bytes(), &12u128.to_le_bytes()].concat()
    );
    assert_eq!(
        k1::stream_init(&closed.terms),
        k1::stream_init(&state.terms)
    );
    round_legacy(closed.clone(), tail);
    assert_eq!(
        StreamState::from_bytes(&closed.to_bytes()[..tail])
            .unwrap()
            .remaining_allocations,
        None
    );
    let excessive = RemainingAllocations {
        buyer: closed.terms.deal_money + 1,
        ..remaining
    };
    for invalid in [
        StreamState {
            done: false,
            ..closed.clone()
        },
        StreamState {
            handover_sent: true,
            ..closed.clone()
        },
        StreamState {
            remaining_allocations: Some(excessive),
            ..closed
        },
    ] {
        assert!(StreamState::from_bytes(&invalid.to_bytes()).is_err());
    }
    round(state);
    round(RefusalArgs {
        n: 4,
        cert: Certificate(
            Tmu5 {
                miner_pubkey: [1; 32],
                context: [2; 32],
                model_hash: [3; 32],
                first_token_ms: 0,
                generation_ms: 0,
                status: 3,
                code: 502,
                usage: vec![],
            }
            .preimage()
            .into_iter()
            .chain([7; 64])
            .collect(),
        ),
    });
    round(InvoiceArgs {
        registration: reg(),
        list: invoice_list(1),
        signature: [7; 64],
    });
}

#[test]
fn wallet_mining_store_parameters_and_verifier_records_roundtrip() {
    round(SendArgs {
        to: Address([1; 64]),
        method: 7,
        value: vec![Amount {
            currency_id: 2,
            amount: 5,
        }],
        fuel: 10_000,
        body: vec![1, 2, 3],
    });
    round(binding());
    round(tee());
    let wallet = WalletState {
        shared: shared(),
        key: [1; 32],
        nonce: 5,
        registration: Some(reg()),
        machine: Some(([4; 32], 7)),
        proven_hw: Some(([5; 32], 0)),
        module: Some(ModuleRegistration {
            operator: [6; 32],
            release_id: [7; 32],
            nitro_epoch: 8,
        }),
        boosts_at: 6,
        boosts_portions: [7, 9, 10],
        boosts_epoch: 8,
        boosts_offers: 11,
        boosts_deals: 12,
        boosts_counts_due: true,
        boosts_purchase_receipts: 0,
        pending_deployment: None,
        paid_deployment: None,
        migrate_boosts: false,
    };
    let original = [
        wallet.shared.to_bytes(),
        wallet.key.to_bytes(),
        wallet.nonce.to_bytes(),
        wallet.registration.to_bytes(),
        wallet.machine.to_bytes(),
        wallet.proven_hw.to_bytes(),
        wallet.module.to_bytes(),
        wallet.boosts_at.to_bytes(),
        wallet.boosts_portions.to_bytes(),
        wallet.boosts_epoch.to_bytes(),
        wallet.boosts_offers.to_bytes(),
        wallet.boosts_deals.to_bytes(),
        wallet.boosts_counts_due.to_bytes(),
    ]
    .concat();
    assert_eq!(wallet.to_bytes(), original);
    assert_eq!(WalletState::from_bytes(&original).unwrap(), wallet);
    round(wallet.clone());
    for receipts in 1..=24 {
        let mut with_receipts = wallet.clone();
        with_receipts.boosts_purchase_receipts = receipts;
        let bytes = [&original[..], &[receipts]].concat();
        assert_eq!(with_receipts.to_bytes(), bytes);
        assert_eq!(WalletState::from_bytes(&bytes).unwrap(), with_receipts);
    }
    let mut deploying = wallet.clone();
    let paid = PaidDeployment {
        operator: [9; 32],
        order: 4,
        provider: [1; 16],
        machine_id_sha256: [2; 32],
        deployed_at: 26,
        hw_identity: [3; 32],
        nitro_epoch: 17,
    };
    deploying.paid_deployment = Some(paid);
    deploying.pending_deployment = Some(PendingDeployment {
        nonce: 5,
        destination: k1::order_of(&deploying.shared, &paid.operator),
        order: None,
        early: Some(PaidDeployment { order: 5, ..paid }),
        conflict: false,
    });
    let encoded = deploying.to_bytes();
    assert_eq!(&encoded[..original.len()], &original);
    assert_eq!(&encoded[original.len()..][..2], &[0, 1]);
    assert_eq!(WalletState::from_bytes(&encoded).unwrap(), deploying);
    assert_eq!(encoded.len() - original.len(), 350);
    for (suffix, error) in [
        (&[0][..], DecodeError::Trailing),
        (&[25][..], DecodeError::Invalid),
        (&[u8::MAX][..], DecodeError::Invalid),
        (&[1, 2][..], DecodeError::Invalid),
    ] {
        assert_eq!(
            WalletState::from_bytes(&[&original[..], suffix].concat()),
            Err(error)
        );
    }
    round(BoostsCounts {
        offers: 1,
        deals: u32::MAX,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
        wallet_key: [0x7e; 32],
    });
    round(PaidArgs {
        model_hash: [7; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        totals: EpochTotals {
            epoch: 5_000_001,
            input: 4,
            cached: 5,
            output: 6,
            amount: 1_000,
            commission: 5,
            paid_n: 3,
            refused_n: 1,
        },
        provider_id: [8; 32],
    });
    round(BoostsPaidArgs {
        stream: Address::new([4; 32], [5; 32]),
        model_hash: [6; 32],
        wallet_key: [7; 32],
        totals: EpochTotals {
            epoch: 5_000_001,
            amount: 1_000,
            paid_n: 3,
            ..EpochTotals::default()
        },
        provider_id: [9; 32],
    });
    round(DealOpenedArgs {
        role: DEAL_SELLER,
        model_hash: [7; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        money: 1_000,
        rates: offer().rates,
    });
    round(DealEndedArgs {
        role: DEAL_BUYER,
        model_hash: [7; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        refunded: 9,
        paid_total: 8,
        opened: true,
    });
    let add = AddArgs {
        snapshot_hash: [1; 32],
        module: Release {
            release_id: [2; 32],
            measurements: vec![3; 48],
        },
        miner_releases: vec![MinerRelease {
            platform: platform::TDX,
            release: Release {
                release_id: [4; 32],
                measurements: b"[]".to_vec(),
            },
        }],
        csp_ids: vec![],
        adapter_digests: vec![[5; 32]],
    };
    round(add.clone());
    round(CodeStoreState {
        init: shared(),
        code_locked: false,
        releases: vec![add],
        next_release: 1,
        next_item: 0,
        retired: vec![([9; 32], 1_900_000_000)],
    });
    round(RetireArgs {
        release_id: [9; 32],
        retire_at: 1_900_000_000,
    });
    // W4, V10: the 72 bytes a module's wallet writes in front of `tee.deploy_answer`.
    let module = ModuleRegistration {
        operator: [1; 32],
        release_id: [2; 32],
        nitro_epoch: 0x0102_0304_0506_0708,
    };
    let raw = module.to_bytes();
    assert_eq!(raw.len(), MODULE_REGISTRATION_LEN);
    assert_eq!(&raw[..32], &[1; 32]);
    assert_eq!(&raw[32..64], &[2; 32]);
    assert_eq!(raw[64..], 0x0102_0304_0506_0708u64.to_le_bytes());
    let admit = AdmitArgs {
        release_id: [1; 32],
        measurements: vec![2],
        csp_ids: vec![3],
        module: true,
    };
    round(VerifierState {
        shared: shared(),
        platform: platform::NITRO,
        admitted: vec![admit.clone()],
        challenges: vec![Challenge {
            caller: Address([1; 64]),
            nonce: [2; 32],
            issued_at: 3,
            code: Some(1_003),
        }],
        counter: 4,
        cache: vec![CacheEntry {
            key: [5; 32],
            expires_at: 6,
            data: vec![7],
        }],
        modules: vec![Module {
            pubkey: [8; 32],
            release_id: [9; 32],
            expires_at: 10,
        }],
    });
    round(admit);
    round(VerifyArgs {
        submission: b"{}".to_vec(),
        binding: binding(),
        deploy_cert: Some(DeployCert([1; DEPLOY_CERT_LEN])),
    });
    round(StubEvidence {
        nonce: [1; 32],
        tee: tee(),
        hw: vec![7; 64],
    });
}

#[test]
fn tmu5_layout() {
    let t = Tmu5 {
        miner_pubkey: [1; 32],
        context: [2; 32],
        model_hash: [3; 32],
        first_token_ms: 0x01020304,
        generation_ms: 8,
        status: 1,
        code: 0x01f4,
        usage: vec![
            LineCount { line: 5, count: 7 },
            LineCount { line: 9, count: 10 },
        ],
    };
    let p = t.preimage();
    assert_eq!(p.len(), 125);
    assert_eq!(&p[..4], b"TMU5");
    assert_eq!(&p[100..104], &[1, 2, 3, 4]);
    assert_eq!(&p[108..113], &[1, 1, 244, 0, 2]);
    assert_eq!(&p[113..], &[0, 5, 0, 0, 0, 7, 0, 9, 0, 0, 0, 10]);
    assert_eq!(Tmu5::parse(&p), Some(t));
    assert!(Tmu5::parse(&p[..124]).is_none());
}

#[test]
fn owner_binding_digest_is_the_220_bytes_of_a_2() {
    let p = binding().preimage();
    assert_eq!(&p[..26], b"tee-miner/v1/owner-binding");
    assert_eq!((p[26], p[27]), (0, 1));
    assert_eq!(&p[28..60], &[1; 32]);
    assert_eq!(&p[60..124], &[2; 64]);
    assert_eq!(&p[124..156], &[3; 32]);
    assert_eq!(&p[156..188], &[4; 32]);
    assert_eq!(&p[188..220], &[5; 32]);
}

#[test]
fn deploy_cert_layout_of_t22() {
    let f = DeployCertFields {
        module_pubkey: [1; 32],
        module_release_id: [2; 32],
        provider: *b"vps.bg\0\0\0\0\0\0\0\0\0\0",
        machine_id_sha256: [3; 32],
        hw_identity: [4; 32],
        deployed_at: 0x0102030405060708,
    };
    let pre = f.preimage();
    assert_eq!(pre.len(), 156);
    assert_eq!(&pre[..4], b"TDC1");
    assert_eq!(&pre[148..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut raw = [0u8; DEPLOY_CERT_LEN];
    raw[..156].copy_from_slice(&pre);
    raw[156..].copy_from_slice(&[9; 64]);
    let c = DeployCert(raw);
    assert_eq!(c.fields(), Some(f));
    assert_eq!(c.signature(), [9; 64]);
    raw[0] = b'X';
    assert_eq!(DeployCert(raw).fields(), None);
}

#[test]
fn context_offer_and_challenge_preimage_layout() {
    let p = context_preimage(&Address([0xab; 64]), 0x0102);
    assert_eq!(&p[..21], b"tee-market/v1/context");
    assert_eq!(p[21], 0);
    assert_eq!(&p[22..86], &[0xab; 64]);
    assert_eq!(&p[86..], &[0, 0, 0, 0, 0, 0, 1, 2]);
    let r = request_preimage(&Address([0xab; 64]));
    assert_eq!(&r[..21], b"tee-market/v1/request");
    let c = challenge_preimage(&Address([1; 64]), &Address([2; 64]), &[3; 32], 0x0102);
    assert_eq!(&c[..25], b"tee-verifier/v1/challenge");
    assert_eq!(c[25], 0);
    assert_eq!(&c[26..90], &[1; 64]);
    assert_eq!(&c[90..154], &[2; 64]);
    assert_eq!(&c[154..186], &[3; 32]);
    assert_eq!(&c[186..], &[0, 0, 0, 0, 0, 0, 1, 2]);
}

#[test]
fn k1_addresses_follow_the_identity_table() {
    let ids = ids();
    let s = shared();
    assert_eq!(s.gosh, DAPP);
    assert_eq!(s.ids, ids);
    let init = k1::shared_init(&s);
    assert_eq!(init.len(), 352);
    assert_eq!(init, ids.to_bytes());
    assert_eq!(k1::ids_of(&init), Some(ids));
    assert_eq!(k1::ids_of(&init[1..]), None);
    let store = k1::code_store(&s);
    assert_eq!(store.dapp_id(), DAPP);
    assert_eq!(
        store.account_id(),
        k1::account_id(&[11; 32], &DAPP, b"code_store", &init)
    );
    let w = k1::wallet(&s, &[5; 32]);
    assert_eq!(
        w.account_id(),
        k1::account_id(&[17; 32], &DAPP, &[5; 32], &init)
    );
    assert_eq!(w.dapp_id(), w.account_id());
    let b = k1::book(&s, &tee_market_api::ModelName::new(b"model").unwrap(), 0);
    assert_eq!(
        b.account_id(),
        k1::account_id(
            &[16; 32],
            &DAPP,
            &k1::book_salt(&tee_market_api::ModelName::new(b"model").unwrap(), 0),
            &init
        )
    );
    assert_eq!(b.dapp_id(), b.account_id());
    assert_eq!(
        k1::book_of_salt(&k1::book_salt(
            &tee_market_api::ModelName::new(b"model").unwrap(),
            9
        )),
        Some((tee_market_api::ModelName::new(b"model").unwrap(), 9))
    );
    assert_ne!(
        k1::book(&s, &tee_market_api::ModelName::new(b"model").unwrap(), 1),
        b
    );
    let v: Vec<_> = [platform::TDX, platform::SNP, platform::NITRO]
        .iter()
        .map(|p| k1::verifier(&s, *p).unwrap())
        .collect();
    assert!(v[0] != v[1] && v[1] != v[2]);
    assert_eq!(v[1].dapp_id(), DAPP);
    assert_eq!(
        v[1].account_id(),
        k1::account_id(&[12; 32], &DAPP, b"tee.verifier.snp", &init)
    );
    assert_eq!(
        k1::parameters(&s).account_id(),
        k1::account_id(&[18; 32], &DAPP, b"parameters", &init)
    );
    let root = k1::mining_root(&s);
    assert_eq!(
        root,
        Address::new(DAPP, k1::account_id(&[0; 32], &DAPP, b"mining_root", &init))
    );
    assert_eq!(
        k1::mamaboard_catalog(&s),
        Address::new(
            DAPP,
            k1::account_id(&[43; 32], &DAPP, b"mamaboard_catalog", &init)
        )
    );
    assert_eq!(
        k1::order(&s),
        Address::new(
            DAPP,
            k1::account_id(&[19; 32], &DAPP, b"miner.order", &init)
        )
    );
    assert_eq!(k1::order(&s), k1::order_of(&s, &DAPP));
    assert_eq!(
        k1::order_of(&s, &[3; 32]).account_id(),
        k1::account_id(&[19; 32], &[3; 32], b"miner.order", &init)
    );
    assert_eq!(k1::verifier(&s, 0), None);
    let all = k1::shared_contracts(&s);
    assert_eq!(
        all.as_slice(),
        &[v[1], v[0], v[2], store, root, k1::parameters(&s)]
    );
    assert_ne!(k1::wallet(&s, &[6; 32]), w);
    let mut other = ids;
    other.packages.boosts[0] ^= 1;
    assert_ne!(k1::wallet(&k1::shared(&DAPP, &other), &[5; 32]), w);
    assert_ne!(k1::wallet(&k1::shared(&[0x22; 32], &ids), &[5; 32]), w);
    assert_eq!(k1::boosts_salt(), b"market.boosts".to_vec());
    assert_eq!(
        k1::boosts_init(&s),
        [root.0.as_slice(), k1::mamaboard_catalog(&s).0.as_slice()].concat()
    );
    assert_eq!(k1::boosts_init(&s).len(), 128);
    let boosts = k1::boosts(&s, &w);
    assert_eq!(boosts.dapp_id(), w.dapp_id());
    assert_eq!(
        boosts.account_id(),
        k1::account_id(
            &[42; 32],
            &w.account_id(),
            &k1::boosts_salt(),
            &k1::boosts_init(&s)
        )
    );
    let t = terms();
    assert_eq!(k1::stream_init(&t).len(), 562 + t.seller.provider.len());
    assert_eq!(
        k1::stream(&b, &[0x51; 32], 3, &t).account_id(),
        k1::account_id(
            &[0x51; 32],
            &b.account_id(),
            &3u64.to_le_bytes(),
            &k1::stream_init(&t)
        )
    );
    assert_eq!(k1::stream(&b, &[0x51; 32], 3, &t).dapp_id(), b.dapp_id());
    assert_ne!(
        k1::stream(&b, &[0x51; 32], 4, &t),
        k1::stream(&b, &[0x51; 32], 3, &t)
    );
    assert_eq!(k1::multisig(&s), Address::new(DAPP, DAPP));
}

#[test]
fn blake3_matches_the_reference_on_several_chunks() {
    let hex = |h: [u8; 32]| h.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let input = |n: usize| (0..n).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
    assert_eq!(
        &hex(blake3::hash(&input(1024)))[..32],
        "42214739f095a406f3fc83deb889744a"
    );
    assert_eq!(
        &hex(blake3::hash(&input(1025)))[..32],
        "d00278ae47eb27b34faecf67b4fe263f"
    );
    assert_eq!(
        &hex(blake3::hash(&input(2048)))[..32],
        "e776b6028c7cd22a4d0ba182a8bf6220"
    );
    assert_eq!(
        &hex(blake3::hash(&input(3072)))[..32],
        "b98cb0ff3623be03326b373de6b90952"
    );
}

#[test]
fn market_values_place_book_keep_after_invoice_in_wire_bytes() {
    let m = values();
    let bytes = m.to_bytes();
    assert_eq!(bytes.len(), 32);
    assert_eq!(&bytes[..4], &m.offer_lifetime_s.to_le_bytes());
    assert_eq!(&bytes[4..8], &m.invoice_s.to_le_bytes());
    assert_eq!(&bytes[8..16], &m.book_keep.to_le_bytes());
    assert_eq!(&bytes[16..24], &m.top_up.to_le_bytes());
    assert_eq!(&bytes[24..28], &m.commission_bp.to_le_bytes());
    assert_eq!(&bytes[28..], &m.referral_bp.to_le_bytes());
    assert!(MarketValues::from_bytes(&bytes[..28]).is_err());
    let mut previous = bytes.clone();
    previous.splice(4..4, 1_200u32.to_le_bytes());
    previous.splice(12..12, 3_600u32.to_le_bytes());
    assert!(MarketValues::from_bytes(&previous).is_err());
}

#[test]
fn failed_deploys_have_no_count_quota_and_keep_an_exact_tail_count() {
    let failed = FailedDeploys(
        (0..70)
            .map(|n| FailedDeploy {
                stream: Address([n; 64]),
                amount: u128::from(n) + 1,
            })
            .collect(),
    );
    let mut bytes = failed.to_bytes();
    assert_eq!(bytes.len(), 70 * 80 + 4);
    assert_eq!(FailedDeploys::from_bytes(&bytes).unwrap(), failed);
    let count_at = bytes.len() - 4;
    bytes[count_at..].copy_from_slice(&69u32.to_le_bytes());
    assert_eq!(FailedDeploys::from_bytes(&bytes), Err(DecodeError::Invalid));
    assert!(FailedDeploys::from_bytes(&bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn boosts_buy_carries_expected_level_and_generation_in_exact_body() {
    let args = BoostsBuyArgs {
        wallet_key: [0x53; 32],
        levels: 1,
        expected_level: 72,
        expected_generation: 0x1234_5678,
    };
    let mut fields = vec![0x53; 32];
    fields.extend_from_slice(&[1, 72]);
    fields.extend_from_slice(&0x1234_5678u32.to_le_bytes());
    assert_eq!(fields.len(), 38);
    assert_eq!(args.to_bytes(), fields);
    assert_eq!(args.to_body(), k1::abi_bytes(&fields));
    for len in [33, 34, 35, 36, 37] {
        let legacy = k1::abi_bytes(&fields[..len]);
        assert!(BoostsBuyArgs::from_body(&legacy).is_err());
    }
    round(BoostsBuyArgs {
        wallet_key: [0; 32],
        levels: 1,
        expected_level: 96,
        expected_generation: u32::MAX,
    });
}

#[test]
fn series_iv_catalog_matches_v18_prices_chances_and_rollbacks() {
    use tee_market_api::mamaboard::{initial_reset, CHANCES_PPB, CHANCE_ONE, MAX_LEVEL, PRICES};

    // Exact rows of mamaboard_v18_en.md, design record 182; no floating-point rounding.
    let expected: [(u128, u32, u8); 24] = [
        (141_680, 800_000_000, 72),
        (212_520, 786_956_522, 72),
        (708_400, 773_913_043, 73),
        (708_400, 760_869_565, 74),
        (708_400, 747_826_087, 75),
        (1_062_600, 734_782_609, 76),
        (2_833_600, 721_739_130, 77),
        (2_833_600, 708_695_652, 78),
        (3_542_000, 695_652_174, 79),
        (4_250_400, 682_608_696, 80),
        (5_667_200, 669_565_217, 81),
        (6_375_600, 656_521_739, 82),
        (6_375_600, 643_478_261, 83),
        (7_084_000, 630_434_783, 84),
        (11_334_400, 617_391_304, 85),
        (12_751_200, 604_347_826, 86),
        (12_751_200, 591_304_348, 87),
        (12_751_200, 578_260_870, 88),
        (12_751_200, 565_217_391, 89),
        (12_751_200, 552_173_913, 90),
        (17_001_600, 539_130_435, 91),
        (17_001_600, 526_086_957, 92),
        (17_001_600, 513_043_478, 93),
        (17_001_600, 500_000_000, 94),
    ];
    for (index, (price, chance, reset)) in expected.into_iter().enumerate() {
        assert_eq!(PRICES[72 + index], price);
        assert_eq!(CHANCES_PPB[72 + index], chance);
        assert_eq!(initial_reset(73 + index as u8), reset);
        assert_eq!(
            chance,
            (800_000_000u64 - (300_000_000u64 * index as u64 + 11) / 23) as u32
        );
    }
    assert_eq!(PRICES[..72].iter().sum::<u128>(), 14_410_000);
    assert_eq!(PRICES[72..].iter().sum::<u128>(), 185_600_800);
    assert_eq!(PRICES.iter().sum::<u128>(), 200_010_800);
    assert_eq!(MAX_LEVEL, 96);
    assert!(CHANCES_PPB[..72].iter().all(|&chance| chance == CHANCE_ONE));
}

#[test]
fn remaining_call_bodies_roundtrip_at_integer_and_collection_edges() {
    round(FundArgs {
        payer: Address([0xff; 64]),
    });
    let reclaim = ReclaimArgs {
        counter: u64::MAX,
        terms: terms(),
    };
    assert_eq!(
        ReclaimArgs::from_bytes(&reclaim.to_bytes()).unwrap(),
        reclaim
    );
    assert_eq!(ReclaimArgs::from_body(&reclaim.to_body()).unwrap(), reclaim);
    round(OfferNotice {
        model_hash: [0xff; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: u64::MAX,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0; 32],
    });
    let earned = OfferNotice {
        model_hash: [0xff; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: u64::MAX,
        earned_from: 1,
        earned_to: u64::MAX,
        endpoint: [0x9d; 32],
    };
    assert_eq!(OfferNotice::from_bytes(&earned.to_bytes()).unwrap(), earned);
    for cut in [41, 87] {
        assert!(OfferNotice::from_bytes(&earned.to_bytes()[..cut]).is_err());
    }
    round(PrepareArgs { collateral: vec![] });
    round(PrepareArgs {
        collateral: (0..=255).collect(),
    });
    round(BoostsBuyArgs {
        wallet_key: [0xff; 32],
        levels: 1,
        expected_level: 72,
        expected_generation: 0,
    });
    round(BoostsBuyArgs {
        wallet_key: [0; 32],
        levels: (MAMABOARD_LEVELS - 1) as u8,
        expected_level: 0,
        expected_generation: 0,
    });
    let with_code = TapInput {
        amount: u128::MAX,
        epoch: u64::MAX,
        level: u8::MAX,
        wallet_key: [0xff; 32],
        provider: [0xfe; 32],
        code: [0xfd; 32],
    };
    round(with_code);
    round(Idle {
        wallet_key: [0xff; 32],
        endpoint: [0xfe; 32],
        earned_from: u64::MAX,
        earned_to: u64::MAX,
        code: [0xfd; 32],
    });
    round(LevelUpdate {
        unlocked: 0,
        wallet_key: [0xff; 32],
        join: false,
        old_level: 0,
        new_level: (MAMABOARD_LEVELS - 1) as u8,
        imported: 0,
    });
    round(LevelUpdate {
        unlocked: 0,
        wallet_key: [0; 32],
        join: true,
        old_level: (MAMABOARD_LEVELS - 1) as u8,
        new_level: 0,
        imported: 0,
    });
    round(NacklReply {
        epoch: u64::MAX,
        portions: u16::MAX,
    });
    round(RewardConfig {
        reward_sum: u128::MAX,
        reward_adjustment: u128::MAX,
        reward_period: u32::MAX,
        min_reward_period: u32::MAX,
        reward_last_time: u32::MAX,
        calc_reward_num: u32::MAX,
        network_start: u32::MAX,
    });
    round(TapReward {
        epoch: 1000,
        wallet_key: [0xff; 32],
        portions: vec![Tap {
            epoch: 1000,
            level: (MAMABOARD_LEVELS - 1) as u8,
            amount: u128::MAX,
            provider: [0xfd; 32],
        }],
        code: [0xfc; 32],
    });
    round(TapReward {
        epoch: 1000,
        wallet_key: [0xff; 32],
        portions: vec![
            Tap {
                epoch: 1000,
                level: 0,
                amount: 1,
                provider: [0xfd; 32],
            };
            2
        ],
        code: [0xfc; 32],
    });
}

#[test]
fn verified_idle_wire_payloads_have_the_canonical_lengths() {
    let notice = OfferNotice {
        model_hash: [1; 32],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 10,
        earned_to: 20,
        endpoint: [0x9d; 32],
    };
    assert_eq!(notice.to_body().len(), 4 + 216);
    assert_eq!(method::WALLET_OFFER_ON, 0xcce67d88d31e303d);
    let counts = BoostsCounts {
        offers: 1,
        deals: 2,
        earned_from: 10,
        earned_to: 20,
        endpoint: [0x9d; 32],
        wallet_key: [0x7e; 32],
    };
    assert_eq!(counts.to_body().len(), 4 + 24 + 64);
    assert_eq!(method::BOOSTS_COUNTS, 0x6ece8660ad7fbb7b);
}

#[test]
fn reward_codecs_refuse_invalid_discriminants_and_portion_counts() {
    for levels in [0, MAMABOARD_LEVELS as u8, u8::MAX] {
        assert_eq!(
            BoostsBuyArgs::from_body(
                &BoostsBuyArgs {
                    wallet_key: [0; 32],
                    levels,
                    expected_level: 0,
                    expected_generation: 0,
                }
                .to_body()
            ),
            Err(DecodeError::Invalid)
        );
    }
    for expected_level in [MAMABOARD_LEVELS as u8, u8::MAX] {
        assert_eq!(
            BoostsBuyArgs::from_body(
                &BoostsBuyArgs {
                    wallet_key: [0; 32],
                    levels: 1,
                    expected_level,
                    expected_generation: 0,
                }
                .to_body()
            ),
            Err(DecodeError::Invalid)
        );
    }
    let update = LevelUpdate {
        unlocked: 0,
        wallet_key: [0; 32],
        join: false,
        old_level: 0,
        new_level: 0,
        imported: 0,
    };
    for (offset, value) in [(32, 2), (33, MAMABOARD_LEVELS as u8), (34, u8::MAX)] {
        let mut raw = update.to_bytes();
        raw[offset] = value;
        assert_eq!(LevelUpdate::from_bytes(&raw), Err(DecodeError::Invalid));
    }
    for tap in [
        Tap {
            epoch: 1,
            level: 0,
            amount: 1,
            provider: [0; 32],
        },
        Tap {
            epoch: 0,
            level: MAMABOARD_LEVELS as u8,
            amount: 1,
            provider: [0; 32],
        },
        Tap {
            epoch: 0,
            level: 0,
            amount: 0,
            provider: [0; 32],
        },
    ] {
        assert_eq!(Tap::from_bytes(&tap.to_bytes()), Err(DecodeError::Invalid));
    }
    for n in [0, MAX_CLAIM_PORTIONS + 1, u16::MAX as usize] {
        let mut raw = vec![0; 40];
        raw.extend_from_slice(&(n as u16).to_le_bytes());
        assert_eq!(TapReward::from_bytes(&raw), Err(DecodeError::Invalid));
    }
    let max = TapReward {
        epoch: 0,
        wallet_key: [0; 32],
        portions: vec![
            Tap {
                epoch: 0,
                level: 0,
                amount: u128::MAX,
                provider: [0; 32],
            };
            MAX_CLAIM_PORTIONS
        ],
        code: [0xff; 32],
    };
    assert_eq!(TapReward::from_body(&max.to_body()).unwrap(), max);
}

#[test]
fn compact_reward_preserves_every_ordered_portion_and_legacy_decode() {
    for count in [1, 2, MAX_CLAIM_PORTIONS] {
        let claim = TapReward {
            epoch: 2_000,
            wallet_key: [7; 32],
            portions: (0..count)
                .map(|i| Tap {
                    epoch: 2_000,
                    level: (i % MAMABOARD_LEVELS) as u8,
                    amount: u128::MAX.saturating_sub(i as u128),
                    provider: [(i % 251) as u8; 32],
                })
                .collect(),
            code: [9; 32],
        };
        let mut compact =
            TapReward::compact_body_header(claim.epoch, claim.wallet_key, count).unwrap();
        for p in &claim.portions {
            p.level.encode(&mut compact);
            p.amount.encode(&mut compact);
            p.provider.encode(&mut compact);
        }
        claim.code.encode(&mut compact);
        assert_eq!(TapReward::from_body(&compact).unwrap(), claim);
        assert_eq!(TapReward::from_body(&claim.to_body()).unwrap(), claim);
        assert_eq!(claim.to_body().len() - compact.len(), 8 * count);
    }
}

/// Market G10: the V4 offer preimage, field by field, as the native Book
/// verifies it; the miner's offer test signs the same fixed vector.
#[test]
fn g10_v5_offer_preimage_reference_vector() {
    let offer = Offer {
        rates: one_row(100, 25, 200, 4096),
        provider: b"https://bench.example/v1".to_vec(),
        text: vec![],
    };
    let backing = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
    let preimage = offer_preimage_with_boost(
        &Address([0x11; 64]),
        &[0x22; 32],
        &offer,
        4_102_444_800,
        3,
        backing,
        1_700_000_000,
        1_700_000_900,
        1_700_001_000,
    )
    .unwrap();
    let expected = [
        hex::encode(b"tee-market/v5/offer\0"),
        "11".repeat(64),
        "22".repeat(32),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85500050000000000100000000000000000640100000000100000000000000000190200000000100000000000000000640300000000100000000000000000640400000000100000000000000000c8".into(),
        "18".into(),
        hex::encode(b"https://bench.example/v1"),
        "00000003".into(),
        "0102030405060708090a0b0c0d0e0f10".into(),
        "00000000f4865700".into(),
        "000000006553f100".into(),
        "000000006553f484".into(),
        "000000006553f4e8".into(),
    ]
    .concat();
    assert_eq!(hex::encode(&preimage), expected);
    assert_eq!(preimage.len(), 302);
    let bad = Offer {
        provider: b"https://Bench.example/v1".to_vec(),
        ..offer
    };
    assert!(
        offer_preimage_with_boost(&Address([0x11; 64]), &[0x22; 32], &bad, 1, 1, 1, 0, 0, 0)
            .is_none()
    );
}

#[test]
fn g12_provider_is_the_canonical_endpoint_or_its_32_byte_digest() {
    // T section 4: the canonical HTTPS endpoint.
    for good in [
        &b"https://api.openai.com/v1"[..],
        b"https://openrouter.ai/api/v1",
        b"https://a.b",
        b"https://api.example.com:8443",
        b"https://api.example.com:65535/A_b.c~d-e",
    ] {
        assert!(canonical_endpoint(good), "{good:?}");
    }
    let long_label = [b"https://".to_vec(), vec![b'a'; 64], b".com".to_vec()].concat();
    let long_url = [b"https://a.com/".to_vec(), vec![b'a'; 242]].concat();
    assert_eq!(long_url.len(), 256);
    for bad in [
        &b""[..],
        b"openrouter",
        b"http://api.example.com",
        b"https://",
        b"https://API.example.com",
        b"https://example",
        b"https://10.0.0.1",
        b"https://[::1]",
        b"https://*.example.com",
        b"https://example.com.",
        b"https://-a.example.com",
        b"https://a-.example.com",
        b"https://a..example.com",
        b"https://user@example.com",
        b"https://example.com:443",
        b"https://example.com:0",
        b"https://example.com:080",
        b"https://example.com:65536",
        b"https://example.com:",
        b"https://example.com/",
        b"https://example.com/v1/",
        b"https://example.com//v1",
        b"https://example.com/./v1",
        b"https://example.com/../v1",
        b"https://example.com/v%31",
        b"https://example.com/v1?x=1",
        b"https://example.com/v1#x",
        b"https://example.com/v\\1",
        b"https://example.com/v 1",
        &long_label,
        &long_url,
    ] {
        assert!(!canonical_endpoint(bad), "{bad:?}");
    }
    // G12: withdraw/order carry exactly 32 raw digest bytes, length 32.
    let digest = [0xD1u8; 32];
    let w = WithdrawArgs {
        provider: digest.to_vec(),
    };
    assert_eq!(WithdrawArgs::from_body(&w.to_body()).unwrap(), w);
    for provider in [b"openrouter".to_vec(), vec![1; 31], vec![1; 33]] {
        let body = WithdrawArgs { provider }.to_body();
        assert!(WithdrawArgs::from_body(&body).is_err());
    }
    // sell/reclaim/S1 carry the exact URL; a digest is malformed there.
    let mut t = terms();
    t.seller.provider = b"https://api.example.com/v1".to_vec();
    assert_eq!(StreamTerms::from_bytes(&t.to_bytes()).unwrap(), t);
    t.seller.provider = digest.to_vec();
    assert!(StreamTerms::from_bytes(&t.to_bytes()).is_err());
}

/// Sandbox X11.1: the extensions follow the ordinary fields as `version = 1`, a mask and the
/// fields in bit order; any other version or mask, a missing or an extra byte is malformed.
#[test]
fn x11_extensions_roundtrip_and_refuse_bad_masks() {
    let protected = Protected {
        tee_profile_sha256: [0xA1; 32],
        offer_evidence_sha256: [0xA2; 32],
    };
    let sell = SellArgs {
        wallet_pubkey: [9; 32],
        registration: reg(),
        offer: offer(),
        signed_at: 77,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: DEAL_NETWORK_FEE,
        expires_at: 300,
        offer_sig: [5; 64],
        protected: Some(ProtectedSell {
            protected,
            evidence: b"evidence".to_vec(),
        }),
    };
    let ordinary = SellArgs {
        protected: None,
        ..sell.clone()
    }
    .to_bytes();
    let bytes = sell.to_bytes();
    assert_eq!(&bytes[..ordinary.len()], ordinary.as_slice());
    assert_eq!(&bytes[ordinary.len()..ordinary.len() + 2], &[1, 1]);
    assert_eq!(bytes.len(), ordinary.len() + 2 + 64 + 4 + 8);
    assert_eq!(SellArgs::from_bytes(&bytes).unwrap(), sell);
    for tail in [&[1, 2][..], &[2, 1], &[1, 0], &[1]] {
        assert!(SellArgs::from_bytes(&[&ordinary[..], tail].concat()).is_err());
    }
    assert!(SellArgs::from_bytes(&[&bytes[..], &[0]].concat()).is_err());
    assert!(SellArgs::from_bytes(&bytes[..bytes.len() - 1]).is_err());

    let order = OrderArgs {
        seller_wallet: Address([4; 64]),
        provider: vec![0xD1; 32],
        buyer_pubkey: [5; 32],
        buyer_box_pubkey: [0xbc; 32],
        rates: one_row(3, 1, 9, 8),
        protected: Some(protected),
        covered: Some(CoveredOrder {
            authorization_id: [0xC1; 32],
            expected_w1_nonce: 7,
        }),
    };
    let plain = OrderArgs {
        protected: None,
        covered: None,
        ..order.clone()
    }
    .to_bytes();
    let bytes = order.to_bytes();
    assert_eq!(&bytes[plain.len()..plain.len() + 2], &[1, 3]);
    assert_eq!(&bytes[plain.len() + 2..plain.len() + 34], &[0xA1; 32]);
    assert_eq!(bytes.len(), plain.len() + 2 + 64 + 40);
    // A cut at the end of the ordinary fields is an ordinary order, so no `round` here.
    for order in [
        order.clone(),
        OrderArgs {
            protected: None,
            ..order.clone()
        },
    ] {
        assert_eq!(OrderArgs::from_bytes(&order.to_bytes()).unwrap(), order);
        assert_eq!(OrderArgs::from_body(&order.to_body()).unwrap(), order);
    }
    for tail in [&[1, 4][..], &[1, 0], &[2, 2]] {
        assert!(OrderArgs::from_bytes(&[&plain[..], tail, &[0; 40]].concat()).is_err());
    }

    let ended = EndedArgs {
        handover: false,
        seller_wallet: Address([2; 64]),
    };
    assert_eq!(EndedArgs::from_body(&ended.to_body()).unwrap(), ended);
    assert_eq!(ended.to_bytes().len(), 65);
    let old_count = [&ended.to_bytes()[..], &[1, 2], &5u64.to_le_bytes()].concat();
    assert!(EndedArgs::from_bytes(&old_count).is_err());
}

/// Old payment progress cannot be silently decoded as a fresh allocation.
#[test]
fn book_fresh_records_roundtrip_and_reject_legacy_payment_tails() {
    use book::RetainedBookRecord as R;
    for (record, tail) in [
        (
            R::FailedBacking {
                account: [3; 32],
                handover_backing: 100_000_000,
            },
            49,
        ),
        (
            R::CoveredStream {
                account: [4; 32],
                beneficiary: [5; 32],
                referral_bp: 25,
            },
            69,
        ),
    ] {
        let mut raw = Vec::new();
        record.write(&mut raw);
        assert_eq!(raw.len(), R::LEN);
        assert_eq!(R::read(&raw).unwrap(), record);
        let mut encoded = Vec::new();
        R::read(&raw).unwrap().write(&mut encoded);
        assert_eq!(encoded, raw);
        for at in tail..R::LEN {
            let mut legacy = raw.clone();
            legacy[at] = 1;
            assert!(
                R::read(&legacy).is_err(),
                "noncanonical payment tail at {at}"
            );
        }
        assert!(R::read(&raw[..R::LEN - 1]).is_err());
    }
    let mut partial = vec![0; R::LEN];
    partial[0] = 15;
    partial[1..33].fill(3);
    partial[33..49].copy_from_slice(&100_000_000u128.to_le_bytes());
    partial[49..65].copy_from_slice(&100_000_000u128.to_le_bytes()); // old paid
    partial[73..77].copy_from_slice(&1u32.to_le_bytes()); // old sends
    assert!(R::read(&partial).is_err());
}

/// Old test-release payment-progress records are not current state.
#[test]
fn old_book_payment_record_tags_are_refused() {
    use book::RetainedBookRecord as R;
    for tag in [3, 5, 8, 9, 10, 12] {
        let mut raw = vec![0; R::LEN];
        raw[0] = tag;
        assert!(R::read(&raw).is_err());
    }
}

#[test]
fn book_header_padding_has_no_root_metadata() {
    let shared = shared();
    let head = book::Header {
        init: BookInit {
            shared,
            model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(),
            model_name: tee_market_api::ModelName::new(b"model").unwrap(),
            flags: 0,
        },
        order_counter: 7,
        fund_next: 0,
        market: None,
        boosts: BookBoosts::default(),
        deploying: 0,
        offers: 0,
        seller_root: book::NONE,
        expiry_root: book::NONE,
        liabilities: 0,
        failed: 0,
        retained_count: 0,
        group_count: 0,
    };
    let raw = head.encode();
    assert_eq!(raw.len(), book::HEADER_LEN);
    assert_eq!(&raw[raw.len() - 32..], &[0; 32]);
    let decoded = book::Header::decode(&raw).unwrap();
    assert_eq!(decoded.init, head.init);
    assert_eq!(decoded.order_counter, 7);
    assert_eq!(decoded.encode(), raw);
}

#[test]
fn migration_wire_vectors_match_the_service_codec() {
    use migration::{ownership_message, BoostsMigrationData, SignedBoostsMigration, TvmAccount};

    let root = Address::new([10; 32], [11; 32]);
    let wallet = Address::new([12; 32], [12; 32]);
    let boosts = Address::new([12; 32], [13; 32]);
    let account = |id| TvmAccount {
        workchain: -1,
        account_id: [id; 32],
    };
    let signed = SignedBoostsMigration {
        wallet_key: [7; 32],
        wallet_package_id: [8; 32],
        wallet_init_hash: [9; 32],
        data: BoostsMigrationData {
            source_network: [1; 32],
            multifactor: account(2),
            popit_game: account(3),
            tvm_boost: account(4),
            source_state: [5; 32],
            database_revision: [6; 32],
            bridge_reference: [0; 32],
            level: 23,
            boost_count: 81,
            required_nackl: 1_000_000_000,
        },
        signature: [0; 64],
    };
    assert_eq!(signed.to_bytes().len(), 429);
    assert_eq!(signed.to_body()[..4], 429u32.to_le_bytes());
    assert_eq!(&signed.to_bytes()[128..132], &[0xff; 4]);
    assert_eq!(
        blake3::hash(&signed.signing_bytes(root, wallet, boosts)),
        k1::hex32("c3e4f9ae97818822858f9022e7a4f80a5020765caf0d593d732a4a8fcd0da5c5"),
    );
    assert_eq!(
        blake3::hash(&ownership_message(
            &[1; 32],
            &account(2),
            root,
            wallet,
            boosts,
            &[14; 32]
        )),
        k1::hex32("c1c3617fbddab5e55c893a83b39643b3e5272d72fbc7f97b7a361dea344f605f"),
    );
    assert_eq!(k1::wallet_deploy_method(false), 0);
    assert_eq!(k1::wallet_deploy_method(true), method::INIT_WITH_MIGRATION);
    round(signed);
}

/// Vote §5: every body names its provider, so a body that ends before it is refused.
#[test]
fn a_body_that_ends_before_its_provider_is_refused() {
    fn refused<T: Encode + Decode + PartialEq + core::fmt::Debug>(whole: T, tails: &[usize]) {
        let raw = whole.to_bytes();
        assert_eq!(T::from_bytes(&raw).unwrap(), whole);
        for tail in tails {
            assert!(T::from_bytes(&raw[..raw.len() - tail]).is_err(), "{tail}");
        }
    }
    let totals = EpochTotals {
        epoch: 5_000_001,
        amount: 1_000,
        paid_n: 3,
        ..EpochTotals::default()
    };
    let model_name = ModelName::new(b"model").unwrap();
    let paid = PaidArgs {
        model_hash: [7; 32],
        model_name,
        flags: 0,
        totals,
        provider_id: [9; 32],
    };
    refused(paid, &[32]);
    let work = BoostsPaidArgs {
        stream: Address::new([4; 32], [5; 32]),
        model_hash: [6; 32],
        wallet_key: [7; 32],
        totals,
        provider_id: [9; 32],
    };
    refused(work, &[32]);
    let tap = TapInput {
        amount: 5,
        epoch: 1_000,
        level: 3,
        wallet_key: [7; 32],
        provider: [9; 32],
        code: [8; 32],
    };
    refused(tap, &[32, 64]);
    let reward = TapReward {
        epoch: 1_000,
        wallet_key: [7; 32],
        portions: vec![Tap {
            epoch: 1_000,
            level: 3,
            amount: 5,
            provider: [9; 32],
        }],
        code: [8; 32],
    };
    refused(reward, &[32, 64]);
    let counts = BoostsCounts {
        offers: 1,
        deals: 2,
        earned_from: 10,
        earned_to: 20,
        endpoint: [9; 32],
        wallet_key: [7; 32],
    };
    refused(counts, &[32, 64]);
    let notice = OfferNotice {
        model_hash: [1; 32],
        model_name,
        flags: 0,
        earned_from: 10,
        earned_to: 20,
        endpoint: [9; 32],
    };
    refused(notice, &[32]);
}

/// S1, X11.1: `market.reclaim` of the longest endpoint has 832, 898, 1006 and 1070 body bytes with
/// no extension, the protected one, the covered one and both, including the G12 prefix.
#[test]
fn the_reclaim_body_of_the_longest_endpoint_has_the_stated_lengths() {
    let protected = Protected {
        tee_profile_sha256: [1; 32],
        offer_evidence_sha256: [2; 32],
    };
    let covered = CoveredTerms {
        lease: Address([3; 64]),
        beneficiary: Address([4; 64]),
        authorization_id: [5; 32],
        referral_bp: 6,
        lease_ends_at: 7,
    };
    let lengths = [
        (None, None),
        (Some(protected), None),
        (None, Some(covered)),
        (Some(protected), Some(covered)),
    ]
    .map(|(protected, covered)| {
        let mut terms = StreamTerms {
            protected,
            covered,
            ..terms()
        };
        terms.seller.provider = [b"https://".as_slice(), &[b'p'; 247]].concat();
        assert_eq!(terms.seller.provider.len(), 255);
        let body = ReclaimArgs { counter: 9, terms }.to_body();
        let inner = u32::from_le_bytes(body[..4].try_into().unwrap());
        assert_eq!(inner as usize, body.len() - 4);
        body.len()
    });
    assert_eq!(lengths, [832, 898, 1006, 1070]);
}

#[test]
fn book_init_codec_requires_canonical_hash_bound_model_name() {
    use sha2::{Digest, Sha256};
    use tee_market_api::codec::Fixed;

    let hash_at = Shared::LEN;
    let name_at = hash_at + Hash::LEN;
    let flags_at = name_at + ModelName::LEN;
    let name_max = [b'X'; ModelName::MAX_LEN];
    for exact in [&b"Org/Model-v1.2"[..], &name_max[..]] {
        let init = BookInit {
            shared: shared(),
            model_hash: Sha256::digest(exact).into(),
            model_name: ModelName::new(exact).unwrap(),
            flags: 0,
        };
        let raw = init.to_bytes();
        assert_eq!(BookInit::LEN, flags_at + u64::LEN);
        assert_eq!(raw.len(), BookInit::LEN);
        assert_eq!(&raw[..hash_at], init.shared.to_bytes());
        assert_eq!(&raw[hash_at..name_at], &init.model_hash);
        assert_eq!(&raw[name_at..name_at + exact.len()], exact);
        assert!(raw[name_at + exact.len()..flags_at].iter().all(|&b| b == 0));
        assert_eq!(&raw[flags_at..], &0u64.to_le_bytes());
        assert_eq!(BookInit::from_bytes(&raw), Ok(init));
        assert_eq!(BookInit::read(&raw), init);
        assert_eq!(BookInit::from_body(&init.to_body()), Ok(init));
        assert_eq!(
            BookInit::from_bytes(&raw[..raw.len() - 1]),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            BookInit::from_bytes(&[raw.as_slice(), &[0]].concat()),
            Err(DecodeError::Trailing)
        );
        let mut bad = raw.clone();
        bad[hash_at] ^= 1;
        assert_eq!(BookInit::from_bytes(&bad), Err(DecodeError::Invalid));
        for malformed in [0, b' ', 0x7f, 0xff] {
            let mut bad = raw.clone();
            bad[name_at] = malformed;
            assert_eq!(BookInit::from_bytes(&bad), Err(DecodeError::Invalid));
        }
        let mut empty = raw.clone();
        empty[name_at..flags_at].fill(0);
        empty[hash_at..name_at].copy_from_slice(&Sha256::digest([]));
        assert_eq!(BookInit::from_bytes(&empty), Err(DecodeError::Invalid));
        if exact.len() < ModelName::LEN {
            let mut noncanonical = raw.clone();
            noncanonical[flags_at - 1] = b'Z';
            assert_eq!(
                BookInit::from_bytes(&noncanonical),
                Err(DecodeError::Invalid)
            );
        }
        let mut case_changed = raw.clone();
        case_changed[name_at] = case_changed[name_at].to_ascii_lowercase();
        assert_eq!(
            BookInit::from_bytes(&case_changed),
            Err(DecodeError::Invalid)
        );
    }
}

#[test]
fn epoch_level_update_wire_is_disjoint_from_legacy() {
    for imported in [0, 900] {
        let update = tee_market_api::LevelUpdate {
            wallet_key: [7; 32],
            join: true,
            old_level: 0,
            new_level: 1,
            unlocked: 0,
            imported,
        };
        let old = update.to_body();
        let new = tee_market_api::EpochLevelUpdate(update).to_body();
        assert_eq!(new.len(), old.len() + 1);
        assert_eq!(
            tee_market_api::EpochLevelUpdate::from_body(&new).unwrap().0,
            update
        );
        assert!(tee_market_api::EpochLevelUpdate::from_body(&old).is_err());
        assert!(tee_market_api::LevelUpdate::from_body(&new).is_err());
        let mut bad = new;
        *bad.last_mut().unwrap() = 0;
        assert!(tee_market_api::EpochLevelUpdate::from_body(&bad).is_err());
        assert!(tee_market_api::LevelUpdate::from_body(&bad).is_err());
    }
}

#[test]
fn constructor_join_allows_versioned_import_at_existing_zero_level_only() {
    use tee_market_api::{EpochLevelUpdate, LevelUpdate};
    let update = LevelUpdate {
        wallet_key: [7; 32],
        join: false,
        old_level: 0,
        new_level: 90,
        unlocked: 0,
        imported: 123,
    };
    assert!(LevelUpdate::from_body(&update.to_body()).is_err());
    assert_eq!(
        EpochLevelUpdate::from_body(&EpochLevelUpdate(update).to_body())
            .unwrap()
            .0,
        update
    );
    for invalid in [
        LevelUpdate {
            old_level: 1,
            ..update
        },
        LevelUpdate {
            unlocked: 1,
            ..update
        },
    ] {
        assert!(EpochLevelUpdate::from_body(&EpochLevelUpdate(invalid).to_body()).is_err());
    }
}

fn pricing_fixture_rates(rows: usize) -> Rates {
    let mut r = Vec::new();
    for n in 0..rows {
        let d = n as u64;
        r.push(RateRow {
            up_to: if n + 1 == rows {
                131072
            } else {
                (n as u32 + 1) * 32000
            },
            prices: Prices {
                input: 3 + d,
                cached: 1 + d,
                write_short: 4 + d,
                write_long: 5 + d,
                output: 9 + d,
            },
        });
    }
    Rates::from_chat(r)
}
fn pricing_fixture_offer(id: u8, rows: usize) -> StoredOffer {
    StoredOffer {
        seller_wallet: Address([id; 64]),
        provider_id: [id; 32],
        wallet_pubkey: [id; 32],
        registration: reg(),
        rates_sha256: pricing_fixture_rates(rows).digest(),
        provider: offer().provider,
        signed_at: 5,
        offer_sig: [6; 64],
        expires_at: 305,
        funds: DEAL_NETWORK_FEE,
        eligible: true,
        stored_at: 5,
        slot_backing: DEAL_NETWORK_FEE,
        remaining_slots: 1,
        replay_horizon: 305,
        protected: None,
    }
}
fn pricing_fixture_book(offers: Vec<StoredOffer>) -> BookState {
    BookState {
        init: BookInit {
            shared: shared(),
            model_hash: <sha2::Sha256 as sha2::Digest>::digest(b"model").into(),
            model_name: ModelName::new(b"model").unwrap(),
            flags: 0,
        },
        offers,
        order_counter: 1,
        fund_next: 2,
        market: Some(values()),
        boosts: BookBoosts::default(),
        deploying: 0,
        failed: FailedDeploys(vec![]),
        retained: vec![],
    }
}
#[test]
fn book_pricing_whole_state_vectors() {
    // All vectors include ROLE_BOOK; BK10 stores a price-list digest rather than rates.
    let cases = [
        ("empty.bin", 0),
        ("one-row.bin", 1),
        ("two-rows.bin", 2),
        ("three-rows.bin", 3),
    ];
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/book-pricing");
    for (name, rows) in cases {
        let v = pricing_fixture_book(if rows == 0 {
            vec![]
        } else {
            vec![pricing_fixture_offer(1, rows)]
        });
        let raw = v.to_bytes();
        assert_eq!(&raw[..4], b"BK10");
        assert_eq!(BookState::from_bytes(&raw).unwrap(), v);
        assert_eq!(
            raw.len(),
            book::HEADER_LEN + v.offers.len() * book::OFFER_LEN
        );
        for old in [b"BK4\0", b"BK5\0", b"BK6\0", b"BK7\0", b"BK8\0", b"BK9\0"] {
            let mut bad = raw.clone();
            bad[..4].copy_from_slice(old);
            assert!(BookState::from_bytes(&bad).is_err());
        }
        let mut previous = raw.clone();
        previous[..4].copy_from_slice(b"BK9\0");
        previous.splice(570..570, 1_200u32.to_le_bytes());
        previous.splice(578..578, 3_600u32.to_le_bytes());
        assert_eq!(previous.len(), raw.len() + 8);
        assert!(BookState::from_bytes(&previous).is_err());
        if rows > 0 {
            let at = book::HEADER_LEN + book::OFFER_DATA + 209;
            assert_eq!(&raw[at..at + 32], &pricing_fixture_rates(rows).digest());
            // The former rate payload cannot be appended to the fresh record.
            let mut bad = raw.clone();
            bad.extend_from_slice(&pricing_fixture_rates(rows).to_bytes());
            assert!(BookState::from_bytes(&bad).is_err());
        }
        let mut data = vec![ROLE_BOOK];
        data.extend_from_slice(&raw);
        let path = dir.join(name);
        if std::env::var_os("UPDATE_BOOK_PRICING_FIXTURES").is_some() {
            assert_eq!(
                tee_market_api::STREAM_EXTRA_RENT_BYTES,
                0,
                "canonical fixture regeneration requires legacy funding"
            );
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, &data).unwrap();
        }
        let mut expected = std::fs::read(path).unwrap();
        // Pre-anchor checked golden state has no root_account field. The only
        // fresh control addition is an explicit zero anchor at this offset.
        expected.splice(1 + 4 + 384..1 + 4 + 384, [0u8; 32]);
        {
            // Derive only the two actual native-rent balance fields from the
            // previously checked whole-state fixture; no wire/layout change.
            let mut baseline = BookState::from_bytes(&expected[1..]).unwrap();
            for offer in &mut baseline.offers {
                let rent_delta = tee_market_api::STREAM_EXTRA_RENT_BYTES * 4_800;
                let close_delta = 62 * tee_market_api::FEE_UNIT;
                offer.funds = offer.funds + rent_delta - close_delta;
                offer.slot_backing = offer.slot_backing + rent_delta - close_delta;
            }
            expected.truncate(1);
            expected.extend_from_slice(&baseline.to_bytes());
        }
        assert_eq!(
            <sha2::Sha256 as sha2::Digest>::digest(expected),
            <sha2::Sha256 as sha2::Digest>::digest(data),
            "fixture {name}"
        );
    }
}
#[test]
fn fresh_pricing_max_book_and_hour_fields() {
    let mut offers = Vec::new();
    for i in 0..2000u32 {
        let mut o = pricing_fixture_offer(1, 3);
        o.seller_wallet.0[..4].copy_from_slice(&i.to_be_bytes());
        offers.push(o);
    }
    let mut v = pricing_fixture_book(offers);
    v.boosts.current.keys = vec![
        KeyTotal {
            key: RateKey {
                kind: 2,
                size: 0,
                variant: 0,
            },
            count: 12,
            paid: 23,
        },
        KeyTotal {
            key: RateKey {
                kind: 3,
                size: 0,
                variant: 0,
            },
            count: 34,
            paid: 45,
        },
    ];
    v.boosts.current.n = 2;
    v.boosts.current.k = 68;
    v.boosts.current.effective_length = 46;
    v.boosts.current.class = SellerClass::Multiple;
    let raw = v.to_bytes();
    assert_eq!(BookState::from_bytes(&raw).unwrap(), v);
    assert_eq!(raw.len(), book::HEADER_LEN + 2000 * book::OFFER_LEN);
    assert!(raw.len() < 4 * 1024 * 1024);
    let mut bad = raw.clone();
    bad[2] = b'6';
    assert!(BookState::from_bytes(&bad).is_err());
}

/// B: the first three series have the same 24 steps, scaled by one, two and eight.
#[test]
fn the_first_three_series_preserve_each_legacy_price() {
    use tee_market_api::mamaboard::{CHANCES_PPB, PRICES};
    let base = [
        1000, 1500, 5000, 5000, 5000, 7500, 20000, 20000, 25000, 30000, 40000, 45000, 45000, 50000,
        80000, 90000, 90000, 90000, 90000, 90000, 120000, 120000, 120000, 120000,
    ];
    for (series, factor) in [1, 2, 8].into_iter().enumerate() {
        for (i, price) in base.iter().enumerate() {
            let at = 24 * series + i;
            assert_eq!(PRICES[at], price * factor, "level {}", at + 1);
            assert_eq!(CHANCES_PPB[at], 1_000_000_000);
        }
    }
}

/// TMU5: independent offsets, variable usage, status and refusal rules.
#[test]
fn the_variable_counts_and_both_times_have_fixed_offsets() {
    for status in 0..=7 {
        let usage = if status == 1 || status == 6 {
            vec![
                LineCount {
                    line: 0,
                    count: 600,
                },
                LineCount {
                    line: 1,
                    count: 200,
                },
                LineCount {
                    line: 2,
                    count: 300,
                },
                LineCount {
                    line: 3,
                    count: 100,
                },
                LineCount {
                    line: 4,
                    count: 800,
                },
            ]
        } else {
            vec![]
        };
        let t = Tmu5 {
            miner_pubkey: [0x31; 32],
            context: [0x32; 32],
            model_hash: [0x33; 32],
            usage: usage.clone(),
            first_token_ms: 0x10203,
            generation_ms: 0x40506,
            status,
            code: 502,
        };
        let mut bytes = b"TMU5".to_vec();
        bytes.extend([0x31; 32]);
        bytes.extend([0x32; 32]);
        bytes.extend([0x33; 32]);
        bytes.extend([0, 1, 2, 3, 0, 4, 5, 6, status, 1, 246]);
        bytes.extend((usage.len() as u16).to_be_bytes());
        for u in &usage {
            bytes.extend(u.line.to_be_bytes());
            bytes.extend(u.count.to_be_bytes());
        }
        assert_eq!(t.preimage(), bytes);
        assert_eq!(
            Tmu5::parse(&bytes),
            matches!(status, 1 | 3..=6).then_some(t)
        );
        bytes[3] = b'4';
        assert!(Tmu5::parse(&bytes).is_none());
    }
}

/// K4: release id followed by one little-endian timestamp, with no trailing fields.
#[test]
fn retirement_is_one_id_and_one_time() {
    let mut raw = vec![0x51; 32];
    raw.extend([8, 7, 6, 5, 4, 3, 2, 1]);
    let value = RetireArgs {
        release_id: [0x51; 32],
        retire_at: 0x0102_0304_0506_0708,
    };
    assert_eq!(RetireArgs::from_bytes(&raw), Ok(value));
    assert_eq!(value.to_bytes(), raw);
    assert!(RetireArgs::from_bytes(&raw[..39]).is_err());
    raw.push(0);
    assert!(RetireArgs::from_bytes(&raw).is_err());
}

#[test]
fn a_stored_offer_keeps_the_exact_endpoint_beside_its_digest() {
    use sha2::{Digest, Sha256};
    let short = b"https://a.co".to_vec();
    let mut long = b"https://a.co/".to_vec();
    long.resize(255, b'a');
    for endpoint in [short, long] {
        assert!(canonical_endpoint(&endpoint));
        let mut offer = pricing_fixture_offer(1, 3);
        offer.provider_id = Sha256::digest(&endpoint).into();
        offer.provider = endpoint.clone();
        let bytes = book::offer_record(&offer);
        let digest = offer.provider_id;
        assert_eq!(book::offer_provider(&bytes).unwrap(), digest);
        let saved = book::read_offer(&bytes).unwrap();
        assert_eq!(saved.provider_id, digest);
        assert_eq!(saved.provider, offer.provider);
        let mut other = offer.clone();
        other.provider[8] = b'b';
        assert_ne!(<[u8; 32]>::from(Sha256::digest(&other.provider)), digest);
        let read = book::read_offer(&book::offer_record(&other)).unwrap();
        assert_ne!(read.provider, saved.provider);
        assert_eq!(read.provider_id, digest);
    }
}

/// G12: the Book reads the same model hash that names the event class.
/// Changing case or flags must not alias an existing subscription.
#[test]
fn book_init_and_the_event_class_bind_the_unpadded_model() {
    use sha2::{Digest, Sha256};
    let mut seen = Vec::new();
    for raw in [b"a".as_slice(), b"M-1", b"m-1", &[b'x'; 128]] {
        let model_hash = Sha256::digest(raw).into();
        let model_name = ModelName::new(raw).unwrap();
        for flags in [0u64, 1, u64::MAX] {
            let value = BookInit {
                shared: shared(),
                model_hash,
                model_name,
                flags,
            };
            let bytes = value.to_bytes();
            assert_eq!(BookInit::from_bytes(&bytes), Ok(value));
            let mut preimage = b"TEE_MARKET_BOOK_VALUES".to_vec();
            preimage.extend_from_slice(&model_hash);
            preimage.extend_from_slice(&flags.to_le_bytes());
            let digest = blake3::hash(&preimage);
            let class = u64::from_le_bytes(digest[..8].try_into().unwrap());
            assert_eq!(book::market_event_class(&model_hash, flags), class);
            assert!(!seen.contains(&class));
            seen.push(class);
            let mut padded = value;
            if raw.len() == 128 {
                continue;
            }
            padded.model_hash = Sha256::digest(model_name.to_bytes()).into();
            assert!(BookInit::from_bytes(&padded.to_bytes()).is_err());
        }
    }
}

#[test]
fn registration_accepts_only_the_supported_platforms() {
    let mut registration = Registration {
        miner_pubkey: [1; 32],
        tls_spki_sha256: [2; 32],
        platform: 1,
        release_id: [3; 32],
        issued_at: 4,
        expires_at: 5,
    };
    for platform in 0u8..=u8::MAX {
        registration.platform = platform;
        let decoded = Registration::from_bytes(&registration.to_bytes());
        assert_eq!(
            decoded.is_ok(),
            tee_market_api::platform::name(platform).is_some(),
            "platform {platform}"
        );
    }
}

#[test]
fn short_old_counts_without_endpoint_and_wallet_key_are_refused() {
    let old = [0u8; 24];
    assert!(BoostsCounts::from_bytes(&old).is_err());
}

#[test]
fn fresh_stream_fixture_preserves_exact_two_length_numeric_terms() {
    let old = include_bytes!("fixtures/stream-pricing/two-rows.bin");
    assert!(StreamState::from_bytes(&old[1..]).is_err());
    let v5 = include_bytes!("fixtures/stream-pricing/two-lengths-v5.bin");
    assert!(StreamState::from_bytes(&v5[1..]).is_err());
    let raw = include_bytes!("fixtures/stream-pricing/two-lengths-v6.bin");
    let state = StreamState::from_bytes(&raw[1..]).unwrap();
    assert_eq!(state.to_bytes(), raw[1..]);
    assert_eq!(state.terms.seller.rates, pricing_fixture_rates(2));
    assert_eq!(k1::stream_init(&state.terms), raw[1..660]);
}

#[test]
fn full_441_key_hour_ring_and_two_thousand_offers_fit_book_storage() {
    let keys: Vec<_> = (0u8..=25)
        .flat_map(|kind| {
            (0u8..=8).flat_map(move |size| {
                (0u8..=10).map(move |variant| RateKey {
                    kind,
                    size,
                    variant,
                })
            })
        })
        .filter(|k| k.valid())
        .map(|key| KeyTotal {
            key,
            count: 1,
            paid: 2,
        })
        .collect();
    assert_eq!(keys.len(), 441);
    let hourly = HourTotals {
        keys: keys.clone(),
        n: 1,
        k: 882,
        effective_length: 441,
        class: SellerClass::Multiple,
    };
    let snapshot = HourTotals {
        keys: keys
            .iter()
            .map(|k| KeyTotal {
                count: 24,
                paid: 48,
                ..*k
            })
            .collect(),
        n: 24,
        k: 24 * 882,
        effective_length: 24 * 441,
        class: SellerClass::Multiple,
    };
    let mut offers = Vec::new();
    for i in 0..2000u32 {
        let mut offer = pricing_fixture_offer(1, 3);
        offer.seller_wallet.0[..4].copy_from_slice(&i.to_be_bytes());
        offers.push(offer);
    }
    let mut state = pricing_fixture_book(offers);
    state.boosts = BookBoosts {
        first_paid: Some(1),
        hour: 24,
        current: hourly.clone(),
        buckets: (0..24)
            .map(|hour| HourBucket {
                hour,
                totals: hourly.clone(),
            })
            .collect(),
        snapshot,
    };
    assert_eq!(state.boosts.to_bytes().len(), 2995 + 26 * 441 * 27);
    assert_eq!(state.boosts.to_bytes().len(), book::BOOSTS_CAPACITY);
    let raw = state.to_bytes();
    let header = book::header_len(&raw).unwrap();
    // Old max payload was 312161 bytes, the new one is 312577.
    // The benchmark growth remains 400 bytes; removing two u32 fields saves eight more.
    assert_eq!(book::HEADER_LEN, 5352);
    assert_eq!(book::BOOSTS_CAPACITY, 312577);
    assert_eq!(header, 313272);
    assert_eq!(header - 312848, 424);
    let layout = book::boosts_layout(&raw).unwrap();
    let current_start = book::BOOSTS + 17;
    assert_eq!(
        &raw[current_start + 24..current_start + 40],
        &441u128.to_le_bytes()
    );
    for (hour, start, end) in layout.buckets {
        assert_eq!(&raw[start..start + 8], &hour.to_le_bytes());
        assert_eq!(&raw[start + 8 + 24..start + 8 + 40], &441u128.to_le_bytes());
        assert_eq!(end - start, 8 + 107 + 441 * 27);
    }
    let snapshot_start = layout.snapshot_start;
    assert_eq!(
        &raw[snapshot_start + 24..snapshot_start + 40],
        &(24 * 441u128).to_le_bytes()
    );
    assert_eq!(layout.end, header);
    assert_eq!(book::OFFER_LEN, 763);
    assert_eq!(raw.len(), header + 2000 * 763);
    assert!(raw.len() < 4 * 1024 * 1024);
    assert_eq!(BookState::from_bytes(&raw).unwrap(), state);
    // Strict keys prevent arbitrary or duplicate benchmark identities in state.
    let mut duplicate = hourly.clone();
    duplicate.keys[1].key = duplicate.keys[0].key;
    assert!(HourTotals::from_bytes(&duplicate.to_bytes()).is_err());
    let mut invalid = hourly;
    invalid.keys[0].key.kind = 255;
    assert!(HourTotals::from_bytes(&invalid.to_bytes()).is_err());
}

#[test]
fn bk9_effective_length_has_independent_exact_u128_wire_and_no_old_tail() {
    let value = HourTotals {
        keys: vec![KeyTotal {
            key: RateKey {
                kind: 17,
                size: 5,
                variant: 1,
            },
            count: 8,
            paid: 12,
        }],
        n: 1,
        k: 12,
        effective_length: 0x0102_0304_0506_0708_1112_1314_1516_1718,
        class: SellerClass::Sole(Address([0x42; 64])),
    };
    let mut expected = Vec::new();
    expected.extend(1u64.to_le_bytes());
    expected.extend(12u128.to_le_bytes());
    expected.extend([
        0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, 8, 7, 6, 5, 4, 3, 2, 1,
    ]);
    expected.push(1);
    expected.extend([0x42; 64]);
    expected.extend([1, 0]);
    expected.extend([17, 5, 1]);
    expected.extend(8u64.to_le_bytes());
    expected.extend(12u128.to_le_bytes());
    assert_eq!(expected.len(), 107 + 27);
    assert_eq!(value.to_bytes(), expected);
    assert_eq!(HourTotals::from_bytes(&expected).unwrap(), value);
    let mut old = expected.clone();
    old.drain(24..40);
    assert!(HourTotals::from_bytes(&old).is_err());
    // Exact fresh decoder preserves zero and full field widths without narrowing.
    for length in [0, u128::MAX] {
        let mut edge = value.clone();
        edge.effective_length = length;
        assert_eq!(HourTotals::from_bytes(&edge.to_bytes()).unwrap(), edge);
    }
}

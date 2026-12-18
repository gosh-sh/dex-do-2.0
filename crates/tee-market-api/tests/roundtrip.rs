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
    assert_eq!(&raw[at..at + 4], &(v.deploying - named).to_le_bytes());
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

/// `round` of a record whose trailing 32-byte id a sender built before B §5
/// leaves out.
fn round_hash_tail<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: T) {
    let legacy = v.to_bytes().len() - 32;
    round_legacy(v, legacy);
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
        n: 0x0102_0304_0506_0708,
        entry: entry(),
        seller_wallet,
        prices: offer().prices,
        provider_id: [0x9d; 32],
    };
    let mut fields = closed.n.to_le_bytes().to_vec();
    fields.extend_from_slice(&closed.entry.to_bytes());
    fields.extend_from_slice(&seller_wallet.0);
    fields.extend_from_slice(&closed.prices.to_bytes());
    fields.extend_from_slice(&closed.provider_id);
    assert_eq!(fields.len(), 8 + 51 + 64 + 24 + 32);
    assert_eq!(closed.to_bytes(), fields);
    assert_eq!(closed.to_body(), k1::abi_bytes(&fields));
    assert_eq!(ClosedArgs::from_body(&closed.to_body()).unwrap(), closed);

    let paid = PaidArgs {
        model_hash: [0xac; 32],
        totals: EpochTotals::default(),
        provider_id: [0xbd; 32],
    };
    assert_eq!(paid.to_body().len(), 4 + 32 + 68 + 32);
    assert_eq!(&paid.to_body()[104..], &paid.provider_id);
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
        closing_s: 1_200,
        stream_idle_s: 3_600,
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

fn offer() -> Offer {
    Offer {
        prices: Prices {
            input: 3,
            cached: 1,
            output: 9,
        },
        provider: b"https://api.example.com/v1".to_vec(),
        context_length: 131_072,
    }
}

fn entry() -> ClosedEntry {
    ClosedEntry {
        status: 1,
        code: 200,
        input: 10,
        cached: 2,
        output: 7,
        first_token_ms: 300,
        generation_ms: 900,
        amount: 42,
    }
}

fn terms() -> StreamTerms {
    StreamTerms {
        model_hash: [7; 32],
        buyer_wallet: Address([8; 64]),
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: Seller {
            wallet: Address([2; 64]),
            miner_pubkey: [3; 32],
            tls_spki_sha256: [4; 32],
            prices: Prices {
                input: 1,
                cached: 1,
                output: 1,
            },
            context_length: 4_096,
            provider: b"https://openrouter.ai/api/v1".to_vec(),
        },
        closing_s: 1_200,
        stream_idle_s: 3_600,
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
        prices: offer().prices,
        context_length: 8,
        covered: None,
        protected: None,
    });
    round_hash_tail(ClosedArgs {
        n: 3,
        entry: entry(),
        seller_wallet: Address([2; 64]),
        prices: offer().prices,
        provider_id: [0x9d; 32],
    });
    round(EndedArgs {
        handover: true,
        seller_wallet: Address([2; 64]),
    });
    round(BookInit {
        shared: shared(),
        model_hash: [1; 32],
        flags: 0,
    });
    book_round(BookState {
        init: BookInit {
            shared: shared(),
            model_hash: [1; 32],
            flags: 0,
        },
        offers: vec![StoredOffer {
            seller_wallet: Address([1; 64]),
            provider_id: [9; 32],
            wallet_pubkey: [2; 32],
            registration: reg(),
            offer: offer(),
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
        deploying: 2,
        retained: vec![
            book::RetainedBookRecord::OfferReplay {
                key: [7; 32],
                signed_at: 5,
                expires_at: 305,
            },
            book::RetainedBookRecord::Deploy {
                account: [8; 32],
                counter: 1,
                handover_backing: 6,
            },
            book::RetainedBookRecord::FailedBacking {
                account: [10; 32],
                handover_backing: 7,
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
        ],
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
        361 + terms().seller.provider.len()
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
        372 + t.seller.provider.len()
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
    let end = 317 + state.terms.seller.provider.len();
    legacy.drain(316..end);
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
        cert: Certificate([7; CERT_LEN]),
    });
    round(InvoiceArgs {
        registration: reg(),
        n: 1,
        cert: Certificate([7; CERT_LEN]),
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
    round_legacy(
        BoostsCounts {
            offers: 1,
            deals: u32::MAX,
            earned_from: 0,
            earned_to: 0,
            endpoint: [0x9d; 32],
            wallet_key: [0x7e; 32],
        },
        24,
    );
    round_hash_tail(PaidArgs {
        model_hash: [7; 32],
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
    round_hash_tail(BoostsPaidArgs {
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
        money: 1_000,
        prices: offer().prices,
    });
    round(DealEndedArgs {
        role: DEAL_BUYER,
        model_hash: [7; 32],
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
fn tmu3_layout() {
    let t = Tmu3 {
        miner_pubkey: [1; 32],
        context: [2; 32],
        model_hash: [3; 32],
        input_tokens: 0x01020304,
        output_tokens: 5,
        cached_tokens: 6,
        first_token_ms: 7,
        generation_ms: 8,
        status: 1,
        code: 0x01f4,
    };
    let p = t.preimage();
    assert_eq!(p.len(), 123);
    assert_eq!(&p[..4], b"TMU3");
    assert_eq!(&p[100..104], &[1, 2, 3, 4]);
    assert_eq!((p[120], p[121], p[122]), (1, 0x01, 0xf4));
    assert_eq!(Tmu3::parse(&p), Some(t));
    assert_eq!(Tmu3::parse(&p[..122]), None);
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
    let b = k1::book(&s, &[6; 32], 0);
    assert_eq!(
        b.account_id(),
        k1::account_id(&[16; 32], &DAPP, &k1::book_salt(&[6; 32], 0), &init)
    );
    assert_eq!(b.dapp_id(), b.account_id());
    assert_eq!(
        k1::book_of_salt(&k1::book_salt(&[6; 32], 9)),
        Some(([6; 32], 9))
    );
    assert_ne!(k1::book(&s, &[6; 32], 1), b);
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
    assert_eq!(k1::stream_init(&t).len(), 361 + t.seller.provider.len());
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
fn market_values_place_book_keep_after_stream_idle_in_wire_bytes() {
    let m = values();
    let bytes = m.to_bytes();
    assert_eq!(bytes.len(), 36);
    assert_eq!(&bytes[..4], &m.offer_lifetime_s.to_le_bytes());
    assert_eq!(&bytes[4..8], &m.closing_s.to_le_bytes());
    assert_eq!(&bytes[8..12], &m.stream_idle_s.to_le_bytes());
    assert_eq!(&bytes[12..20], &m.book_keep.to_le_bytes());
    assert_eq!(&bytes[20..28], &m.top_up.to_le_bytes());
    assert_eq!(&bytes[28..32], &m.commission_bp.to_le_bytes());
    assert_eq!(&bytes[32..], &m.referral_bp.to_le_bytes());
    assert!(MarketValues::from_bytes(&bytes[..32]).is_err());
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
        flags: u64::MAX,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0; 32],
    });
    let earned = OfferNotice {
        model_hash: [0xff; 32],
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
    let len = with_code.to_bytes().len();
    round_legacies(with_code, &[len - 64, len - 32]);
    round_hash_tail(Idle {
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
    round_legacies(
        TapReward {
            epoch: 1000,
            wallet_key: [0xff; 32],
            portions: vec![Tap {
                epoch: 1000,
                level: (MAMABOARD_LEVELS - 1) as u8,
                amount: u128::MAX,
                provider: [0xfd; 32],
            }],
            code: [0xfc; 32],
        },
        &[8 + 32 + 2 + Tap::LEGACY_LEN, 8 + 32 + 2 + Tap::LEN],
    );
    round_legacies(
        TapReward {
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
        },
        &[8 + 32 + 2 + 2 * Tap::LEN],
    );
}

#[test]
fn verified_idle_wire_payloads_have_the_canonical_lengths() {
    let notice = OfferNotice {
        model_hash: [1; 32],
        flags: 0,
        earned_from: 10,
        earned_to: 20,
        endpoint: [0x9d; 32],
    };
    assert_eq!(notice.to_body().len(), 4 + 88);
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

/// Market G10: the v3 offer preimage, field by field, as the native Book
/// verifies it; the miner's offer test signs the same fixed vector.
#[test]
fn g10_v3_offer_preimage_reference_vector() {
    let offer = Offer {
        prices: Prices {
            input: 100,
            cached: 25,
            output: 200,
        },
        provider: b"https://bench.example/v1".to_vec(),
        context_length: 4096,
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
        hex::encode(b"tee-market/v3/offer\0"),
        "11".repeat(64),
        "22".repeat(32),
        "0000000000000064".into(),
        "0000000000000019".into(),
        "00000000000000c8".into(),
        "18".into(),
        hex::encode(b"https://bench.example/v1"),
        "00001000".into(),
        "00000003".into(),
        "0102030405060708090a0b0c0d0e0f10".into(),
        "00000000f4865700".into(),
        "000000006553f100".into(),
        "000000006553f484".into(),
        "000000006553f4e8".into(),
    ]
    .concat();
    assert_eq!(hex::encode(&preimage), expected);
    assert_eq!(preimage.len(), 221);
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
        prices: offer().prices,
        context_length: 8,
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

/// The exact published v7 bytes keep every original allocation field.
#[test]
fn book_v7_native_partial_reclaim_and_payment_records_roundtrip_without_loss() {
    use book::RetainedBookRecord as R;
    let mut raw = vec![0; R::LEN];
    raw[0] = 5;
    raw[1..33].fill(3);
    raw[33..49].copy_from_slice(&100_000_000u128.to_le_bytes());
    raw[49..65].copy_from_slice(&100_000_000u128.to_le_bytes());
    raw[73..77].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        R::read(&raw).unwrap(),
        R::LegacyFailedBacking {
            account: [3; 32],
            handover_backing: 100_000_000,
            paid: 100_000_000,
            pending: 0,
            sends: 1,
        }
    );
    let mut encoded = Vec::new();
    R::read(&raw).unwrap().write(&mut encoded);
    assert_eq!(encoded, raw);
    for r in [
        R::LegacyStreamReserve {
            account: [1; 32],
            amount: 11,
            handler: 13,
            sent: true,
        },
        R::LegacyFailedBacking {
            account: [2; 32],
            handover_backing: 7,
            paid: 5,
            pending: 2,
            sends: 3,
        },
        R::LegacyCoveredStream {
            account: [3; 32],
            beneficiary: [4; 32],
            referral_bp: 2500,
            outstanding: 3,
            ended: true,
        },
        R::LegacyReferralJoin {
            account: [3; 32],
            n: 9,
            entitlement: 17,
            state: 1,
        },
        R::LegacyReferralPayout {
            account: [3; 32],
            n: 9,
            amount: 17,
            refused: false,
        },
        R::LegacyOfferReturn {
            seller: [4; 32],
            identity: [5; 16],
            signed_at: 19,
            amount: 23,
            refused: true,
        },
    ] {
        let mut bytes = Vec::new();
        r.write(&mut bytes);
        assert_eq!(R::read(&bytes).unwrap(), r);
        let mut exact = Vec::new();
        R::read(&bytes).unwrap().write(&mut exact);
        assert_eq!(exact, bytes);
    }
}

#[test]
fn book_configured_root_metadata_keeps_the_deployed_header_and_index_offsets() {
    let mut shared = shared();
    shared.root_account = [0x64; 32];
    let head = book::Header {
        init: BookInit {
            shared,
            model_hash: [1; 32],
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
    };
    let raw = head.encode();
    assert_eq!(raw.len(), 4152);
    assert_eq!(&raw[raw.len() - 32..], &shared.root_account);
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

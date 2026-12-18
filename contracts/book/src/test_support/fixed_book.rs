use super::*;

#[test]
fn k4_book_sends_itself_the_latest_approved_upgrade() {
    let book_state = with_obligations();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut ordinary = receive(0, NOW);
        ordinary.mode = mode;
        let bytes = market_ring::tests::book_code_input(
            &book_state,
            &ordinary,
            params(),
            params(),
            &[[0x50; 32], [0x51; 32]],
        );
        let out = Book::process_message(decode_message_input(&bytes).unwrap());
        assert_eq!(out.status_code, 0);
        let [upgrade] = out.outbound_intents.as_slice() else {
            panic!("expected one self-upgrade");
        };
        assert_eq!(
            (upgrade.destination, upgrade.method_id),
            (avm(me()), method::CODE_UPGRADE)
        );
        assert_eq!(upgrade.body, upgrade_body());
        assert!(upgrade.extra.is_empty());
        assert_eq!(out.outbound_event_reads.len(), 1);
        assert_eq!(out.outbound_event_reads[0].outbound_index, 0);
        assert_eq!(out.outbound_event_reads[0].reads.len(), 1);
        let read = &out.outbound_event_reads[0].reads[0];
        assert_eq!(read.source, avm(params()));
        assert_eq!(
            read.event_class,
            u64::from_le_bytes(
                tee_market_api::blake3::hash(b"tee.params.book_code")[..8]
                    .try_into()
                    .unwrap()
            )
        );
        assert!(out.event_intents.is_empty());
        assert_eq!(testing::applied(&book_state, &out), book_state);

        let mut input = decode_message_input(&bytes).unwrap();
        input.selected_code_id = [0x51; 32];
        let out = Book::process_message(input);
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty() && out.code_upgrade_intent.is_none());
    }
}

fn upgrade_body() -> Vec<u8> {
    [&b"ACUG"[..], &[0x51; 32], &[0xc5; 32], &[0; 4]].concat()
}

#[test]
fn k4_authorized_native_upgrade_keeps_the_book_obligations() {
    let book_state = with_obligations();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut upgrade = to(me(), method::CODE_UPGRADE, upgrade_body(), 0, NOW);
        upgrade.mode = mode;
        let out = market_ring::tests::with_book_code(&book_state, &upgrade, [0x51; 32]);
        assert_eq!(out.status_code, 0);
        let intent = out.code_upgrade_intent.as_ref().unwrap();
        assert_eq!(intent.target_selected_code_id, [0x51; 32]);
        assert_eq!(intent.expected_code_hash, [0xc5; 32]);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        assert_eq!(testing::applied(&book_state, &out), book_state);
    }
}

#[test]
fn k4_refuses_an_upgrade_without_the_current_self_authority() {
    let book_state = with_obligations();
    let upgrade = to(me(), method::CODE_UPGRADE, upgrade_body(), 0, NOW);
    let mut other_hash = upgrade.clone();
    other_hash.body[36] ^= 1;
    let mut wallet_sender = upgrade.clone();
    wallet_sender.from = Caller::Internal(avm(wallet(77)));
    let mut external_sender = upgrade.clone();
    external_sender.from = Caller::External([0x51; 32]);
    let from_ring = |source, topic| {
        let bytes = market_ring::tests::book_code_input(
            &book_state,
            &upgrade,
            source,
            topic,
            &[[0x51; 32]],
        );
        Book::process_message(decode_message_input(&bytes).unwrap())
    };
    for out in [
        call(&book_state, upgrade.clone()),
        from_ring(Address::new([0x53; 32], params().account_id()), params()),
        from_ring(params(), Address::new(params().dapp_id(), [0x53; 32])),
        market_ring::tests::with_book_code(&book_state, &upgrade, [0x52; 32]),
        market_ring::tests::with_book_code(&book_state, &other_hash, [0x51; 32]),
        market_ring::tests::with_book_code(&book_state, &wallet_sender, [0x51; 32]),
        call(&book_state, external_sender),
    ] {
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.code_upgrade_intent.is_none() && out.state_update.is_none());
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    }
}

#[test]
fn fresh_deals_derive_identically_across_book_selections() {
    let listed = listed();
    let c = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        order_body(PRICES, CTX),
        money(),
        NOW,
    );
    let bytes = market_input(&listed, &c);
    let original = Book::process_message(decode_message_input(&bytes).unwrap());
    let mut input = decode_message_input(&bytes).unwrap();
    input.selected_code_id = [0x72; 32];
    let out = Book::process_message(input);
    assert_eq!(out.status_code, 0);
    let deal = dealt(&out);
    assert_eq!(deal.stream, dealt(&original).stream);
    assert_eq!(
        tee_market_api::book::stream_init(
            &retained_of(&book(&testing::applied(&listed, &out))),
            deal.counter
        ),
        Some((deal.stream.account_id(), k1::stream_init(&deal.terms)))
    );
    assert_compact_ordinary_deploy(&out, &deal);
}

#[test]
fn funding_and_the_exact_deploy_return_need_no_book_selection_read() {
    let (state, deal) = with_deal();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let mut next = to(
            wallet(BUYER),
            method::MARKET_NEXT,
            deal.stream.to_body(),
            777,
            NOW,
        );
        next.mode = mode;
        let mut cb = capacity_callback(deal.stream, 0, 40, mode);
        cb.body.clear();
        for c in [next, cb] {
            let out = call(&state, c);
            assert_eq!(out.status_code, 0);
            assert!(out.outbound_event_reads.is_empty());
            assert_eq!(out.outbound_intents[0].destination, avm(deal.stream));
        }
    }
}

/// B14 reopens the exact original terms of the failed native deployment.
#[test]
fn b14_original_terms_reclaim_rejects_changed_openings() {
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (failed, deal) = failed_deal();
        let mut c = reclaim_by(&deal, 0);
        c.mode = mode;
        let out = call(&failed, c.clone());
        assert_eq!(out.status_code, 0);
        assert_eq!(
            sent_to(&out, deal.terms.seller.wallet),
            [deal.terms.handover_backing - PAYOUT_FEE]
        );
        assert_eq!(
            sent_to(&out, deal.terms.buyer_wallet),
            [deal.terms.deal_money - CALLBACK_FEE - PAYOUT_FEE]
        );
        assert!(out.callback_intents.is_empty() && reclaimed(&out));
        let done = testing::applied(&failed, &out);
        assert!(book(&done).failed.0.is_empty());
        assert!(
            tee_market_api::book::stream_init(&retained_of(&book(&done)), deal.counter).is_none()
        );
        assert_eq!(refused(&done, c), status::CLOSED);
        for field in 0..18 {
            let mut forged = deal.clone();
            match field {
                0 => forged.terms.buyer_wallet = wallet(77),
                1 => forged.terms.seller.wallet = wallet(77),
                2 => forged.terms.handover_backing += 1,
                3 => forged.terms.seller.prices.input += 1,
                4 => forged.terms.seller.provider = endpoint(b"different"),
                5 => forged.terms.deal_money += 1,
                6 => forged.terms.model_hash[0] ^= 1,
                7 => forged.terms.buyer_pubkey[0] ^= 1,
                8 => forged.terms.buyer_box_pubkey[0] ^= 1,
                9 => forged.terms.closing_s += 1,
                10 => forged.terms.stream_idle_s += 1,
                11 => forged.terms.commission_bp += 1,
                12 => forged.terms.seller.prices.output += 1,
                13 => forged.terms.seller.miner_pubkey[0] ^= 1,
                14 => forged.terms.seller.tls_spki_sha256[0] ^= 1,
                15 => forged.terms.seller.context_length += 1,
                16 => {
                    forged.terms.protected = Some(tee_market_api::Protected {
                        tee_profile_sha256: [1; 32],
                        offer_evidence_sha256: [2; 32],
                    })
                }
                _ => {
                    forged.terms.covered = Some(tee_market_api::CoveredTerms {
                        lease: wallet(77),
                        beneficiary: wallet(78),
                        authorization_id: [3; 32],
                        referral_bp: 1,
                        lease_ends_at: u64::from(NOW) + 1,
                    })
                }
            }
            assert_eq!(refused(&failed, reclaim_by(&forged, 0)), status::CLOSED);
        }
    }
}

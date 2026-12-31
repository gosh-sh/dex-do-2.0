//! Sandbox X11.1: the event of an order that is covered and protected at once.
use super::*;

/// Sandbox X11.1: an order with both extensions emits one `tee.stream.extended` with the Book as
/// its topic and exactly four fields: the deal's counter, the BLAKE3 of the raw S1 that the deploy
/// carries, the mask 3 and the deal's address.
#[test]
fn x11_1_a_covered_and_protected_order_has_the_mask_3_and_the_digest_of_its_raw_s1() {
    let evidence = b"offer evidence".to_vec();
    let protected = tee_market_api::Protected {
        tee_profile_sha256: [0xA1; 32],
        offer_evidence_sha256: sha256(&evidence),
    };
    let mut args = sell_args(SELLER, NOW.into());
    args.protected = Some(tee_market_api::ProtectedSell {
        protected,
        evidence,
    });
    let preimage = tee_market_api::protected_offer_preimage(&args, &me()).unwrap();
    args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    let sale = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        NOW,
    );
    let (listed, _) = ok(&ready(), sale);

    let (covered, mut referral) = covered_order(1, covered_money(), 5, wallet(42));
    let mut order = OrderArgs::from_body(&covered.body).unwrap();
    order.protected = Some(protected);
    let body = order.to_body();
    let mut value = Vec::new();
    vec![tee_market_api::Amount {
        currency_id: SHELL_CURRENCY_ID,
        amount: covered_money() + tee_market_api::book_call_funding(method::MARKET_ORDER),
    }]
    .encode(&mut value);
    referral.purchase_sha256 = Purchase {
        buyer_wallet: wallet(BUYER).0,
        nonce: 7,
        book: me().0,
        method: method::MARKET_ORDER,
        value,
        fuel_fee_shells: 5,
        body_sha256: sha256(&body),
        authorization_id: [1; 32],
    }
    .sha256();
    let lease = lease_of(&referral);
    let (state, _) = ok(&listed, referral_call(lease, &referral, NOW));
    let mut call = to(
        wallet(BUYER),
        method::MARKET_ORDER,
        body,
        covered_money(),
        NOW + 1,
    );
    call.fuel = 5;
    let (_, out) = ok(&state, call);

    let deal = dealt(&out);
    let deploys = out.outbound_intents.iter();
    let mut deploys = deploys.filter(|o| o.method_id == stream_code().deploy_method);
    let s1 = &deploys.next().unwrap().body[k1::DEPLOY_HEADER_BYTES + 8..];
    let events = out.event_intents.iter();
    let events: Vec<_> = events
        .filter(|e| e.event_name == event::STREAM_EXTENDED)
        .collect();
    let [extended] = events[..] else {
        panic!("one event: {out:?}")
    };
    assert_eq!(extended.topics, [me().0.to_vec()]);
    let digest = tee_market_api::blake3::hash(s1);
    assert_eq!(
        extended.fields_binary,
        common::event_fields(&[
            (
                "buyer_pubkey",
                EventValue::Data(deal.terms.buyer_pubkey.to_vec())
            ),
            ("counter", EventValue::U64(deal.counter)),
            ("init_data_hash", EventValue::Data(digest.to_vec())),
            ("mask", EventValue::U64(3)),
            ("stream", EventValue::Address(avm(deal.stream))),
        ])
    );
}

#[test]
fn the_lease_survives_each_of_the_six_mismatches_of_the_signed_offer() {
    let evidence = b"offer evidence".to_vec();
    let protected = tee_market_api::Protected {
        tee_profile_sha256: [0xA1; 32],
        offer_evidence_sha256: sha256(&evidence),
    };
    let mut args = sell_args(SELLER, NOW.into());
    args.protected = Some(tee_market_api::ProtectedSell {
        protected,
        evidence,
    });
    let preimage = tee_market_api::protected_offer_preimage(&args, &me()).unwrap();
    args.offer_sig = miner(SELLER).sign(&sha256(&preimage)).to_bytes();
    let sale = to(
        wallet(SELLER),
        method::MARKET_SELL,
        args.to_body(),
        OFFER_DEAL_FEE,
        NOW,
    );
    let (listed, _) = ok(&ready(), sale);

    let ordinary = super::listed();
    let mut wrong_profile = protected;
    wrong_profile.tee_profile_sha256[0] ^= 1;
    let mut wrong_evidence = protected;
    wrong_evidence.offer_evidence_sha256[0] ^= 1;
    let mut higher = PRICES;
    higher.output += 1;
    for (offered, digests, rates, accepted) in [
        (&listed, Some(protected), single_rates(PRICES, CTX), true),
        (&listed, None, single_rates(PRICES, CTX), false),
        (
            &listed,
            Some(wrong_profile),
            single_rates(PRICES, CTX),
            false,
        ),
        (
            &listed,
            Some(wrong_evidence),
            single_rates(PRICES, CTX),
            false,
        ),
        (&listed, Some(protected), single_rates(higher, CTX), false),
        (
            &listed,
            Some(protected),
            single_rates(PRICES, CTX - 1),
            false,
        ),
        (&ordinary, Some(protected), single_rates(PRICES, CTX), false),
    ] {
        let (covered, mut referral) = covered_order(1, covered_money(), 5, wallet(42));
        let mut order = OrderArgs::from_body(&covered.body).unwrap();
        order.protected = digests;
        order.rates = rates;
        let body = order.to_body();
        let mut value = Vec::new();
        vec![tee_market_api::Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: covered_money() + tee_market_api::book_call_funding(method::MARKET_ORDER),
        }]
        .encode(&mut value);
        referral.purchase_sha256 = Purchase {
            buyer_wallet: wallet(BUYER).0,
            nonce: 7,
            book: me().0,
            method: method::MARKET_ORDER,
            value,
            fuel_fee_shells: 5,
            body_sha256: sha256(&body),
            authorization_id: [1; 32],
        }
        .sha256();
        let lease = lease_of(&referral);
        let (state, _) = ok(offered, referral_call(lease, &referral, NOW));
        let mut call = to(
            wallet(BUYER),
            method::MARKET_ORDER,
            body,
            covered_money(),
            NOW + 1,
        );
        call.fuel = 5;

        if accepted {
            let (after, out) = ok(&state, call);
            let d = dealt(&out);
            assert_eq!(d.terms.protected, Some(protected));
            assert_eq!(d.terms.seller.rates, single_rates(PRICES, CTX));
            assert_eq!(sha256(&d.terms.seller.provider), sha256(ENDPOINT));
            assert_eq!(d.terms.model_name, book(&state).init.model_name);
            assert!(attributed(&after, &d));
        } else {
            assert_eq!(refused(&state, call), status::TERMS_CHANGED);
            assert!(book(&state).retained.iter().any(|r| matches!(
                r,
                RetainedBookRecord::ReferralPurchase {
                    consumed: false,
                    ..
                }
            )));
        }
    }
}

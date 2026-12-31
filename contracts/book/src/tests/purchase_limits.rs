//! The instants of a registration at B1, a covered purchase from oneself, and the referral of a
//! commission too small to divide.
use super::*;

/// B1: a registration that ends at the time of the sell or before it sells nothing; one that ends a
/// second later carries an offer that ends with it.
#[test]
fn b1_a_sell_needs_a_registration_that_outlives_its_time() {
    let now = u64::from(NOW);
    for (registered, stored) in [(now - 1, false), (now, false), (now + 1, true)] {
        let mut args = sell_args(SELLER, now);
        args.expires_at = now + 1;
        args.registration.expires_at = registered;
        sign_sell_args(&mut args, &miner(SELLER));
        let sale = to(
            wallet(SELLER),
            method::MARKET_SELL,
            args.to_body(),
            1_000 * OFFER_DEAL_FEE,
            NOW,
        );
        if stored {
            assert_eq!(book(&ok(&ready(), sale).0).offers.len(), 1);
        } else {
            assert_eq!(refused(&ready(), sale), 1003, "{registered}");
        }
    }
}

/// Sandbox X7.1: a seller that buys its own offer consumes no referral authorization, though it
/// signed exactly this purchase; the same purchase of another wallet does.
#[test]
fn a_covered_purchase_of_ones_own_offer_is_refused() {
    let purchase = |buyer: u8| {
        let (mut order, mut referral) = covered_order(1, covered_money(), 5, wallet(42));
        let mut value = Vec::new();
        vec![tee_market_api::Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: order.value[0].1,
        }]
        .encode(&mut value);
        let purchase = Purchase {
            buyer_wallet: wallet(buyer).0,
            nonce: 7,
            book: me().0,
            method: method::MARKET_ORDER,
            value,
            fuel_fee_shells: 5,
            body_sha256: sha256(&order.body),
            authorization_id: [1; 32],
        };
        order.from = Caller::Internal(avm(wallet(buyer)));
        referral.buyer_wallet = wallet(buyer).0;
        referral.purchase_sha256 = purchase.sha256();
        (with_referral(&referral), order)
    };
    let (state, own) = purchase(SELLER);
    assert_eq!(refused(&state, own), status::UNAUTHORIZED);
    let (state, foreign) = purchase(STRANGER);
    assert!(!dealt(&ok(&state, foreign).1).stream.0.is_empty());
}

/// Sandbox X7.2, B9: with free surplus to spare, a paid request without a commission sends the
/// beneficiary nothing, nor does one whose share is less than one unit; the first whole unit goes.
#[test]
fn a_referral_of_no_commission_sends_nothing() {
    let (s, d) = covered_deal();
    let (s, _) = ok(&x7_snapshot(&s, SellerClass::Multiple), receive(0, X7_AT));
    for (commission, paid) in [(0, vec![]), (3, vec![]), (4, vec![1])] {
        let mut closing = funded_closed(&d, 17, commission);
        closing.balance = vec![(2, 1_000_000_000_000)];
        let (_, out) = ok(&s, closing);
        assert_eq!(referral_amount(&out), paid, "{commission}");
    }
}

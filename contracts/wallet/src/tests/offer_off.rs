//! The notice that an offer ended.
use super::*;

/// B7: the notice of an ended offer carries no earned interval; a nonzero start or end is malformed.
#[test]
fn an_offer_off_with_an_earned_interval_is_malformed() {
    let model_name = tee_market_api::ModelName::new(b"model").unwrap();
    let book = k1::book(&shared(), &model_name, 0);
    for (earned_from, earned_to, expected) in [
        (0, 0, 0),
        (0, 1, status::MALFORMED),
        (1, 0, status::MALFORMED),
        (NOW - 1, NOW, status::MALFORMED),
    ] {
        let notice = OfferNotice {
            model_hash: MODEL,
            model_name,
            flags: 0,
            earned_from: earned_from.into(),
            earned_to: earned_to.into(),
            endpoint: [0x9d; 32],
        };
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(avm(book)),
            method::WALLET_OFFER_OFF,
            notice.to_body(),
            NOW,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, 5_000_000_000)];
        let out = testing::call::<Wallet>(&fresh(), c);
        assert_eq!(out.status_code, expected, "{earned_from} {earned_to}");
        if expected != 0 {
            assert_eq!(refusal(&out, 0), expected);
        }
    }
}

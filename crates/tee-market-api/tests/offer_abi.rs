use serde_json::Value;
use tee_market_api::{k1, Address, Decode, Encode, OrderArgs, ReclaimArgs, WithdrawArgs};

#[test]
fn approved_provider_offer_abi_vectors() {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/market-offer-v5.json")).unwrap();
    let context = &vectors["common_inputs"];
    let book = Address(
        hex::decode(context["book_address_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let package: [u8; 32] = hex::decode(context["stream_package_id_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    for vector in vectors["vectors"].as_array().unwrap() {
        let method = vector["method"].as_str().unwrap();
        let case = vector["case"].as_str().unwrap();
        let raw = hex::decode(vector["body_hex"].as_str().unwrap()).unwrap();
        let provider = vector["provider"].as_str().unwrap().as_bytes();
        let valid = vector["expected_abi_result"] == "valid";
        // M G12: withdraw and order name the offer by the endpoint's SHA-256.
        let digest = hex::decode(vector["provider_digest_hex"].as_str().unwrap()).unwrap();
        match method {
            "market.withdraw" => {
                let result = WithdrawArgs::from_body(&raw);
                assert_eq!(result.is_ok(), valid, "{method} {case}");
                if let Ok(args) = result {
                    assert_eq!(args.provider, digest);
                    assert_eq!(args.to_body(), raw);
                }
            }
            "market.order" => {
                let result = OrderArgs::from_body(&raw);
                assert_eq!(result.is_ok(), valid, "{method} {case}");
                if let Ok(args) = result {
                    assert_eq!(args.provider, digest);
                    assert_eq!(args.to_body(), raw);
                }
            }
            "market.reclaim" => {
                let result = ReclaimArgs::from_body(&raw);
                assert_eq!(result.is_ok(), valid, "{method} {case}");
                if let Ok(args) = result {
                    assert_eq!(args.terms.seller.provider, provider);
                    assert_eq!(args.to_body(), raw);
                    let init = k1::stream_init(&args.terms);
                    assert_eq!(
                        hex::encode(&init),
                        vector["s1_init_data_hex"].as_str().unwrap()
                    );
                    // Independent reference: official blake3 crate and K1's specified account preimage.
                    let init_hash = blake3::hash(&init);
                    assert_eq!(tee_market_api::blake3::hash(&init), *init_hash.as_bytes());
                    let mut reference = b"AVM_ACCOUNT_ID".to_vec();
                    reference.extend([0, 0]);
                    reference.extend(package);
                    reference.extend(book.account_id());
                    reference.extend(8u16.to_le_bytes());
                    reference.extend(args.counter.to_le_bytes());
                    reference.extend(init_hash.as_bytes());
                    assert_eq!(
                        k1::stream(&book, &package, args.counter, &args.terms),
                        Address::new(book.dapp_id(), *blake3::hash(&reference).as_bytes())
                    );
                }
            }
            _ => panic!("unhandled method {method}"),
        }
    }
}

#[test]
fn old_offer_rates_are_not_a_fresh_order_or_reclaim() {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/market-offer-old-rates.json")).unwrap();
    for vector in vectors["vectors"].as_array().unwrap() {
        let raw = hex::decode(vector["body_hex"].as_str().unwrap()).unwrap();
        match vector["method"].as_str().unwrap() {
            "market.order" => assert!(OrderArgs::from_body(&raw).is_err()),
            "market.reclaim" => assert!(ReclaimArgs::from_body(&raw).is_err()),
            "market.withdraw" => assert_eq!(
                WithdrawArgs::from_body(&raw).is_ok(),
                vector["expected_abi_result"] == "valid"
            ),
            _ => panic!("unknown method"),
        }
    }
}

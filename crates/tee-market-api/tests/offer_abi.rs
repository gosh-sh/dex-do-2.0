use serde_json::Value;
use tee_market_api::{k1, Address, Decode, Encode, OrderArgs, ReclaimArgs, WithdrawArgs};

#[test]
fn approved_provider_offer_abi_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/e2e/market-offer-abi-vectors.json"
    ))
    .unwrap();
    let context = &vectors["common_inputs"];
    let book = Address(
        hex::decode(context["book_address_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let package = hex::decode(context["stream_package_id_hex"].as_str().unwrap())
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
                    assert_eq!(
                        hex::encode(tee_market_api::blake3::hash(&init)),
                        vector["s1_init_data_blake3_hex"].as_str().unwrap()
                    );
                    let address = k1::stream(&book, &package, args.counter, &args.terms);
                    assert_eq!(
                        hex::encode(address.account_id()),
                        vector["expected_stream_account_id_hex"].as_str().unwrap()
                    );
                    assert_eq!(
                        hex::encode(address.0),
                        vector["expected_stream_address_hex"].as_str().unwrap()
                    );
                }
            }
            _ => panic!("unhandled method {method}"),
        }
    }
}

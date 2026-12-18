//! Independent G10 v3 / T §10.10 contract: the miner signs only the offer that
//! the measured seller allocated, of an endpoint with its exact discovered and
//! qualified model, on the seller's exclusive socket.
use super::seller_endpoints::{releases, Endpoints, ENDPOINT};
use super::*;
use tee_miner_provider_api::{KeyOrigin, Session};

/// The fields of the market G10 v3 offer: the reference allocation with the
/// exact canonical endpoint, and the `/v1/offer` model (T §10.10).
pub(super) fn offer() -> Value {
    json!({"book":hex::encode([0x11;64]),"wallet_pubkey":hex::encode([0x22;32]),
        "prices":[100,25,200],"provider":ENDPOINT,"model":"canonical","context_length":4096,
        "add_slots":3,"slot_backing":BACKING,
        "expires_at":4_102_444_800u64,
        "boost_previous_signed_at":1_700_000_000u64,"boost_through":1_700_000_900u64})
}

/// The u128 backing of the vector, above 2^64 - 1: a `serde_json::Value`
/// cannot hold it, so [`text`] writes its exact lexeme into the body.
const BACKING: &str = "u128:1339673755198158349044581307228491536";

/// The exact JSON text of `body`.
fn text(body: &Value) -> String {
    let lexeme = BACKING.trim_start_matches("u128:");
    body.to_string().replace(&format!("\"{BACKING}\""), lexeme)
}

/// The offset of `add_slots` in the preimage: after the domain, book,
/// wallet, prices, endpoint length byte, endpoint and context length (G10).
const SLOTS: usize = 20 + 64 + 32 + 24 + 1 + ENDPOINT.len() + 4;

/// The reference preimage without its trailing `signed_at` (M G10 v3).
fn reference_prefix() -> Vec<u8> {
    hex::decode(
        [
            hex::encode(b"tee-market/v3/offer\0"),
            "11".repeat(64),
            "22".repeat(32),
            "0000000000000064".into(),
            "0000000000000019".into(),
            "00000000000000c8".into(),
            format!("{:02x}", ENDPOINT.len()),
            hex::encode(ENDPOINT),
            "00001000".into(),
            "00000003".into(),
            "0102030405060708090a0b0c0d0e0f10".into(),
            "00000000f4865700".into(),
            "000000006553f100".into(),
            "000000006553f484".into(),
        ]
        .concat(),
    )
    .unwrap()
}

/// The seller socket with a P13 chain time and the seller's wallet key.
async fn seller() -> Endpoints {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    let put = h
        .seller
        .put("http://miner/v1/tool/admitted")
        .json(&releases(1))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    let key = h
        .seller
        .put("http://miner/v1/tool/keys/wallet_ed25519")
        .json(&json!({"value":hex::encode([0x22; 32])}))
        .send()
        .await
        .unwrap();
    assert_eq!(key.status(), 200);
    qualify(&h, true);
    h
}

/// The endpoint's live session and the latest qualification of its model,
/// passed or failed by an ordinary probe (T §10.9).
pub(super) fn qualify(h: &Endpoints, ok: bool) {
    let profile = h.miner.profile(ENDPOINT).unwrap();
    *profile.session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: Some("fixture".into()),
        state: Box::new(()),
    }));
    let mut probes = profile.probe.lock().unwrap();
    probes.latest = json!({"canonical":{"ok":ok}});
    probes.qualified = if ok {
        ["canonical".to_owned()].into()
    } else {
        Default::default()
    };
}

async fn sign(h: &Endpoints, body: &Value) -> reqwest::Response {
    h.seller
        .post("http://miner/v1/offer")
        .header("content-type", "application/json")
        .body(text(body))
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn miner_offer_signs_the_g10_v2_reference_vector_and_every_new_field() {
    let h = seller().await;
    let status = h.status().await;
    let key = VerifyingKey::from_bytes(&decode32(status["key_manifest"]["sign"].as_str().unwrap()))
        .unwrap();
    for body in [offer(), {
        // No completed interval: the zero pair (B §2).
        let mut body = offer();
        body["boost_previous_signed_at"] = json!(0);
        body["boost_through"] = json!(0);
        body["add_slots"] = json!(0);
        body
    }] {
        let response = sign(&h, &body).await;
        assert_eq!(response.status(), 200);
        let answer: Value = response.json().await.unwrap();
        let signed_at = answer["signed_at"].as_u64().unwrap();
        let sig =
            Signature::from_slice(&hex::decode(answer["offer_sig"].as_str().unwrap()).unwrap())
                .unwrap();
        let mut pre = reference_prefix();
        if body["add_slots"] == 0 {
            pre[SLOTS..SLOTS + 4].fill(0);
            pre[SLOTS + 28..SLOTS + 44].fill(0);
        }
        pre.extend_from_slice(&signed_at.to_be_bytes());
        key.verify_strict(&Sha256::digest(&pre), &sig).unwrap();
        // Each new numeric field is signed: add_slots, slot_backing,
        // expires_at, boost_previous_signed_at, boost_through, signed_at.
        for at in [4, 20, 28, 36, 44, 52].map(|at| SLOTS + at) {
            let mut changed = pre.clone();
            changed[at - 1] ^= 1;
            assert!(
                key.verify_strict(&Sha256::digest(&changed), &sig).is_err(),
                "byte {at}"
            );
        }
    }
}

#[tokio::test]
async fn miner_signs_the_seller_program_request_of_a_backing_above_u64() {
    let h = seller().await;
    let status = h.status().await;
    let key = VerifyingKey::from_bytes(&decode32(status["key_manifest"]["sign"].as_str().unwrap()))
        .unwrap();
    // The seller program holds a backing above 2^64 - 1 as its decimal digits
    // and sends it as the exact u128 lexeme (T §10.10).
    let mut body = offer();
    body["slot_backing"] = json!(BACKING.trim_start_matches("u128:"));
    let response = h
        .seller
        .post("http://miner/v1/offer")
        .header("content-type", "application/json")
        .body(tee_seller::offer_request(&body).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let answer: Value = response.json().await.unwrap();
    let mut pre = reference_prefix();
    pre.extend_from_slice(&answer["signed_at"].as_u64().unwrap().to_be_bytes());
    let sig = Signature::from_slice(&hex::decode(answer["offer_sig"].as_str().unwrap()).unwrap())
        .unwrap();
    key.verify_strict(&Sha256::digest(&pre), &sig).unwrap();
}

#[tokio::test]
async fn miner_offer_refuses_expired_mismatched_or_malformed_offers() {
    let h = seller().await;
    for (field, bad) in [
        ("book", json!("ab")),
        ("wallet_pubkey", json!(hex::encode([1; 31]))),
        // Another seller's wallet.
        ("wallet_pubkey", json!(hex::encode([0x23; 32]))),
        ("prices", json!([1, 2, 3])),
        ("prices", json!([-1, 0, 1])),
        ("provider", json!("foreign")),
        // T §4: another spelling, or an endpoint without a profile.
        ("provider", json!("https://bench.example/v1/")),
        ("provider", json!("https://other.example/v1")),
        // T §4, §10.10: a model ID that is not the exact discovered one.
        ("model", json!("other")),
        ("model", json!("canonical ")),
        ("context_length", json!(0)),
        ("context_length", json!(4_294_967_296u64)),
        ("add_slots", json!(4_294_967_296u64)),
        ("add_slots", json!(1.0)),
        ("slot_backing", json!(0)),
        ("slot_backing", json!(1.5)),
        ("slot_backing", json!("1")),
        ("slot_backing", json!(-1)),
        // Expired: not after signed_at.
        ("expires_at", json!(1)),
        ("expires_at", json!(1e12)),
        ("expires_at", json!(-1)),
        ("boost_through", json!(0)),
        ("boost_through", json!(1_699_999_999u64)),
        ("boost_through", json!(4_102_444_800u64)),
        ("boost_previous_signed_at", json!(0)),
    ] {
        let mut body = offer();
        body[field] = bad;
        assert_error(sign(&h, &body).await, 400, "malformed").await;
    }
    for field in offer().as_object().unwrap().keys() {
        let mut body = offer();
        body.as_object_mut().unwrap().remove(field);
        assert_error(sign(&h, &body).await, 400, "malformed").await;
    }
    for extra in ["signed_at", "offer_sig", "digest"] {
        let mut body = offer();
        body[extra] = json!(1);
        assert_error(sign(&h, &body).await, 400, "malformed").await;
    }
}

/// T §10.10: no signature for a model whose latest qualification did not
/// pass, or for an endpoint without a live session.
#[tokio::test]
async fn miner_offer_needs_a_passed_qualification_and_a_live_session() {
    let h = seller().await;
    assert_eq!(sign(&h, &offer()).await.status(), 200);
    qualify(&h, false);
    assert_error(sign(&h, &offer()).await, 400, "malformed").await;
    qualify(&h, true);
    *h.miner.profile(ENDPOINT).unwrap().session.write().unwrap() = None;
    assert_error(sign(&h, &offer()).await, 400, "malformed").await;
}

#[tokio::test]
async fn miner_offer_needs_chain_time_and_the_seller_wallet_key() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    // No P13 view yet.
    assert_error(sign(&h, &offer()).await, 503, "not_ready").await;
    let put = h
        .seller
        .put("http://miner/v1/tool/admitted")
        .json(&releases(1))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    // No seller wallet key.
    assert_error(sign(&h, &offer()).await, 503, "not_ready").await;
}

#[tokio::test]
async fn miner_offer_is_only_on_the_market_sellers_socket() {
    let h = seller().await;
    assert_error(
        h.beta
            .post("http://miner/v1/offer")
            .json(&offer())
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
    assert_error(
        h.operator
            .post(format!("{}/v1/offer", h.operator_url))
            .json(&offer())
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

//! The events of a market whose one Book holds one open offer, as the chain gives them.

use ed25519_dalek::SigningKey;
use serde_json::json;
use sha2::{Digest, Sha256};
use tee_market_api::{Encode as _, Rates};
use tee_miner_provider_api::prices::PriceList as _;
use tee_seller::{k1, Event};

/// The Book of `model`, and the values of the market, the registration of the seller's miner and its
/// offer of `provider` at `prices`.
pub fn market(model: &str, provider: &str, prices: [u64; 3]) -> ([u8; 64], Vec<Event>) {
    const SELLER: [u8; 64] = [1; 64];
    const PARAMETERS: [u8; 64] = [6; 64];
    let book = k1::book(&k1::PackageIds::fresh([7; 352]), &[8; 32], model, 0);
    let miner = SigningKey::from_bytes(&[5; 32]);
    let (miner_key, spki) = (miner.verifying_key().to_bytes(), [4; 32]);
    let (context_length, signed_at, expires_at) = (8_192u32, 0u64, u64::MAX);
    // G12: no text and one row up to the context length, whose write prices are the input price.
    let [input, cached, output] = prices;
    let row = (context_length, [input, cached, input, input, output]);
    let rates = Rates::chat(Sha256::digest([]).into(), &[row]).to_bytes();
    let market = json!({"commission_bp":50});
    let tuning = json!({"rank_window_s":1800,"recovery_share_percent":5,
        "pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5}});
    let stored = json!({"seller_wallet":hex::encode(SELLER),
        "miner_pubkey":hex::encode(miner_key),
        "tls_spki_sha256":hex::encode(spki),
        "rates_sha256":hex::encode(Sha256::digest(&rates)),
        "list":hex::encode(&rates),
        "provider":hex::encode(Sha256::digest(provider)),
        "endpoint":provider,
        "signed_at":signed_at,"expires_at":expires_at});
    let registration = json!({"miner_pubkey":hex::encode(miner_key),
        "tls_spki_sha256":hex::encode(spki),"expires_at":expires_at});
    let events = [
        (PARAMETERS, "tee.params.market", json!({ "market": market })),
        (PARAMETERS, "tee.params.tuning", json!({ "tuning": tuning })),
        (SELLER, "tee.registration_v2", registration),
        (book, "tee.offer.stored", stored),
    ];
    let events = events.into_iter().enumerate();
    let events = events.map(|(at, (source, name, data))| Event {
        chain_order: String::new(),
        id: vec![at as u8],
        source,
        name: name.into(),
        data,
        block_time: 1,
    });
    (book, events.collect())
}

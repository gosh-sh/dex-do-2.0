//! Independent canon fixtures. These values are local test doubles, never market contracts.
#![allow(dead_code)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const NOW: u64 = 1_800_000_000;
pub const MODEL: &str = "canonical";
/// T §4: the canonical endpoint of the fixture pair.
pub const PROVIDER: &str = "https://bench.example/v1";
/// T §4: a second canonical endpoint.
pub const SECOND_PROVIDER: &str = "https://bench2.example/v1";
/// T §4: the context length that the miner discovered for the fixture model.
pub const CONTEXT_LENGTH: u32 = 4096;
pub const WALLET: [u8; 32] = [0x11; 32];
pub const MINER_SEED: [u8; 32] = [0x12; 32];
pub const TLS: [u8; 32] = [0x13; 32];
pub const PARAMETERS: [u8; 64] = [0x21; 64];
pub const VERIFIER: [u8; 64] = [0x22; 64];
pub const BOOK: [u8; 64] = [0x23; 64];
pub const STREAM: [u8; 64] = stream_address(BOOK, 0x24);
pub const SELLER_WALLET: [u8; 64] = [0x25; 64];
pub const BUYER_WALLET: [u8; 64] = [0x26; 64];
pub const RELEASES: [u8; 64] = [0x27; 64];

pub const fn stream_address(book: [u8; 64], account: u8) -> [u8; 64] {
    let mut address = [account; 64];
    let mut i = 0;
    while i < 32 {
        address[i] = book[i];
        i += 1;
    }
    address
}

/// Any 32 bytes: the seller passes the buyer's box key to the miner unchecked.
pub const BUYER_BOX: [u8; 32] = [0x34; 32];
/// G8: the `rent_fee` of these fixtures is 2 for the times of `market()`.
pub const RENT_PER_DAY: u128 = 36;
/// `init_fee` and `callback_fee` of these fixtures (G8).
pub const DEPLOY_FEE: u128 = 15;
/// `deal_network_fee` of these fixtures with a `payout_fee` of 3 (G8).
pub const DEAL_NETWORK_FEE: u128 = 20 + tee_market_api::STREAM_TERMINAL_ROUTES;
/// G8, B1: `offer_rent` for the `offer_lifetime_s` of `market()`, exactly what the book charges.
pub const OFFER_RENT: u128 = tee_market_api::book::offer_rent(300);

pub fn miner_key() -> [u8; 32] {
    SigningKey::from_bytes(&MINER_SEED)
        .verifying_key()
        .to_bytes()
}
pub fn buyer() -> SigningKey {
    SigningKey::from_bytes(&[0x31; 32])
}
pub fn signature(stream: [u8; 64]) -> String {
    let mut preimage = b"tee-market/v1/request\0".to_vec();
    preimage.extend_from_slice(&stream);
    hex::encode(buyer().sign(&Sha256::digest(preimage)).to_bytes())
}
pub fn context(stream: [u8; 64], n: u64) -> [u8; 32] {
    let mut preimage = b"tee-market/v1/context\0".to_vec();
    preimage.extend_from_slice(&stream);
    preimage.extend_from_slice(&n.to_be_bytes());
    Sha256::digest(preimage).into()
}
/// M K1: the fixture books, each the book of its model; no other model has one.
pub fn books(table: &[(&str, [u8; 64])]) -> tee_seller::BookOf {
    let table: std::collections::BTreeMap<[u8; 32], [u8; 64]> = table
        .iter()
        .map(|(model, book)| (Sha256::digest(model.as_bytes()).into(), *book))
        .collect();
    std::sync::Arc::new(move |model_hash: &[u8; 32]| table.get(model_hash).copied())
}
pub fn config() -> Value {
    json!({"address":"seller.invalid:8701","cache_key":hex::encode([0x41;32]),
        "models":{"canonical":{PROVIDER:{"prices":[1_000_000,250_000,2_000_000],"deals":10_000,
            "context_length":CONTEXT_LENGTH}}}})
}
/// M G12: SHA-256 of the exact canonical endpoint, the compact provider reference.
pub fn endpoint_digest(url: &str) -> [u8; 32] {
    Sha256::digest(url.as_bytes()).into()
}
pub fn tuning() -> Value {
    json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,"margin_points":5},
        "recovery_share_percent":5,"deal_ahead":10,"rank_window_s":1800})
}
pub fn market() -> Value {
    json!({"offer_lifetime_s":300,"closing_s":1200,"stream_idle_s":3600,
        "book_keep":0,"top_up":0,"commission_bp":50,"referral_bp":0})
}
/// The historical `tee.params.book` listing of the (model, flags 0) book; no listing decides a
/// sale (N7, B13, P7).
pub fn listed(listed: bool) -> Value {
    json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0,"listed":u64::from(listed)})
}
pub fn status(global_free: u32, profile_free: u32, probe: bool) -> Value {
    json!({"v":1,"key_manifest":{"sign":hex::encode(miner_key()),"tools":{"seller":{
        "wallet_ed25519":hex::encode(WALLET),"tls_spki_sha256":hex::encode(TLS)}}},
        "owner_binding":{"fixture":"LOCAL DUMMY OWNER BINDING"},
        "slots":{"max":256,"busy":256-global_free,"free":global_free,"connections":1024},
        "profiles":{PROVIDER:{"plugin":"bench","models":["canonical"],"ready":true,
            "context_lengths":{"canonical":CONTEXT_LENGTH},
            "slots":{"max":8,"busy":8-profile_free,"free":profile_free},
            "probe":{"canonical":{"ok":probe,"request_id":hex::encode([7;16])}}}}})
}
/// T section 10.9, M P8: `status` with a probe of the pair that passed at
/// `at` (chain seconds): current evidence for a renewal signed before it.
pub fn probed(global_free: u32, profile_free: u32, at: u64) -> Value {
    let mut fresh = status(global_free, profile_free, true);
    fresh["profiles"][PROVIDER]["probe"]["canonical"]["at"] = serde_json::json!(at * 1000);
    fresh
}
pub fn registration(issued: u64, expires: u64) -> Value {
    json!({"wallet_pubkey":hex::encode(WALLET),"miner_pubkey":hex::encode(miner_key()),
        "tls_spki_sha256":hex::encode(TLS),"platform":"tdx","release_id":hex::encode([9;32]),
        "issued_at":issued,"expires_at":expires})
}
/// P8: the `withdraw` of a start to a book. Once the event view holds its `tee.wallet.sent`
/// (`withdrawn`), the count of the offer's funds is 0.
pub fn withdraw(book: [u8; 64]) -> tee_seller::WalletCall {
    tee_seller::WalletCall {
        to: book,
        method: "withdraw".into(),
        body: json!({"provider":PROVIDER}),
        value: 0,
    }
}
/// P8, W1: the wallet executed a `withdraw` to `book`: the event view reads its
/// `tee.wallet.sent`.
pub fn withdrawn(s: &mut tee_seller::Seller, book: [u8; 64]) {
    withdrawn_for(s, book, PROVIDER);
}
pub fn withdrawn_for(s: &mut tee_seller::Seller, book: [u8; 64], provider: &str) {
    static NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let nonce = NOW * 1000 + NONCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut call = withdraw(book);
    call.body["provider"] = json!(provider);
    s.flight_sent(&call, nonce);
    s.observe(tee_seller::Event {
        id: [b"withdrawn".as_slice(), &nonce.to_be_bytes()].concat(),
        source: SELLER_WALLET,
        name: "tee.wallet.sent".into(),
        data: json!({"nonce":nonce,"to":hex::encode(book),"value":"0"}),
        block_time: NOW,
    })
    .unwrap();
}
/// The book stores the offer of a tracked wallet send (B2, P19).
pub fn stored_offer(call: &tee_seller::WalletCall) -> Value {
    json!({
        "seller_wallet":hex::encode(SELLER_WALLET),
        "provider":hex::encode(endpoint_digest(call.body["offer"]["provider"].as_str().unwrap())),
        "signed_at":call.body["signed_at"],
        "miner_pubkey":hex::encode(miner_key()),
    })
}

/// S3: what the Stream's invoice keeps for the close, whose actual balance
/// tests give as this plus the free money they mean.
pub fn keep() -> u128 {
    tee_market_api::economics::invoice_keep()
}
/// The deal fields of B5 before packing; `pack` builds the event data.
pub fn deal_fields(stream: [u8; 64]) -> Value {
    json!({"stream":hex::encode(stream),"seller_wallet":hex::encode(SELLER_WALLET),
        "buyer_wallet":hex::encode(BUYER_WALLET),"buyer_pubkey":hex::encode(buyer().verifying_key().to_bytes()),
        "buyer_box_pubkey":hex::encode(BUYER_BOX),
        "miner_pubkey":hex::encode(miner_key()),"tls_spki_sha256":hex::encode(TLS),
        "prices":[1_000_000,250_000,2_000_000],"provider":PROVIDER,
        "context_length":100,"closing_s":1200,"stream_idle_s":3600,
        "commission_bp":50,"order_counter":1,"deal_money":1_000_000})
}
/// B5: `tee.stream.deployed{terms}`, the raw concatenation of the deal fields.
pub fn pack(fields: &Value) -> Value {
    let stream = hex::decode(fields["stream"].as_str().unwrap()).unwrap();
    let mut bytes = stream[32..].to_vec();
    for name in [
        "seller_wallet",
        "buyer_wallet",
        "buyer_pubkey",
        "buyer_box_pubkey",
        "miner_pubkey",
        "tls_spki_sha256",
    ] {
        bytes.extend_from_slice(&hex::decode(fields[name].as_str().unwrap()).unwrap());
    }
    for price in fields["prices"].as_array().unwrap() {
        bytes.extend_from_slice(&price.as_u64().unwrap().to_be_bytes());
    }
    for name in [
        "context_length",
        "closing_s",
        "stream_idle_s",
        "commission_bp",
        "order_counter",
    ] {
        bytes.extend_from_slice(&fields[name].as_u64().unwrap().to_be_bytes());
    }
    let money = fields["deal_money"].as_u64().unwrap();
    bytes.extend_from_slice(&u128::from(money).to_be_bytes());
    assert_eq!(bytes.len(), 368);
    // M G12: the compact deploy event names the endpoint by its digest.
    bytes.push(32);
    bytes.extend_from_slice(&endpoint_digest(fields["provider"].as_str().unwrap()));
    json!({"terms":hex::encode(bytes)})
}
pub fn deployed(stream: [u8; 64]) -> Value {
    pack(&deal_fields(stream))
}
/// `tee.stream.handover` (S9); the stream contract checked it, the seller does not.
pub fn handover() -> Value {
    json!({"enc":hex::encode([0x51;32]),"ciphertext":hex::encode([0x52;40]),
        "miner_sig":hex::encode([0x53;64])})
}
pub fn closed(stream: [u8; 64], n: u64, status: u8, amount: u64) -> Value {
    json!({"stream":hex::encode(stream),"n":n,"seller_wallet":hex::encode(SELLER_WALLET),
        "status":status,"code":if status == 3 {429} else {200},
        "input":10,"cached":0,"output":5,"first_token_ms":1,"generation_ms":2,"amount":amount})
}
#[allow(clippy::manual_range_contains)]
pub fn certificate(stream: [u8; 64], n: u64, status: u8) -> Value {
    let mut preimage = b"TMU3".to_vec();
    preimage.extend_from_slice(&miner_key());
    preimage.extend_from_slice(&context(stream, n));
    preimage.extend_from_slice(&Sha256::digest(MODEL.as_bytes()));
    for value in [
        if matches!(status, 1 | 6) { 10u32 } else { 0 },
        if matches!(status, 1 | 6) { 5u32 } else { 0 },
        0,
        1,
        2,
    ] {
        preimage.extend_from_slice(&value.to_be_bytes());
    }
    preimage.push(status);
    preimage.extend_from_slice(
        &(if status == 3 {
            429u16
        } else if status >= 4 && status <= 5 {
            502
        } else {
            200
        })
        .to_be_bytes(),
    );
    assert_eq!(preimage.len(), 123);
    let sig = SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(&preimage));
    json!({"preimage":hex::encode(preimage),"sig":hex::encode(sig.to_bytes())})
}

/// A temporary directory for a test's Unix sockets. `path` names it through
/// `/proc/self/fd`, so a socket path fits `SUN_LEN` whatever the directory's
/// real location.
pub struct SocketDirectory {
    path: std::path::PathBuf,
    _handle: std::fs::File,
    _directory: tempfile::TempDir,
}

impl SocketDirectory {
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

pub fn socket_directory() -> SocketDirectory {
    let directory = tempfile::tempdir().unwrap();
    let handle = std::fs::File::open(directory.path()).unwrap();
    SocketDirectory {
        path: format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&handle)).into(),
        _handle: handle,
        _directory: directory,
    }
}

/// P13: a fake guest clock: the host clock moved by what the seller program
/// sets. It never sets the host clock; with `fail` every set fails.
#[derive(Default)]
pub struct FakeClock {
    offset_ms: std::sync::atomic::AtomicI64,
    pub fail: std::sync::atomic::AtomicBool,
    /// How far the monotonic clock is moved on.
    pub monotonic_ahead: std::sync::atomic::AtomicU64,
}
impl tee_seller::GuestClock for FakeClock {
    fn monotonic_ms(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let ahead = self
            .monotonic_ahead
            .load(std::sync::atomic::Ordering::SeqCst);
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
            + ahead
    }
    fn now_ms(&self) -> u64 {
        let host = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        (host + self.offset_ms.load(std::sync::atomic::Ordering::SeqCst)) as u64
    }
    fn set_ms(&self, ms: u64) -> bool {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        let moved = ms as i64 - self.now_ms() as i64;
        self.offset_ms
            .fetch_add(moved, std::sync::atomic::Ordering::SeqCst);
        true
    }
}

/// T §10.4: a tool-data read with `Miner-Seq` at or above the double's fixed
/// `seq` waits for a greater one, which the double never has.
pub async fn wait_for_newer(headers: &http::HeaderMap, seq: u64) {
    let seen = headers
        .get("miner-seq")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if seen.is_some_and(|seen| seen >= seq) {
        std::future::pending::<()>().await;
    }
}

/// A test chain makes one block per second: a read with no new events waits
/// for the next block, as an adapter does (`TEE_Market.md` §7, event delivery
/// that needs no frequent polling).
pub async fn next_block<T>(events: Vec<T>) -> Vec<T> {
    if events.is_empty() {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    events
}

/// T section 10.9: a test miner's answer to `PUT /v1/tool/admitted`. A
/// `probe_claim` is answered as the core answers a claim it cannot start (no
/// passed probe of the pair runs there): deferred, done and not `ok`.
pub fn admitted_answer(body: &serde_json::Value) -> serde_json::Value {
    match body.get("probe_claim") {
        Some(claim) => serde_json::json!({"probe_claim":{"id":claim["id"],"done":true,"ok":false}}),
        None => serde_json::json!({}),
    }
}
/// G8, X1: a test chain's native balance of each stream: its fundings less
/// each paid invoice with its commission (50 bp of these fixtures) and the
/// payout of 3.
#[derive(Default)]
pub struct NativeBalances(std::sync::Mutex<std::collections::BTreeMap<[u8; 64], u128>>);
impl NativeBalances {
    /// The chain executes `events`.
    pub fn apply(&self, events: &[tee_seller::Event]) {
        let amount = |data: &Value| match &data["amount"] {
            Value::String(amount) => amount.parse::<u128>().unwrap_or(0),
            amount => u128::from(amount.as_u64().unwrap_or(0)),
        };
        let mut balances = self.0.lock().unwrap();
        for event in events {
            match event.name.as_str() {
                // Fixture fundings name the free money; a deal's first
                // funding also brought what its Stream's invoice keeps (S3).
                "tee.stream.funded" => {
                    *balances.entry(event.source).or_insert_with(keep) += amount(&event.data);
                }
                "tee.request.closed" => {
                    let paid = amount(&event.data);
                    let status = event.data["status"].as_u64();
                    let stream = event.data["stream"]
                        .as_str()
                        .and_then(|s| hex::decode(s).ok());
                    if let (true, Some(Ok(stream))) = (
                        paid > 0 && matches!(status, Some(1 | 6)),
                        stream.map(<[u8; 64]>::try_from),
                    ) {
                        let balance = balances.entry(stream).or_default();
                        *balance = balance.saturating_sub(paid + (paid * 50).div_ceil(10_000) + 3);
                    }
                }
                _ => {}
            }
        }
    }
    pub fn of(&self, stream: &[u8; 64]) -> Option<u128> {
        self.0.lock().unwrap().get(stream).copied()
    }
}

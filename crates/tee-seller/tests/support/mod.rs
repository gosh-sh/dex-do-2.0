//! Independent canon fixtures. These values are local test doubles, never market contracts.
#![allow(dead_code)]
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_provider_api::prices::PriceList as _;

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
/// G8: the `rent_fee` of these fixtures is 2 for the 4,800 s of the reserve.
pub const RENT_PER_DAY: u128 = 36;
/// `init_fee` and `callback_fee` of these fixtures (G8).
pub const DEPLOY_FEE: u128 = 15;
/// `deal_network_fee` of these fixtures with a `payout_fee` of 3 (G8).
pub const DEAL_NETWORK_FEE: u128 = 20
    + tee_market_api::STREAM_DEPLOY_ROUTE
    + tee_market_api::STREAM_OPENING_ROUTES
    + tee_market_api::STREAM_TERMINAL_ROUTES;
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
/// TLS 1.3 to the seller of `certificate`, before the client says which key it proves (P9).
pub fn client_tls(
    certificate: &[u8],
) -> rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.to_vec().into()).unwrap();
    let ring = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(ring)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
}
/// P9: the TLS of the fixture deals' buyer.
pub fn buyer_tls(certificate: &[u8]) -> rustls::ClientConfig {
    tee_seller::client_key::proving(client_tls(certificate), &buyer())
}
/// P9: the client certificate of the fixture deals' buyer.
pub fn buyer_identity() -> reqwest::Identity {
    let made = tee_seller::client_key::certificate(&buyer());
    let pem = made.cert.pem() + &made.key_pair.serialize_pem();
    reqwest::Identity::from_pem(pem.as_bytes()).unwrap()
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
    std::sync::Arc::new(move |model: &str, _| {
        table
            .get(&<[u8; 32]>::from(Sha256::digest(model.as_bytes())))
            .copied()
    })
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
        "recovery_share_percent":5,"rank_window_s":1800})
}
pub fn market() -> Value {
    json!({"offer_lifetime_s":300,"invoice_s":60,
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
    json!({"wallet_id":hex::encode(WALLET),"miner_pubkey":hex::encode(miner_key()),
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
        chain_order: String::new(),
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
        "expires_at":call.body["expires_at"],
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
        "context_length":100,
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
    for name in ["commission_bp", "order_counter"] {
        bytes.extend_from_slice(&fields[name].as_u64().unwrap().to_be_bytes());
    }
    let money = fields["deal_money"].as_u64().unwrap();
    bytes.extend_from_slice(&u128::from(money).to_be_bytes());
    assert_eq!(bytes.len(), 320);
    // M G12: the compact deploy event names the endpoint by its digest.
    bytes.push(32);
    bytes.extend_from_slice(&endpoint_digest(fields["provider"].as_str().unwrap()));
    json!({"terms":hex::encode(bytes)})
}
/// B5: `tee.stream.rates{rates, stream}` of the deal, directly after its deploy event.
pub fn rates(fields: &Value) -> Value {
    json!({"rates":one_row(&fields["prices"], fields["context_length"].as_u64().unwrap()),
        "stream":fields["stream"],"part":1,"parts":1})
}
/// P2, G12: the hex of the rates that `prices`, `[input, cached, output]`, states up to `length`.
pub fn one_row(prices: &Value, length: u64) -> String {
    let [input, cached, output] = [0, 1, 2].map(|i| prices[i].as_u64().unwrap());
    let row = [input, cached, input, input, output];
    chat_rates([0, 0], &[(u32::try_from(length).unwrap(), row)])
}
/// G12: the text of the price list of a chat model with these cache times.
pub fn chat_text([short, long]: [u32; 2]) -> String {
    format!(r#"{{"op":["/chat/completions"],"cache_s":[{short},{long}]}}"#)
}
/// B2: the events of an offer of this seller of before the start, with the price list `rates`.
pub fn listed_offer(rates: &Value, cache_s: [u32; 2]) -> [(&'static str, Value); 2] {
    let list = hex::decode(rates.as_str().unwrap()).unwrap();
    let stored = json!({"seller_wallet":hex::encode(SELLER_WALLET),
        "provider":hex::encode(endpoint_digest(PROVIDER)),"miner_pubkey":hex::encode([0x77; 32]),
        "signed_at":NOW - 1000,"expires_at":NOW - 700,
        "rates_sha256":hex::encode(Sha256::digest(&list))});
    let data = hex::encode([list, chat_text(cache_s).into_bytes()].concat());
    [
        ("tee.offer.stored", stored),
        ("tee.offer.list", json!({"data":data,"part":1,"parts":1})),
    ]
}
/// The same as the event view gives them to the seller program: one event with the whole list.
#[allow(dead_code)]
pub fn listed_view(rates: &Value, cache_s: [u32; 2]) -> Value {
    let [(_, mut stored), (_, list)] = listed_offer(rates, cache_s);
    stored["list"] = list["data"].clone();
    stored
}
/// G3: the hex of the price list of a chat model.
pub fn chat_rates(cache_s: [u32; 2], rows: &[(u32, [u64; 5])]) -> String {
    let text = Sha256::digest(chat_text(cache_s)).into();
    let rates = tee_market_api::Rates::chat(text, rows);
    hex::encode(tee_market_api::Encode::to_bytes(&rates))
}
/// The rates of a signed or sent offer, or of an event.
pub fn read_rates(hex: &Value) -> tee_market_api::Rates {
    let bytes = hex::decode(hex.as_str().unwrap()).unwrap();
    tee_market_api::Decode::from_bytes(&bytes).unwrap()
}
pub fn deployed(stream: [u8; 64]) -> Value {
    pack(&deal_fields(stream))
}
/// `tee.stream.handover` (S9); the stream contract checked it, the seller does not.
pub fn handover() -> Value {
    json!({"enc":hex::encode([0x51;32]),"ciphertext":hex::encode([0x52;40]),
        "miner_sig":hex::encode([0x53;64])})
}
/// The report that a Book gets of one request (B6).
pub fn report(stream: [u8; 64], n: u64, status: u8, amount: u64) -> tee_market_api::ClosedArgs {
    use tee_market_api::{Address, ClosedArgs, Encode, InvoiceList, InvoiceRow};
    let paid = matches!(status, 1 | 6);
    let list = InvoiceList {
        rows: vec![InvoiceRow {
            n,
            first_token_ms: 1,
            generation_ms: 2,
            status,
            code: if status == 3 { 429 } else { 200 },
            usage: if paid {
                vec![
                    tee_market_api::LineCount { line: 0, count: 10 },
                    tee_market_api::LineCount { line: 4, count: 5 },
                ]
            } else {
                vec![]
            },
        }],
    };
    ClosedArgs {
        report_hash: Sha256::digest(list.to_bytes()).into(),
        amount: amount.into(),
        commission_bp: 50,
        list,
        seller_wallet: Address(SELLER_WALLET),
        rates: read_rates(&rates(&deal_fields(stream))["rates"]),
        provider_id: Sha256::digest(PROVIDER.as_bytes()).into(),
    }
}
/// The rows of `list` as the parts of a `tee.request.closed` give them.
pub fn rows(list: &tee_market_api::InvoiceList) -> String {
    hex::encode(&tee_market_api::Encode::to_bytes(list)[2..])
}
pub fn closed(stream: [u8; 64], n: u64, status: u8, amount: u64) -> Value {
    let report = report(stream, n, status, amount);
    json!({"stream":hex::encode(stream),"seller_wallet":hex::encode(SELLER_WALLET),
        "count":1,"report_hash":hex::encode(report.report_hash),"commission":"0",
        "rows":rows(&report.list),"amount":amount})
}
pub fn certificate(stream: [u8; 64], n: u64, status: u8) -> Value {
    let used: &[(u16, u32)] = match status {
        1 | 6 => &[(0, 10), (4, 5)],
        _ => &[],
    };
    certificate_of(stream, n, status, used)
}
/// The certificate of a request with the used lines `(line, count)`.
pub fn certificate_of(stream: [u8; 64], n: u64, status: u8, used: &[(u16, u32)]) -> Value {
    let certificate = tee_market_api::Tmu5 {
        miner_pubkey: miner_key(),
        context: context(stream, n),
        model_hash: Sha256::digest(MODEL.as_bytes()).into(),
        first_token_ms: 1,
        generation_ms: 2,
        status,
        code: match status {
            3 => 429,
            4 | 5 => 502,
            _ => 200,
        },
        usage: used
            .iter()
            .map(|&(line, count)| tee_market_api::LineCount { line, count })
            .collect(),
    };
    let preimage = certificate.preimage();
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
                    let stream = event.data["stream"]
                        .as_str()
                        .and_then(|s| hex::decode(s).ok());
                    if let (true, Some(Ok(stream))) = (paid > 0, stream.map(<[u8; 64]>::try_from)) {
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

/// Each TCP socket of this process, from `/proc`: its local and remote
/// address, the remote one absent for a listener.
pub fn tcp_sockets() -> Vec<(String, Option<String>)> {
    let own: Vec<String> = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
        .map(|link| link.to_string_lossy().into_owned())
        .collect();
    let mut sockets = Vec::new();
    for table in ["/proc/self/net/tcp", "/proc/self/net/tcp6"] {
        let table = std::fs::read_to_string(table).unwrap_or_default();
        for line in table.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if own.contains(&format!("socket:[{}]", fields[9])) {
                let remote = (fields[3] != "0A").then(|| fields[2].to_owned());
                sockets.push((fields[1].to_owned(), remote));
            }
        }
    }
    sockets
}
/// Runs the test `name` alone in a process of its own, so that its sockets
/// are those of the test; `true` in that process.
pub fn alone(name: &str) -> bool {
    const CHILD: &str = "TEE_SELLER_TEST_ALONE";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let passed = output.status.success() && stdout.contains("1 passed");
    assert!(passed, "{stdout}\n{stderr}");
    false
}

/// K4: an executable of the test verifier and its authenticated selection.
pub fn selected(at: u64, critical: bool) -> (Vec<u8>, serde_json::Value) {
    let json = serde_json::to_vec(&serde_json::json!({"critical":critical,"current":{},"effective_at":at.to_string(),"previous":{},"scope":"tdx:*:*"})).unwrap();
    let mut record = b"tee.policy.v1\0".to_vec();
    record.extend((json.len() as u32).to_le_bytes());
    record.extend(json);
    let mut data = vec![1, 0, 0x41, 0, 0x0b, record.len() as u8];
    data.extend(record);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.extend([11, data.len() as u8]);
    wasm.extend(data);
    let hash = hex::encode(blake3::hash(&wasm).as_bytes());
    (
        wasm,
        serde_json::json!({"selected_code_id":hex::encode([1u8;32]),"code_hash":hash}),
    )
}

// T 10.8: a tool socket double with the same signed domain.
pub async fn invoice_signer(body: axum::body::Bytes) -> Vec<u8> {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    use tee_market_api::{stream_invoice_digest, Address, InvoiceList, InvoiceRow, Tmu5};
    let count = u16::from_le_bytes(body[96..98].try_into().unwrap());
    let mut list = InvoiceList { rows: vec![] };
    let mut rest = &body[98..];
    for _ in 0..count {
        let n = u64::from_le_bytes(rest[..8].try_into().unwrap());
        // The last two bytes before the counted lines are their number.
        let head = 8 + Tmu5::MIN_PREIMAGE_LEN;
        let lines = u16::from_be_bytes(rest[head - 2..head].try_into().unwrap());
        let end = head + usize::from(lines) * 6;
        let cert = Tmu5::parse(&rest[8..end]).unwrap();
        assert_eq!(cert.miner_pubkey, miner_key());
        use ed25519_dalek::{Signature, VerifyingKey};
        VerifyingKey::from_bytes(&miner_key())
            .unwrap()
            .verify_strict(
                &Sha256::digest(&rest[8..end]),
                &Signature::from_slice(&rest[end..end + 64]).unwrap(),
            )
            .unwrap();
        list.rows.push(InvoiceRow::from_tmu5(n, &cert));
        rest = &rest[end + 64..];
    }
    // An empty bill can be the last one of its deal.
    let last = count == 0 && rest == [1];
    assert!(rest.is_empty() || last);
    let digest = stream_invoice_digest(
        &Address(body[..64].try_into().unwrap()),
        &body[64..96].try_into().unwrap(),
        &list,
        last,
    );
    SigningKey::from_bytes(&MINER_SEED)
        .sign(&digest)
        .to_bytes()
        .to_vec()
}

pub fn is_refusal_list(call: &tee_seller::WalletCall) -> bool {
    use tee_market_api::{Decode, InvoiceList};
    call.method == "invoice"
        && call.body["list"]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| InvoiceList::from_bytes(&b).ok())
            .is_some_and(|list| list.rows.iter().all(|row| matches!(row.status, 3..=5)))
}

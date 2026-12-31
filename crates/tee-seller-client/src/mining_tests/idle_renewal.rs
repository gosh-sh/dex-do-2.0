//! B §2: what a seller without a deal earns through the market contracts themselves: the seller
//! program sells to the Book, which gives the idle time of each renewal to the wallet, Boosts and
//! the mining root. The chain's time is the test's own; the miner's tool socket is a double.
use super::*;
use avm_contract_sdk::{encode_event_fields, EventField};
use axum::{extract::State, response::Response, Router};
use std::sync::atomic::AtomicU64;
use tee_market_api::Decode as _;
use tee_market_api::{
    book::encode_snapshot_indexed, evidence, offer_preimage_with_boost, platform, BookBoosts,
    BookState, HourBucket, HourTotals, Offer, OwnerBinding, Rates, SellerClass, TeeResult,
    PROPOSAL_CREATION_FEE,
};
use tee_seller::{Fees, GuestClock, Identities, Runtime, TlsIdentity};

/// The time between two blocks of the test's chain.
const STEP: usize = 100;
const CONTEXT_LENGTH: u32 = 4_096;
/// Half of the offer lifetime ends in the third hour.
const MARKET: &str = r#"{"book_keep":0,"commission_bp":50,"invoice_s":60,"offer_lifetime_s":20000,"referral_bp":0,"top_up":0}"#;

/// The guest clock of a miner whose time is the chain's.
struct NetClock(Arc<Net>);
impl GuestClock for NetClock {
    fn now_ms(&self) -> u64 {
        u64::from(self.0.ledger().time) * 1000
    }
    fn set_ms(&self, _: u64) -> bool {
        true
    }
    fn monotonic_ms(&self) -> u64 {
        self.now_ms()
    }
}

/// The miner's tool socket: every probe passes at once, and its key signs each offer.
struct Tool {
    net: Arc<Net>,
    sign: SigningKey,
    config: Value,
    state: Mutex<Option<Value>>,
    /// When the probe of each endpoint passed, in chain seconds.
    probed: Mutex<BTreeMap<String, u64>>,
    probes: AtomicU64,
}

impl Tool {
    fn now(&self) -> u64 {
        self.net.ledger().time.into()
    }
    fn status(&self) -> Value {
        let profiles = self
            .probed
            .lock()
            .unwrap()
            .clone()
            .into_iter()
            .map(|(url, at)| {
                let probe = json!({"ok":true,"request_id":format!("{at:032x}"),"at":at * 1000});
                let profile = json!({"plugin":"bench","models":[MODEL],"ready":true,
                "context_lengths":{MODEL:CONTEXT_LENGTH},"slots":{"max":8,"busy":0,"free":8},
                "probe":{MODEL:probe}});
                (url, profile)
            });
        let profiles: serde_json::Map<_, _> = profiles.collect();
        let sign = hex::encode(self.sign.verifying_key().to_bytes());
        json!({"v":1,"key_manifest":{"sign":sign,"tools":{"seller":{}}},
            "owner_binding":{"fixture":"LOCAL DUMMY OWNER BINDING"},
            "slots":{"max":256,"busy":0,"free":256,"connections":1024},"profiles":profiles})
    }
    fn offer(&self, body: &Value) -> Value {
        let number = |name: &str| body[name].as_u64().unwrap();
        let (book, signed_at) = (k1::book(&self.net.market, &model_name(), 0), self.now());
        let offer = Offer {
            rates: Rates::from_bytes(&hex::decode(body["rates"].as_str().unwrap()).unwrap())
                .unwrap(),
            provider: body["provider"].as_str().unwrap().into(),
            text: tee_miner_provider_api::seller_config::PairRates::from([1_000_000; 3])
                .sale(CONTEXT_LENGTH, None)
                .unwrap()
                .text_bytes(),
        };
        let preimage = offer_preimage_with_boost(
            &book,
            &self.net.wallet_id(),
            &offer,
            number("expires_at"),
            number("add_slots") as u32,
            number("slot_backing").into(),
            number("boost_previous_signed_at"),
            number("boost_through"),
            signed_at,
        );
        let sig = self.sign.sign(&Sha256::digest(preimage.unwrap()));
        json!({"signed_at":signed_at,"offer_sig":hex::encode(sig.to_bytes())})
    }
}

async fn tool(
    State(tool): State<Arc<Tool>>,
    method: Method,
    uri: http::Uri,
    body: axum::body::Bytes,
) -> Response {
    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let path = uri.path();
    let answer = match (method.as_str(), path) {
        ("GET", "/v1/tool/data/wallet") => Some([tool.net.wallet_id(), wallet_key()].concat()),
        ("GET", "/v1/tool/data/config") => Some(tool.config.to_string().into()),
        ("GET", "/v1/status") => Some(tool.status().to_string().into()),
        ("GET", "/v1/tool/state") => {
            let state = tool.state.lock().unwrap();
            state.as_ref().map(|state| state.to_string().into())
        }
        ("PUT", "/v1/tool/state") => {
            *tool.state.lock().unwrap() = Some(value);
            Some(b"{}".to_vec())
        }
        ("PUT", "/v1/tool/admitted") if value["probe_claim"].is_object() => {
            let claim = &value["probe_claim"];
            let provider = claim["provider"].as_str().unwrap().to_owned();
            tool.probed.lock().unwrap().insert(provider, tool.now());
            tool.probes.fetch_add(1, SeqCst);
            let done = json!({"probe_claim":{"id":claim["id"],"done":true,"ok":true}});
            Some(done.to_string().into())
        }
        ("PUT", _) => Some(b"{}".to_vec()),
        ("POST", "/v1/offer") => Some(tool.offer(&value).to_string().into()),
        _ => None,
    };
    let status = if answer.is_some() { 200 } else { 404 };
    let answer = answer.unwrap_or_else(|| br#"{"error":{"code":"not_found"}}"#.to_vec());
    let reply = Response::builder().status(status).header("miner-seq", "1");
    let reply = reply.header("content-type", "application/json");
    reply.body(answer.into()).unwrap()
}

impl Net {
    /// N2: the market values, as the Parameters contract publishes them.
    fn publish_market(&self) {
        let parameters = k1::parameters(&self.market);
        let class = tee_market_api::blake3::hash(b"tee.params.market");
        let class = u64::from_le_bytes(class[..8].try_into().unwrap());
        let field = EventField {
            name: "market".into(),
            value: EventValue::Data(MARKET.into()),
        };
        let event = EventIntent {
            input_index: 0,
            kind: EventKind::Internal,
            event_class: class,
            event_name: "tee.params.market".into(),
            topics: vec![parameters.0.to_vec()],
            fields_binary: encode_event_fields(&[field]).unwrap(),
        };
        let mut ledger = self.ledger();
        ledger.ring(parameters.0, event);
        let market: Value = serde_json::from_str(MARKET).unwrap();
        ledger.log(
            parameters.0,
            "tee.params.market",
            json!({"market":market}),
            None,
        );
    }

    /// B §3: the Book of a market whose buyers paid twice the offers' price in the last 24 hours.
    fn pay_twice_the_price(&self) {
        let mut ledger = self.ledger();
        let hour = u64::from(ledger.time / 3600);
        let book = k1::book(&self.market, &model_name(), 0).0;
        let state = &mut ledger.accounts.get_mut(&book).unwrap().state;
        let mut kept = BookState::from_bytes(&state[1..]).unwrap();
        let totals = HourTotals {
            keys: vec![tee_market_api::KeyTotal {
                key: tee_miner_provider_api::prices::key(0, 0, 0),
                count: 1_000_000,
                paid: 2_000_000_000_000,
            }],
            n: 1,
            k: 2_000_000_000_000,
            effective_length: 1_000_000,
            class: SellerClass::Multiple,
        };
        // The contract keeps the hours; what they give together follows from them.
        kept.boosts = BookBoosts {
            first_paid: Some(0),
            hour,
            buckets: vec![HourBucket {
                hour: hour - 1,
                totals: totals.clone(),
            }],
            snapshot: totals,
            ..BookBoosts::default()
        };
        state.truncate(1);
        encode_snapshot_indexed(&kept, state);
    }

    /// W3: the verifier's answer for a miner with these keys.
    fn register(&self, miner: &SigningKey, tls: [u8; 32]) {
        let miner_pubkey = miner.verifying_key().to_bytes();
        let expires_at = u64::from(self.ledger().time) + 30 * 86_400;
        let tee = TeeResult {
            platform: platform::SNP,
            hw_identity: [0x51; 32],
            release_id: [0x52; 32],
            miner_pubkey,
            collateral_expires_at: expires_at,
            wallet_ed25519: Some(wallet_key()),
            tls_spki_sha256: Some(tls),
        };
        let mut binding = OwnerBinding {
            network: self.market.gosh,
            owner_contract: self.wallet(),
            owner_pubkey: wallet_key(),
            miner_pubkey,
            nonce: [0x43; 32],
            owner_sig: [0; 64],
            miner_sig: [0; 64],
        };
        let digest: [u8; 32] = Sha256::digest(binding.preimage()).into();
        binding.miner_sig = miner.sign(&digest).to_bytes();
        let body = common::wire::verified_body(
            &common::wire::tee_json(&tee, &[0x51; 64], b"vcek", b"UpToDate"),
            &self.wallet(),
            &binding,
            &digest,
            evidence::VLEK,
            expires_at,
            1,
        );
        let verifier = k1::verifier(&self.market, platform::SNP).unwrap();
        let from = Caller::Internal(native(verifier));
        self.ledger()
            .message(from, self.wallet(), method::TEE_VERIFIED, body, 0);
    }
}

/// What an idle seller did and earned.
#[derive(Debug, PartialEq)]
struct Idle {
    /// The seconds that Boosts credited to the wallet.
    seconds: u64,
    sells: usize,
    probes: u64,
}

/// A seller of `endpoints`, each admitted by a vote, that has no deal in the seconds `time` after
/// the start of an hour; `restarted` seconds after it the seller program starts again, and
/// `removed` seconds after it a vote removes the endpoints.
async fn idle(
    endpoints: usize,
    paid: bool,
    time: std::ops::RangeInclusive<u32>,
    restarted: Option<u32>,
    removed: Option<u32>,
) -> Idle {
    let endpoints: Vec<String> = (0..endpoints)
        .map(|i| format!("https://p{i}.example/v1"))
        .collect();
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    let reward = RewardConfig {
        reward_adjustment: 1_000_000_000_000,
        ..RewardConfig::genesis(snp::NOW as u32)
    };
    net.govern(method::ROOT_SET_PARAMS, reward.to_body());
    net.govern(
        method::ROOT_SET_BOOSTS_CODES,
        vec![wallet::boosts_code().selected_code_id].to_body(),
    );
    net.advance(0, 0).await;
    let fees = 20 * PROPOSAL_CREATION_FEE;
    net.fund(net.wallet(), SHELL_CURRENCY_ID, fees);
    let mut votes = Vec::new();
    for endpoint in &endpoints {
        votes.push(client.propose(endpoint, true, 10 * NACKL).await.unwrap());
    }
    net.advance(1_000, VOTE_PERIOD_S).await;
    for vote in votes {
        assert!(client.finalize_vote(vote).await.unwrap());
    }
    net.advance(1_000, 1_000).await;
    let mut removals = Vec::new();
    if removed.is_some() {
        for endpoint in &endpoints {
            let id = client.propose(endpoint, false, 10 * NACKL).await.unwrap();
            let proposed = net.events("tee.mining_root.proposal").pop().unwrap();
            assert_eq!(proposed["id"], id);
            let proposal = hex::decode(proposed["proposal"].as_str().unwrap()).unwrap();
            let proposal: [u8; 64] = proposal.try_into().unwrap();
            removals.push(proposal);
        }
        net.advance(1_000, VOTE_PERIOD_S).await;
    }
    drop(client);

    net.publish_market();
    let hour = (net.ledger().time / 3600 + 1) * 3600;
    net.ledger().time = hour + time.start();
    let probed = u64::from(hour + time.start());
    let pairs = endpoints.iter().map(|url| {
        let pair = json!({"prices":[1_000_000, 1_000_000, 1_000_000],"deals":1,
            "context_length":CONTEXT_LENGTH});
        (url.clone(), pair)
    });
    let pairs: serde_json::Map<_, _> = pairs.collect();
    let miner = Arc::new(Tool {
        net: net.clone(),
        sign: SigningKey::from_bytes(&[0x12; 32]),
        config: json!({"address":"seller.invalid:8701","cache_key":hex::encode([0x41; 32]),
            "models":{MODEL:pairs}}),
        state: Mutex::default(),
        probed: Mutex::new(endpoints.iter().map(|url| (url.clone(), probed)).collect()),
        probes: AtomicU64::new(0),
    });
    static SOCKET: AtomicU64 = AtomicU64::new(0);
    let number = SOCKET.fetch_add(1, SeqCst);
    let name = format!("tee-{}-{number}", std::process::id());
    let socket = std::env::temp_dir().join(name);
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let router = Router::new().fallback(tool).with_state(miner.clone());
    let serving = tokio::spawn(async move { axum::serve(listener, router).await });

    let mut runtime = started(&net, &socket).await;
    let tls = TlsIdentity::load(socket.clone()).await.unwrap().0;
    net.register(&miner.sign, tls.spki_sha256());
    for at in time.step_by(STEP) {
        net.ledger().time = hour + at;
        net.ledger().height += 3 * STEP as u32;
        if paid {
            net.pay_twice_the_price();
        }
        if restarted == Some(at) {
            drop(runtime);
            runtime = started(&net, &socket).await;
        }
        if removed == Some(at) {
            for proposal in &removals {
                let call = WalletCall {
                    to: *proposal,
                    method: "mining_vote.finalize".into(),
                    body: json!({"bytes": ""}),
                    value: FINALIZE_FUNDING,
                };
                let nonce = net.ledger().nonce + 1;
                let _ = net.wallet_send(&wallet_key(), nonce, call).await;
            }
        }
        // Two views without a message: the seller has nothing more to do in this block.
        let mut quiet = 0;
        while quiet < 2 {
            let waits = net.ledger().queue.is_empty();
            quiet = if waits { quiet + 1 } else { 0 };
            net.news.notify_one();
            let _ = answer(runtime.refresh()).await;
        }
    }
    serving.abort();
    std::fs::remove_file(&socket).unwrap();
    let changes = 1 + usize::from(removed.is_some());
    let admissions = net.events("tee.provider.admission").len();
    assert_eq!(admissions, changes * endpoints.len());
    let seconds = |event: &Value| event["seconds"].as_str().unwrap().parse::<u64>().unwrap();
    Idle {
        seconds: net.events("tee.boosts.credited").iter().map(seconds).sum(),
        sells: net.events("tee.offer.stored").len(),
        probes: miner.probes.load(SeqCst),
    }
}

/// The seller program at its start; it reads the chain from its first event.
async fn started(net: &Arc<Net>, socket: &std::path::Path) -> Arc<Runtime> {
    let (market, wallet_address) = (net.market, net.wallet().0);
    let seller = move |tls_spki_sha256, wallet, miner| {
        let identities = Identities {
            wallet,
            wallet_address,
            miner,
            tls_spki_sha256,
            parameters: k1::parameters(&market).0,
            verifier: k1::verifier(&market, platform::SNP).unwrap().0,
            book: Arc::new(move |model: &str, method: u64| {
                assert_eq!((model, method), (MODEL, 0));
                Some(k1::book(&market, &model_name(), 0).0)
            }),
            releases: [0x27; 64],
            platform: "snp".into(),
        };
        tee_seller::Seller::new(identities, Fees::market())
    };
    net.ledger().given = 0;
    net.news.notify_one();
    let clock = Arc::new(NetClock(net.clone()));
    let runtime = Runtime::start(socket.into(), net.clone(), seller, clock);
    answer(runtime).await.unwrap()
}

/// B §2: "Requalify/renew at benchmark boundary if necessary": a wallet that is idle for 25 hours
/// earns every second up to the last boundary with one renewal an hour, and needs no more probes
/// than at half lifetime. Where buyers paid nothing no version earns, and each is renewed at half
/// lifetime (M P8).
#[tokio::test]
async fn b2_an_idle_wallet_earns_each_second_with_one_renewal_an_hour() {
    let idle_day = |paid| idle(1, paid, 300..=90_000, None, None);
    let earned = Idle {
        seconds: 89_700,
        sells: 1 + 25,
        probes: 8,
    };
    assert_eq!(idle_day(true).await, earned);
    let unpaid = Idle {
        seconds: 0,
        sells: 1 + 8,
        probes: 8,
    };
    assert_eq!(idle_day(false).await, unpaid);
}

/// B §2: "at most once per wallet irrespective of the number of offers": ten idle pairs earn the
/// same seconds with the same one renewal an hour; the others wait for their half lifetime. A
/// restart withdraws and sells each pair once (M P8), and then one of them is renewed each hour.
#[tokio::test]
async fn b2_ten_idle_pairs_renew_one_version_an_hour_also_after_a_restart() {
    let hours = Idle {
        seconds: 6 * 3_600,
        // The first versions, six hours, and two half lifetimes of the nine others.
        sells: 10 + 6 + 2 * 9,
        probes: 20,
    };
    assert_eq!(idle(10, true, 0..=21_600, None, None).await, hours);
    let restarted = Idle {
        // The half hour before the restart has no renewal that claims it.
        seconds: 6 * 3_600 - 1_800,
        // Three hours and one half lifetime of the others, then all again and three hours.
        sells: 10 + 3 + 9 + 10 + 3,
        probes: 10,
    };
    assert_eq!(
        idle(10, true, 0..=21_600, Some(12_600), None).await,
        restarted
    );
}

/// B §§2, 5: a vote removes the provider within the second hour of an idle day. The renewal still
/// names the whole interval, and Boosts credits it up to the removal.
#[tokio::test]
async fn b2_an_idle_interval_is_credited_up_to_the_removal_of_its_provider() {
    let removed = idle(1, true, 0..=14_400, None, Some(5_000)).await;
    assert_eq!(removed.seconds, 5_000);
}

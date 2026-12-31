//! T section 11 item 3 and `TEE_Market.md`, introduction: where the buyer client and the seller's
//! client read and send; GOSH Sandbox section 5: what a purchase that went out carries.
use super::*;
use avm_message_codec::{
    external_signed_payload_hash, message_hash, parse_message_view, MessageView,
};
use base64::Engine;
use ed25519_dalek::{SigningKey, Verifier};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tee_buyer::sdk::Client;
use tee_seller::{k1, Fees};
use tee_seller_client::{sdk as seller_sdk, Answer, OperatorApi, Seller, Vendor};

const PACKAGES: k1::PackageIds = k1::PackageIds::fresh([7; 352]);
const GOSH: [u8; 32] = [8; 32];
const SEED: [u8; 32] = [3; 32];
const NOW: u64 = 1_700_000_000;

/// A local HTTPS origin and the root that certifies it.
async fn https(app: axum::Router) -> (String, Vec<u8>) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root = identity.cert.der().to_vec();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.der().clone()], key.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (format!("https://localhost:{port}"), root)
}

/// The Block Manager that the user set, which counts its reads; with `moved` it sends each
/// reader to that other origin.
async fn origin(moved: Option<String>) -> (String, Vec<u8>, Arc<AtomicUsize>) {
    use axum::response::IntoResponse;
    let reads = Arc::new(AtomicUsize::new(0));
    let seen = reads.clone();
    let answer = move |axum::extract::Json(request): axum::extract::Json<Value>| {
        seen.fetch_add(1, SeqCst);
        let vars = &request["variables"];
        let blockchain = if vars["hash"].is_string() {
            json!({"block": {}})
        } else if vars.get("account").or(vars.get("account0")).is_none() {
            json!({"blocks": {"edges": [{"node": {"gen_utime": NOW, "height": 1, "seq_no": 1}}]}})
        } else {
            super::each_events(&request, |query, _| {
                // 3.1: a Book counts only with its first event, that of its own deploy.
                if query.contains("first: 1)") {
                    let init = json!({"chain_order": "0", "event_name": "avm.account.init"});
                    return json!({"edges": [{"node": init}]});
                }
                json!({"edges": [], "pageInfo": {"endCursor": null, "hasNextPage": false}})
            })
        };
        let answer = match &moved {
            Some(moved) => (
                http::StatusCode::TEMPORARY_REDIRECT,
                [("location", format!("{moved}/graphql"))],
            )
                .into_response(),
            None => {
                axum::response::Json(json!({"data": {"blockchain": blockchain}})).into_response()
            }
        };
        async move { answer }
    };
    let app = funded_manager(true).route("/graphql", axum::routing::post(answer));
    let (url, root) = https(app).await;
    (url, root, reads)
}

/// Another origin of the network, which counts the connections that reach it.
async fn elsewhere() -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let reached = Arc::new(AtomicUsize::new(0));
    let seen = reached.clone();
    tokio::spawn(async move {
        loop {
            let _connection = listener.accept().await.unwrap();
            seen.fetch_add(1, SeqCst);
        }
    });
    (url, reached)
}

#[path = "../../../tee-seller/tests/support/client_node.rs"]
mod client_node;

/// The buyer uses the signed network message even without an SDK executable.
fn settings(block_manager: String, root: Vec<u8>, node: String) -> Settings {
    Settings {
        block_managers: vec![block_manager],
        roots: vec![root],
        block_production_ms: 20,
        nodes: vec![node],
        sdk: "/missing".into(),
        wasmtime_profile: "/profile".into(),
        network_id: Some([5; 32]),
        wallet_acab: "/acab".into(),
        key_dir: "/missing".into(),
        gosh: GOSH,
        packages: PACKAGES,
        book: BookArtifacts {
            wasm: "/wasm".into(),
            acab: "/acab".into(),
            descriptor: "/descriptor".into(),
        },
        verifiers: Vec::new(),
    }
}

pub(super) fn wallet() -> [u8; 64] {
    k1::wallet(
        &PACKAGES,
        &GOSH,
        &tee_market_api::wallet_account::multisig_identity(
            tee_market_api::Address([3; 64]),
            &[5; 32],
            false,
        ),
    )
}

pub(super) fn wallet_state() -> Vec<u8> {
    let market = tee_market_api::k1::shared_from_init(&GOSH, PACKAGES.as_ref()).unwrap();
    let seed = SEED;
    use tee_market_api::{
        wallet_account::{MultisigAuthority, WalletAccount},
        Address, Encode,
    };
    let owner = Address([3; 64]);
    let state = tee_market_api::WalletState {
        shared: market,
        key: tee_market_api::wallet_account::multisig_identity(owner, &[5; 32], false),
        nonce: 0,
        registration: None,
        machine: None,
        proven_hw: None,
        module: None,
        boosts_at: 0,
        boosts_portions: [0; 3],
        boosts_epoch: 0,
        boosts_offers: 0,
        boosts_deals: 0,
        boosts_counts_due: false,
        boosts_purchase_receipts: 0,
        pending_deployment: None,
        paid_deployment: None,
        migrate_boosts: false,
    };

    let operational_key = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    WalletAccount::MultisigWallet(
        Box::new(state),
        MultisigAuthority {
            owner,
            deployment_nonce: [5; 32],
            operational_key,
            registration_current: false,
            key_generation: 1,
            module_current: false,
        },
    )
    .to_bytes()
}

/// No miner answers, and no evidence is asked. It tells when the miner was asked.
#[derive(Default)]
struct Nobody(tokio::sync::Notify);

#[async_trait]
impl OperatorApi for Nobody {
    async fn request(
        &self,
        _: std::net::SocketAddr,
        _: http::Method,
        _: &str,
        _: Option<&Value>,
    ) -> Result<Answer, String> {
        self.0.notify_one();
        Err("no miner".into())
    }
}

#[async_trait]
impl Vendor for Nobody {
    async fn collateral(
        &self,
        _: &tee_miner_verifier::EvidenceEnvelope,
    ) -> Result<tee_miner_verifier::Collateral, tee_seller_client::Failure> {
        unreachable!("no evidence was read")
    }
}

/// The seller's client over `chain`, until it asks its miner.
async fn start_seller(chain: Arc<NetworkChain>) {
    let policy = include_bytes!("../../../tee-miner/qualification-policy.json");
    let config = seller_sdk::Config {
        seller: Seller {
            wallet: wallet(),
            wallet_key: hex::encode(SEED).into_bytes().into(),
            verifier: [0x51; 64],
            releases: [0x52; 64],
            nitro: [0x53; 64],
            operator: [0x54; 32],
            order: 1,
            models: json!({ MODEL: {} }),
            address: Some("192.0.2.1:8700".parse().unwrap()),
            verifier_wasm: None,
        },
        network: [5; 32],
        owner: ed25519_dalek::SigningKey::from_bytes(&[4; 32]),
        policy: serde_json::from_slice(policy).unwrap(),
        sandbox: None,
        restore: None,
        last_seq: 0,
        credentials: Default::default(),
        on_bound: None,
    };
    let nobody = Arc::new(Nobody::default());
    let (vendor, api) = (nobody.clone(), nobody.clone());
    tokio::select! {
        _ = seller_sdk::SellerClient::connect(config, chain, vendor, api) => {
            panic!("a start without the evidence of the miner")
        }
        () = nobody.0.notified() => (),
    }
}

/// `TEE_Market.md`, introduction: the buyer client and the seller's client read the chain's events
/// only from the one Block Manager that their user set: no read reaches the network's node or the
/// origin to which that Block Manager refers its reader.
#[tokio::test]
async fn both_clients_read_only_from_the_block_manager_of_their_user() {
    for moved in [false, true] {
        for buyer in [true, false] {
            let (other, reached) = elsewhere().await;
            let (url, root, reads) = origin(moved.then(|| other.clone())).await;
            let settings = settings(url, root, other);
            if buyer {
                let chain = NetworkChain::client(settings, &[], &[]).unwrap();
                let disk = tempfile::tempdir().unwrap();
                let disk = disk.path().into();
                let chain = Arc::new(chain);
                let client = Client::connect_with_seed(
                    chain,
                    &SEED,
                    wallet(),
                    PACKAGES,
                    GOSH,
                    Fees::market(),
                    disk,
                )
                .await
                .unwrap();
                assert_eq!(client.offers(MODEL).await.available, !moved);
            } else {
                let chain = NetworkChain::client(settings, &[], &[]).unwrap();
                let started = start_seller(Arc::new(chain));
                if moved {
                    // A redirect is no answer: the seller goes on asking its Block Manager.
                    let asked = async {
                        while reads.load(SeqCst) < 10 {
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                    };
                    tokio::select! {
                        () = started => panic!("a start without one answer"),
                        () = asked => (),
                    }
                } else {
                    started.await;
                }
            }
            let case = format!("moved: {moved}, buyer: {buyer}");
            assert!(reads.load(SeqCst) > 0, "{case}");
            assert_eq!(reached.load(SeqCst), 0, "{case}");
        }
    }
}

/// T section 11 item 3: the buyer client sends its message through the network node at which the
/// AVM SDK starts, as the seller program does, and only its events come from the Block Manager.
#[tokio::test]
async fn t11_3_the_buyers_send_goes_through_the_sdk_to_the_node() {
    let (node, served) = client_node::node(vec![client_node::Answer::Of(consumed)]);
    let (url, root, _) = origin(None).await;
    let settings = settings(url, root, node);
    let chain = NetworkChain::client(settings, &[], &[]).unwrap();
    let buyer =
        tee_buyer::network::NetworkWallet::from_seed(Arc::new(chain), &SEED, wallet()).unwrap();
    let sent = buyer.send(BOOK, "market.order", vec![1, 2, 3], 100).await;
    let Sent::Unknown(Some(nonce)) = sent else {
        panic!("{sent:?}");
    };
    let request = &served.join().unwrap()[0].1;
    let (message, signed, _) = purchase_message(request);
    let id = tee_seller::method_id("market.order");
    let body = tee_seller::send_body(&BOOK, id, 100, 4 * tee_market_api::FEE_UNIT, &[1, 2, 3]);
    assert_eq!(signed, body);
    assert_eq!(
        message[8..16],
        tee_seller::method_id("wallet.send").to_le_bytes()
    );
    assert_eq!(
        message[16..32],
        tee_market_api::wallet_send_fuel(&body[4..]).to_le_bytes()
    );
    assert_eq!(message[32..40], nonce.to_le_bytes());
    assert_eq!(message[40..44], ((nonce / 1000) as u32).to_le_bytes());
    let expiry = u32::try_from(tee_seller::expire_at(nonce / 1000 * 1000)).unwrap();
    assert_eq!(message[44..48], expiry.to_le_bytes());
    assert_eq!(message[48..112], wallet());
}

/// The external message that a request carries to the node, after the check of its signature: its
/// deploy flag, method, FUEL reserve, nonce, times and destination in their canonical places, its
/// body and its hash.
fn purchase_message(request: &str) -> (Vec<u8>, Vec<u8>, String) {
    let request: Value = serde_json::from_str(request).unwrap();
    let body = request[0]["body"].as_str().unwrap();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap();
    let mut config = avm_config::network_execution_config([0; 32]);
    config.system.network_id = [5; 32];
    let message = parse_message_view(&bytes, &config).unwrap();
    let hash = hex::encode(message_hash(&message));
    let MessageView::External(view) = message else {
        panic!("an external message")
    };
    let digest = external_signed_payload_hash(&view, &config);
    let key = SigningKey::from_bytes(&SEED).verifying_key();
    let signature = bytes.last_chunk::<64>().unwrap();
    key.verify(&digest, &signature.into()).unwrap();
    assert_eq!(bytes[112..144], key.to_bytes());
    (bytes[..112].to_vec(), view.body().to_vec(), hash)
}

fn consumed(request: &str) -> Value {
    let (_, _, hash) = purchase_message(request);
    json!({"result":{"message_hash":hash,"status":"consumed"},"error":null})
}

/// SEC-19, GOSH Sandbox section 5: the buyer's own total is what its purchases carry in the
/// messages that the AVM SDK signs, opened here field by field: the recipient, the method, the one
/// SHELL amount and the FUEL reserve. A send that is no purchase carries its value outside the
/// total.
#[tokio::test]
async fn sec19_the_authorized_spend_is_the_value_of_the_signed_purchases() {
    let (url, root, _) = origin(None).await;
    // Each next send checks the node of the previous submission first.
    let sends = client_node::Answer::Of(consumed);
    let status = client_node::Answer::Json(404, json!({"result":null,"error":null}));
    let (node, served) = client_node::node(vec![
        sends.clone(),
        status.clone(),
        sends.clone(),
        status,
        sends,
    ]);
    let settings = settings(url, root, node);
    let chain = NetworkChain::client(settings, &[], &[]).unwrap();
    let native =
        tee_buyer::network::NetworkWallet::from_seed(Arc::new(chain), &SEED, wallet()).unwrap();
    let gate = Arc::new(Gate::default());
    gate.open();
    let funds = Arc::new(Balance(Mutex::new(Some(1_000))));
    let buyer = PolicyWallet::new(Arc::new(native), &policy(), funds, gate);
    let mut purchased = 0;
    let calls = [
        ("market.order", 300, true, 4 * tee_market_api::FEE_UNIT),
        ("stream.close", 50, false, tee_market_api::FUEL),
        ("market.next", 40, true, tee_market_api::FUEL),
    ];
    for (method, value, purchase, _) in calls {
        buyer.send(BOOK, method, vec![9], value).await;
        purchased += if purchase { value } else { 0 };
        assert_eq!(buyer.spent(), purchased, "{method}");
    }
    let requests = served.join().unwrap();
    let requests: Vec<_> = requests
        .iter()
        .filter(|(what, _)| what.starts_with("POST "))
        .collect();
    assert_eq!(requests.len(), 3);
    for ((_, request), (method, value, _, reserve)) in requests.iter().zip(calls) {
        let (_, body, _) = purchase_message(request);
        let body = &body[4..];
        assert_eq!(body[..64], BOOK);
        assert_eq!(body[64..72], tee_seller::method_id(method).to_le_bytes());
        // One amount, of SHELL.
        assert_eq!(body[72..80], [1, 0, 0, 0, 2, 0, 0, 0]);
        let carried = u128::from_le_bytes(body[80..96].try_into().unwrap());
        assert_eq!(carried, value, "{method}");
        assert_eq!(body[96..112], reserve.to_le_bytes(), "{method}");
    }
    assert_eq!(purchased, 340);
}

/// GOSH Sandbox section 5: at the cap a newly proposed purchase is refused, and the purchase that
/// was authorized before with the same amount goes out. The order of the whole cap is held at its
/// native send while a `market.next` of the same amount is proposed.
#[tokio::test]
async fn s5_at_the_cap_the_authorized_purchase_goes_out_and_an_equal_new_one_does_not() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let (seen, mut events) = tokio::sync::mpsc::unbounded_channel();
    let held = Arc::new(Held {
        chain: Chain::default(),
        seen,
        open: tokio::sync::Semaphore::new(0),
    });
    let gate = Arc::new(Gate::default());
    gate.open();
    let funds = Arc::new(Balance(Mutex::new(Some(1_000))));
    let wallet = Arc::new(PolicyWallet::new(held.clone(), &p, funds, gate));
    let authorized = tokio::spawn({
        let wallet = wallet.clone();
        async move { wallet.send(BOOK, "market.order", Vec::new(), 100).await }
    });
    assert_eq!(events.recv().await, Some("send"));
    tokio::select! {
        fresh = wallet.send(BOOK, "market.next", Vec::new(), 100) => {
            assert_eq!(fresh, Sent::Refused);
        }
        _ = events.recv() => panic!("the new purchase reached the native wallet"),
    }
    assert_eq!((held.chain.sends(), wallet.spent()), (0, 100));
    held.open.add_permits(1);
    assert_eq!(authorized.await.unwrap(), Sent::Unknown(Some(1)));
    let sent = held.chain.sent.lock().unwrap().clone();
    assert_eq!(sent, [("market.order".to_owned(), 100)]);
    assert_eq!(wallet.spent(), 100);
}

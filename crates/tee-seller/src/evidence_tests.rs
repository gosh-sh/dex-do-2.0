//! X6, X6.2 on the seller's buyer transport, with a test-only Unix miner:
//! `Tee-Evidence-Sig` on this connection, the qualification forward with the
//! connection binding, the protected `/v1/infer` headers and the receipt
//! package custody until the buyer's acknowledgement.
use super::*;
use crate::state::{
    offer_tests::{
        admitted_pair_offer_at, admitted_pair_since, genuine_evidence, TEE_ENDPOINT, TEE_MODEL,
    },
    support::*,
};
use axum::{
    extract::State,
    routing::{get, post, put},
    Json, Router,
};
use ed25519_dalek::{Signer as _, SigningKey as BuyerKey};
use sandbox_records::protected::{
    AppraisalTime, Qualification, QualificationAnswer, VerifiedEvidence, PACKAGE_BOUND,
};
use std::sync::atomic::{AtomicBool, AtomicU64};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
};

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[derive(Default)]
struct Node {
    /// The second in which the chain stands still; 0: it goes with the clock of the host.
    second: AtomicU64,
    wallet_funds: Mutex<Option<u128>>,
    events: Mutex<Vec<Event>>,
    calls: Mutex<Vec<WalletCall>>,
    reads: AtomicUsize,
    network: Mutex<Option<[u8; 32]>>,
    /// G8, X1: the native balance of each stream.
    balances: NativeBalances,
}

impl Node {
    fn now(&self) -> u64 {
        match self.second.load(Ordering::SeqCst) {
            0 => unix_now(),
            second => second,
        }
    }
}

#[async_trait]
impl Chain for Node {
    async fn wallet_binding(&self, _: [u8; 64]) -> Result<([u8; 32], Option<[u8; 32]>), String> {
        Ok((WALLET, Some(WALLET)))
    }
    fn wallet_public_key(&self, _: &[u8]) -> Result<[u8; 32], String> {
        Ok(WALLET)
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        *self.network.lock().unwrap()
    }
    async fn next_events(&self) -> Result<ChainUpdate, String> {
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        let events = next_block(events).await;
        self.balances.apply(&events);
        let reads = self.reads.fetch_add(1, Ordering::SeqCst) as u64;
        Ok(ChainUpdate {
            events,
            block_time_ms: self.now() * 1000 + reads.min(999),
        })
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.balances.of(&stream)
    }
    async fn wallet_balance(&self, _: [u8; 64]) -> Option<u128> {
        *self.wallet_funds.lock().unwrap()
    }
    async fn wallet_send(
        &self,
        _: &[u8],
        _: u64,
        call: WalletCall,
    ) -> Result<(), crate::SendError> {
        self.calls.lock().unwrap().push(call);
        Ok(())
    }
}

/// The core's answer to the forwarded input of `/v1/sandbox/qualify`.
type CoreAnswer = Box<dyn Fn(&Value) -> String + Send>;

#[derive(Default)]
struct Miner {
    invoice_signatures: AtomicUsize,
    status: Mutex<Value>,
    /// The fixture answer without one.
    qualify_answer: Mutex<Option<CoreAnswer>>,
    qualify_inputs: Mutex<Vec<Value>>,
    /// The tool connection of each `/v1/sandbox/qualify`, alive while open.
    qualify_connections: Mutex<Vec<std::sync::Weak<()>>>,
    infer_headers: Mutex<Vec<http::HeaderMap>>,
    /// Held by a test, it holds back the answer of `/v1/infer`.
    infer_gate: tokio::sync::Mutex<()>,
    deletes: AtomicUsize,
    /// The core's receipt handoff is complete.
    complete: AtomicBool,
    /// The core refuses each request as busy (T §10.6, step 2).
    busy: AtomicBool,
}

/// One accepted tool connection: the server drops it when the connection ends.
#[derive(Clone)]
struct ToolConnection(Arc<()>);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, UnixListener>>
    for ToolConnection
{
    fn connect_info(_: axum::serve::IncomingStream<'_, UnixListener>) -> Self {
        Self(Arc::new(()))
    }
}

impl Miner {
    /// The tool connections of the qualifications that are still open.
    fn qualify_connections_open(&self) -> usize {
        let connections = self.qualify_connections.lock().unwrap();
        connections.iter().filter(|c| c.strong_count() > 0).count()
    }
}

const BINDING: &str = r#"{"domain":"gosh-sandbox/inference-qualification"}"#;

fn qualification_hash() -> [u8; 32] {
    Sha256::digest(BINDING.as_bytes()).into()
}

fn envelope(payload: Value) -> Value {
    let bytes = serde_json::to_vec(&payload).unwrap();
    let mut pre = b"tee-miner/v1/receipt\0".to_vec();
    pre.extend_from_slice(&bytes);
    json!({"payload":STANDARD.encode(bytes),
        "sig":hex::encode(ed25519_dalek::SigningKey::from_bytes(&MINER_SEED).sign(&Sha256::digest(pre)).to_bytes())})
}

/// The fixed time of the native receipt fixture, so that its package bytes
/// and their hash stay the same for the whole test.
fn native(n: u64) -> Vec<u8> {
    native_ended(n, 1)
}

fn native_ended(n: u64, status: u8) -> Vec<u8> {
    static AT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let now = *AT.get_or_init(unix_now);
    serde_json::to_vec(&envelope(json!({"v":1,"type":"receipt","signer":hex::encode(miner_key()),
        "request_id":hex::encode([0x71;16]),"tool":"seller","context":hex::encode(context(STREAM,n)),
        "profile":PROVIDER,"model":MODEL,"model_reported":"provider/model","upstream_id":"fixture",
        "http_status":200,"stream":true,"complete":true,"ended_by_seller":false,"certified":status == 1,
        "input_tokens":10,"cached_tokens":0,"output_tokens":5,"usage":null,"provenance":null,
        "request_sha256":hex::encode([0;32]),"response_sha256":hex::encode([0;32]),
        "started_at":now*1000,"first_token_at":now*1000,"finished_at":now*1000,
        "certificate":certificate(STREAM,n,status)})))
    .unwrap()
}

fn package(n: u64) -> Vec<u8> {
    format!(
        r#"{{"evidence":"00","native_receipt":"{}","protected":{{}},"provider_receipt":null,"qualification":{BINDING},"qualification_signature":"00","signature":"00"}}"#,
        hex::encode(native(n))
    )
    .into_bytes()
}

struct Harness {
    _temporary: SocketDirectory,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    miner: Arc<Miner>,
    node: Arc<Node>,
    address: std::net::SocketAddr,
    runtime: Arc<Runtime>,
    cert: Vec<u8>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Harness {
    async fn start() -> Self {
        Self::start_with_state(None, 0).await
    }

    async fn start_with_state(snapshot: Option<&Value>, second: u64) -> Self {
        let temporary = socket_directory();
        let tls = TlsIdentity::generate().unwrap();
        let hash = tls.spki_sha256();
        let cert = tls.certificate_der();
        let mut status = status(256, 4, true);
        status["tool_data"] = json!({"seller":{"wallet":1,"config":2}});
        let miner = Arc::new(Miner {
            status: Mutex::new(status),
            ..Miner::default()
        });
        let router = Router::new().route("/v1/invoice",post(|State(s): State<Arc<Miner>>, body: axum::body::Bytes| async move {
            s.invoice_signatures.fetch_add(1, Ordering::SeqCst);
            invoice_signer(body).await
        }))
            .route(
                "/v1/status",
                get(|State(s): State<Arc<Miner>>| async move {
                    Json(s.status.lock().unwrap().clone())
                }),
            )
            .route(
                "/v1/tool/data/wallet",
                get(|headers: http::HeaderMap| async move {
                    wait_for_newer(&headers, 1).await;
                    Response::builder()
                        .header("Miner-Seq", "1")
                        .body(axum::body::Body::from([&WALLET[..],b"LOCAL TEST-ONLY WALLET FORMAT"].concat()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/data/config",
                get(|headers: http::HeaderMap| async move {
                    wait_for_newer(&headers, 2).await;
                    Response::builder()
                        .header("Miner-Seq", "2")
                        .body(axum::body::Body::from(serde_json::to_vec(&config()).unwrap()))
                        .unwrap()
                }),
            )
            .route(
                "/v1/tool/keys/{purpose}",
                put(
                    |State(s): State<Arc<Miner>>,
                     axum::extract::Path(purpose): axum::extract::Path<String>,
                     Json(value): Json<Value>| async move {
                        s.status.lock().unwrap()["key_manifest"]["tools"]["seller"][purpose] =
                            value["value"].clone();
                        Json(json!({"key_manifest_hash":hex::encode([0;32])}))
                    },
                ),
            )
            .route(
                "/v1/tool/admitted",
                put(|Json(body): Json<Value>| async move { Json(admitted_answer(&body)) }),
            )
            .route("/v1/tool/state", put(|| async { Json(json!({})) }))
            .route(
                "/v1/offer",
                post(|| async {
                    Json(json!({"signed_at":unix_now(),"offer_sig":hex::encode([0;64])}))
                }),
            )
            .route("/v1/handover", post(|| async { Json(handover()) }))
            .route(
                "/v1/attest",
                post(|| async { Json(json!({"evidence":"LOCAL DUMMY ONLY"})) }),
            )
            .route(
                "/v1/sandbox/qualify",
                post(|State(s): State<Arc<Miner>>,
                      connection: axum::extract::ConnectInfo<ToolConnection>,
                      Json(input): Json<Value>| async move {
                    let connection = Arc::downgrade(&connection.0 .0);
                    s.qualify_connections.lock().unwrap().push(connection);
                    let answer = match &*s.qualify_answer.lock().unwrap() {
                        Some(answer) => answer(&input),
                        None => {
                            format!(r#"{{"binding":{BINDING},"evidence":"00","signature":"00"}}"#)
                        }
                    };
                    s.qualify_inputs.lock().unwrap().push(input);
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(answer))
                        .unwrap()
                }),
            )
            .route(
                "/v1/infer",
                post(|State(s): State<Arc<Miner>>, headers: http::HeaderMap| async move {
                    s.infer_headers.lock().unwrap().push(headers);
                    drop(s.infer_gate.lock().await);
                    let answer =
                        Response::builder().header("miner-request-id", hex::encode([0x71; 16]));
                    if s.busy.load(Ordering::SeqCst) {
                        let metadata = json!({"certificate":certificate(STREAM, 1, 3)});
                        let error = json!({"code":"busy","message":"-","metadata":metadata});
                        return answer
                            .status(429)
                            .header("content-type", "application/json")
                            .body(axum::body::Body::from(json!({"error":error}).to_string()))
                            .unwrap();
                    }
                    answer
                        .header("content-type", "text/event-stream")
                        .body(axum::body::Body::from(
                            "data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\ndata: [DONE]\n\n",
                        ))
                        .unwrap()
                }),
            )
            .route(
                "/v1/receipts/{id}",
                get(|State(s): State<Arc<Miner>>| async move {
                    let body = if s.busy.load(Ordering::SeqCst) {
                        native_ended(1, 3)
                    } else if s.complete.load(Ordering::SeqCst) {
                        package(1)
                    } else {
                        format!(
                            r#"{{"native_receipt":"{}","protected_status":"incomplete"}}"#,
                            hex::encode(native(1))
                        )
                        .into_bytes()
                    };
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(body))
                        .unwrap()
                })
                .delete(|State(s): State<Arc<Miner>>| async move {
                    s.deletes.fetch_add(1, Ordering::SeqCst);
                    Json(json!({}))
                }),
            )
            .with_state(miner.clone());
        let socket = temporary.path().join("miner.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let mut tasks = vec![tokio::spawn(async move {
            let service = router.into_make_service_with_connect_info::<ToolConnection>();
            axum::serve(listener, service).await.unwrap();
        })];
        let mut seller = Seller::new(
            crate::Identities {
                wallet: WALLET,
                wallet_address: SELLER_WALLET,
                miner: miner_key(),
                tls_spki_sha256: hash,
                parameters: PARAMETERS,
                verifier: VERIFIER,
                book: books(&[(MODEL, BOOK)]),
                releases: RELEASES,
                platform: "tdx".into(),
            },
            crate::Fees {
                rent_per_day: RENT_PER_DAY,
                payout: 3,
                invoice_report: 0,
                work: 0,
                deploy: DEPLOY_FEE,
            },
        )
        .unwrap();
        if let Some(state) = snapshot {
            seller.restore_state(state).unwrap();
        }
        let node = Arc::new(Node {
            second: second.into(),
            ..Node::default()
        });
        let event = |source: [u8; 64], name: &str, data: Value| {
            static NEXT: AtomicUsize = AtomicUsize::new(1);
            Event {
                chain_order: String::new(),
                id: NEXT.fetch_add(1, Ordering::SeqCst).to_be_bytes().to_vec(),
                source,
                name: name.into(),
                data,
                block_time: node.now(),
            }
        };
        let mut reg = registration(node.now(), node.now() + 86400);
        reg["tls_spki_sha256"] = json!(hex::encode(hash));
        let mut deal = deal_fields(STREAM);
        deal["tls_spki_sha256"] = json!(hex::encode(hash));
        node.events.lock().unwrap().extend([
            event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
            event(PARAMETERS, "tee.params.market", {let mut period=market();period["invoice_s"]=json!(1);json!({"market":period})}),
            event(SELLER_WALLET, "tee.registration_v2", reg),
            event(
                BOOK,
                "tee.book.created",
                json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0,"model_name":MODEL}),
            ),
            event(BOOK, "tee.stream.deployed", pack(&deal)),
            event(BOOK, "tee.stream.rates", rates(&deal)),
            event(STREAM, "tee.stream.funded", json!({"amount":1000})),
            event(STREAM, "tee.stream.handover", handover()),
        ]);
        let clock = Arc::new(FakeClock::default());
        let runtime = Runtime::new(seller, socket, node.clone(), tls, clock).unwrap();
        runtime.refresh().await.unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = runtime.clone();
        tasks.push(tokio::spawn(async move {
            serving.serve(listener).await.unwrap();
        }));
        Self {
            _temporary: temporary,
            tasks,
            miner,
            node,
            address,
            runtime,
            cert,
        }
    }

    fn facts(&self) {
        self.registered([8; 32]);
    }

    /// The fixture facts with another registration digest.
    fn registered(&self, registration_sha256: [u8; 32]) {
        *self.runtime.test_facts.lock().unwrap() = Some(evidence::ProtectedFacts {
            tee_profile_sha256: [3; 32],
            network: [1; 32],
            registration_sha256,
            authority: evidence::Authority::Fixture,
        });
    }

    async fn connect(&self) -> Buyer {
        let tcp = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let config = buyer_tls(&self.cert);
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        Buyer {
            stream,
            spki: self.runtime.tls.spki_sha256(),
        }
    }
}

struct Buyer {
    stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    spki: [u8; 32],
}

impl Buyer {
    fn export(&self, label: &[u8], context: &[u8]) -> [u8; 32] {
        let mut value = [0; 32];
        self.stream
            .get_ref()
            .1
            .export_keying_material(&mut value, label, Some(context))
            .unwrap();
        value
    }

    /// The `Tee-Evidence-Sig` of `body` on `path` by `key` on this connection.
    fn sign(&self, key: &BuyerKey, path: &str, body: &[u8]) -> String {
        let body_hash: [u8; 32] = Sha256::digest(body).into();
        let mut context = STREAM.to_vec();
        context.extend_from_slice(&body_hash);
        let exporter = self.export(b"EXPORTER-gosh-sandbox-evidence-read", &context);
        let digest = evidence::signed_digest(&STREAM, &self.spki, path, &body_hash, &exporter);
        hex::encode(key.sign(&digest).to_bytes())
    }

    fn binding(&self) -> [u8; 32] {
        Sha256::digest(self.export(b"EXPORTER-gosh-sandbox-qualification", &STREAM)).into()
    }

    /// Sends one request and reads its whole answer: the status and body.
    async fn send(
        &mut self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(body);
        self.stream.write_all(&bytes).await.unwrap();
        self.stream.flush().await.unwrap();
        let mut read = Vec::new();
        let end = loop {
            if let Some(at) = read.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed before a head");
            read.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&read[..end]).to_ascii_lowercase();
        let status: u16 = head[9..12].parse().unwrap();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .map(|value| value.trim().parse::<usize>().unwrap());
        let mut body = read[end..].to_vec();
        loop {
            let done = match length {
                Some(length) => body.len() >= length,
                None => body == b"0\r\n\r\n" || body.ends_with(b"\r\n0\r\n\r\n"),
            };
            if done {
                break;
            }
            let mut chunk = [0u8; 4096];
            let n = self.stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed before the body ended");
            body.extend_from_slice(&chunk[..n]);
        }
        (status, body)
    }

    /// The status of a qualification with `challenge`.
    async fn qualify(&mut self, challenge: u8) -> u16 {
        let body = qualify_body(challenge);
        self.evidence(&buyer(), "/v1/sandbox/qualify", &body)
            .await
            .0
    }

    async fn evidence(&mut self, key: &BuyerKey, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let signature = self.sign(key, path, body);
        self.send(path, &[("Tee-Evidence-Sig", signature)], body)
            .await
    }
}

fn qualify_body(challenge: u8) -> Vec<u8> {
    format!(
        r#"{{"book":"{}","challenge":"{}","deal":"{}","model":"{MODEL}","provider":"{PROVIDER}"}}"#,
        hex::encode(BOOK),
        hex::encode([challenge; 32]),
        hex::encode(STREAM)
    )
    .into_bytes()
}

/// X6: the seller takes only the exact canonical qualification request: a missing, unknown,
/// doubled or moved member is refused.
#[test]
fn x6_a_qualification_request_of_other_members_is_refused() {
    let body = String::from_utf8(qualify_body(5)).unwrap();
    let members: Vec<&str> = body
        .trim_matches(|c| c == '{' || c == '}')
        .split(",\"")
        .collect();
    assert_eq!(members.len(), 5);
    let accepted = |members: &[&str]| {
        let text = format!("{{{}}}", members.join(",\""));
        evidence::qualify_request(text.as_bytes()).is_some()
    };
    assert!(accepted(&members));
    for at in 1..members.len() {
        let mut missing = members.clone();
        missing.remove(at);
        assert!(!accepted(&missing), "without {}", members[at]);
        let mut doubled = members.clone();
        doubled.insert(at, members[at]);
        assert!(!accepted(&doubled), "twice {}", members[at]);
    }
    assert!(!accepted(&[&members[..], &["zone\":\"x\""]].concat()));
    let mut moved = members.clone();
    moved.swap(1, 2);
    assert!(!accepted(&moved));
}

fn receipt_body(ack: Option<[u8; 32]>) -> Vec<u8> {
    match ack {
        None => format!(r#"{{"deal":"{}","request":"1"}}"#, hex::encode(STREAM)),
        Some(ack) => format!(
            r#"{{"ack_sha256":"{}","deal":"{}","request":"1"}}"#,
            hex::encode(ack),
            hex::encode(STREAM)
        ),
    }
    .into_bytes()
}

fn code(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body).unwrap()["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// X6: `Tee-Evidence-Sig` is the C2 buyer's strict signature bound to this
/// connection's exporter, the seller SPKI, the path and the exact canonical
/// body; it is verified before any lookup.
#[tokio::test]
async fn x6_an_evidence_read_needs_the_buyer_signature_on_this_connection() {
    let h = Harness::start().await;
    let path = "/v1/sandbox/receipt";
    let body = receipt_body(None);
    let mut conn = h.connect().await;
    let (status, answer) = conn.evidence(&buyer(), path, &body).await;
    assert_eq!((status, code(&answer)), (404, "not_found".to_owned()));
    let other = buyer_key_other();
    let (status, answer) = conn.evidence(&other, path, &body).await;
    assert_eq!((status, code(&answer)), (401, "bad_signature".to_owned()));
    let mut elsewhere = h.connect().await;
    let replayed = elsewhere.sign(&buyer(), path, &body);
    let (status, _) = conn
        .send(path, &[("Tee-Evidence-Sig", replayed.clone())], &body)
        .await;
    assert_eq!(status, 401, "a signature of another connection");
    let (status, _) = conn
        .send(
            path,
            &[("Tee-Evidence-Sig", replayed.to_uppercase())],
            &body,
        )
        .await;
    assert_eq!(status, 401);
    let (status, _) = conn.send(path, &[], &body).await;
    assert_eq!(status, 401);
    // The signature is lowercase hex: this connection's own valid one is refused in capitals.
    let own = conn.sign(&buyer(), path, &body);
    for (sig, expected) in [
        (own.to_uppercase(), (401, "bad_signature")),
        (own, (404, "not_found")),
    ] {
        let (status, answer) = conn.send(path, &[("Tee-Evidence-Sig", sig)], &body).await;
        assert_eq!((status, code(&answer).as_str()), expected);
    }
    let loose = format!(r#"{{"deal": "{}","request":"1"}}"#, hex::encode(STREAM)).into_bytes();
    let unknown = format!(
        r#"{{"deal":"{}","request":"1"}}"#,
        hex::encode([0x55u8; 64])
    )
    .into_bytes();
    let signature = conn.sign(&buyer(), path, &unknown);
    let (status, answer) = conn
        .send(path, &[("Tee-Evidence-Sig", signature)], &unknown)
        .await;
    assert_eq!((status, code(&answer)), (401, "unknown_deal".to_owned()));
    let (status, _) = elsewhere.evidence(&buyer(), path, &body).await;
    assert_eq!(status, 404, "the other connection signs again");
    // A malformed request ends its connection (P9).
    let (status, _) = conn.evidence(&buyer(), path, &loose).await;
    assert_eq!(status, 400);
}

/// X6: the evidence-read digest is SHA-256 of the literal bytes "tee-market/v1/evidence-read", NUL,
/// deal, seller SPKI hash, "POST", the path's length and bytes, the body hash and the connection's
/// exporter, written out here. A signature for another method, path or body of the same connection
/// is refused.
#[tokio::test]
async fn x6_an_evidence_read_signature_binds_the_method_the_path_and_the_body() {
    let h = Harness::start().await;
    let path = "/v1/sandbox/receipt";
    let body = receipt_body(None);
    let mut conn = h.connect().await;
    let by_hand = |conn: &Buyer, method: &str, path: &str, body: &[u8]| {
        let body_hash = Sha256::digest(body);
        let context = [STREAM.as_slice(), &body_hash].concat();
        let exporter = conn.export(b"EXPORTER-gosh-sandbox-evidence-read", &context);
        let preimage = [
            b"tee-market/v1/evidence-read\0".as_slice(),
            &STREAM,
            &conn.spki,
            method.as_bytes(),
            &[path.len() as u8],
            path.as_bytes(),
            &body_hash,
            &exporter,
        ]
        .concat();
        hex::encode(buyer().sign(&Sha256::digest(preimage)).to_bytes())
    };
    for (method, signed_path, signed_body, status) in [
        ("GET", path, body.clone(), 401),
        ("POST", "/v1/sandbox/qualify", body.clone(), 401),
        ("POST", path, receipt_body(Some([1; 32])), 401),
        ("POST", path, body.clone(), 404),
    ] {
        let signature = by_hand(&conn, method, signed_path, &signed_body);
        let header = [("Tee-Evidence-Sig", signature)];
        let (answered, answer) = conn.send(path, &header, &body).await;
        assert_eq!(answered, status, "{method} {signed_path}");
        let expected = if status == 401 {
            "bad_signature"
        } else {
            "not_found"
        };
        assert_eq!(code(&answer), expected);
    }
    let (path, body) = ("/v1/sandbox/qualify", qualify_body(5));
    let header = [("Tee-Evidence-Sig", by_hand(&conn, "POST", path, &body))];
    let (status, answer) = conn.send(path, &header, &body).await;
    assert_eq!((status, code(&answer)), (503, "not_ready".to_owned()));
}

fn buyer_key_other() -> BuyerKey {
    BuyerKey::from_bytes(&[0x77; 32])
}

/// X6, M W3, G12: the signed identities are the chain adapter's network id
/// and the digest of the wallet's exact 113-byte registration; either unknown
/// gives none, and with no selected evidence profile there is still no
/// protected offer.
#[tokio::test]
async fn x6_signed_identities_are_the_network_id_and_the_registration_digest() {
    let h = Harness::start().await;
    let identities = || evidence::signed_identities(h.runtime.chain.as_ref(), &h.runtime.seller);
    assert_eq!(
        identities(),
        None,
        "no network id, no canonical registration"
    );
    *h.node.network.lock().unwrap() = Some([0x5a; 32]);
    assert_eq!(identities(), None, "no canonical registration");
    let (issued, expires) = (unix_now(), unix_now() + 86_400);
    let mut reg = registration(issued, expires);
    reg["platform"] = json!(hex::encode("snp"));
    reg["tls_spki_sha256"] = json!(hex::encode(h.runtime.tls.spki_sha256()));
    h.node.events.lock().unwrap().push(Event {
        chain_order: String::new(),
        id: b"r260 registration".to_vec(),
        source: SELLER_WALLET,
        name: "tee.registration_v2".into(),
        data: reg,
        block_time: issued,
    });
    h.runtime.refresh().await.unwrap();
    let mut exact = [
        &miner_key()[..],
        &h.runtime.tls.spki_sha256()[..],
        &[2],
        &[9; 32],
    ]
    .concat();
    exact.extend(issued.to_le_bytes());
    exact.extend(expires.to_le_bytes());
    assert_eq!(exact.len(), 113);
    let digest: [u8; 32] = Sha256::digest(&exact).into();
    assert_eq!(identities(), Some(([0x5a; 32], digest)));
    assert!(h
        .runtime
        .protected_facts(&STREAM, "openrouter", MODEL)
        .is_none());
    *h.node.network.lock().unwrap() = None;
    assert_eq!(identities(), None, "no network id");
}

/// X6, X6.2: unknown current protected facts refuse a qualification before
/// any core call.
#[tokio::test]
async fn x6_unknown_protected_facts_refuse_a_qualification() {
    let h = Harness::start().await;
    let mut conn = h.connect().await;
    let (status, answer) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!((status, code(&answer)), (503, "not_ready".to_owned()));
    assert!(h.miner.qualify_inputs.lock().unwrap().is_empty());
}

/// X6, X6.1: the seller keeps a qualification only when its own core signed it for the exact
/// question of the buyer, this connection and the seller's current facts, and when the admitted
/// profile appraises its evidence for this very challenge.
#[test]
fn x6_the_seller_keeps_only_the_qualification_of_this_question_and_connection() {
    use sandbox_records::{protected::*, Record as _};
    /// The evidence of this double is the challenge that it answers.
    fn appraise(a: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
        match a.binding {
            EvidenceBinding::Qualification {
                challenge,
                session_sha256,
            } if a.evidence == challenge && *session_sha256 == [7; 32] => Ok(VerifiedEvidence {
                session_sha256: *session_sha256,
                instance_sha256: [1; 32],
                upstream_key: vec![1],
                receipt_key: None,
                valid_until: 110,
            }),
            _ => Err(AppraisalError::Evidence),
        }
    }
    let opening = b"fixture";
    let digest: [u8; 32] = Sha256::digest(opening).into();
    let profile = Arc::new(AdmittedProfile {
        profile: EvidenceProfile {
            provider: PROVIDER.into(),
            model: MODEL.into(),
            plugin_release_id: [1; 32],
            evidence_schema_sha256: digest,
            receipt_schema_sha256: digest,
            policy_sha256: digest,
            trust_roots_sha256: digest,
            protected_stages_sha256: digest,
            model_scope_sha256: digest,
            connection_binding_sha256: digest,
        },
        openings: ProfileOpenings {
            evidence_schema: opening,
            receipt_schema: opening,
            policy: opening,
            trust_roots: opening,
            protected_stages: opening,
            model_scope: opening,
            connection_binding: opening,
        },
        evidence: appraise,
        receipt: None,
        package_bytes: PACKAGE_BOUND,
    });
    let identities = crate::Identities {
        wallet: WALLET,
        wallet_address: SELLER_WALLET,
        miner: miner_key(),
        tls_spki_sha256: [5; 32],
        parameters: PARAMETERS,
        verifier: VERIFIER,
        book: books(&[(MODEL, BOOK)]),
        releases: RELEASES,
        platform: "tdx".into(),
    };
    let facts = evidence::ProtectedFacts {
        tee_profile_sha256: profile.profile.sha256(),
        network: [1; 32],
        registration_sha256: [4; 32],
        authority: evidence::Authority::Current {
            profile,
            time: AppraisalTime {
                chain_time: 100,
                policy_selection: [2; 32],
                policy_effective_at: 20,
                release_id: [3; 32],
                measurements_sha256: [6; 32],
            },
        },
    };
    let question = evidence::QualifyRequest {
        deal: STREAM,
        book: BOOK,
        provider: PROVIDER.into(),
        model: MODEL.into(),
        challenge: [8; 32],
        value: Value::Null,
    };
    let good = Qualification {
        network: facts.network,
        deal: STREAM,
        book: BOOK,
        seller_wallet: SELLER_WALLET,
        provider: PROVIDER.into(),
        model: MODEL.into(),
        registration_sha256: facts.registration_sha256,
        seller_tls_spki_sha256: identities.tls_spki_sha256,
        seller_connection_sha256: [9; 32],
        tee_profile_sha256: facts.tee_profile_sha256,
        upstream_session_sha256: [7; 32],
        evidence_sha256: Sha256::digest(question.challenge).into(),
        challenge: question.challenge,
    };
    let kept = |q: &Qualification, seed: &[u8; 32], proof: &[u8]| {
        let signed = q
            .sign(&ed25519_dalek::SigningKey::from_bytes(seed))
            .unwrap();
        let body = format!(
            r#"{{"binding":{},"evidence":"{}","signature":"{}"}}"#,
            q.canonical().unwrap(),
            hex::encode(proof),
            hex::encode(signed.to_bytes())
        );
        let body = body.as_bytes();
        evidence::appraise_qualification(body, &question, &facts, &identities, &[9; 32]).ok()
    };
    assert_eq!(
        kept(&good, &MINER_SEED, &good.challenge),
        Some((good.sha256().unwrap(), 110))
    );
    assert_eq!(kept(&good, &[0x22; 32], &good.challenge), None);
    assert_eq!(kept(&good, &MINER_SEED, &[0; 32]), None);
    type Change = (&'static str, fn(&mut Qualification));
    let foreign: [Change; 12] = [
        ("deal", |q| q.deal[0] ^= 1),
        ("book", |q| q.book[0] ^= 1),
        ("provider", |q| q.provider.push('2')),
        ("model", |q| q.model.push('2')),
        ("network", |q| q.network[0] ^= 1),
        ("wallet", |q| q.seller_wallet[0] ^= 1),
        ("registration", |q| q.registration_sha256[0] ^= 1),
        ("TLS key", |q| q.seller_tls_spki_sha256[0] ^= 1),
        ("connection", |q| q.seller_connection_sha256[0] ^= 1),
        ("profile", |q| q.tee_profile_sha256[0] ^= 1),
        ("session", |q| q.upstream_session_sha256[0] ^= 1),
        ("challenge", |q| {
            q.challenge[0] ^= 1;
            q.evidence_sha256 = Sha256::digest(q.challenge).into();
        }),
    ];
    for (name, change) in foreign {
        let mut q = good.clone();
        change(&mut q);
        assert_eq!(kept(&q, &MINER_SEED, &q.challenge), None, "{name}");
    }
}

/// X6: the seller forwards exactly the eight members with this connection's
/// binding and the pair's Admission, returns the core's body, and uses a
/// challenge once; a protected request is forwarded with the three private
/// headers only on the connection the qualification was made on.
#[tokio::test]
async fn x6_qualify_and_a_protected_request_are_bound_to_this_connection() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    let (status, answer) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&answer));
    assert_eq!(
        answer,
        format!(r#"{{"binding":{BINDING},"evidence":"00","signature":"00"}}"#).into_bytes()
    );
    let input = h.miner.qualify_inputs.lock().unwrap()[0].clone();
    let mut keys: Vec<_> = input.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "network",
            "profile",
            "registration_sha256",
            "request",
            "seller_connection_sha256",
            "seller_tls_spki_sha256",
            "seller_wallet",
            "tee_profile_sha256"
        ]
    );
    assert_eq!(
        input["seller_connection_sha256"],
        hex::encode(conn.binding())
    );
    assert_eq!(
        input["request"],
        serde_json::from_slice::<Value>(&qualify_body(5)).unwrap()
    );
    // X6.1: the selected evidence profile, with no per-pair admission.
    assert_eq!(input["tee_profile_sha256"], hex::encode([3; 32]));
    assert_eq!(input["seller_tls_spki_sha256"], hex::encode(conn.spki));
    assert_eq!(input["profile"], PROVIDER);
    assert_eq!(input["seller_wallet"], hex::encode(SELLER_WALLET));
    assert_eq!(input["network"], hex::encode([1; 32]));
    assert_eq!(input["registration_sha256"], hex::encode([8; 32]));
    let mut again = h.connect().await;
    let (status, _) = again
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!(status, 400, "a challenge is used once");
    let protected = |hash: [u8; 32]| {
        vec![
            ("Tee-Deal", hex::encode(STREAM)),
            ("Tee-Request", "1".to_owned()),
            ("Tee-Sig", signature(STREAM)),
            ("Tee-Qualification", hex::encode(hash)),
        ]
    };
    let chat = serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap();
    let mut other = h.connect().await;
    let (status, _) = other
        .send(
            "/v1/chat/completions",
            &protected(qualification_hash()),
            &chat,
        )
        .await;
    assert_eq!(status, 400, "another connection");
    let mut unknown = h.connect().await;
    let (status, _) = unknown
        .send("/v1/chat/completions", &protected([9; 32]), &chat)
        .await;
    assert_eq!(status, 400, "an unknown qualification");
    assert!(h.miner.infer_headers.lock().unwrap().is_empty());
    let (status, _) = conn
        .send(
            "/v1/chat/completions",
            &protected(qualification_hash()),
            &chat,
        )
        .await;
    assert_eq!(status, 200);
    let headers = h.miner.infer_headers.lock().unwrap()[0].clone();
    assert_eq!(
        headers["tee-qualification"],
        hex::encode(qualification_hash())
    );
    assert_eq!(headers["tee-native-request"], "1");
    assert!(headers.get("tee-admission").is_none());
}

/// X6.2: a qualification ends with its buyer connection, and with the next one
/// of its deal there: the seller program closes the tool connection that made
/// it, which ends the core's route, and takes back its place in the connection
/// budget.
#[tokio::test]
async fn x6_2_a_qualification_ends_with_its_buyer_connection() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    for challenge in [5, 6] {
        assert_eq!(conn.qualify(challenge).await, 200);
    }
    reached("the first tool connection closes", || {
        h.miner.qualify_connections_open() == 1
    })
    .await;
    assert_eq!(h.runtime.buyers.taken(), 2);
    // The next one of the deal ends the previous one, also when it fails.
    *h.miner.qualify_answer.lock().unwrap() = Some(Box::new(|_| "{}".to_owned()));
    assert_eq!(conn.qualify(7).await, 503);
    let (headers, body) = (protected_headers(), chat());
    let refused = conn.send("/v1/chat/completions", &headers, &body).await;
    assert_eq!(refused.0, 400);
    drop(conn);
    reached("the tool connections close", || {
        h.miner.qualify_connections_open() == 0
    })
    .await;
    reached("the seller program keeps nothing", || {
        h.runtime.buyers.taken() == 0
    })
    .await;
}

/// X6.2: a qualification ends neither the one of another deal on its connection
/// nor the one of its deal on another connection.
#[tokio::test]
async fn x6_2_a_qualification_replaces_only_its_own_previous_one() {
    let h = Harness::start().await;
    *h.runtime.test_facts.lock().unwrap() = Some(admitted_facts());
    *h.miner.qualify_answer.lock().unwrap() = Some(core(miner_signing(), |_| ()));
    let mut conn = h.connect().await;
    let body = qualify_body(5);
    let (status, answer) = conn.evidence(&buyer(), "/v1/sandbox/qualify", &body).await;
    assert_eq!(status, 200);
    let answer = QualificationAnswer::open(&answer, PACKAGE_BOUND).unwrap();
    let mut headers = protected_headers();
    headers[3].1 = hex::encode(answer.binding.sha256().unwrap());

    let known = &h.runtime.qualifications;
    let connection = known.a_connection();
    let mut other = h.connect().await;
    assert_eq!(other.qualify(6).await, 200);
    // Two connections and two qualifications.
    assert_eq!(h.runtime.buyers.taken(), 4);
    // The dispatcher may forget this deal, which the seller does not have, at any time.
    let mut held = false;
    let hold = || {
        held = true;
        h.runtime.hold_buyer()
    };
    let claimed = known.claim([9; 64], [9; 32], &connection, hold);
    assert!(claimed.is_ok() && held, "a place of its own");
    let answer = conn.send("/v1/chat/completions", &headers, &chat()).await;
    assert_eq!(answer.0, 200);
}

/// X6.2, P9: a qualification keeps its place until it ends: a new connection takes the place of a
/// connection, also of one that is there for less time.
#[tokio::test]
async fn x6_2_a_new_connection_takes_no_place_of_a_qualification() {
    let h = Harness::start().await;
    let _qualified = h.runtime.hold_route(STREAM).expect("room");
    let _connection = h.runtime.hold_buyer().expect("room");
    assert!(h.runtime.give_way(|_| true), "the newer connection");
    assert_eq!(h.runtime.buyers.taken(), 1);
    assert!(!h.runtime.give_way(|_| true), "the qualification stays");
}

/// X6: a qualification is only of the deal and the profile that it was made for. Once its facts did
/// not admit it, it stays ended, and it goes with its deal.
#[tokio::test]
async fn x6_a_qualification_is_only_of_its_own_deal_and_profile() {
    let h = Harness::start().await;
    *h.runtime.test_facts.lock().unwrap() = Some(admitted_facts());
    *h.miner.qualify_answer.lock().unwrap() = Some(core(miner_signing(), |_| ()));
    let mut conn = h.connect().await;
    let body = qualify_body(5);
    let (_, answer) = conn.evidence(&buyer(), "/v1/sandbox/qualify", &body).await;
    let made = QualificationAnswer::open(&answer, PACKAGE_BOUND)
        .unwrap()
        .binding;
    let (hash, binding) = (made.sha256().unwrap(), made.seller_connection_sha256);
    let known = &h.runtime.qualifications;
    assert!(known.matches(&hash, &STREAM, &binding));
    assert!(!known.matches(&hash, &[9; 64], &binding));
    let mut facts = admitted_facts();
    assert!(known.current(&hash, &facts));
    facts.tee_profile_sha256 = [9; 32];
    assert!(!known.current(&hash, &facts));
    known.forget(|_| false, |_| Some(facts.clone()));
    assert!(!known.current(&hash, &admitted_facts()), "ended once");
    known.forget(|deal| *deal == STREAM, |_| None);
    assert!(!known.matches(&hash, &STREAM, &binding));
}

/// X6: a challenge stays used after the next qualification of its connection.
#[tokio::test]
async fn x6_a_replaced_challenge_is_not_used_again() {
    for again in [5, 6] {
        let h = Harness::start().await;
        h.facts();
        let mut conn = h.connect().await;
        for (challenge, status) in [(5, 200), (6, 200), (again, 400)] {
            assert_eq!(conn.qualify(challenge).await, status, "{challenge}");
        }
        assert_eq!(h.miner.qualify_inputs.lock().unwrap().len(), 2);
    }
}

/// X6: the used challenges of a deal are bounded, for its own buyer only, until
/// the connection that used them ends.
#[tokio::test]
async fn x6_the_used_challenges_of_a_deal_are_bounded() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    assert_eq!(conn.qualify(5).await, 200);
    let known = &h.runtime.qualifications;
    let connection = known.a_connection();
    let claim = |deal, n: u64| {
        let mut challenge = [0xee; 32];
        challenge[..8].copy_from_slice(&n.to_be_bytes());
        known.claim(deal, challenge, &connection, || h.runtime.hold_buyer())
    };
    for n in 1..crate::state::REQUEST_WINDOW {
        assert!(claim(STREAM, n).is_ok(), "{n}");
    }
    assert_eq!(h.runtime.buyers.taken(), 2);
    assert!(claim(STREAM, 0).is_err());
    assert_eq!(conn.qualify(6).await, 503);
    assert!(claim([9; 64], 0).is_ok(), "another deal");
    drop(conn);
    reached("the connection ends", || h.runtime.buyers.taken() == 0).await;
    assert_eq!(h.connect().await.qualify(6).await, 200);
}

/// X6.2, T §10.6: a challenge and its live qualification take a place in the
/// measured connection budget; without one the qualification is refused
/// before the core opens a provider connection. One buyer connection holds one
/// place for its deal, however often it qualifies.
#[tokio::test]
async fn x6_2_qualifications_stay_within_the_connection_budget() {
    let h = Harness::start().await;
    h.facts();
    h.miner.status.lock().unwrap()["slots"]["connections"] = json!(4);
    h.runtime.refresh().await.unwrap();
    let mut first = h.connect().await;
    for challenge in 1..=4 {
        assert_eq!(first.qualify(challenge).await, 200);
    }
    // Three connections and one qualification hold all four places.
    let mut second = h.connect().await;
    let third = h.connect().await;
    assert_eq!(second.qualify(5).await, 503);
    assert_eq!(first.qualify(6).await, 200);
    drop(third);
    reached("the third connection closes", || {
        h.runtime.buyers.taken() == 3
    })
    .await;
    assert_eq!(second.qualify(7).await, 200);
    assert_eq!(h.miner.qualify_inputs.lock().unwrap().len(), 6);
}

/// X6, X6.2: a qualification that its current facts no longer admit
/// authorizes no request, so it ends while its buyer connection stays open.
#[tokio::test]
async fn x6_2_a_lapsed_qualification_ends_on_an_open_buyer_connection() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    let (status, _) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!(status, 200);
    let _ = h.runtime.dispatch_actions(None).await;
    assert_eq!(h.miner.qualify_connections_open(), 1, "still current");
    // W3: another registration.
    h.registered([9; 32]);
    let _ = h.runtime.dispatch_actions(None).await;
    reached("the tool connection closes", || {
        h.miner.qualify_connections_open() == 0
    })
    .await;
    let (status, _) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(6))
        .await;
    assert_eq!(status, 200, "the buyer qualifies again");
}

async fn reached(what: &str, seen: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !seen() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// X6.2: the complete package is served to the deal's buyer, only a
/// verified acknowledgement of its exact hash releases it, and the core
/// keeps it until then; an incomplete package is never served as evidence.
#[tokio::test]
async fn x6_2_the_package_is_kept_until_the_buyers_acknowledgement() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    let (status, _) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!(status, 200);
    let chat = serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap();
    let headers = vec![
        ("Tee-Deal", hex::encode(STREAM)),
        ("Tee-Request", "1".to_owned()),
        ("Tee-Sig", signature(STREAM)),
        ("Tee-Qualification", hex::encode(qualification_hash())),
    ];
    let (status, _) = conn.send("/v1/chat/completions", &headers, &chat).await;
    assert_eq!(status, 200);
    reached("the invoice", || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.method == "invoice")
    })
    .await;
    let path = "/v1/sandbox/receipt";
    let (status, answer) = conn.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!(
        (status, code(&answer)),
        (503, "not_ready".to_owned()),
        "incomplete"
    );
    // Only a complete package may be acknowledged, also not by the hash of the incomplete one.
    let incomplete = format!(
        r#"{{"native_receipt":"{}","protected_status":"incomplete"}}"#,
        hex::encode(native(1))
    );
    for ack in [[0; 32], Sha256::digest(incomplete).into()] {
        let (status, answer) = conn
            .evidence(&buyer(), path, &receipt_body(Some(ack)))
            .await;
        assert_eq!((status, code(&answer)), (503, "not_ready".to_owned()));
    }
    let _ = h.runtime.dispatch_actions(None).await;
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 0, "incomplete");
    h.miner.complete.store(true, Ordering::SeqCst);
    let (status, answer) = conn.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!(status, 200);
    assert_eq!(answer, package(1));
    let (status, _) = conn
        .evidence(&buyer(), path, &receipt_body(Some([0; 32])))
        .await;
    assert_eq!(status, 400, "another hash");
    // P12, X6.2: even finalized use cannot release the buyer package.
    h.node.events.lock().unwrap().push(Event {
        chain_order: String::new(),
        id: b"answer 1".to_vec(),
        source: BOOK,
        name: "tee.request.closed".into(),
        data: closed(STREAM, 1, 1, 10),
        block_time: unix_now(),
    });
    h.runtime.refresh().await.unwrap();
    assert!(h.runtime.kept_receipt(&STREAM, 1).is_none());
    let mut conn = h.connect().await;
    for _ in 0..3 {
        h.runtime.wake.notify_one();
        tokio::task::yield_now().await;
    }
    assert_eq!(
        h.miner.deletes.load(Ordering::SeqCst),
        0,
        "kept until acknowledged"
    );
    let ack = Sha256::digest(package(1)).into();
    let (status, answer) = conn
        .evidence(&buyer(), path, &receipt_body(Some(ack)))
        .await;
    assert_eq!((status, answer), (200, b"{}".to_vec()));
    // The acknowledgement releases the package: the dispatcher deletes it
    // in the core before the identical acknowledgement arrives again.
    for _ in 0..16 {
        if h.miner.deletes.load(Ordering::SeqCst) == 1 {
            break;
        }
        let _ = h.runtime.dispatch_actions(None).await;
    }
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 1, "released");
    let (status, answer) = conn
        .evidence(&buyer(), path, &receipt_body(Some(ack)))
        .await;
    assert_eq!(
        (status, answer),
        (200, b"{}".to_vec()),
        "idempotent after release"
    );
    let (status, _) = conn
        .evidence(&buyer(), path, &receipt_body(Some([1; 32])))
        .await;
    assert_eq!(status, 400, "another acknowledgement after release");
    let (status, answer) = h
        .connect()
        .await
        .evidence(&buyer(), path, &receipt_body(None))
        .await;
    assert_eq!(
        (status, code(&answer)),
        (404, "not_found".to_owned()),
        "a released package is absent"
    );
}

/// X6: the evidence of an admitted request is pending while the request runs;
/// the same read before its admission finds nothing.
#[tokio::test]
async fn x6_a_running_request_is_pending_and_an_unknown_one_is_absent() {
    let h = Harness::start().await;
    h.facts();
    let path = "/v1/sandbox/receipt";
    let mut reader = h.connect().await;
    let (status, answer) = reader.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!((status, code(&answer)), (404, "not_found".to_owned()));
    let mut conn = h.connect().await;
    let (status, _) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!(status, 200);
    let gate = h.miner.infer_gate.lock().await;
    let running = tokio::spawn(async move {
        let (status, _) = conn
            .send("/v1/chat/completions", &protected_headers(), &chat())
            .await;
        status
    });
    reached("the core has the request", || {
        !h.miner.infer_headers.lock().unwrap().is_empty()
    })
    .await;
    let (status, answer) = reader.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!((status, code(&answer)), (503, "not_ready".to_owned()));
    drop(gate);
    assert_eq!(running.await.unwrap(), 200);
}

/// The protected chat request 1 of the deal under the fixture qualification.
fn protected_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Tee-Deal", hex::encode(STREAM)),
        ("Tee-Request", "1".to_owned()),
        ("Tee-Sig", signature(STREAM)),
        ("Tee-Qualification", hex::encode(qualification_hash())),
    ]
}

fn chat() -> Vec<u8> {
    serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap()
}

/// X6.2: the end of the stream does not discharge an unacknowledged
/// protected package: the deal's proved C2 buyer still reads it and only its
/// matching acknowledgement releases it; another key is refused.
#[tokio::test]
async fn x6_2_an_unacknowledged_package_stays_readable_after_the_stream_ends() {
    let h = Harness::start().await;
    h.facts();
    h.miner.complete.store(true, Ordering::SeqCst);
    let mut conn = h.connect().await;
    let (status, _) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(6))
        .await;
    assert_eq!(status, 200);
    let chat = serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap();
    let headers = vec![
        ("Tee-Deal", hex::encode(STREAM)),
        ("Tee-Request", "1".to_owned()),
        ("Tee-Sig", signature(STREAM)),
        ("Tee-Qualification", hex::encode(qualification_hash())),
    ];
    let (status, _) = conn.send("/v1/chat/completions", &headers, &chat).await;
    assert_eq!(status, 200);
    reached("the invoice", || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.method == "invoice")
    })
    .await;
    h.node.events.lock().unwrap().push(Event {
        chain_order: String::new(),
        id: vec![0xee; 8],
        source: BOOK,
        name: "tee.stream.ended".into(),
        data: json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)}),
        block_time: unix_now(),
    });
    let _ = h.runtime.refresh().await;
    assert!(h.runtime.seller.deal_parties(&STREAM).is_none(), "ended");
    let _ = h.runtime.dispatch_actions(None).await;
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 0, "still owed");
    let path = "/v1/sandbox/receipt";
    let mut conn = h.connect().await;
    let (status, answer) = conn
        .evidence(&buyer_key_other(), path, &receipt_body(None))
        .await;
    assert_eq!((status, code(&answer)), (401, "bad_signature".to_owned()));
    let (status, answer) = conn.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!((status, answer), (200, package(1)));
    let ack = Sha256::digest(package(1)).into();
    let (status, answer) = conn
        .evidence(&buyer(), path, &receipt_body(Some(ack)))
        .await;
    assert_eq!((status, answer), (200, b"{}".to_vec()));
    let _ = h.runtime.dispatch_actions(None).await;
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 1, "released");
    // P9: with the acknowledged package the key of the ended deal is known no more: no new
    // connection with it gets an answer.
    let _ = h.runtime.dispatch_actions(None).await;
    let tcp = tokio::net::TcpStream::connect(h.address).await.unwrap();
    let connected = tokio_rustls::TlsConnector::from(Arc::new(buyer_tls(&h.cert)))
        .connect("localhost".try_into().unwrap(), tcp)
        .await;
    if let Ok(mut stream) = connected {
        let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(!matches!(stream.read(&mut [0; 64]).await, Ok(1..)));
    }
}

/// X6: the final record of a protected request without a complete package, as of
/// a broken provider connection, ends with its deal in the seller and the core.
#[tokio::test]
async fn x6_an_incomplete_record_ends_with_its_deal() {
    ends_with_its_deal(false).await;
}

/// X6, T §10.6 step 2: so does the record of the core's busy refusal, whose
/// receipt has no protected part.
#[tokio::test]
async fn x6_the_record_of_a_busy_refusal_ends_with_its_deal() {
    ends_with_its_deal(true).await;
}

async fn ends_with_its_deal(busy: bool) {
    let h = Harness::start().await;
    h.miner.busy.store(busy, Ordering::SeqCst);
    h.facts();
    let mut conn = h.connect().await;
    assert_eq!(conn.qualify(6).await, 200);
    let answer = conn
        .send("/v1/chat/completions", &protected_headers(), &chat())
        .await;
    let (status, method) = if busy {
        (429, "refusal")
    } else {
        (200, "invoice")
    };
    assert_eq!(answer.0, status);
    reached(method, || {
        let calls = h.node.calls.lock().unwrap();
        calls
            .iter()
            .any(|call| call.method == "invoice" && is_refusal_list(call) == busy)
    })
    .await;
    let path = "/v1/sandbox/receipt";
    let _ = h.runtime.dispatch_actions(None).await;
    let mut conn = h.connect().await;
    let (status, _) = conn.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!(status, 503, "kept while the deal lasts");
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 0);
    h.node.events.lock().unwrap().push(Event {
        chain_order: String::new(),
        id: vec![0xee; 8],
        source: BOOK,
        name: "tee.stream.ended".into(),
        data: json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)}),
        block_time: unix_now(),
    });
    let _ = h.runtime.refresh().await;
    let _ = h.runtime.dispatch_actions(None).await;
    assert!(h.runtime.dispatch.lock().await.is_empty());
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 1);
    // An open connection still gets the answer, which does not depend on the signature.
    for key in [buyer(), buyer_key_other()] {
        let (status, answer) = conn.evidence(&key, path, &receipt_body(None)).await;
        assert_eq!((status, code(&answer)), (401, "unknown_deal".to_owned()));
    }
}

/// Security Protocol S4: a body of 2 MiB on an X6 path is read, a longer one is refused.
#[tokio::test]
async fn s4_an_x6_body_takes_at_most_2_mib() {
    use sandbox_records::protected::PACKAGE_BOUND;
    let h = Harness::start().await;
    h.facts();
    for path in ["/v1/sandbox/qualify", "/v1/sandbox/receipt"] {
        for (length, expected) in [
            (PACKAGE_BOUND, (400, "malformed")),
            (PACKAGE_BOUND + 1, (413, "too_large")),
        ] {
            let mut conn = h.connect().await;
            let (status, answer) = conn.evidence(&buyer(), path, &vec![b' '; length]).await;
            assert_eq!((status, code(&answer).as_str()), expected, "{path}");
        }
    }
}

/// X6.2: reject an oversized original native receipt even inside a small handoff; its complete
/// encoded envelope may have 65,536 bytes.
#[test]
fn x6_2_seller_refuses_an_oversized_native_receipt_envelope() {
    for (bytes, taken) in [(65_536, true), (65_537, false)] {
        let mut envelope = b"{}".to_vec();
        envelope.resize(bytes, b' ');
        let body = serde_json::json!({
            "native_receipt": hex::encode(envelope),
            "protected_status": "incomplete",
        })
        .to_string();
        assert!(body.len() < PACKAGE_BOUND);
        let handoff = crate::evidence::handoff(body.as_bytes());
        assert_eq!(handoff.is_some(), taken, "{bytes} bytes");
    }
}

/// X6: a qualification signed for the former W3 registration cannot authorize
/// work even on its original seller connection.
#[tokio::test]
async fn x6_seller_refuses_private_relay_after_registration_rotation() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    let (status, _) = conn
        .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
        .await;
    assert_eq!(status, 200);
    h.registered([9; 32]);
    let headers = vec![
        ("Tee-Deal", hex::encode(STREAM)),
        ("Tee-Request", "1".to_owned()),
        ("Tee-Sig", signature(STREAM)),
        ("Tee-Qualification", hex::encode(qualification_hash())),
    ];
    let chat = serde_json::to_vec(&json!({"model":MODEL,"messages":[],"stream":true})).unwrap();
    let (status, _) = conn.send("/v1/chat/completions", &headers, &chat).await;
    assert_eq!(status, 503, "the W3 registration was replaced");
    assert!(h.miner.infer_headers.lock().unwrap().is_empty());
}

/// X6, M §3.2 `rejected_by_plugin`: the core that finds no protected route of
/// the pair in its evidence gets the same offer as ordinary inference, in the
/// same dispatch.
#[tokio::test]
async fn x6_a_pair_without_a_protected_route_is_offered_as_ordinary_inference() {
    let tls = TlsIdentity::generate().unwrap();
    let (seller, protected) = admitted_pair_offer_at(true, tls.spki_sha256());
    let protected = protected.unwrap();
    assert!(protected["tee_profile_sha256"].is_string());
    let temporary = socket_directory();
    let socket = temporary.path().join("miner.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let router = Router::new().route(
        "/v1/offer",
        post(|Json(body): Json<Value>| async move {
            if body.get("tee_profile_sha256").is_some() {
                let error = json!({"code":"rejected_by_plugin","message":"-"});
                return (
                    http::StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({"error":error})),
                );
            }
            let signed = json!({"signed_at":NOW,"offer_sig":hex::encode([0;64])});
            (http::StatusCode::OK, Json(signed))
        }),
    );
    let core = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let clock = Arc::new(FakeClock::default());
    assert!(tee_seller::GuestClock::set_ms(&*clock, NOW * 1000));
    let node = Arc::new(Node::default());
    let runtime = Runtime::new(seller, socket, node, tls, clock).unwrap();
    runtime.local.lock().await.wallet = Some(Zeroizing::new(vec![1; 32]));
    assert!(runtime.signing_enabled().await);
    let sign = |body: Value| Action::SignOffer {
        model: TEE_MODEL.to_owned(),
        body,
    };
    runtime.run_control(&sign(protected)).await.unwrap();
    let mut actions = runtime
        .seller
        .tick(runtime.now(), runtime.mono())
        .into_iter();
    let ordinary = actions.find_map(|action| match action {
        Action::SignOffer { body, .. } => Some(body),
        _ => None,
    });
    let ordinary = ordinary.expect("the pair is offered again at once");
    assert_eq!(ordinary.get("tee_profile_sha256"), None);
    runtime.run_control(&sign(ordinary)).await.unwrap();
    let mut actions = runtime
        .seller
        .tick(runtime.now(), runtime.mono())
        .into_iter();
    assert!(actions.any(|action| matches!(action, Action::Wallet(call)
        if call.method == "sell" && call.body.get("protected").is_none())));
    core.abort();
}

/// T §10.10: a protected offer ends no later than its evidence. The seller learns that end from the
/// core's answer to a shorter offer, which it does not sell, and then sells one that ends with it.
#[tokio::test]
async fn t10_10_a_protected_offer_is_sold_until_the_end_of_its_evidence() {
    /// The end of the genuine evidence: the freshness of the model's enclaves.
    const END: u64 = 1_798_251_662;
    const AT: u64 = END - 100;
    let tls = TlsIdentity::generate().unwrap();
    let seller = admitted_pair_since(AT, tls.spki_sha256());
    let evidence = genuine_evidence();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let ends = asked.clone();
    let answer = move |Json(body): Json<Value>| async move {
        let expires_at = body["expires_at"].as_u64().unwrap();
        ends.lock().unwrap().push(expires_at);
        if expires_at > END {
            let error = json!({"error":{"code":"malformed","message":"-"}});
            return (http::StatusCode::BAD_REQUEST, Json(error));
        }
        let mut preimage = b"tee-market/v5/tee-offer\0".to_vec();
        preimage.extend(BOOK);
        preimage.extend(WALLET);
        preimage.extend(hex::decode(body["rates"].as_str().unwrap()).unwrap());
        preimage.push(TEE_ENDPOINT.len() as u8);
        preimage.extend(TEE_ENDPOINT.as_bytes());
        preimage.extend((body["add_slots"].as_u64().unwrap() as u32).to_be_bytes());
        let backing = u128::from(body["slot_backing"].as_u64().unwrap());
        preimage.extend(backing.to_be_bytes());
        for time in [expires_at, 0, 0, AT] {
            preimage.extend(time.to_be_bytes());
        }
        let profile = body["tee_profile_sha256"].as_str().unwrap();
        preimage.extend(hex::decode(profile).unwrap());
        let evidence_sha256 = Sha256::digest(&evidence);
        preimage.extend(evidence_sha256);
        let signature = miner_signing().sign(&Sha256::digest(preimage));
        let signed = json!({"signed_at":AT,"offer_sig":hex::encode(signature.to_bytes()),
            "tee_profile_sha256":profile,"offer_evidence_sha256":hex::encode(evidence_sha256),
            "evidence":hex::encode(&evidence)});
        (http::StatusCode::OK, Json(signed))
    };
    let temporary = socket_directory();
    let socket = temporary.path().join("miner.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let router = Router::new().route("/v1/offer", post(answer));
    let core = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let clock = Arc::new(FakeClock::default());
    assert!(tee_seller::GuestClock::set_ms(&*clock, AT * 1000));
    let runtime = Runtime::new(seller, socket, Arc::new(Node::default()), tls, clock).unwrap();
    runtime.local.lock().await.wallet = Some(Zeroizing::new(vec![1; 32]));
    assert!(runtime.signing_enabled().await);
    // The control actions of the dispatches until the seller asks for nothing more.
    let mut sells = Vec::new();
    let mut signs = 0;
    loop {
        let actions = runtime.seller.tick(runtime.now(), runtime.mono());
        let before = signs;
        for action in actions {
            match action {
                Action::SignOffer { .. } => {
                    signs += 1;
                    runtime.run_control(&action).await.expect("signed");
                }
                Action::Wallet(call) if call.method == "sell" => sells.push(call),
                _ => (),
            }
        }
        if signs == before {
            break;
        }
    }
    let asked = asked.lock().unwrap();
    let life = asked[0] - AT;
    assert_eq!(asked[..], [AT + life, AT + life / 2, AT + life / 4, END]);
    let [sell] = &sells[..] else {
        panic!("one version is sold: {}", sells.len());
    };
    assert_eq!(sell.body["expires_at"], END);
    assert!(sell.body["protected"]["evidence"].is_string());
    core.abort();
}

/// The chain time of `admitted_facts` and the end of its evidence.
const APPRAISED_AT: u64 = 100;
const EVIDENCE_END: u64 = 200;

/// The facts of the fixture pair with an admitted profile, whose test evidence
/// always verifies until `EVIDENCE_END`.
fn admitted_facts() -> evidence::ProtectedFacts {
    let release = tee_confidential_verify::release_profile(TEE_ENDPOINT, MODEL);
    let mut profile = release.unwrap();
    profile.profile.provider = PROVIDER.to_owned();
    profile.evidence = |_| {
        Ok(VerifiedEvidence {
            session_sha256: [0x41; 32],
            instance_sha256: [0x42; 32],
            upstream_key: vec![0x43; 32],
            receipt_key: None,
            valid_until: EVIDENCE_END,
        })
    };
    evidence::ProtectedFacts {
        tee_profile_sha256: profile.profile.sha256(),
        network: [1; 32],
        registration_sha256: [8; 32],
        authority: evidence::Authority::Current {
            profile: Arc::new(profile),
            time: AppraisalTime {
                chain_time: APPRAISED_AT,
                policy_selection: [0x27; 32],
                policy_effective_at: 20,
                release_id: [0x55; 32],
                measurements_sha256: [0x56; 32],
            },
        },
    }
}

/// A core that signs with `key` the qualification of its input after `edit`.
fn core(key: BuyerKey, edit: impl Fn(&mut Qualification) + Send + 'static) -> CoreAnswer {
    Box::new(move |input| {
        let hash = |value: &Value| decode_hex::<32>(value.as_str().unwrap()).unwrap();
        let evidence = b"evidence";
        let mut binding = Qualification {
            network: hash(&input["network"]),
            deal: STREAM,
            book: BOOK,
            seller_wallet: SELLER_WALLET,
            provider: PROVIDER.to_owned(),
            model: MODEL.to_owned(),
            registration_sha256: hash(&input["registration_sha256"]),
            seller_tls_spki_sha256: hash(&input["seller_tls_spki_sha256"]),
            seller_connection_sha256: hash(&input["seller_connection_sha256"]),
            tee_profile_sha256: hash(&input["tee_profile_sha256"]),
            upstream_session_sha256: [0x41; 32],
            evidence_sha256: Sha256::digest(evidence).into(),
            challenge: hash(&input["request"]["challenge"]),
        };
        edit(&mut binding);
        format!(
            r#"{{"binding":{},"evidence":"{}","signature":"{}"}}"#,
            binding.canonical().unwrap(),
            hex::encode(evidence),
            hex::encode(binding.sign(&key).unwrap().to_bytes())
        )
    })
}

fn miner_signing() -> BuyerKey {
    BuyerKey::from_bytes(&MINER_SEED)
}

/// X6, C7.1: the seller gives its buyer only a qualification that the
/// registered miner key signed for exactly this deal, book, wallet, endpoint,
/// model, network, registration, TLS key, connection and profile.
#[tokio::test]
async fn x6_the_seller_checks_every_member_of_the_core_answer() {
    let h = Harness::start().await;
    *h.runtime.test_facts.lock().unwrap() = Some(admitted_facts());
    let edits: [fn(&mut Qualification); 11] = [
        |_| (),
        |q| q.deal[0] ^= 1,
        |q| q.book[0] ^= 1,
        |q| q.seller_wallet[0] ^= 1,
        |q| q.provider = SECOND_PROVIDER.to_owned(),
        |q| q.model = "other".to_owned(),
        |q| q.network[0] ^= 1,
        |q| q.registration_sha256[0] ^= 1,
        |q| q.seller_tls_spki_sha256[0] ^= 1,
        |q| q.seller_connection_sha256[0] ^= 1,
        |q| q.tee_profile_sha256[0] ^= 1,
    ];
    let mut conn = h.connect().await;
    let mut cores: Vec<_> = edits
        .into_iter()
        .map(|edit| core(miner_signing(), edit))
        .collect();
    cores.push(core(buyer_key_other(), |_| ()));
    for (case, answer) in cores.into_iter().enumerate() {
        *h.miner.qualify_answer.lock().unwrap() = Some(answer);
        let body = qualify_body(case as u8);
        let (status, _) = conn.evidence(&buyer(), "/v1/sandbox/qualify", &body).await;
        assert_eq!(status, if case == 0 { 200 } else { 503 }, "case {case}");
    }
}

/// X6.2, P13: a qualification authorizes a request, and the delivery of its
/// answer, only under the policy it was made with and until its evidence ends.
#[tokio::test]
async fn x6_2_a_request_needs_current_authority_until_its_delivery_ends() {
    let edits: [fn(&mut AppraisalTime); 3] = [
        |time| time.policy_selection[0] ^= 1,
        |time| time.chain_time = APPRAISED_AT - 1,
        |time| time.chain_time = EVIDENCE_END,
    ];
    for (case, edit) in edits.into_iter().enumerate() {
        for running in [false, true] {
            let h = Harness::start().await;
            *h.runtime.test_facts.lock().unwrap() = Some(admitted_facts());
            *h.miner.qualify_answer.lock().unwrap() = Some(core(miner_signing(), |_| ()));
            let mut conn = h.connect().await;
            let (status, answer) = conn
                .evidence(&buyer(), "/v1/sandbox/qualify", &qualify_body(5))
                .await;
            assert_eq!(status, 200);
            let answer = QualificationAnswer::open(&answer, PACKAGE_BOUND).unwrap();
            let mut headers = protected_headers();
            headers[3].1 = hex::encode(answer.binding.sha256().unwrap());
            let ends = || {
                let mut facts = admitted_facts();
                let evidence::Authority::Current { time, .. } = &mut facts.authority else {
                    unreachable!()
                };
                edit(time);
                *h.runtime.test_facts.lock().unwrap() = Some(facts);
            };
            if !running {
                ends();
                let (status, _) = conn.send("/v1/chat/completions", &headers, &chat()).await;
                assert_eq!(status, 503, "case {case}");
                assert!(h.miner.infer_headers.lock().unwrap().is_empty());
                continue;
            }
            let gate = h.miner.infer_gate.lock().await;
            let answer =
                tokio::spawn(
                    async move { conn.send("/v1/chat/completions", &headers, &chat()).await },
                );
            reached("the core has the request", || {
                !h.miner.infer_headers.lock().unwrap().is_empty()
            })
            .await;
            ends();
            drop(gate);
            let (_, answer) = answer.await.unwrap();
            let answer = String::from_utf8(answer).unwrap();
            assert!(!answer.contains("first"), "case {case}: {answer}");
        }
    }
}

/// X6.1, M P10: a protected request without current authority is refused before
/// its admission. It takes no number, so an earlier number of the deal, which
/// this one would close, stays open.
#[tokio::test]
async fn x6_1_a_request_without_current_authority_takes_no_number() {
    let h = Harness::start().await;
    h.facts();
    let mut conn = h.connect().await;
    assert_eq!(conn.qualify(5).await, 200);
    // Request 2 is finished; an admitted request 1026 closes 1 and 2.
    h.node.events.lock().unwrap().push(Event {
        chain_order: String::new(),
        id: b"request 2".to_vec(),
        source: BOOK,
        name: "tee.request.closed".into(),
        data: closed(STREAM, 2, 3, 0),
        block_time: unix_now(),
    });
    h.runtime.refresh().await.unwrap();
    let mut headers = protected_headers();
    headers[1].1 = "1026".to_owned();
    h.registered([9; 32]);
    let refused = conn.send("/v1/chat/completions", &headers, &chat()).await;
    assert_eq!((refused.0, code(&refused.1)), (503, "not_ready".to_owned()));
    h.facts();
    assert_eq!(conn.qualify(6).await, 200);
    let (headers, body) = (protected_headers(), chat());
    let first = conn.send("/v1/chat/completions", &headers, &body).await;
    assert_eq!(first.0, 200, "request 1 is still open");
}

/// X6: a qualification is only for the deal's own Book, endpoint and model;
/// another one never reaches the core.
#[tokio::test]
async fn x6_a_qualification_of_other_terms_is_refused() {
    let h = Harness::start().await;
    h.facts();
    let own = String::from_utf8(qualify_body(5)).unwrap();
    for (term, other) in [
        (hex::encode(BOOK), hex::encode([0x77; 64])),
        (PROVIDER.to_owned(), SECOND_PROVIDER.to_owned()),
        (format!("\"{MODEL}\""), "\"other\"".to_owned()),
    ] {
        let body = own.replace(&term, &other);
        assert_ne!(body, own);
        let (status, answer) = h
            .connect()
            .await
            .evidence(&buyer(), "/v1/sandbox/qualify", body.as_bytes())
            .await;
        assert_eq!((status, code(&answer)), (400, "malformed".to_owned()));
    }
    assert!(h.miner.qualify_inputs.lock().unwrap().is_empty());
}

/// The opening of `stream`, a deal of `buyer()` at this endpoint and model that
/// was sold with this evidence profile.
fn protected_deal(
    stream: [u8; 64],
    (provider, model): (&str, &str),
    tls_spki_sha256: [u8; 32],
    tee_profile_sha256: [u8; 32],
) -> Event {
    use tee_market_api::{Address, Protected, Seller, StreamTerms};

    let init = tee_market_api::k1::stream_init(&StreamTerms {
        flags: 0,
        model_hash: Sha256::digest(model).into(),
        model_name: tee_market_api::ModelName::new(model.as_bytes()).unwrap(),
        buyer_wallet: Address(BUYER_WALLET),
        buyer_pubkey: buyer().verifying_key().to_bytes(),
        buyer_box_pubkey: BUYER_BOX,
        seller: Seller {
            wallet: Address(SELLER_WALLET),
            miner_pubkey: miner_key(),
            tls_spki_sha256,
            rates: read_rates(&json!(one_row(
                &json!([1_000_000, 250_000, 2_000_000]),
                100
            ))),
            provider: provider.as_bytes().to_vec(),
        },
        commission_bp: 50,
        deal_money: 1_000_000,
        handover_backing: 1,
        protected: Some(Protected {
            tee_profile_sha256,
            offer_evidence_sha256: [4; 32],
        }),
        covered: None,
    });
    Event {
        chain_order: String::new(),
        id: stream.to_vec(),
        source: BOOK,
        name: "tee.stream.extended".into(),
        data: json!({"stream":hex::encode(stream),"counter":2,"mask":1,
            "init_data_hash":hex::encode(tee_market_api::blake3::hash(&init)),
            "s1":hex::encode(&init)}),
        block_time: unix_now(),
    }
}

/// X6, X6.1, B5: the released profile of an endpoint and model qualifies only a
/// deal that froze exactly it, not an ordinary deal of the same endpoint and
/// model nor one that was sold with another profile.
#[tokio::test]
async fn x6_1_the_released_profile_is_only_for_the_deals_that_froze_it() {
    let tls = TlsIdentity::generate().unwrap();
    let tls_spki_sha256 = tls.spki_sha256();
    let (seller, _) = admitted_pair_offer_at(true, tls_spki_sha256);
    let clock = Arc::new(FakeClock::default());
    assert!(tee_seller::GuestClock::set_ms(&*clock, NOW * 1000));
    let node = Arc::new(Node::default());
    *node.network.lock().unwrap() = Some([0x5a; 32]);
    let runtime = Runtime::new(seller, "miner.sock".into(), node, tls, clock.clone()).unwrap();
    let released = tee_confidential_verify::release_profile(TEE_ENDPOINT, TEE_MODEL).unwrap();
    let released = released.profile.sha256();
    let mut ordinary = deal_fields(stream_address(BOOK, 1));
    ordinary["provider"] = json!(TEE_ENDPOINT);
    ordinary["tls_spki_sha256"] = json!(hex::encode(tls_spki_sha256));
    let ordinary = Event {
        chain_order: String::new(),
        id: b"ordinary".to_vec(),
        source: BOOK,
        name: "tee.stream.deployed".into(),
        data: pack(&ordinary),
        block_time: NOW,
    };
    let protected = |account, tee_profile_sha256| {
        let (stream, pair) = (stream_address(BOOK, account), (TEE_ENDPOINT, TEE_MODEL));
        protected_deal(stream, pair, tls_spki_sha256, tee_profile_sha256)
    };
    let deals = vec![ordinary, protected(2, [3; 32]), protected(3, released)];
    let view = runtime.seller.apply_update(NOW * 1000, deals, &*clock);
    view.unwrap();
    for (account, expected) in [(1, None), (2, None), (3, Some(released))] {
        let stream = stream_address(BOOK, account);
        let (_, _, provider, model) = runtime.seller.deal_parties(&stream).unwrap();
        let facts = runtime.protected_facts(&stream, &provider, &model);
        let profile = facts.map(|facts| facts.tee_profile_sha256);
        assert_eq!(profile, expected, "deal {account}");
    }
}

/// X6: a deal that was sold as protected takes no request without its
/// qualification, so no prompt of it goes out as ordinary inference.
#[tokio::test]
async fn x6_a_protected_deal_takes_no_request_without_its_qualification() {
    let h = Harness::start().await;
    h.facts();
    let stream = stream_address(BOOK, 0x2a);
    let event = |id: u8, name: &str, data: Value| Event {
        chain_order: String::new(),
        id: vec![0xe0, id],
        source: stream,
        name: name.into(),
        data,
        block_time: unix_now(),
    };
    let tls_spki_sha256 = h.runtime.tls.spki_sha256();
    h.node.events.lock().unwrap().extend([
        protected_deal(stream, (PROVIDER, MODEL), tls_spki_sha256, [3; 32]),
        event(2, "tee.stream.funded", json!({"amount":1000})),
        event(3, "tee.stream.handover", handover()),
    ]);
    h.runtime.refresh().await.unwrap();
    let sold = h.runtime.seller.deal_protected_profile(&stream);
    assert_eq!(sold, Some([3; 32]));
    let headers = [
        ("Tee-Deal", hex::encode(stream)),
        ("Tee-Request", "1".to_owned()),
        ("Tee-Sig", signature(stream)),
    ];
    let mut conn = h.connect().await;
    let (status, answer) = conn.send("/v1/chat/completions", &headers, &chat()).await;
    assert_eq!(status, 503, "taken: {}", String::from_utf8_lossy(&answer));
    assert_eq!(code(&answer), "not_ready");
    assert!(h.miner.infer_headers.lock().unwrap().is_empty());
}

fn native_sell_call() -> WalletCall {
    WalletCall {
        to: BOOK,
        method: "sell".to_owned(),
        body: json!({
            "offer": {"rates":one_row(&json!([11,3,7]), 4096), "provider":"https://api.example.test/v1",
                "text":hex::encode(chat_text([0, 0]))},
            "add_slots":1, "slot_backing":90, "expires_at":100,
            "boost_previous_signed_at":0, "boost_through":0, "signed_at":99,
            "offer_sig":hex::encode([0x24; 64]),
        }),
        value: 17,
    }
}

#[test]
fn x6_native_sell_preserves_the_original_ordinary_w1_bytes() {
    let mut wire = native_sell_call().send_body(13).unwrap();
    assert_eq!(wire.len(), 573);
    // The attached SHELL: the call's value and the Book's funding of a `sell`.
    let funding = tee_market_api::book_call_funding(tee_market_api::method::MARKET_SELL);
    assert_eq!(wire[84..100], (17 + funding).to_le_bytes());
    wire[84..100].copy_from_slice(&(17 + tee_market_api::BOOK_FEE).to_le_bytes());
    // The full W1 body with the Book's tariff alone, including the fixed rates and framing.
    assert_eq!(
        hex::encode(Sha256::digest(&wire)),
        "b7f80d866029f05a3354660762182305da9126d4c89e05a3c8cc93c2036291e8",
    );
}

#[test]
fn x6_native_sell_carries_the_exact_protected_suffix() {
    use tee_market_api::{codec::body_bytes, Decode, SellArgs, SendArgs};

    let evidence = b"original upstream evidence\0\xff";
    let profile = [0x23; 32];
    let digest: [u8; 32] = Sha256::digest(evidence).into();
    let mut call = native_sell_call();
    let ordinary_wire = call.send_body(13).unwrap();
    let ordinary = SendArgs::from_bytes(body_bytes(&ordinary_wire).unwrap()).unwrap();
    call.body["protected"] = json!({
        "tee_profile_sha256":hex::encode(profile),
        "offer_evidence_sha256":hex::encode(digest),
        "evidence":hex::encode(evidence),
    });
    let wire = call.send_body(13).unwrap();
    let send = SendArgs::from_bytes(body_bytes(&wire).unwrap()).unwrap();
    assert_eq!(send.method, tee_market_api::method::MARKET_SELL);
    let payload = body_bytes(&send.body).unwrap();
    // W4: the wallet writes its key and registration over the first 145 bytes.
    assert_eq!(payload[..145], [0; 145]);
    let mut stamped = payload.to_vec();
    stamped[32 + 64] = 1;
    let opened = SellArgs::from_bytes(&stamped)
        .unwrap()
        .protected
        .expect("protected native sell suffix");
    assert_eq!(opened.protected.tee_profile_sha256, profile);
    assert_eq!(opened.protected.offer_evidence_sha256, digest);
    assert_eq!(opened.evidence, evidence);
    let suffix = payload
        .strip_prefix(body_bytes(&ordinary.body).unwrap())
        .unwrap();
    assert_eq!(
        suffix,
        [
            &[1, 1][..],
            &profile,
            &digest,
            &(evidence.len() as u32).to_le_bytes(),
            evidence
        ]
        .concat()
    );
}

#[test]
fn x6_native_sell_refuses_an_invalid_protected_opening() {
    let mut call = native_sell_call();
    for protected in [
        Value::Null,
        json!({
            "tee_profile_sha256":hex::encode([0x23; 32]),
            "offer_evidence_sha256":hex::encode([0; 32]),
            "evidence":hex::encode(b"uncommitted evidence"),
        }),
    ] {
        call.body["protected"] = protected;
        assert!(call.send_body(13).is_err(), "invalid protected native sell");
    }
}

/// P12. Hold wallet ingress after signing and run a second dispatch before
/// the first list can leave. No later block should consume another core slot.
#[tokio::test]
async fn p12_waiting_for_ingress_does_not_repeat_the_signing_pass() {
    check_waiting_list(false).await;
}

#[tokio::test]
async fn p12_restart_before_signing_keeps_the_same_deadline_and_one_signing_pass() {
    check_waiting_list(true).await;
}

async fn check_waiting_list(restart: bool) {
    let h = Harness::start().await;
    let runtime = &h.runtime;
    let dispatcher = runtime.dispatch.lock().await;
    let seller = &runtime.seller;
    let start = runtime.clock.now_ms();
    let complete = |runtime: &Runtime, n: u64, at| {
        // These replay fixtures bypass the HTTP reservation and store the state themselves.
        runtime.seller.room.store(
            crate::state::SEALED_STATE,
            std::sync::atomic::Ordering::SeqCst,
        );
        let admission = runtime
            .seller
            .admit_ms(
                BuyerRequest {
                    deal: hex::encode(STREAM),
                    n: n.to_string(),
                    sig: signature(STREAM),
                    body: br#"{"model":"canonical","messages":[],"stream":true}"#.to_vec(),
                },
                at,
                runtime.mono(),
            )
            .unwrap();
        runtime
            .seller
            .finish_at(&admission, Some(certificate(STREAM, n, 1)), true, None, at)
            .unwrap();
    };
    complete(runtime, 1, start);
    let h = if restart {
        let state = seller.take_state().unwrap();
        drop(dispatcher);
        drop(h);
        // The clock follows the chain in whole seconds: a restart in the next second would find
        // the list due already.
        Harness::start_with_state(Some(&state), start / 1000).await
    } else {
        drop(dispatcher);
        h
    };
    let runtime = &h.runtime;
    let _dispatcher = runtime.dispatch.lock().await;
    tokio::time::pause();
    let seller = &runtime.seller;
    assert_eq!(seller.drain_delay(start), Some(1000));
    assert!(seller.due_invoices(start + 999, false).is_empty());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(runtime.clock.set_ms(start + 1000));
    runtime.prepare_lists().await.unwrap();
    assert_eq!(h.miner.invoice_signatures.load(Ordering::SeqCst), 1);
    runtime.prepare_lists().await.unwrap();
    assert_eq!(h.miner.invoice_signatures.load(Ordering::SeqCst), 1);
    // A row arrives after signing but before nonce assignment. Replace
    // the superseded prefix, or sending it strands the tail on its own.
    complete(runtime, 2, start + 1000);
    runtime.prepare_lists().await.unwrap();
    assert_eq!(h.miner.invoice_signatures.load(Ordering::SeqCst), 2);
    let list = runtime.writes.lock().unwrap().pop_front().unwrap();
    assert_eq!(list.numbers(), [1, 2]);
    assert!(runtime.writes.lock().unwrap().is_empty());
    assert!(seller.begin_send(&list, start + 1001, runtime.now(), 0));
    runtime.prepare_lists().await.unwrap();
    assert!(runtime.writes.lock().unwrap().is_empty());
}

#[tokio::test]
async fn w1_unaffordable_write_waits_for_a_top_up_without_blocking_others() {
    let h = Harness::start().await;
    let call = |value| WalletCall {
        to: BOOK,
        method: "withdraw".into(),
        body: json!({"provider":"https://example.com"}),
        value,
    };
    let mut small = call(0);
    small.to = [0x58; 64];
    let held = small.wallet_cost().unwrap();
    assert_eq!(
        held,
        small.value + crate::tariff(small.method_id()) + tee_market_api::WALLET_CALL_COST
            - 2 * tee_market_api::FEE_UNIT
            + tee_market_api::wallet_send_fuel(
                &small.send_body(tee_market_api::FUEL).unwrap()[4..]
            )
    );
    h.runtime.local.lock().await.wallet = Some(Zeroizing::new(vec![1; 32]));
    assert!(h.runtime.signing_enabled().await);
    let mut large = call(held + 1);
    large.to = [0x57; 64];
    let needed = large.wallet_cost().unwrap();
    *h.node.wallet_funds.lock().unwrap() = Some(held);
    h.runtime.writes.lock().unwrap().extend([large, small]);
    let _ = h.runtime.dispatch_actions(None).await;
    let paid = || {
        h.node
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.method == "withdraw" && matches!(c.to[0], 0x57 | 0x58))
            .map(|c| c.value)
            .collect::<Vec<_>>()
    };
    assert_eq!(paid(), [0]);
    let _ = h.runtime.dispatch_actions(None).await;
    assert_eq!(h.runtime.shortages.lock().unwrap().len(), 1);
    *h.node.wallet_funds.lock().unwrap() = Some(needed);
    for _ in 0..2 {
        let _ = h.runtime.dispatch_actions(None).await;
    }
    assert_eq!(paid(), [0, held + 1]);
    assert!(h.runtime.shortages.lock().unwrap().is_empty());
}

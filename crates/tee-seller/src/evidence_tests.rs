//! X6, X6.2 on the seller's buyer transport, with a test-only Unix miner:
//! `Tee-Evidence-Sig` on this connection, the qualification forward with the
//! connection binding, the protected `/v1/infer` headers and the receipt
//! package custody until the buyer's acknowledgement.
use super::*;
use crate::state::support::*;
use axum::{
    extract::State,
    routing::{get, post, put},
    Json, Router,
};
use ed25519_dalek::{Signer as _, SigningKey as BuyerKey};
use std::sync::atomic::AtomicBool;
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
    events: Mutex<Vec<Event>>,
    calls: Mutex<Vec<WalletCall>>,
    reads: AtomicUsize,
    network: Mutex<Option<[u8; 32]>>,
    /// G8, X1: the native balance of each stream.
    balances: NativeBalances,
}

#[async_trait]
impl Chain for Node {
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
            block_time_ms: unix_now() * 1000 + reads.min(999),
        })
    }
    async fn lookup_deal(&self, _: [u8; 64]) -> Result<ChainUpdate, String> {
        Ok(ChainUpdate {
            events: vec![],
            block_time_ms: unix_now() * 1000,
        })
    }
    async fn stream_balance(&self, stream: [u8; 64]) -> Option<u128> {
        self.balances.of(&stream)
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

#[derive(Default)]
struct Miner {
    status: Mutex<Value>,
    qualify_inputs: Mutex<Vec<Value>>,
    infer_headers: Mutex<Vec<http::HeaderMap>>,
    deletes: AtomicUsize,
    /// The core's receipt handoff is complete.
    complete: AtomicBool,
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
    static AT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    let now = *AT.get_or_init(unix_now);
    serde_json::to_vec(&envelope(json!({"v":1,"type":"receipt","signer":hex::encode(miner_key()),
        "request_id":hex::encode([0x71;16]),"tool":"seller","context":hex::encode(context(STREAM,n)),
        "profile":PROVIDER,"model":MODEL,"model_reported":"provider/model","upstream_id":"fixture",
        "http_status":200,"stream":true,"complete":true,"stalled":false,"certified":true,
        "input_tokens":10,"cached_tokens":0,"output_tokens":5,"usage":null,"provenance":null,
        "request_sha256":hex::encode([0;32]),"response_sha256":hex::encode([0;32]),
        "started_at":now*1000,"first_token_at":now*1000,"finished_at":now*1000,
        "certificate":certificate(STREAM,n,1)})))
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
        let router = Router::new()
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
                        .body(axum::body::Body::from(b"LOCAL TEST-ONLY WALLET FORMAT".as_slice()))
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
                post(|State(s): State<Arc<Miner>>, Json(input): Json<Value>| async move {
                    s.qualify_inputs.lock().unwrap().push(input);
                    Response::builder()
                        .header("content-type", "application/json")
                        .body(axum::body::Body::from(format!(
                            r#"{{"binding":{BINDING},"evidence":"00","signature":"00"}}"#
                        )))
                        .unwrap()
                }),
            )
            .route(
                "/v1/infer",
                post(|State(s): State<Arc<Miner>>, headers: http::HeaderMap| async move {
                    s.infer_headers.lock().unwrap().push(headers);
                    Response::builder()
                        .header("content-type", "text/event-stream")
                        .header("miner-request-id", hex::encode([0x71; 16]))
                        .body(axum::body::Body::from(
                            "data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\ndata: [DONE]\n\n",
                        ))
                        .unwrap()
                }),
            )
            .route(
                "/v1/receipts/{id}",
                get(|State(s): State<Arc<Miner>>| async move {
                    let body = if s.complete.load(Ordering::SeqCst) {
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
            axum::serve(listener, router).await.unwrap();
        })];
        let seller = Seller::new(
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
        let node = Arc::new(Node::default());
        let event = |source: [u8; 64], name: &str, data: Value| {
            static NEXT: AtomicUsize = AtomicUsize::new(1);
            Event {
                id: NEXT.fetch_add(1, Ordering::SeqCst).to_be_bytes().to_vec(),
                source,
                name: name.into(),
                data,
                block_time: unix_now(),
            }
        };
        let mut reg = registration(unix_now(), unix_now() + 86400);
        reg["tls_spki_sha256"] = json!(hex::encode(hash));
        let mut deal = deal_fields(STREAM);
        deal["tls_spki_sha256"] = json!(hex::encode(hash));
        node.events.lock().unwrap().extend([
            event(PARAMETERS, "tee.params.tuning", json!({"tuning":tuning()})),
            event(PARAMETERS, "tee.params.market", json!({"market":market()})),
            event(SELLER_WALLET, "tee.registration", reg),
            event(
                BOOK,
                "tee.book.created",
                json!({"model_hash":hex::encode(Sha256::digest(MODEL.as_bytes())),"flags":0}),
            ),
            event(BOOK, "tee.stream.deployed", pack(&deal)),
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
        *self.runtime.test_identities.lock().unwrap() = Some(([1; 32], [8; 32], [3; 32]));
    }

    async fn connect(&self) -> Buyer {
        let tcp = tokio::net::TcpStream::connect(self.address).await.unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone().into()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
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
                None => body.ends_with(b"\r\n0\r\n\r\n"),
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
    assert_eq!((status, code(&answer)), (503, "not_ready".to_owned()));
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
    assert_eq!(status, 503, "the other connection signs again");
    // A malformed request ends its connection (P9).
    let (status, _) = conn.evidence(&buyer(), path, &loose).await;
    assert_eq!(status, 400);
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
        id: b"r260 registration".to_vec(),
        source: SELLER_WALLET,
        name: "tee.registration".into(),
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
    let profile: &'static AdmittedProfile = Box::leak(Box::new(AdmittedProfile {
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
        source_snapshot: None,
        evidence: appraise,
        receipt: None,
        package_bytes: PACKAGE_BOUND,
    }));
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
    h.miner.complete.store(true, Ordering::SeqCst);
    let (status, answer) = conn.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!(status, 200);
    assert_eq!(answer, package(1));
    let (status, _) = conn
        .evidence(&buyer(), path, &receipt_body(Some([0; 32])))
        .await;
    assert_eq!(status, 400, "another hash");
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
        let _ = h.runtime.dispatch_actions().await;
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
}

/// X6.2: the end of the stream does not discharge an unacknowledged
/// protected package: the deal's proved C2 buyer still reads it and only its
/// matching acknowledgement releases it; another key is refused.
#[tokio::test]
async fn x6_2_an_unacknowledged_package_stays_readable_after_the_stream_ends() {
    let h = Harness::start().await;
    h.facts();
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
    h.miner.complete.store(true, Ordering::SeqCst);
    h.node.events.lock().unwrap().push(Event {
        id: vec![0xee; 8],
        source: BOOK,
        name: "tee.stream.ended".into(),
        data: json!({"stream":hex::encode(STREAM),"seller_wallet":hex::encode(SELLER_WALLET)}),
        block_time: unix_now(),
    });
    let _ = h.runtime.refresh().await;
    assert!(h.runtime.seller.deal_parties(&STREAM).is_none(), "ended");
    let _ = h.runtime.dispatch_actions().await;
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 0, "still owed");
    let path = "/v1/sandbox/receipt";
    let mut conn = h.connect().await;
    let (status, _) = conn
        .evidence(&buyer_key_other(), path, &receipt_body(None))
        .await;
    assert_eq!(status, 401, "another key");
    let (status, answer) = conn.evidence(&buyer(), path, &receipt_body(None)).await;
    assert_eq!((status, answer), (200, package(1)));
    let ack = Sha256::digest(package(1)).into();
    let (status, answer) = conn
        .evidence(&buyer(), path, &receipt_body(Some(ack)))
        .await;
    assert_eq!((status, answer), (200, b"{}".to_vec()));
    let _ = h.runtime.dispatch_actions().await;
    assert_eq!(h.miner.deletes.load(Ordering::SeqCst), 1, "released");
}
/// X6.2: reject an oversized original native receipt even inside a small handoff.
#[test]
fn x6_2_seller_refuses_an_oversized_native_receipt_envelope() {
    use sandbox_records::protected::{NATIVE_RECEIPT_BOUND, PACKAGE_BOUND};
    let mut envelope = b"{}".to_vec();
    envelope.resize(NATIVE_RECEIPT_BOUND + 1, b' ');
    let body = serde_json::json!({
        "native_receipt": hex::encode(envelope),
        "protected_status": "incomplete",
    })
    .to_string();
    assert!(body.len() < PACKAGE_BOUND);
    assert!(crate::evidence::handoff(body.as_bytes()).is_none());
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
    *h.runtime.test_identities.lock().unwrap() = Some(([1; 32], [9; 32], [3; 32]));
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

fn native_sell_call() -> WalletCall {
    WalletCall {
        to: BOOK,
        method: "sell".to_owned(),
        body: json!({
            "offer": {"prices":[11,3,7], "provider":"https://api.example.test/v1", "context_length":4096},
            "add_slots":1, "slot_backing":90, "expires_at":100,
            "boost_previous_signed_at":0, "boost_through":0, "signed_at":99,
            "offer_sig":hex::encode([0x24; 64]),
        }),
        value: 17,
    }
}

#[test]
fn x6_native_sell_preserves_the_original_ordinary_w1_bytes() {
    let wire = native_sell_call().send_body(13).unwrap();
    assert_eq!(wire.len(), 444);
    // The full W1 body from the previous encoder, including the fixed tariff and framing.
    assert_eq!(
        hex::encode(Sha256::digest(&wire)),
        "93984e11f6c9dfe53c8d5347914713ea6627980b492d9863d5f3766d3cad16a5",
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
    let opened = SellArgs::from_bytes(payload)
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

//! Test canon SSSC-11: one inference lease with every role in its own code: the customer's client,
//! the daughter's supervisor and gateway, its test buyer and the TLS connection to the miner. The
//! first private byte of each phase waits for the checks of its sender.

use super::*;
use crate::capsule;
use axum::{body::Body, extract::ConnectInfo, Router};
use sandbox_records::Decision;
use sandbox_supervisor::{
    gateway::{ConnectionId, Gateway},
    lease::{Byop, Chain as LeaseChain, CommittedDelivery, Lease, Parent, PendingOrder, Workload},
    test_buyer::{Funds, Gate, Native, PolicyWallet, TestBuyer},
};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const FILE: &str = "the private file of the customer";
const PROMPT: &str = "the private prompt of the workload";
const CONNECTION: u64 = 5;

/// Who gets a message.
#[derive(Clone, Copy, Debug, PartialEq)]
enum To {
    Daughter,
    Customer,
    Envd,
    Miner,
}

/// Every message of the run in its order.
type Wire = Arc<Mutex<Vec<(To, Vec<u8>)>>>;

/// The phases of SSSC-11 in their order, each by its receiver and its first private bytes.
const PHASES: [(To, &str); 4] = [
    (To::Daughter, "{\"access\":"),
    (To::Customer, "\"access_token\":"),
    (To::Envd, FILE),
    (To::Miner, PROMPT),
];

/// When each phase was first seen.
fn first_seen(wire: &Wire) -> [Option<usize>; 4] {
    let wire = wire.lock().unwrap();
    PHASES.map(|(to, private)| {
        let of = |(at, bytes): &(To, Vec<u8>)| {
            *at == to && String::from_utf8_lossy(bytes).contains(private)
        };
        wire.iter().position(of)
    })
}

/// The one check that fails.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fails {
    Nothing,
    /// The client's: the connection has another key than the attested one.
    ConnectionKey,
    /// The daughter's: the Access arrives with the signature of another key than the order's.
    AccessKey,
    /// The gateway's: the token is not of a live connection.
    Token,
    /// The buyer's: the miner has another TLS key than the deal's.
    MinerKey,
}

struct SyntheticAttestor;

#[async_trait]
impl tee_miner::Attestor for SyntheticAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        Ok(synthetic::attestation(&report_data))
    }
}

struct NoWorkload;

impl Workload for NoWorkload {
    fn start(&self, _: &Profile, _: Option<&Byop>) -> Result<(), String> {
        Ok(())
    }
    fn deny(&self, _: std::net::Ipv4Addr) -> Result<(), String> {
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        Ok(())
    }
}

/// The proved Init of the daughter's inference wallet.
const INIT: Checkpoint = Checkpoint {
    block_id: [0xb1; 32],
    transaction_id: [0xc1; 32],
    event_index: 4,
};

/// The daughter's reading of the chain, and its buyer with one open deal of the miner.
struct DaughterChain {
    owner_event: OnceLock<Event>,
    order: Prepared,
    committed: OnceLock<CommittedDelivery>,
    miner: std::net::SocketAddr,
    miner_spki: [u8; 32],
    disk: tempfile::TempDir,
}

#[async_trait]
impl LeaseChain for DaughterChain {
    async fn pending_order(&self, lease: &A64) -> Option<PendingOrder> {
        (*lease == self.order.address).then(|| PendingOrder {
            payer: customer_wallet(),
            terms: self.order.init.order.terms.clone(),
            chain_time_s: synthetic::NOW,
        })
    }
    async fn parent(&self, wallet: &A64) -> Option<Parent> {
        (*wallet == seller_wallet()).then(|| Parent {
            key: public(PARENT),
            identity_sha256: registration().identity_sha256(),
        })
    }
    async fn delivery(&self, _lease: &A64) -> Option<CommittedDelivery> {
        self.committed.get().cloned()
    }
    async fn buyer_authorized(
        &self,
        payer: A64,
        lease: A64,
        identity: sandbox_records::BuyerWalletIdentity,
    ) -> bool {
        let Some(event) = self.owner_event.get() else {
            return false;
        };
        let r = release();
        let wallet = r.seller_wallet(&identity.wallet_id()).unwrap();
        let rows = [
            wallet_init(&wallet, &identity.wallet_id(), INIT.block_id[0]),
            event.clone(),
        ];
        tee_seller::daughter_chain::buyer_authorized(&r, &payer, &lease, identity, &rows)
    }
    async fn buyer_wallet_init(
        &self,
        _payer: A64,
        _lease: A64,
        _identity: sandbox_records::BuyerWalletIdentity,
        _key: &[u8; 32],
    ) -> Option<Checkpoint> {
        Some(INIT)
    }
    async fn start_test_buyer(
        &self,
        _wallet_id: [u8; 32],
        _seed: &[u8; 32],
        policy: InferencePolicy,
        gate: Arc<Gate>,
    ) -> Option<TestBuyer> {
        let native: Arc<dyn Native> = Arc::new(NoWallet);
        let wallet = PolicyWallet::new(native.clone(), &policy, Arc::new(NoWallet), gate.clone());
        let fees = tee_seller::Fees {
            rent_per_day: 86_400,
            payout: 3,
            invoice_report: 0,
            work: 4,
            deploy: 11,
        };
        let buyer = tee_buyer::Buyer::start(
            Arc::new(wallet),
            [7; 64],
            [6; 64],
            tee_seller::k1::PackageIds::fresh([7; 352]),
            [8; 32],
            fees,
            self.disk.path().into(),
        )
        .await;
        let model = policy.models[0].clone();
        let kept = tee_buyer::Kept {
            keys: tee_buyer::Keys::fresh(),
            session: "own".into(),
            model: model.clone(),
            stream: Some([0x24; 64]),
            next: 1,
            exposure: BTreeMap::new(),
            purchase: None,
            topped: None,
        };
        // B5: the terms of the deal, whose seller's TLS key is the miner's.
        let mut terms = [
            &[0x24; 64][..],
            &[0x25; 64],
            &[7; 64],
            &[0; 64],
            &public(0x12),
        ]
        .concat();
        terms.extend(self.miner_spki);
        for number in [50u64, 1] {
            terms.extend(number.to_be_bytes());
        }
        terms.extend(1_000_000u128.to_be_bytes());
        terms.push(32);
        terms.extend([0x26; 32]);
        let prices = tee_market_api::Prices {
            input: 1,
            cached: 1,
            write_short: 1,
            write_long: 1,
            output: 1,
        };
        let rates = tee_market_api::Rates::from_chat(vec![tee_market_api::RateRow {
            up_to: 4096,
            prices,
        }]);
        let deal = buyer.open(terms, rates, buyer.book(&model), kept);
        *deal.at.lock().unwrap() = self.miner.to_string();
        let session = ("own".to_owned(), model);
        buyer.sessions.lock().unwrap().insert(session, deal);
        Some(TestBuyer::new(buyer, policy, gate, native))
    }
}

/// An inference wallet that sends nothing.
struct NoWallet;

#[async_trait]
impl tee_buyer::Wallet for NoWallet {
    async fn deploy(&self) {}
    async fn send(&self, _: A64, _: &str, _: Vec<u8>, _: u128) -> tee_buyer::Sent {
        tee_buyer::Sent::Refused
    }
    async fn balance(&self, _: A64) -> Option<u128> {
        None
    }
    async fn account_data(&self, _: A64) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<tee_seller::Event>, u64) {
        (Vec::new(), 1)
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: A64) {}
    async fn initialized_stream(&self, _: A64, _: A64, _: u64) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
}

impl Native for NoWallet {
    fn close(&self) {}
}

#[async_trait]
impl Funds for NoWallet {
    async fn account_data(&self, _: A64) -> Option<Vec<u8>> {
        None
    }
    async fn balance(&self) -> Option<u128> {
        None
    }
}

/// One request on `connection` of the daughter.
async fn ask(router: &Router, connection: u64, request: http::Request<Body>) -> (u16, Vec<u8>) {
    let mut request = request;
    let peer = std::net::SocketAddr::from(([203, 0, 113, 9], 40_000));
    request.extensions_mut().insert(ConnectionId(connection));
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    (status, body.unwrap().to_vec())
}

/// The parent's request on its assigning connection, which succeeds.
async fn parent_asks(router: &Router, path: &str, body: String) -> Vec<u8> {
    let request = http::Request::post(format!("/v1/sandbox/{path}"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    let (status, body) = ask(router, 1, request).await;
    assert_eq!(status, 200, "{path} {}", String::from_utf8_lossy(&body));
    body
}

/// The customer's connection to the daughter.
struct Line {
    forges: bool,
    router: Router,
    spki: [u8; 32],
    wire: Wire,
}

#[async_trait]
impl Exchange for Line {
    fn spki_sha256(&self) -> [u8; 32] {
        self.spki
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> crate::Result<u16> {
        let mut body = body;
        if self.forges && body.starts_with(b"{\"access\":") {
            let mut reader = Reader::new(&body).unwrap();
            let access = Access::decode(reader.obj().unwrap().key("access").unwrap()).unwrap();
            let forged = hex::encode(key(ACCESS + 1).sign(&access.sha256()).to_bytes());
            let at = body.len() - forged.len() - 2;
            body[at..at + forged.len()].copy_from_slice(forged.as_bytes());
        }
        self.wire.lock().unwrap().push((To::Daughter, body.clone()));
        let mut request = http::Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request.body(Body::from(body)).unwrap();
        let (status, answer) = ask(&self.router, CONNECTION, request).await;
        self.wire
            .lock()
            .unwrap()
            .push((To::Customer, answer.clone()));
        sink(&answer);
        Ok(status)
    }
}

struct Lines(Mutex<Option<Line>>);

#[async_trait]
impl Connector for Lines {
    async fn open(&self, _: &Origin, _: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        Ok(Box::new(self.0.lock().unwrap().take().unwrap()))
    }
}

/// The miner's TLS listener and its key's digest; it records what it gets and answers nothing
/// useful.
async fn miner(wire: Wire) -> (std::net::SocketAddr, [u8; 32]) {
    let pair = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let certificate = params.self_signed(&pair).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(pair.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(mut stream) = acceptor.accept(stream).await else {
                continue;
            };
            let mut request = Vec::new();
            while !String::from_utf8_lossy(&request).contains(PROMPT) {
                if !matches!(stream.read_buf(&mut request).await, Ok(n) if n > 0) {
                    break;
                }
            }
            wire.lock().unwrap().push((To::Miner, request));
            let answer = "HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\n\r\n{}";
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    (address, sha256(&pair.public_key_der()))
}

/// The whole lease in which `fails`; the wire of it.
async fn lease(fails: Fails) -> Wire {
    let wire = Wire::default();
    let (miner, mut miner_spki) = miner(wire.clone()).await;
    if fails == Fails::MinerKey {
        miner_spki[0] ^= 1;
    }
    let order = prepare(&release(), &inference_request()).unwrap();
    let chain = Arc::new(DaughterChain {
        owner_event: OnceLock::new(),
        order: order.clone(),
        committed: OnceLock::new(),
        miner,
        miner_spki,
        disk: tempfile::tempdir().unwrap(),
    });
    let daughter = Lease::new(
        boot(SPKI),
        profile(),
        artifacts(),
        vec![synthetic::collateral()],
        Arc::new(SyntheticAttestor),
        chain.clone(),
        Arc::new(NoWorkload),
    )
    .unwrap();
    let router = daughter.clone().router();

    // The parent: Boot, Assignment, final Session, the signed Delivery and its handoff.
    let challenge = |n: u8| hex::encode([n; 32]);
    let request = format!(r#"{{"challenge":"{}","stage":"boot"}}"#, challenge(0x52));
    let opened = parent_asks(&router, "attest", request).await;
    let mut w = world();
    let e = &mut w.evidence;
    e.boot = AttestationOpening::from_canonical(&opened).unwrap();
    let scope = |of: &str| {
        format!(
            r#"{of}"lease":"{}",{}"seller_wallet":"{}",{}"terms_sha256":"{}"}}"#,
            hex::encode(order.address),
            if of == "{" {
                ""
            } else {
                r#""purpose":"delivery","#
            },
            hex::encode(seller_wallet()),
            if of == "{" {
                ""
            } else {
                r#""stage":"session","#
            },
            hex::encode(order.terms_sha256)
        )
    };
    let asked = parent_asks(&router, "assign", scope("{")).await;
    let asked: serde_json::Value = serde_json::from_slice(&asked).unwrap();
    let asked = hex::decode(asked["challenge"].as_str().unwrap()).unwrap();
    e.assignment.challenge = asked.try_into().unwrap();
    e.assignment.lease = order.address;
    e.assignment.terms_sha256 = order.terms_sha256;
    let digest = e.assignment.sha256();
    e.parent_signature = key(PARENT).sign(&digest).to_bytes();
    e.assignment_signature = key(DIRECT).sign(&digest).to_bytes();
    let submit = format!(
        r#"{{"assignment":{},"assignment_signature":"{}","parent_addresses":[],"parent_signature":"{}","salt":"{}"}}"#,
        String::from_utf8(e.assignment.to_canonical()).unwrap(),
        hex::encode(e.assignment_signature),
        hex::encode(e.parent_signature),
        hex::encode([0; 32])
    );
    parent_asks(&router, "assign", submit).await;
    let request = scope(&format!(r#"{{"challenge":"{}","#, challenge(0x53)));
    let opened = parent_asks(&router, "attest", request).await;
    e.session = AttestationOpening::from_canonical(&opened).unwrap();
    e.buyer_wallet_init = Some(INIT);
    w.order = order.clone();
    w.delivery = Delivery {
        manifest: e.session.record.clone(),
        attestation_challenge: [0x53; 32],
        evidence_sha256: e.sha256(),
    };
    w.sign();
    let decision = Decision {
        block_id: w.evidence.session_view.decision_block,
        order_init_hash: order.init_hash,
        terms_sha256: order.terms_sha256,
        checkpoint_time: 1_000,
        authority_until: 2_000,
        registration: registration().0,
    };
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let handoff = format!(
        r#"{{"certificate":"{}","decision":{},"delivery":{},"evidence":{}}}"#,
        hex::encode(w.certificate),
        text(decision.to_canonical()),
        text(w.delivery.to_canonical()),
        text(w.evidence.to_canonical())
    );
    parent_asks(&router, "assign", handoff).await;
    let committed = CommittedDelivery {
        delivery: w.delivery.clone(),
        carrier: w.carrier(),
        ends_at: ENDS_AT,
        chain_time_s: synthetic::NOW,
    };
    assert!(chain.committed.set(committed).is_ok());

    // envd: the workload's command puts the prompt to the inference socket.
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (c0, running, seen) = (
        sandbox_supervisor::test_buyer::router(daughter.clone()),
        daughter.clone(),
        wire.clone(),
    );
    let model = inference_request().inference.unwrap().inference_policy;
    let model = model.models[0].clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !String::from_utf8_lossy(&request).contains(FILE) {
                stream.read_buf(&mut request).await.unwrap();
            }
            seen.lock().unwrap().push((To::Envd, request));
            while running.test_buyer().is_none() {
                tokio::task::yield_now().await;
            }
            let prompt = serde_json::json!({
                "model": model,
                "session_id": "own",
                "messages": [{"role": "user", "content": PROMPT}],
            });
            let request = http::Request::post("/v1/chat/completions")
                .body(Body::from(prompt.to_string()))
                .unwrap();
            ask(&c0, 0, request).await;
            let answer = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n[]";
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = Gateway::new(socket, files, daughter.clone());

    // The customer: its client over the proved chain, then one private file.
    let buyer = w
        .delivery
        .manifest
        .inference
        .unwrap()
        .buyer_wallet
        .wallet_id();
    let r = release();
    let wallet = sbc3::wallet(&r.network, &r.market_package_vector, &buyer).unwrap();
    let init = wallet_init(&wallet, &buyer, INIT.block_id[0]);
    let sandbox_records::BuyerWalletIdentity::Stable {
        operational_key, ..
    } = w.delivery.manifest.inference.unwrap().buyer_wallet
    else {
        panic!("missing buyer identity")
    };
    let proof = install(&w.order, &wallet, &operational_key);
    let (mut client, facts, _, _) = client_of(w, Submission::Accepted, BTreeMap::new());
    facts.state.lock().unwrap().module_more = vec![(wallet, vec![init])];
    client.connector = Arc::new(Lines(Mutex::new(Some(Line {
        forges: fails == Fails::AccessKey,
        router: router.fallback_service(gateway.router()),
        spki: match fails {
            Fails::ConnectionKey => [0x55; 32],
            _ => SPKI,
        },
        wire: wire.clone(),
    }))));
    let created = client.create(&inference_request(), &key(ACCESS)).await;
    let refused = matches!(fails, Fails::ConnectionKey | Fails::AccessKey);
    assert_eq!(created.is_err(), refused, "{fails:?} {:?}", created.err());
    let Ok(mut sandbox) = created else {
        return wire;
    };
    assert!(daughter.test_buyer().is_none());
    chain.owner_event.set(proof).unwrap();
    daughter.refresh_buyer().await;
    if fails == Fails::Token {
        daughter.connection_closed(ConnectionId(CONNECTION));
    }
    let written = sandbox.write(None, "a", FILE.into()).await;
    assert_eq!(written.is_err(), fails == Fails::Token, "{written:?}");

    // The capsule released with the token is of the attested wallet.
    let capsule = sandbox.recovery_capsule.unwrap();
    let m = &sandbox.selected.delivery.manifest;
    assert!(capsule::recover(&r, m, &RECOVERY_SECRET, &capsule).is_ok());
    wire
}

/// SSSC-11: Access, then the token with the capsule, then the first file, then the first prompt to
/// the miner, each the first private byte after the checks of its own sender. When one check fails,
/// neither its phase nor a later one has any private byte on the wire.
#[tokio::test]
async fn each_first_private_byte_waits_for_the_checks_of_its_sender() {
    for (fails, reached) in [
        (Fails::Nothing, 4),
        (Fails::ConnectionKey, 0),
        (Fails::AccessKey, 1),
        (Fails::Token, 2),
        (Fails::MinerKey, 3),
    ] {
        let run = tokio::time::timeout(Duration::from_secs(120), lease(fails));
        let wire = run.await.unwrap();
        let seen = first_seen(&wire);
        let happened: Vec<usize> = seen.iter().flatten().copied().collect();
        assert_eq!(happened.len(), reached, "{fails:?} {seen:?}");
        assert!(seen[..reached].iter().all(Option::is_some), "{fails:?}");
        assert!(happened.is_sorted_by(|a, b| a < b), "{fails:?} {seen:?}");
        // Before the Access the client got the live Session, the offer and the original evidence.
        if let Some(access) = seen[0] {
            let wire = wire.lock().unwrap();
            let answers: Vec<_> = wire[..access].iter().map(|(to, _)| *to).collect();
            let answered = answers.iter().filter(|to| **to == To::Customer).count();
            assert!(answered >= 3, "{answers:?}");
        }
    }
}

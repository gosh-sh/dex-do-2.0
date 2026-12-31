//! Per-call operator authorization of recheck (technical section 22), the
//! event view that the module's own attestation needs (market D1) and the
//! recheck's answer on chain (market D2).

use super::*;
use crate::answer::{self, AnswerBody};
use crate::orders::{ChainSnapshot, DeployAnswer, DeploymentChain, VIEW_INTERVAL};
use crate::tests::chain_fixture::DELIVERED_TO;
use ed25519_dalek::SigningKey;

#[path = "error_bodies.rs"]
mod error_bodies;

fn recheck_body() -> Vec<u8> {
    serde_json::to_vec(&json!({"provider":"vpsbg","machine_id":MACHINE_ID})).unwrap()
}

fn signed(
    key: &SigningKey,
    path: &str,
    body: &[u8],
    nonce: &[u8; 32],
) -> Vec<(&'static str, String)> {
    vec![
        ("request-nonce", hex::encode(nonce)),
        (
            "request-sig",
            request_signature(key, "POST", path, body, nonce),
        ),
    ]
}

impl Harness {
    async fn request_nonce(&self) -> [u8; 32] {
        decode(self.status().await["request_nonce"].as_str().unwrap())
    }

    /// Sends exactly `body` with exactly the given authorization headers.
    async fn send(&self, path: &str, body: &[u8], headers: &[(&str, String)]) -> reqwest::Response {
        let mut request = self
            .client
            .post(self.url(path))
            .header("content-type", "application/json")
            .body(body.to_vec());
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        request.send().await.unwrap()
    }
}

#[tokio::test]
async fn recheck_before_owner_binding_returns_no_operator() {
    let harness = Harness::start(Scenario::Success).await;
    let nonce = harness.request_nonce().await;
    for (path, body) in [("/v1/recheck", recheck_body())] {
        assert_error(harness.send(path, &body, &[]).await, 409, "no_operator").await;
        let headers = signed(&owner(), path, &body, &nonce);
        assert_error(
            harness.send(path, &body, &headers).await,
            409,
            "no_operator",
        )
        .await;
    }
    assert_eq!(harness.request_nonce().await, nonce);
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn unsigned_foreign_or_mismatched_requests_never_reach_the_console() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let console = harness.console.count();
    let foreign = SigningKey::from_bytes(&[0x18; 32]);
    let exact = |nonce: &str, sig: &str| {
        vec![
            ("request-nonce", nonce.to_owned()),
            ("request-sig", sig.to_owned()),
        ]
    };
    for (path, other, body) in [("/v1/recheck", "/v1/deploy", recheck_body())] {
        let nonce = harness.request_nonce().await;
        let own = request_signature(&owner(), "POST", path, &body, &nonce);
        let mut altered = body.clone();
        altered.push(b' ');
        for (headers, status, code) in [
            (vec![], 401, "bad_signature"),
            (
                vec![("request-nonce", hex::encode(nonce))],
                401,
                "bad_signature",
            ),
            (vec![("request-sig", own.clone())], 401, "bad_signature"),
            // T §22.5: each header has its exact length: 31 and 33, 63 and 65 bytes.
            (
                exact(&hex::encode(&nonce[..31]), &own),
                401,
                "bad_signature",
            ),
            (
                exact(&(hex::encode(nonce) + "00"), &own),
                401,
                "bad_signature",
            ),
            (
                exact(&hex::encode(nonce), &own[..126]),
                401,
                "bad_signature",
            ),
            (
                exact(&hex::encode(nonce), &(own.clone() + "00")),
                401,
                "bad_signature",
            ),
            (
                vec![
                    ("request-nonce", hex::encode(nonce).to_uppercase()),
                    ("request-sig", own.clone()),
                ],
                401,
                "bad_signature",
            ),
            (
                vec![
                    ("request-nonce", hex::encode(nonce)),
                    ("request-sig", "zz".repeat(64)),
                ],
                401,
                "bad_signature",
            ),
            (signed(&foreign, path, &body, &nonce), 401, "bad_signature"),
            (
                vec![
                    ("request-nonce", hex::encode(nonce)),
                    (
                        "request-sig",
                        hex::encode(non_canonical(
                            hex::decode(&own).unwrap().try_into().unwrap(),
                        )),
                    ),
                ],
                401,
                "bad_signature",
            ),
            // T §22.5 step 4: "`verify_strict` accepts `request-sig` over `digest` under the
            // operator key"; plain verification would accept this signature of that key.
            (
                vec![
                    ("request-nonce", hex::encode(nonce)),
                    (
                        "request-sig",
                        hex::encode(identity_r(
                            &owner(),
                            &request_digest("POST", path, &body, &nonce),
                        )),
                    ),
                ],
                401,
                "bad_signature",
            ),
            (signed(&owner(), other, &body, &nonce), 401, "bad_signature"),
            (
                signed(&owner(), path, &altered, &nonce),
                401,
                "bad_signature",
            ),
            (
                vec![
                    ("request-nonce", hex::encode(nonce)),
                    (
                        "request-sig",
                        request_signature(&owner(), "PUT", path, &body, &nonce),
                    ),
                ],
                401,
                "bad_signature",
            ),
            (
                signed(&owner(), path, &body, &[0x5c; 32]),
                409,
                "stale_nonce",
            ),
            // T §22.5: "the module checks in this order": the header forms, the nonce, the
            // signature and only then the body.
            (
                exact(&hex::encode([0x5c; 32]), &own[..126]),
                401,
                "bad_signature",
            ),
            (
                signed(&foreign, path, &body, &[0x5c; 32]),
                409,
                "stale_nonce",
            ),
        ] {
            assert_error(harness.send(path, &body, &headers).await, status, code).await;
        }
        let headers = signed(&foreign, path, b"{", &nonce);
        assert_error(
            harness.send(path, b"{", &headers).await,
            401,
            "bad_signature",
        )
        .await;
        assert_eq!(
            harness.request_nonce().await,
            nonce,
            "refused requests must not retire the operator's nonce"
        );
    }
    assert_eq!(harness.console.count(), console);
    assert_eq!(harness.miner.count(), 0);
    assert!(harness.transport.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_accepted_signature_is_single_use_and_a_replay_reaches_no_console() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    order_success(harness.deploy().await);
    for (path, body) in [("/v1/recheck", recheck_body())] {
        let nonce = harness.request_nonce().await;
        let headers = signed(&owner(), path, &body, &nonce);
        let (code, result) = response_json(harness.send(path, &body, &headers).await).await;
        assert_eq!(code, 200, "{result}");
        assert!(result["deploy_cert"].is_object());
        let counts = (harness.console.count(), harness.miner.count());
        assert_ne!(harness.request_nonce().await, nonce);
        assert_error(
            harness.send(path, &body, &headers).await,
            409,
            "stale_nonce",
        )
        .await;
        assert_eq!((harness.console.count(), harness.miner.count()), counts);
    }
}

/// Extensions X39: "Do not add a public admin, deployment or commercial HTTP API"; T §22.3, item 3:
/// no trust root or public key is installed "through runtime data, operator API or tool sockets".
#[tokio::test]
async fn the_module_serves_only_its_five_calls_and_installs_no_trust_root() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let trust = |harness: &Harness| {
        serde_json::to_vec(&(&harness.deployment.policy, &harness.deployment.collateral)).unwrap()
    };
    let (before, console) = (trust(&harness), harness.console.count());
    let root = json!({"root_der":"AA==","tls_spki_sha256":"55".repeat(32),"policy":{}});
    let post = http::Method::POST;
    for (method, path) in [
        (post.clone(), "/v1/infer"),
        (post.clone(), "/v1/offer"),
        (post.clone(), "/v1/handover"),
        (post.clone(), "/v1/purchase-report"),
        (post.clone(), "/v1/tool/alpha"),
        (http::Method::GET, "/v1/receipts/1"),
        (post.clone(), "/v1/sandbox/attest"),
        (post.clone(), "/v1/deploy"),
        (post.clone(), "/v1/policy"),
        (post.clone(), "/v1/roots"),
        (http::Method::PUT, "/v1/collateral"),
        // A path of the module with the method of another call.
        (post.clone(), "/v1/status"),
        (post, "/v1/operator"),
        (http::Method::GET, "/v1/attest"),
        (http::Method::PUT, "/v1/secrets"),
        (http::Method::DELETE, "/v1/recheck"),
    ] {
        let request = harness.client.request(method.clone(), harness.url(path));
        let response = request.json(&root).send().await.unwrap();
        assert_eq!(response.status(), 404, "{method} {path}");
        assert_error(response, 404, "not_found").await;
    }
    let status = harness.status().await;
    for kind in ["trust_root", "tls_public_key", "policy"] {
        let request = secret_request(&owner(), &status, kind, "vpsbg", 2, b"root");
        assert_error(
            harness.post("/v1/secrets", &request).await,
            400,
            "malformed",
        )
        .await;
    }
    for field in ["root_der", "tls_spki_sha256", "collateral", "address"] {
        let mut body = json!({"provider":"vpsbg","machine_id":MACHINE_ID});
        body[field] = json!("55".repeat(32));
        assert_error(harness.post("/v1/recheck", &body).await, 400, "malformed").await;
    }
    assert_eq!(trust(&harness), before);
    assert_eq!(harness.status().await["last_seq"], status["last_seq"]);
    assert_eq!(harness.console.count(), console);
    assert_eq!(harness.miner.count(), 0);
    // The same module still certifies under its packaged trust.
    let nonce = harness.request_nonce().await;
    assert_eq!(signed_recheck(&harness, &nonce).await.status(), 200);
}

/// T §22, recheck: "It obtains that exact machine's current IP from the authenticated console":
/// after the console gives the machine another address, the recheck connects to it and the
/// certified answer, on HTTP and for the chain, names it.
#[tokio::test]
async fn a_recheck_uses_the_address_that_the_console_names_now() {
    const MOVED: &str = "1.1.1.1";
    let fixture = Arc::new(SyntheticSnp::with_ips(&[
        MACHINE_ADDRESS,
        MOVED,
        "127.0.0.1",
    ]));
    let source = fixture.clone();
    let miner =
        Peer::https_with_config(fixture.server_config(), &fixture.root_der, move |request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let nonce = decode(body["nonce"].as_str().unwrap());
            let evidence = source.evidence(nonce, ManifestVersion::V2, ReportCase::Good);
            Reply::json(200, serde_json::to_value(evidence).unwrap())
        })
        .await;
    let moved = Arc::new(AtomicBool::new(false));
    let now = moved.clone();
    let console = Peer::https(move |_| {
        let mut machine = server(456, true, false, "active");
        if now.load(Ordering::SeqCst) {
            let text = machine.to_string();
            assert!(text.contains(MACHINE_ADDRESS));
            machine = serde_json::from_str(&text.replace(MACHINE_ADDRESS, MOVED)).unwrap();
        }
        Reply::json(200, machine)
    })
    .await;
    let transport = Arc::new(HttpFixtureTransport {
        client: miner.client.clone(),
        endpoint: miner.https_url("/v1/attest"),
        seen: Mutex::new(vec![]),
    });
    let module = Deployment::new_for_test(
        inputs(),
        vec![Box::new(crate::tests::console::TestConsole)],
        Arc::new(FixtureAttestor::default()),
        transport.clone(),
        Origins::new,
        ready_options(console.client.clone()),
    )
    .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let router = module.clone().operator_router();
    let harness = Harness {
        deployment: module.clone(),
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
        endpoint,
        console,
        miner,
        transport: transport.clone(),
        attestor: Arc::new(FixtureAttestor::default()),
        operator_task: tokio::spawn(async move { axum::serve(listener, router).await.unwrap() }),
        _kds: Arc::new(KdsPeer::sink().await),
    };
    harness.activate().await;
    let deployed = order_success(harness.deploy().await);
    assert_eq!(deployed["address"], MACHINE_ADDRESS);
    moved.store(true, Ordering::SeqCst);
    let ((code, certified), sent) = sends_during(&harness, false, recheck(&harness)).await;
    assert_eq!(code, 200, "{certified}");
    assert_eq!(certified["machine_id"], deployed["machine_id"]);
    assert_eq!(certified["address"], MOVED);
    let seen = transport.seen.lock().unwrap().clone();
    let addresses: Vec<_> = seen
        .iter()
        .map(|(address, _)| address.ip().to_string())
        .collect();
    assert_eq!(addresses, [MACHINE_ADDRESS, MOVED]);
    assert_eq!(sent.len(), 1);
    let sent = answer::decode(&sent[0].answer).unwrap();
    // This console reports no launch data, so the port is the one of a machine without them.
    let moved = SocketAddr::new(MOVED.parse().unwrap(), 8700);
    assert!(matches!(&sent.body, AnswerBody::Success { address, .. }
            if opened(&sent.wallet, address) == Some(moved)));
}

async fn signed_recheck(harness: &Harness, nonce: &[u8; 32]) -> reqwest::Response {
    let body = recheck_body();
    let headers = signed(&owner(), "/v1/recheck", &body, nonce);
    harness.send("/v1/recheck", &body, &headers).await
}

/// Market section 3.2 (44711e1) changes the HTTP outcome, while operator
/// authorization and its single-use nonce remain unchanged.
#[tokio::test]
async fn market_http_recheck_without_a_session_returns_503_not_ready() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let nonce = harness.request_nonce().await;
    assert_error(signed_recheck(&harness, &nonce).await, 503, "not_ready").await;
    assert_ne!(harness.request_nonce().await, nonce);
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
    assert!(harness.transport.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn market_http_signed_malformed_rechecks_return_400_before_console_io() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    for body in [
        "{".to_owned(),
        json!({"provider":"vpsbg","machine_id":123}).to_string(),
        json!({"provider":"vpsbg","machine_id":MACHINE_ID,"extra":true}).to_string(),
    ] {
        let nonce = harness.request_nonce().await;
        let headers = signed(&owner(), "/v1/recheck", body.as_bytes(), &nonce);
        assert_error(
            harness.send("/v1/recheck", body.as_bytes(), &headers).await,
            400,
            "malformed",
        )
        .await;
        assert_ne!(harness.request_nonce().await, nonce);
    }
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
}

/// Technical section 15: "The deployment module uses native/public artifact retrieval, not a
/// tool_data input": a valid opening that the operator signed and encrypted is refused.
#[tokio::test]
async fn the_module_takes_no_verifier_opening_from_its_operator() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let status = harness.status().await;
    let wasm = crate::tests::orders::verifier_executable(
        r#"{"critical":true,"current":{},"effective_at":"150","previous":{},"scope":"nitro:*:*"}"#,
    );
    let code_hash = blake3::hash(&wasm);
    assert!(crate::policy_opening::policy_opening(&wasm, code_hash.as_bytes()).is_some());
    let opening = json!({"code_hash":code_hash.to_hex().as_str(),"wasm":STANDARD.encode(&wasm)});
    let opening = opening.to_string();
    let packaged = harness.deployment.verifier_openings.len();
    let console = harness.console.count();
    let (kind, target) = ("tool_data", "seller/policy");
    let request = secret_request(&owner(), &status, kind, target, 2, opening.as_bytes());
    let answer = harness.post("/v1/secrets", &request).await;
    assert_error(answer, 400, "malformed").await;
    assert_eq!(harness.status().await["last_seq"], status["last_seq"]);
    let openings = &harness.deployment.verifier_openings;
    assert_eq!(openings.len(), packaged);
    assert!(!openings.contains_key(code_hash.as_bytes()));
    assert_eq!(harness.console.count(), console);
}

/// Technical section 22.5: the request nonce is single-use and has no age, so
/// a value older than the earlier 60 seconds is still accepted, once.
#[tokio::test(start_paused = true)]
async fn request_nonce_has_no_age_and_is_accepted_once() {
    super::stop::with_unconfirmed_stop_clock(async {
        let harness = Harness::start(Scenario::Success).await;
        harness.bind().await;
        let first = harness.request_nonce().await;
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(harness.request_nonce().await, first);
        // Authorized; the absent provider session then refuses the recheck.
        assert_error(signed_recheck(&harness, &first).await, 503, "not_ready").await;
        assert_error(signed_recheck(&harness, &first).await, 409, "stale_nonce").await;
        let second = harness.request_nonce().await;
        assert_ne!(second, first);
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert_eq!(harness.request_nonce().await, second);
        assert_error(signed_recheck(&harness, &second).await, 503, "not_ready").await;
        assert_eq!(harness.console.count(), 0);
        assert_eq!(harness.miner.count(), 0);
    })
    .await;
}

fn viewing_module(attestor: Arc<dyn Attestor>) -> Arc<Deployment> {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    Deployment::new_for_test(
        inputs(),
        vec![Box::new(crate::tests::console::TestConsole)],
        attestor,
        Arc::new(HttpFixtureTransport {
            client: client.clone(),
            endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
            seen: Mutex::new(vec![]),
        }),
        Origins::new,
        options(client),
    )
    .unwrap()
}

/// A read of `event_count` events up to block `block_height`.
fn view(block_height: u64, event_count: usize, challenge_s: Option<u32>) -> ChainSnapshot {
    ChainSnapshot {
        block_height,
        event_count,
        challenge_s,
        module_authority: Some(crate::tests::support::installed_module()),
        ..Default::default()
    }
}

struct FailedRead;

#[async_trait]
impl DeploymentChain for FailedRead {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        Err("unavailable".into())
    }
    async fn next_event(&self) -> Result<(), String> {
        unreachable!("one read only")
    }
    async fn wallet_key(&self, _: &[u8; 64], _: u64) -> Result<Option<[u8; 32]>, String> {
        unreachable!("no orders are read")
    }
    async fn send(
        &self,
        _: [u8; 64],
        _: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        unreachable!("no orders are read")
    }
}

async fn read_fails(module: &Deployment) {
    assert!(module
        .process_chain(&FailedRead, &chain_inputs())
        .await
        .is_err());
}

/// The handler itself, so no transport timer moves the paused clock.
async fn attest(module: Arc<Deployment>) -> Result<(), (u16, &'static str)> {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/attest")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"nonce":"23".repeat(32)}).to_string(),
        ))
        .unwrap();
    crate::attest(axum::extract::State(module), request)
        .await
        .map(|_| ())
        .map_err(|error| (error.status.as_u16(), error.code))
}

/// Returns its document at once.
#[derive(Default)]
struct Source {
    calls: AtomicUsize,
}

#[async_trait]
impl Attestor for Source {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(b"LOCAL FIXTURE SOURCE - NOT HARDWARE ATTESTATION".to_vec())
    }
}

const NOT_READY: Result<(), (u16, &str)> = Err((503, "not_ready"));

#[tokio::test(start_paused = true)]
async fn attestation_needs_a_read_view_with_a_challenge_lifetime() {
    let source = Arc::new(Source::default());
    let module = viewing_module(source.clone());
    assert_eq!(attest(module.clone()).await, NOT_READY);
    read_fails(&module).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    read_view(&module, view(1, 1, None)).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    assert_eq!(source.calls.load(Ordering::SeqCst), 0);
    read_view(&module, view(2, 2, Some(10))).await;
    assert_eq!(attest(module).await, Ok(()));
    assert_eq!(source.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn attestation_ends_when_the_view_is_more_than_challenge_s_behind() {
    let module = viewing_module(Arc::new(Source::default()));
    read_view(&module, view(1, 1, Some(10))).await;
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(attest(module.clone()).await, Ok(()));
    tokio::time::advance(Duration::from_nanos(1)).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    // P10: only a read that brings a newer block restarts the lag.
    read_fails(&module).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    read_view(&module, view(1, 2, Some(10))).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    read_view(&module, view(0, 2, Some(10))).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    read_view(&module, view(2, 2, Some(10))).await;
    assert_eq!(attest(module.clone()).await, Ok(()));
    tokio::time::advance(Duration::from_secs(11)).await;
    assert_eq!(attest(module).await, NOT_READY);
}

#[tokio::test(start_paused = true)]
async fn the_latest_challenge_lifetime_applies_to_the_running_lag() {
    let module = viewing_module(Arc::new(Source::default()));
    read_view(&module, view(1, 1, Some(10))).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    read_view(&module, view(1, 2, Some(5))).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    // A read with fewer events is an older view: neither its value nor its block counts.
    read_view(&module, view(2, 1, Some(20))).await;
    assert_eq!(attest(module.clone()).await, NOT_READY);
    read_view(&module, view(1, 3, Some(20))).await;
    assert_eq!(attest(module.clone()).await, Ok(()));
    tokio::time::advance(Duration::from_secs(15)).await;
    assert_eq!(attest(module).await, NOT_READY);
}

/// A source whose document arrives when the test lets it, as a failure or not.
struct LateSource {
    fails: bool,
    asked: tokio::sync::Notify,
    answer: tokio::sync::Notify,
}

#[async_trait]
impl Attestor for LateSource {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        self.asked.notify_one();
        self.answer.notified().await;
        if self.fails {
            return Err("local fixture source failed".into());
        }
        Ok(b"LOCAL FIXTURE SOURCE - NOT HARDWARE ATTESTATION".to_vec())
    }
}

#[tokio::test(start_paused = true)]
async fn a_view_that_falls_behind_during_an_attestation_releases_no_document() {
    for (fails, behind, expected) in [
        (false, false, Ok(())),
        (true, false, Err((503, "attestation_unavailable"))),
        (false, true, NOT_READY),
        (true, true, NOT_READY),
    ] {
        let source = Arc::new(LateSource {
            fails,
            asked: tokio::sync::Notify::new(),
            answer: tokio::sync::Notify::new(),
        });
        let module = viewing_module(source.clone());
        read_view(&module, view(1, 1, Some(10))).await;
        let request = tokio::spawn(attest(module.clone()));
        source.asked.notified().await;
        if behind {
            read_view(&module, view(1, 2, Some(5))).await;
            tokio::time::advance(Duration::from_secs(6)).await;
        }
        source.answer.notify_one();
        assert_eq!(request.await.unwrap(), expected);
    }
}

/// A chain without open orders; it records what the module sends.
struct Sends {
    fails: bool,
    sent: Mutex<Vec<DeployAnswer>>,
}

#[async_trait]
impl DeploymentChain for Sends {
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        Ok(delivered())
    }
    async fn next_event(&self) -> Result<(), String> {
        std::future::pending().await
    }
    async fn wallet_key(&self, _: &[u8; 64], _: u64) -> Result<Option<[u8; 32]>, String> {
        Ok(Some(ordering_key().verifying_key().to_bytes()))
    }
    async fn send(
        &self,
        target: [u8; 64],
        answer: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        assert_eq!(target, chain_inputs().nitro_verifier);
        self.sent.lock().unwrap().push(answer);
        if self.fails {
            return Err(crate::orders::SendFailure::Unknown(
                "unavailable".into(),
                None,
            ));
        }
        Ok(None)
    }
}

/// What the module's worker sends during `work` and for two `VIEW_INTERVAL` after it, with no
/// `deploy.result` of it.
async fn sends_during<T>(
    harness: &Harness,
    fails: bool,
    work: impl std::future::Future<Output = T>,
) -> (T, Vec<DeployAnswer>) {
    let chain = Arc::new(Sends {
        fails,
        sent: Mutex::new(vec![]),
    });
    let worker = tokio::spawn(
        harness
            .deployment
            .clone()
            .run_orders(chain.clone(), chain_inputs()),
    );
    let done = work.await;
    tokio::time::pause();
    for _ in 0..3 {
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(VIEW_INTERVAL).await;
    }
    tokio::time::resume();
    assert!(!worker.is_finished());
    worker.abort();
    let sent = std::mem::take(&mut *chain.sent.lock().unwrap());
    (done, sent)
}

async fn recheck(harness: &Harness) -> (u16, Value) {
    let nonce = harness.request_nonce().await;
    response_json(signed_recheck(harness, &nonce).await).await
}

#[tokio::test]
async fn a_successful_recheck_is_sent_on_chain_once_to_the_wallet_of_the_delivering_order() {
    for fails in [false, true] {
        let harness = Harness::start(Scenario::Success).await;
        harness.activate().await;
        let nonce = harness.request_nonce().await;
        let mut earlier = nonce;
        for byte in earlier.iter_mut().rev() {
            let (value, borrow) = byte.overflowing_sub(1);
            *byte = value;
            if !borrow {
                break;
            }
        }
        let before = (harness.console.count(), harness.miner.count());
        assert_error(signed_recheck(&harness, &earlier).await, 409, "stale_nonce").await;
        assert_eq!(harness.request_nonce().await, nonce);
        assert_eq!((harness.console.count(), harness.miner.count()), before);
        let ((code, certified), sent) = sends_during(&harness, fails, async {
            response_json(signed_recheck(&harness, &nonce).await).await
        })
        .await;
        assert_eq!(code, 200, "a valid nonce admits one recheck");
        let retired = harness.request_nonce().await;
        assert_ne!(retired, nonce);
        let counts = (harness.console.count(), harness.miner.count());
        assert_error(signed_recheck(&harness, &nonce).await, 409, "stale_nonce").await;
        assert_eq!(harness.request_nonce().await, retired);
        assert_eq!((harness.console.count(), harness.miner.count()), counts);
        let [envelope] = sent.as_slice() else {
            panic!("{} answers", sent.len())
        };
        let module_pubkey = harness.deployment.core.signing_pubkey();
        assert_eq!(envelope.nitro_verifier, chain_inputs().nitro_verifier);
        ed25519_dalek::VerifyingKey::from_bytes(&module_pubkey)
            .unwrap()
            .verify_strict(
                &Sha256::digest(tee_market_api::module_identity::preimage(
                    tee_market_api::module_identity::ANSWER,
                    &crate::tests::support::chain_inputs().shared(),
                    &crate::tests::support::chain_inputs().module_id(),
                    1,
                    &Sha256::digest(&envelope.answer).into(),
                )),
                &ed25519_dalek::Signature::from_bytes(&envelope.answer_sig),
            )
            .unwrap();
        let answer = answer::decode(&envelope.answer).unwrap();
        assert_eq!(answer.module_pubkey, module_pubkey);
        assert_eq!(answer.module_release_id, [0x71; 32]);
        assert_eq!((answer.order, answer.attempt), (0, 1));
        assert_eq!(answer.wallet, DELIVERED_TO);
        assert!(answer.delete_failures.is_empty());
        let AnswerBody::Success {
            certificate,
            machine_id,
            address,
            image_id,
        } = answer.body
        else {
            panic!("a success answer")
        };
        assert_eq!(json!(certificate), certified["deploy_cert"]);
        assert_eq!(machine_id, MACHINE_ID);
        assert_eq!(certified["address"], MACHINE_ADDRESS);
        assert_eq!(opened(&DELIVERED_TO, &address), Some(machine_at(8700)));
        assert_eq!(image_id, "456", "the image that the console reports booted");
    }
}

#[tokio::test]
async fn a_failed_recheck_sends_nothing_on_chain() {
    for scenario in [Scenario::NoBootImage, Scenario::InvalidSignature] {
        let harness = Harness::start(scenario).await;
        harness.activate().await;
        let ((code, _), sent) = sends_during(&harness, false, recheck(&harness)).await;
        assert_eq!(code, 502);
        assert!(sent.is_empty());
    }
}

#[tokio::test]
async fn a_recheck_of_a_machine_that_no_order_of_the_operator_delivered_returns_404() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let other_operator = chain_inputs().order_contract(&[0x34; 32]);
    type Change = Box<dyn Fn(&mut ChainSnapshot)>;
    let changes: Vec<(&str, Change)> = vec![
        ("no order", Box::new(|view| view.orders.clear())),
        ("no result", Box::new(|view| view.results.clear())),
        (
            "two paid lineages",
            Box::new(|view| {
                let mut order = view.orders[0].clone();
                let mut result = view.results[0].clone();
                order.order -= 1;
                result.order -= 1;
                view.orders.push(order);
                view.results.push(result);
            }),
        ),
        (
            "conflicting success for one order",
            Box::new(|view| {
                let mut result = view.results[0].clone();
                result.answer_sha256 = [0x93; 32];
                view.results.push(result);
            }),
        ),
        (
            "conflicting originals for one order",
            Box::new(|view| {
                let mut order = view.orders[0].clone();
                order.provider = "different".into();
                view.orders.push(order);
            }),
        ),
        (
            "an order of another operator",
            Box::new(move |view| view.orders[0].order_contract = other_operator),
        ),
        (
            "an order for another provider",
            Box::new(|view| view.orders[0].provider = "other".into()),
        ),
        (
            "a result of another operator",
            Box::new(|view| view.results[0].operator = [0x34; 32]),
        ),
        (
            "a result of another emitter",
            Box::new(|view| view.results[0].nitro_verifier = [0x2a; 64]),
        ),
        (
            "a result for another order",
            Box::new(|view| view.results[0].order -= 1),
        ),
        (
            "a result for another wallet",
            Box::new(|view| view.results[0].wallet = [0x3b; 64]),
        ),
        (
            "a failure that names the machine",
            Box::new(|view| {
                view.results[0].kind = 1;
                view.results[0].code = "provider_error".into();
            }),
        ),
        (
            "a success with another machine",
            Box::new(|view| view.results[0].machine_id_sha256 = Sha256::digest("124").into()),
        ),
    ];
    let counts = (harness.console.count(), harness.miner.count());
    for (name, change) in changes {
        let mut view = delivered();
        change(&mut view);
        read_view(&harness.deployment, view).await;
        let (code, body) = recheck(&harness).await;
        assert_eq!(
            (code, &body["error"]["code"]),
            (404, &json!("not_found")),
            "{name}"
        );
    }
    assert_eq!((harness.console.count(), harness.miner.count()), counts);
    let mut duplicates = delivered();
    duplicates.orders.push(duplicates.orders[0].clone());
    duplicates.results.push(duplicates.results[0].clone());
    read_view(&harness.deployment, duplicates).await;
    let (code, body) = recheck(&harness).await;
    assert_eq!(code, 200, "{body}");
    // The view in use was read before the binding, with another operator's order.
    let harness = Harness::start(Scenario::Success).await;
    let mut view = delivered();
    view.orders[0].order_contract = other_operator;
    view.event_count = 1;
    read_view(&harness.deployment, view).await;
    harness.activate().await;
    let (code, body) = recheck(&harness).await;
    assert_eq!((code, &body["error"]["code"]), (404, &json!("not_found")));
}

#[tokio::test]
async fn a_restart_drops_a_pending_recheck_answer_and_makes_no_recheck() {
    let stopped = Harness::start(Scenario::Success).await;
    stopped.activate().await;
    let (code, certified) = recheck(&stopped).await;
    assert_eq!(code, 200, "{certified}");
    let restarted = Harness::start(Scenario::Success).await;
    restarted.activate().await;
    let console = restarted.console.count();
    let (_, sent) = sends_during(&restarted, false, async {}).await;
    assert!(sent.is_empty());
    assert_eq!(restarted.console.count(), console);
    assert_eq!(restarted.miner.count(), 0);
}

/// T §22.1: "The module generates an unpredictable 32-byte challenge" for each certification.
#[tokio::test]
async fn each_certification_has_its_own_random_challenge() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let controls = harness.deployment.controls.as_ref().unwrap();
    controls.nonces.lock().unwrap().clear();
    let body = json!({"provider":"vpsbg","machine_id":MACHINE_ID});
    for _ in 0..2 {
        assert_eq!(harness.post("/v1/recheck", &body).await.status(), 200);
    }
    let seen = harness.transport.seen.lock().unwrap();
    let challenges: Vec<_> = seen.iter().map(|(_, challenge)| *challenge).collect();
    assert_eq!(challenges.len(), 2);
    assert_ne!(challenges[0], challenges[1]);
    assert!(challenges.iter().all(|c| *c != [c[0]; 32]));
}

/// Technical section 22: the binding, the form of both headers, the nonce and the signature are
/// checked in this order, and all of them before the body.
#[tokio::test]
async fn every_fault_of_a_recheck_is_answered_before_a_body_that_is_no_json() {
    const PATH: &str = "/v1/recheck";
    let harness = Harness::start(Scenario::Success).await;
    let foreign = SigningKey::from_bytes(&[0x18; 32]);
    let nonce = harness.request_nonce().await;
    let headers = signed(&owner(), PATH, b"{", &nonce);
    assert_error(harness.send(PATH, b"{", &headers).await, 409, "no_operator").await;
    harness.bind().await;
    let nonce = harness.request_nonce().await;
    let mut short = signed(&foreign, PATH, b"{", &nonce);
    short[0].1.pop();
    for (headers, status, code) in [
        (vec![], 401, "bad_signature"),
        (short, 401, "bad_signature"),
        (
            signed(&foreign, PATH, b"{", &[0x5c; 32]),
            409,
            "stale_nonce",
        ),
        (signed(&foreign, PATH, b"{", &nonce), 401, "bad_signature"),
    ] {
        assert_error(harness.send(PATH, b"{", &headers).await, status, code).await;
        assert_eq!(harness.request_nonce().await, nonce);
    }
    let headers = signed(&owner(), PATH, b"{", &nonce);
    assert_error(harness.send(PATH, b"{", &headers).await, 400, "malformed").await;
    assert_ne!(harness.request_nonce().await, nonce);
    assert_eq!(harness.console.count(), 0);
}

/// Technical section 22: the signed bytes of a recheck, written out here, and the lower case of
/// the nonce and of both headers.
#[tokio::test]
async fn a_recheck_is_signed_over_the_written_bytes_in_lower_case() {
    const PATH: &str = "/v1/recheck";
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let body = recheck_body();
    let shown = harness.status().await["request_nonce"].clone();
    let shown = shown.as_str().unwrap().to_owned();
    assert_eq!(shown.len(), 64);
    assert!(shown
        .bytes()
        .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(harness.status().await["request_nonce"], shown.as_str());
    let signature = |nonce: &[u8]| {
        let preimage = [
            &b"tee-deploy/v1/request\x00\x04POST\x0b/v1/recheck"[..],
            &Sha256::digest(&body),
            nonce,
        ]
        .concat();
        let signature = ed25519_dalek::Signer::sign(&owner(), &Sha256::digest(preimage));
        hex::encode(signature.to_bytes())
    };
    let good = signature(&hex::decode(&shown).unwrap());
    for refused in [signature(&[0x5c; 32]), good.to_uppercase()] {
        let headers = [("request-nonce", shown.clone()), ("request-sig", refused)];
        let response = harness.send(PATH, &body, &headers).await;
        assert_error(response, 401, "bad_signature").await;
    }
    let headers = [("request-nonce", shown.clone()), ("request-sig", good)];
    let response = harness.send(PATH, &body, &headers).await;
    assert_error(response, 503, "not_ready").await;
    assert_ne!(harness.status().await["request_nonce"], shown.as_str());
}

#[tokio::test]
async fn a_signed_recheck_can_supply_only_the_machine_and_provider() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let foreign = SigningKey::from_bytes(&[0x18; 32]);
    let path = "/v1/recheck";
    let body = recheck_body();
    let nonce = harness.request_nonce().await;
    let calls = (harness.console.count(), harness.miner.count());
    assert_error(
        harness
            .send(path, &body, &signed(&foreign, path, &body, &nonce))
            .await,
        401,
        "bad_signature",
    )
    .await;
    for (field, extra) in [
        ("address", json!("https://example.invalid")),
        ("tls_spki_sha256", json!("01".repeat(32))),
        ("verified", json!(true)),
        ("url", json!("https://example.invalid")),
        ("trust_root", json!("foreign")),
        ("kds_url", json!("https://example.invalid")),
        ("trust_root_der", json!("01")),
    ] {
        let mut data: Value = serde_json::from_slice(&body).unwrap();
        data[field] = extra;
        let wire = serde_json::to_vec(&data).unwrap();
        let nonce = harness.request_nonce().await;
        assert_error(
            harness
                .send(path, &wire, &signed(&owner(), path, &wire, &nonce))
                .await,
            400,
            "malformed",
        )
        .await;
        assert_eq!((harness.console.count(), harness.miner.count()), calls);
    }
    let (code, verified) = recheck(&harness).await;
    assert_eq!(code, 200);
    assert!(verified["deploy_cert"].is_object());
}

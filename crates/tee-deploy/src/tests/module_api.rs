//! Per-call operator authorization of recheck (technical section 22), the
//! event view that the module's own attestation needs (market D1) and the
//! recheck's answer on chain (market D2).

use super::*;
use crate::answer::{self, AnswerBody};
use crate::orders::{ChainSnapshot, DeployAnswer, DeploymentChain, DEPLOY_RETRY};
use crate::tests::chain_fixture::DELIVERED_TO;
use ed25519_dalek::SigningKey;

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
        ] {
            assert_error(harness.send(path, &body, &headers).await, status, code).await;
        }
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

/// What the module's worker sends during `work` and for two `DEPLOY_RETRY` after it, with no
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
        tokio::time::advance(DEPLOY_RETRY).await;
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
        let ((code, certified), sent) = sends_during(&harness, fails, recheck(&harness)).await;
        assert_eq!(code, 200, "{certified}");
        let [envelope] = sent.as_slice() else {
            panic!("{} answers", sent.len())
        };
        let module_pubkey = harness.deployment.core.signing_pubkey();
        assert_eq!(envelope.nitro_verifier, chain_inputs().nitro_verifier);
        ed25519_dalek::VerifyingKey::from_bytes(&module_pubkey)
            .unwrap()
            .verify_strict(
                &Sha256::digest(&envelope.answer),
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
        assert_eq!(json!(address), certified["address"]);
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

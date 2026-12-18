//! Regression boundaries for technical sections 6.1, 9.3, 10.6 and 10.13 and market P3/P17.
//! These tests poll the public routed response body at the connection handoff boundary.

use super::*;
use axum::{body::BodyDataStream, response::Response};
use futures_util::Stream;
use std::{
    pin::Pin,
    task::{Context, Poll, Wake, Waker},
};

fn admitted_request(critical_at: u64) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("PUT")
        .uri("/v1/tool/admitted")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"releases":[], "critical_at":critical_at,
                "transfer_critical_at":critical_at,"chain_time":0,"valid_until":0,"policy_selection":hex::encode([0u8; 32])})
            .to_string(),
        ))
        .unwrap()
}

pub(super) async fn admitted(key_mark: &Arc<crate::key_mark::KeyMark>, critical_at: u64) {
    let response = tower_service::Service::call(
        &mut key_mark.clone().tool_router("seller"),
        admitted_request(critical_at),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 200);
}

pub(super) fn miner(attestor: Arc<dyn Attestor>) -> Arc<Miner> {
    Miner::new_for_test(
        &serde_json::to_vec(&json!({"v":1, "profiles":{
            ROUTER:router_profile(1, &["m1"], 4)
        }}))
        .unwrap(),
        vec!["seller".to_owned(), "alpha".to_owned(), "beta".to_owned()],
        vec![Box::new(RouterPlugin)],
        attestor,
        reqwest::Client::new(),
    )
    .unwrap()
}

/// The initial generation may already have a bound owner and an HTTPS provider.
/// Every later generation starts with fresh keys and no owner, as in the runtime.
fn key_mark(first: Arc<Miner>) -> Arc<crate::key_mark::KeyMark> {
    let first = Mutex::new(Some(first));
    let found = crate::seal::Found::default();
    let (key_mark, _failed) = crate::key_mark::KeyMark::new(found, move |_, mut stop| {
        let miner = first
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| miner(Arc::new(MockAttestor::default())));
        let certificates = Arc::new(crate::tls::CertificateState::new(miner.tls_identity()));
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
            Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            });
        Ok((miner, certificates, maintain))
    });
    key_mark
}

struct BodyReady(Notify);

impl Wake for BodyReady {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

/// Takes only bytes that are ready in this poll, without letting another task run.
/// A pending body keeps the supplied recording waker for its next queued delivery.
fn ready_body(body: &mut BodyDataStream, waker: &Waker) -> (Vec<u8>, bool) {
    let mut bytes = vec![];
    let mut context = Context::from_waker(waker);
    loop {
        match Pin::new(&mut *body).poll_next(&mut context) {
            Poll::Ready(Some(chunk)) => bytes.extend_from_slice(&chunk.unwrap()),
            Poll::Ready(None) => return (bytes, true),
            Poll::Pending => return (bytes, false),
        }
    }
}

type ReceiptResult = tokio::sync::watch::Receiver<Option<crate::crypto::Envelope>>;

/// Leaves the terminal certificate and core marker queued, without polling either.
/// The provider error follows its marker so the existing signature gate holds the parser
/// before it reports that error. The content already parsed disables first-token keep-alives.
async fn queued_terminal(
    stand: &Stand,
    key_mark: &Arc<crate::key_mark::KeyMark>,
    context: [u8; 32],
) -> (BodyDataStream, ReceiptResult, String) {
    let provider = &stand.providers[0];
    provider.script(
        "retirement_terminal",
        vec![
            Step::Head(200, SSE),
            content("hello"),
            done(),
            Step::Bytes(error_event()),
        ],
    );
    provider.script(
        "retirement_signature",
        vec![
            Step::Signal("retirement_signature_requested"),
            Step::Wait("retirement_signature_released"),
            Step::Head(200, "application/json"),
            Step::Bytes(b"{}".to_vec()),
        ],
    );
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=true",
            hex::encode(context)
        ))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"messages":[], "script":"retirement_terminal",
                "signature":"retirement_signature"})
            .to_string(),
        ))
        .unwrap();
    let response =
        tower_service::Service::call(&mut key_mark.clone().tool_router("alpha"), request)
            .await
            .unwrap();
    assert_eq!(response.status(), 200);
    let id = response.headers()["Miner-Request-Id"]
        .to_str()
        .unwrap()
        .to_owned();
    let result = stand.api.miner.records.lock().unwrap().entries[&id]
        .result
        .clone();
    assert!(result.borrow().is_none());
    provider.reached("retirement_signature_requested").await;
    assert!(provider.finished("retirement_terminal").await);

    let mut body = response.into_body().into_data_stream();
    let ready = Arc::new(BodyReady(Notify::new()));
    let waker = Waker::from(ready.clone());
    let (prefix, ended) = ready_body(&mut body, &waker);
    assert_eq!(prefix, wire(&[content("hello")]));
    assert!(!ended, "the parser still holds the terminal decision");
    provider.release("retirement_signature_released");
    // No body is polled here. Its next wake proves a delivery was queued. The only
    // remaining data are the terminal refusal and the marker the core places after it.
    bounded(ready.0.notified()).await;
    assert!(
        result.borrow().is_none(),
        "delivery still waits for its acknowledgement"
    );
    (body, result, id)
}

/// T section 10.6 step 10: queued bytes have not yet reached the seller connection.
/// The current-thread runtime keeps the worker from cleaning up between retirement
/// and the first body poll, so asynchronous cleanup cannot hide stale delivery.
#[tokio::test(flavor = "current_thread")]
async fn retirement_review_discards_queued_terminal_certificate_and_marker() {
    let stand = router_stand(4).await;
    let key_mark = key_mark(stand.api.miner.clone());
    admitted(&key_mark, 0).await;
    let (mut body, mut result, id) = queued_terminal(&stand, &key_mark, [0xd1; 32]).await;
    let receipt_request = || {
        axum::http::Request::builder()
            .uri(format!("/v1/receipts/{id}"))
            .body(axum::body::Body::empty())
            .unwrap()
    };
    let mut alpha = key_mark.clone().tool_router("alpha");
    let old_receipt = tower_service::Service::call(&mut alpha, receipt_request());
    tokio::pin!(old_receipt);
    assert!(futures_util::poll!(&mut old_receipt).is_pending());
    admitted(&key_mark, 1).await;
    assert_ne!(
        key_mark.current().unwrap().miner.keys.sign_public,
        stand.sign
    );

    // This first poll is synchronous: the notified old worker has not run after retirement.
    let (late, ended) = ready_body(&mut body, futures_util::task::noop_waker_ref());
    assert!(
        late.is_empty(),
        "retirement must discard every unsent old-generation byte: {}",
        String::from_utf8_lossy(&late)
    );
    if !ended {
        bounded(async {
            while let Some(chunk) = body.next().await {
                assert!(chunk.unwrap().is_empty(), "no old bytes after retirement");
            }
        })
        .await;
    }
    // Observe the producer itself, independently of the receipt handler's retirement guard.
    assert!(bounded(result.changed()).await.is_err());
    assert!(
        result.borrow().is_none(),
        "the old producer published no signed receipt"
    );
    let old_receipt = bounded(old_receipt).await.unwrap();
    assert_eq!(
        old_receipt.status(),
        503,
        "the selected old generation is no longer ready"
    );
    error_body(&response_json(old_receipt).await, "not_ready");
    let fresh_receipt = tower_service::Service::call(
        &mut key_mark.clone().tool_router("alpha"),
        receipt_request(),
    )
    .await
    .unwrap();
    assert_eq!(
        fresh_receipt.status(),
        404,
        "the new generation has no receipt of the old one"
    );
    error_body(&response_json(fresh_receipt).await, "not_found");
}

/// The same queued stream must be delivered when its key mark stays current.
/// This prevents blanket terminal suppression from satisfying the retirement regression.
#[tokio::test(flavor = "current_thread")]
async fn retirement_review_current_generation_delivers_queued_terminal_certificate_and_marker() {
    let stand = router_stand(4).await;
    let key_mark = key_mark(stand.api.miner.clone());
    admitted(&key_mark, 0).await;
    let context = [0xd2; 32];
    let (mut body, mut result, _id) = queued_terminal(&stand, &key_mark, context).await;
    admitted(&key_mark, 0).await;
    let (delivered, ended) = ready_body(&mut body, futures_util::task::noop_waker_ref());
    assert!(
        ended,
        "the queued terminal and marker precede the end acknowledgement"
    );
    let metadata = terminal_error(&delivered, "provider_error");
    let certificate = request_certificate(&metadata["certificate"], stand.sign);
    assert_eq!(certificate.context, context);
    assert_eq!(
        certificate.model_hash,
        <[u8; 32]>::from(Sha256::digest(b"m1"))
    );
    assert_eq!((certificate.status, certificate.code), (5, 502));
    assert_eq!(
        (certificate.input, certificate.output, certificate.cached),
        (0, 0, 0)
    );
    let (terminal, marker) = terminal_then_done(&delivered);
    assert!(terminal.unwrap() < marker.unwrap());
    assert_eq!(
        String::from_utf8_lossy(&delivered)
            .matches("data: [DONE]")
            .count(),
        1
    );
    bounded(result.changed()).await.unwrap();
    let envelope = serde_json::to_value(result.borrow().as_ref().unwrap()).unwrap();
    let receipt = verify_envelope(envelope, stand.sign, b"tee-miner/v1/receipt\0").1;
    assert_eq!(failure(&receipt, stand.sign).status, 5);
    assert_eq!(receipt["certificate"], metadata["certificate"]);
}

struct GatedAttestor {
    entered: Semaphore,
    release: Semaphore,
    reports: Mutex<Vec<[u8; 64]>>,
}

impl Default for GatedAttestor {
    fn default() -> Self {
        Self {
            entered: Semaphore::new(0),
            release: Semaphore::new(0),
            reports: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl Attestor for GatedAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        self.reports.lock().unwrap().push(report_data);
        self.entered.add_permits(1);
        self.release.acquire().await.unwrap().forget();
        // Report-data bytes are an independent local fixture, not hardware evidence.
        Ok(report_data.to_vec())
    }
}

pub(super) fn attest_request(nonce: [u8; 32]) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri("/v1/attest")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({"nonce":hex::encode(nonce)}).to_string(),
        ))
        .unwrap()
}

pub(super) fn attestation_router(
    key_mark: &Arc<crate::key_mark::KeyMark>,
    operator: bool,
) -> axum::Router {
    if operator {
        key_mark.clone().operator_router()
    } else {
        key_mark.clone().tool_router("seller")
    }
}

pub(super) async fn response_json(response: Response) -> Value {
    serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn retired_attestation(operator: bool) {
    let source = Arc::new(GatedAttestor::default());
    let old = miner(source.clone());
    let old_sign = old.keys.sign_public;
    let key_mark = key_mark(old);
    admitted(&key_mark, 0).await;
    let mut router = attestation_router(&key_mark, operator);
    let pending = tower_service::Service::call(&mut router, attest_request([0xd3; 32]));
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    bounded(source.entered.acquire()).await.unwrap().forget();
    assert_eq!(source.reports.lock().unwrap().len(), 1);
    admitted(&key_mark, 1).await;
    assert_ne!(key_mark.current().unwrap().miner.keys.sign_public, old_sign);
    source.release.add_permits(1);
    let response = bounded(pending).await.unwrap();
    assert_eq!(response.status(), 503, "obsolete attestation is not ready");
    let refused = response_json(response).await;
    error_body(&refused, "not_ready");
    assert!(refused.get("key_manifest").is_none(), "{refused}");
    assert!(refused.get("attestation").is_none(), "{refused}");

    let fresh = tower_service::Service::call(
        &mut attestation_router(&key_mark, operator),
        attest_request([0xd4; 32]),
    )
    .await
    .unwrap();
    assert_eq!(fresh.status(), 200);
    let fresh = response_json(fresh).await;
    let manifest: Value = serde_json::from_slice(
        &BASE64
            .decode(fresh["key_manifest"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_ne!(manifest["sign"], hex::encode(old_sign));
}

/// T section 9.3 applies on both the seller and operator APIs, even to a source
/// already running when a greater critical_at makes the selected keys obsolete.
#[tokio::test]
async fn retirement_review_seller_attestation_cannot_return_retired_keys() {
    retired_attestation(false).await;
}

#[tokio::test]
async fn retirement_review_operator_attestation_cannot_return_retired_keys() {
    retired_attestation(true).await;
}

/// A live generation must still return the exact nonce-bound manifest and report data.
#[tokio::test]
async fn retirement_review_current_generation_attests_on_both_apis() {
    for operator in [false, true] {
        let source = Arc::new(GatedAttestor::default());
        let old = miner(source.clone());
        let sign = old.keys.sign_public;
        let key_mark = key_mark(old);
        admitted(&key_mark, 0).await;
        let mut router = attestation_router(&key_mark, operator);
        let nonce = [0xd5 + u8::from(operator); 32];
        let pending = tower_service::Service::call(&mut router, attest_request(nonce));
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        bounded(source.entered.acquire()).await.unwrap().forget();
        admitted(&key_mark, 0).await;
        source.release.add_permits(1);
        let response = bounded(pending).await.unwrap();
        assert_eq!(response.status(), 200);
        let evidence = response_json(response).await;
        assert_eq!(evidence["nonce"], hex::encode(nonce));
        let bytes = BASE64
            .decode(evidence["key_manifest"].as_str().unwrap())
            .unwrap();
        let manifest: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(manifest["sign"], hex::encode(sign));
        let mut expected = Sha512::new();
        expected.update(b"tee-miner/v1/attest\0");
        expected.update(nonce);
        expected.update(Sha256::digest(&bytes));
        let expected = expected.finalize().to_vec();
        assert_eq!(source.reports.lock().unwrap()[0].as_slice(), expected);
        assert_eq!(
            hex::decode(evidence["attestation"].as_str().unwrap()).unwrap(),
            expected
        );
    }
}

#[derive(Default)]
struct FailingAttestor(AtomicUsize);

#[async_trait]
impl Attestor for FailingAttestor {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("the local attestation fixture failed".to_owned())
    }
}

/// T sections 6.1 and 9.3: an obsolete request queued behind the attestation
/// lock must be refused before starting another call with the discarded keys.
#[tokio::test(flavor = "current_thread")]
async fn retirement_review_retirement_precedes_queued_attestation_failure_on_both_apis() {
    for operator in [false, true] {
        let source = Arc::new(FailingAttestor::default());
        let old = miner(source.clone());
        let key_mark = key_mark(old.clone());
        admitted(&key_mark, 0).await;
        let lock = bounded(old.attestation_lock.lock()).await;
        let mut router = attestation_router(&key_mark, operator);
        let pending = tower_service::Service::call(&mut router, attest_request([0xd7; 32]));
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert_eq!(source.0.load(Ordering::SeqCst), 0);
        admitted(&key_mark, 1).await;
        assert_ne!(
            key_mark.current().unwrap().miner.keys.sign_public,
            old.keys.sign_public
        );
        assert_eq!(source.0.load(Ordering::SeqCst), 0);
        drop(lock);
        let response = bounded(pending).await.unwrap();
        assert_eq!(source.0.load(Ordering::SeqCst), 0);
        assert_eq!(response.status(), 503);
        let refused = response_json(response).await;
        error_body(&refused, "not_ready");
        assert!(refused.get("key_manifest").is_none(), "{refused}");
        assert!(refused.get("attestation").is_none(), "{refused}");
    }
}

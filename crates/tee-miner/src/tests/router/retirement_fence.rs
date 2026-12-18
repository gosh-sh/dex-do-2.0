//! Generation-wide retirement boundaries: T sections 6.1, 9.3, 10.13 and market P3/P17.

use super::retirement_review::{
    admitted, attest_request, attestation_router, miner, response_json,
};
use super::*;
use std::{
    future::Future,
    task::{Context, Poll, Wake, Waker},
};

pub(super) fn rotation(
    first: Arc<Miner>,
    source: Arc<dyn Attestor>,
) -> Arc<crate::key_mark::KeyMark> {
    let first = Mutex::new(Some(first));
    let found = crate::seal::Found::default();
    let (mark, _failed) = crate::key_mark::KeyMark::new(found, move |_, mut stop| {
        let old = first.lock().unwrap().take();
        let miner = old.unwrap_or_else(|| miner(source.clone()));
        let certificates = Arc::new(crate::tls::CertificateState::new(miner.tls_identity()));
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
            Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            });
        Ok((miner, certificates, maintain))
    });
    mark
}

fn request(
    method: &str,
    uri: &str,
    body: axum::body::Body,
) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}

fn json_request(method: &str, uri: &str, body: Value) -> axum::http::Request<axum::body::Body> {
    request(method, uri, axum::body::Body::from(body.to_string()))
}

async fn not_ready(response: axum::response::Response) {
    assert_eq!(response.status(), 503);
    let body = response_json(response).await;
    error_body(&body, "not_ready");
    for field in [
        "certificate",
        "key_manifest",
        "attestation",
        "offer_sig",
        "miner_sig",
    ] {
        assert!(body.get(field).is_none(), "{body}");
        assert!(body["error"]["metadata"].get(field).is_none(), "{body}");
    }
}

pub(super) async fn bound(miner: &Arc<Miner>) -> SigningKey {
    let operator = SigningKey::from_bytes(&[0x27; 32]);
    let body = owner_binding::signed_operator_request(&operator, &miner.status());
    let response = tower_service::Service::call(
        &mut miner.clone().operator_router(),
        json_request("PUT", "/v1/operator", body),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 200);
    operator
}

pub(super) async fn session(miner: &Arc<Miner>) {
    let profile = &miner.profile(ROUTER).unwrap();
    let session = RouterPlugin
        .activate(
            &profile.net,
            &profile.profile,
            Zeroizing::new(br#"{"token":"fixture"}"#.to_vec()),
        )
        .await
        .unwrap();
    *profile.session.write().unwrap() = Some(Arc::new(session));
}

struct ResponseReady(Notify);
impl Wake for ResponseReady {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

/// The response-head oneshot has a signed refusal queued, but the routed
/// handler has not consumed it when the key mark changes.
#[tokio::test(flavor = "current_thread")]
async fn retirement_fence_discards_a_queued_json_refusal() {
    for retire in [false, true] {
        let source = Arc::new(MockAttestor::default());
        let old = miner(source.clone());
        bound(&old).await;
        session(&old).await;
        let mark = rotation(old.clone(), source);
        admitted(&mark, 0).await;
        let mut router = mark.clone().tool_router("alpha");
        let context = [0xe1; 32];
        let call = tower_service::Service::call(
            &mut router,
            json_request(
                "POST",
                &format!(
                    "/v1/infer?profile=https://router.provider.test/v1&model=m1&context={}&stream=false",
                    hex::encode(context)
                ),
                json!({"prepare":"reject"}),
            ),
        );
        tokio::pin!(call);
        let ready = Arc::new(ResponseReady(Notify::new()));
        let waker = Waker::from(ready.clone());
        assert!(call
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        bounded(ready.0.notified()).await;
        // A completed producer proves signing happened before retirement. The
        // pending routed future still owns the unconsumed response-head receiver.
        {
            let records = old.records.lock().unwrap();
            assert_eq!(records.entries.len(), 1);
            assert!(records
                .entries
                .values()
                .next()
                .unwrap()
                .result
                .borrow()
                .is_some());
        }
        admitted(&mark, u64::from(retire)).await;
        let response = bounded(call).await.unwrap();
        if retire {
            not_ready(response).await;
        } else {
            assert_eq!(response.status(), 422);
            let body = response_json(response).await;
            error_body(&body, "rejected_by_plugin");
            let certificate = request_certificate(
                &body["error"]["metadata"]["certificate"],
                old.keys.sign_public,
            );
            assert_eq!(certificate.context, context);
            assert_eq!(certificate.status, 4);
        }
    }
}

fn delayed_body() -> (
    tokio::sync::mpsc::UnboundedSender<Result<Bytes, std::io::Error>>,
    axum::body::Body,
) {
    let (send, receive) = tokio::sync::mpsc::unbounded_channel();
    let stream = futures_util::stream::unfold(receive, |mut receive| async move {
        receive.recv().await.map(|chunk| (chunk, receive))
    });
    (send, axum::body::Body::from_stream(stream))
}

/// Tool key declaration and operator secret updates resume from body reads in
/// different routers. Neither may mutate the discarded generation after retirement.
#[tokio::test(flavor = "current_thread")]
async fn retirement_fence_cancels_body_waits_before_old_state_mutation() {
    for operator in [false, true] {
        for retire in [false, true] {
            let source = Arc::new(MockAttestor::default());
            let old = miner(source.clone());
            let owner = bound(&old).await;
            let mark = rotation(old.clone(), source);
            admitted(&mark, 0).await;
            let payload = if operator {
                secret_request(
                    &owner,
                    old.keys.sign_public,
                    old.keys.kem_public,
                    "tool_data",
                    "alpha/retirement",
                    1,
                    b"retained-only-while-current",
                )
            } else {
                json!({"value":hex::encode([0xe2; 32])})
            };
            let (send, body) = delayed_body();
            let mut router = attestation_router(&mark, operator);
            let route = if operator {
                "/v1/secrets"
            } else {
                "/v1/tool/keys/retirement"
            };
            let call = tower_service::Service::call(
                &mut router,
                request(if operator { "POST" } else { "PUT" }, route, body),
            );
            tokio::pin!(call);
            assert!(futures_util::poll!(&mut call).is_pending());
            admitted(&mark, u64::from(retire)).await;
            send.send(Ok(Bytes::from(payload.to_string()))).unwrap();
            drop(send);
            let response = bounded(call).await.unwrap();
            // Inspect the actual selected old state independently of the HTTP status.
            let changed = {
                let identity = old.identity.read().unwrap();
                if operator {
                    assert_eq!(identity.last_seq, u64::from(!retire));
                    identity.tool_data["alpha"].contains_key("retirement")
                } else {
                    identity.tool_keys["seller"].contains_key("retirement")
                }
            };
            assert_eq!(
                changed, !retire,
                "only a current generation may accept the update"
            );
            if retire {
                not_ready(response).await;
            } else {
                assert_eq!(response.status(), 200);
            }
        }
    }
}

pub(super) struct SpendGate {
    pub(super) started: AtomicUsize,
    pub(super) completed: AtomicUsize,
    pub(super) release: Semaphore,
}

pub(super) struct SpendPlugin(pub(super) Arc<SpendGate>);

#[async_trait]
impl ProviderPlugin for SpendPlugin {
    fn name(&self) -> &'static str {
        RouterPlugin.name()
    }
    fn stream_format(&self) -> StreamFormat {
        RouterPlugin.stream_format()
    }
    fn probe_body(&self) -> Value {
        RouterPlugin.probe_body()
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        RouterPlugin.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<Session, PluginError> {
        RouterPlugin.activate(net, profile, credential).await
    }
    async fn prepare(
        &self,
        net: &Origins,
        profile: &Profile,
        session: &Session,
        model: &ModelEntry,
        body: Value,
        stream: bool,
        operation: OperationHandle,
    ) -> Result<Prepared, PluginError> {
        RouterPlugin
            .prepare(net, profile, session, model, body, stream, operation)
            .await
    }
    async fn spend(
        &self,
        _: &Origins,
        _: &Profile,
        _: &Session,
    ) -> Result<Option<Spend>, PluginError> {
        self.0.started.fetch_add(1, Ordering::SeqCst);
        self.0.release.acquire().await.unwrap().forget();
        self.0.completed.fetch_add(1, Ordering::SeqCst);
        Ok(Some(Spend {
            scope: SpendScope::Key,
            data: RawValue::from_string(r#"{"spent":7}"#.to_owned()).unwrap(),
        }))
    }
}

/// Both purchase APIs must cancel the selected old handler across provider
/// spend, before it can sign the returned usage with the discarded identity.
#[tokio::test(flavor = "current_thread")]
async fn retirement_fence_cancels_purchase_spend_on_both_apis() {
    for operator in [false, true] {
        for retire in [false, true] {
            let gate = Arc::new(SpendGate {
                started: AtomicUsize::new(0),
                completed: AtomicUsize::new(0),
                release: Semaphore::new(0),
            });
            let source = Arc::new(MockAttestor::default());
            let old = Miner::new_for_test(
                &serde_json::to_vec(
                    &json!({"v":1,"profiles":{ROUTER:router_profile(1, &["m1"], 4)}}),
                )
                .unwrap(),
                vec!["seller".to_owned(), "alpha".to_owned()],
                vec![Box::new(SpendPlugin(gate.clone()))],
                source.clone(),
                reqwest::Client::new(),
            )
            .unwrap();
            bound(&old).await;
            session(&old).await;
            let mark = rotation(old.clone(), source);
            admitted(&mark, 0).await;
            let mut router = attestation_router(&mark, operator);
            let call = tower_service::Service::call(
                &mut router,
                request(
                    "GET",
                    "/v1/purchase-report?profile=https://router.provider.test/v1",
                    axum::body::Body::empty(),
                ),
            );
            tokio::pin!(call);
            assert!(futures_util::poll!(&mut call).is_pending());
            assert_eq!(gate.started.load(Ordering::SeqCst), 1);
            admitted(&mark, u64::from(retire)).await;
            gate.release.add_permits(1);
            let response = bounded(call).await.unwrap();
            assert_eq!(
                gate.completed.load(Ordering::SeqCst),
                usize::from(!retire),
                "obsolete provider work must not resume after retirement"
            );
            if retire {
                not_ready(response).await;
            } else {
                assert_eq!(response.status(), 200);
                let payload = verify_envelope(
                    response_json(response).await,
                    old.keys.sign_public,
                    b"tee-miner/v1/purchase\0",
                )
                .1;
                assert_eq!(payload["data"]["spent"], 7);
                assert_eq!(payload["signer"], hex::encode(old.keys.sign_public));
            }
        }
    }
}

struct SourceGate {
    inputs: Mutex<Vec<[u8; 64]>>,
    calls: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    entered: Semaphore,
    finished: Semaphore,
    release: Semaphore,
}

impl Default for SourceGate {
    fn default() -> Self {
        Self {
            inputs: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            entered: Semaphore::new(0),
            finished: Semaphore::new(0),
            release: Semaphore::new(0),
        }
    }
}

struct ActiveSource<'a>(&'a AtomicUsize);
impl Drop for ActiveSource<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl SourceGate {
    async fn report(&self, data: [u8; 64]) -> Result<Vec<u8>, String> {
        self.inputs.lock().unwrap().push(data);
        self.calls.fetch_add(1, Ordering::SeqCst);
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        let _active = ActiveSource(&self.active);
        self.entered.add_permits(1);
        self.release.acquire().await.unwrap().forget();
        self.finished.add_permits(1);
        Ok(data.to_vec())
    }
}

/// T section 9.3 serializes the same source across generations, including when
/// the old routed future has not yet been polled to observe its retirement.
#[tokio::test(flavor = "current_thread")]
async fn retirement_fence_serializes_one_attestor_across_rotation() {
    for cancel_old in [false, true] {
        let gate = Arc::new(SourceGate::default());
        let source = Arc::new(crate::runtime::DstackAttestor::new_for_test({
            let gate = gate.clone();
            move |data| {
                let gate = gate.clone();
                Box::pin(async move { gate.report(data).await })
            }
        }));
        let old = miner(source.clone());
        let mark = rotation(old, source);
        admitted(&mark, 0).await;
        let mut old_router = mark.clone().operator_router();
        let old_call = tower_service::Service::call(&mut old_router, attest_request([0xe3; 32]));
        tokio::pin!(old_call);
        assert!(futures_util::poll!(&mut old_call).is_pending());
        bounded(gate.entered.acquire()).await.unwrap().forget();
        assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
        assert_eq!(gate.active.load(Ordering::SeqCst), 1);
        admitted(&mark, 1).await;
        let cancelled = if cancel_old {
            let response = match futures_util::poll!(&mut old_call) {
                Poll::Ready(response) => response.unwrap(),
                Poll::Pending => panic!("retirement must cancel the old routed request"),
            };
            not_ready(response).await;
            assert_eq!(
                gate.active.load(Ordering::SeqCst),
                1,
                "the source operation outlives its cancelled HTTP request"
            );
            true
        } else {
            false
        };
        let mut fresh_router = mark.clone().tool_router("seller");
        let fresh_call =
            tower_service::Service::call(&mut fresh_router, attest_request([0xe4; 32]));
        tokio::pin!(fresh_call);
        assert!(futures_util::poll!(&mut fresh_call).is_pending());
        assert_eq!(
            gate.peak.load(Ordering::SeqCst),
            1,
            "rotation must not overlap source calls"
        );
        gate.release.add_permits(1);
        bounded(gate.finished.acquire()).await.unwrap().forget();
        if !cancelled {
            not_ready(bounded(old_call).await.unwrap()).await;
        }
        // Drive the new route into its source call after the previous report finishes.
        assert!(futures_util::poll!(&mut fresh_call).is_pending());
        bounded(gate.entered.acquire()).await.unwrap().forget();
        assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
        assert_eq!(gate.active.load(Ordering::SeqCst), 1);
        gate.release.add_permits(1);
        let fresh = bounded(fresh_call).await.unwrap();
        assert_eq!(fresh.status(), 200);
        let fresh = response_json(fresh).await;
        assert_eq!(fresh["nonce"], hex::encode([0xe4; 32]));
        assert_eq!(gate.peak.load(Ordering::SeqCst), 1);
    }
}

/// An idle source waiter must wake on retirement, and its cancellation must
/// leave no detached report that can run after the active source call ends.
#[tokio::test(flavor = "current_thread")]
async fn retirement_fence_wakes_and_cancels_a_queued_source_waiter() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let baseline_tasks = metrics.num_alive_tasks();
    assert_eq!(baseline_tasks, 0, "this test owns its dedicated runtime");
    let gate = Arc::new(SourceGate::default());
    let source = Arc::new(crate::runtime::DstackAttestor::new_for_test({
        let gate = gate.clone();
        move |data| {
            let gate = gate.clone();
            Box::pin(async move { gate.report(data).await })
        }
    }));
    let generation_a = miner(source.clone());
    let nonce_a = [0xe5; 32];
    let report_a = crate::crypto::report_data(&nonce_a, &generation_a.manifest_snapshot().2);
    let mark = rotation(generation_a, source);
    admitted(&mark, 0).await;
    let mut router_a = mark.clone().operator_router();
    let call_a = tower_service::Service::call(&mut router_a, attest_request(nonce_a));
    tokio::pin!(call_a);
    assert!(futures_util::poll!(&mut call_a).is_pending());
    bounded(gate.entered.acquire()).await.unwrap().forget();
    assert_eq!(gate.active.load(Ordering::SeqCst), 1);

    admitted(&mark, 1).await;
    let mut router_b = mark.clone().tool_router("seller");
    let call_b = tower_service::Service::call(&mut router_b, attest_request([0xe6; 32]));
    tokio::pin!(call_b);
    let ready_b = Arc::new(ResponseReady(Notify::new()));
    let waker_b = Waker::from(ready_b.clone());
    assert!(call_b
        .as_mut()
        .poll(&mut Context::from_waker(&waker_b))
        .is_pending());
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);
    // Drain any notification from initial polling immediately before rotation.
    // A remains blocked, so no source completion can supply the required wake.
    let _ = futures_util::FutureExt::now_or_never(ready_b.0.notified());
    admitted(&mark, 2).await;
    assert!(
        futures_util::FutureExt::now_or_never(ready_b.0.notified()).is_some(),
        "retirement itself must wake the idle routed source waiter"
    );
    let response_b = match futures_util::poll!(&mut call_b) {
        Poll::Ready(response) => response.unwrap(),
        Poll::Pending => panic!("the obsolete source waiter must finish before A is released"),
    };
    not_ready(response_b).await;
    assert_eq!(gate.active.load(Ordering::SeqCst), 1);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);

    let nonce_c = [0xe7; 32];
    let report_c = crate::crypto::report_data(
        &nonce_c,
        &mark.current().unwrap().miner.manifest_snapshot().2,
    );
    let mut router_c = mark.clone().operator_router();
    let call_c = tower_service::Service::call(&mut router_c, attest_request(nonce_c));
    tokio::pin!(call_c);
    assert!(futures_util::poll!(&mut call_c).is_pending());
    // Let every possible A/B/C report finish, including an erroneous detached B.
    gate.release.add_permits(3);
    let (response_a, response_c) = bounded(async { tokio::join!(call_a, call_c) }).await;
    not_ready(response_a.unwrap()).await;
    let response_c = response_c.unwrap();
    assert_eq!(response_c.status(), 200);
    let evidence_c = response_json(response_c).await;
    assert_eq!(evidence_c["nonce"], hex::encode(nonce_c));
    assert_eq!(evidence_c["attestation"], hex::encode(report_c));
    mark.shutdown();
    // Tokio counts spawned tasks before their first poll. An unpolled detached
    // B cannot escape this measured completion barrier in the dedicated runtime.
    bounded(async {
        while metrics.num_alive_tasks() != baseline_tasks {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(gate.active.load(Ordering::SeqCst), 0);
    assert_eq!(gate.peak.load(Ordering::SeqCst), 1);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
    assert_eq!(*gate.inputs.lock().unwrap(), vec![report_a, report_c]);
}

//! Chain-driven certification and real HTTPS shutdown with test-only signed
//! v2 evidence and a local machine double.

use super::*;
use tee_miner_verifier::{verify_attestation, VerificationContext, VerifyError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trigger {
    Match,
    MeasurementRejected,
    ReleaseRejected,
    OtherAdmittedRelease,
    ReleaseNotBundled,
    InvalidSignature,
    WrongNonce,
    DifferentTlsKey,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopBehavior {
    Confirmed,
    AlreadyStopped,
    Rejected,
    MalformedAck,
    Redirect,
    PollFailure,
    WrongPollIdentity,
    MalformedPoll,
    Unconfirmed,
    FalseAckUnconfirmed,
    DelayedConfirmation,
}

fn stop_inputs(trigger: Trigger) -> DeploymentInputs {
    let mut inputs = inputs();
    match trigger {
        Trigger::MeasurementRejected => inputs.policy.snp.uki[0].measurement = [0x44; 48],
        Trigger::OtherAdmittedRelease | Trigger::ReleaseNotBundled => {
            let image = b"MZ\0another test-only UKI".to_vec();
            let other: [u8; 32] = Sha256::digest(&image).into();
            let mut requested = inputs.policy.snp.uki[0].clone();
            requested.measurement = [0x44; 48];
            inputs.policy.snp.uki[0].release_id = other;
            inputs.policy.snp.uki.push(requested);
            if trigger == Trigger::OtherAdmittedRelease {
                inputs.releases.push(Release {
                    release_id: other,
                    image,
                });
            }
        }
        Trigger::Match
        | Trigger::ReleaseRejected
        | Trigger::InvalidSignature
        | Trigger::WrongNonce
        | Trigger::DifferentTlsKey
        | Trigger::Unavailable => {}
    }
    inputs
}

struct StopPlugin {
    calls: Arc<Mutex<Vec<String>>>,
    behavior: StopBehavior,
}

#[async_trait]
impl ConsolePlugin for StopPlugin {
    fn name(&self) -> &'static str {
        "vpsbg"
    }
    fn adapter(&self) -> &'static [u8] {
        b"console double"
    }
    fn check_profile(&self, profile: &Profile) -> Result<(), String> {
        tee_deploy_vpsbg::Vpsbg.check_profile(profile)
    }
    async fn activate(
        &self,
        net: &Origins,
        profile: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        tee_deploy_vpsbg::Vpsbg
            .activate(net, profile, credential)
            .await
    }
    async fn deploy(
        &self,
        net: &Origins,
        session: &Session,
        image: &[u8],
        plan: &Value,
        label: tee_miner_provider_api::OrderLabel<'_>,
        progress: &dyn tee_miner_provider_api::DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        crate::tests::console::TestConsole
            .deploy(net, session, image, plan, label, progress)
            .await
    }
    async fn inspect(
        &self,
        net: &Origins,
        session: &Session,
        id: &str,
    ) -> Result<Machine, PluginError> {
        tee_deploy_vpsbg::Vpsbg.inspect(net, session, id).await
    }
    async fn check_reuse(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
    async fn find(
        &self,
        _: &Origins,
        _: &Session,
        _: &str,
    ) -> Result<tee_miner_provider_api::ConsoleResources, PluginError> {
        Ok(tee_miner_provider_api::ConsoleResources {
            machine_ids: vec![],
            image_ids: vec![],
        })
    }
    async fn delete_machine(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
    async fn delete_image(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
    async fn stop(&self, net: &Origins, session: &Session, id: &str) -> Result<(), PluginError> {
        self.calls.lock().unwrap().push(id.to_owned());
        if self.behavior == StopBehavior::DelayedConfirmation {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        if matches!(
            self.behavior,
            StopBehavior::Unconfirmed | StopBehavior::FalseAckUnconfirmed
        ) {
            // Only this test wrapper shortens the real plugin's shutdown wait.
            // It still executes its real HTTPS precheck, POST and inspections.
            tokio::time::timeout(
                Duration::from_millis(50),
                tee_deploy_vpsbg::Vpsbg.stop(net, session, id),
            )
            .await
            .unwrap_or(Err(PluginError::Timeout))
        } else {
            tee_deploy_vpsbg::Vpsbg.stop(net, session, id).await
        }
    }
}

struct StopTransport {
    inner: HttpFixtureTransport,
    called: Arc<AtomicBool>,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Semaphore>,
    gated: bool,
    issuance_pending: AtomicBool,
    attempts: Mutex<Vec<[u8; 32]>>,
}

#[async_trait]
impl MinerTransport for StopTransport {
    async fn attest(&self, address: &str, nonce: [u8; 32]) -> Result<MinerAttestation, String> {
        self.attempts.lock().unwrap().push(nonce);
        self.called.store(true, Ordering::SeqCst);
        self.entered.notify_one();
        if self.issuance_pending.load(Ordering::SeqCst) {
            return Err("test-only certificate issuance is pending".to_owned());
        }
        if self.gated {
            self.release.acquire().await.unwrap().forget();
        }
        self.inner.attest(address, nonce).await
    }
    async fn daughter_boot(&self, _: &str, _: [u8; 32]) -> Result<(Vec<u8>, Vec<u8>), String> {
        unreachable!("the module called a daughter")
    }
}

impl StopTransport {
    async fn wait_for_attempts(&self, count: usize) {
        loop {
            let entered = self.entered.notified();
            if self.attempts.lock().unwrap().len() >= count {
                return;
            }
            entered.await;
        }
    }
}

struct StopHarness {
    deployment: Arc<Deployment>,
    client: reqwest::Client,
    endpoint: String,
    console: Peer,
    _miner: Peer,
    transport: Arc<StopTransport>,
    stop_calls: Arc<Mutex<Vec<String>>>,
    confirmed: Arc<AtomicBool>,
    unconfirmed_poll_seen: Arc<tokio::sync::Notify>,
    task: JoinHandle<()>,
    _kds: Arc<KdsPeer>,
}

impl Drop for StopHarness {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StopHarness {
    async fn start(trigger: Trigger, behavior: StopBehavior, gated: bool) -> Self {
        Self::start_with(options, trigger, behavior, gated).await
    }

    /// `start` with `ready_options`, for real-clock tests that never observe
    /// the readiness deadline.
    async fn start_ready(trigger: Trigger, behavior: StopBehavior, gated: bool) -> Self {
        Self::start_with(ready_options, trigger, behavior, gated).await
    }

    async fn start_with(
        options: fn(reqwest::Client) -> TestOptions,
        trigger: Trigger,
        behavior: StopBehavior,
        gated: bool,
    ) -> Self {
        let fixture = target_fixture();
        let miner =
            Peer::https_with_config(fixture.server_config(), &fixture.root_der, move |request| {
                assert_eq!(request.method, "POST");
                assert_eq!(request.target, "/v1/attest");
                if trigger == Trigger::Unavailable {
                    return Reply::json(503, json!({"error":TOKEN}));
                }
                let request: Value = serde_json::from_slice(&request.body).unwrap();
                let nonce = decode(request["nonce"].as_str().unwrap());
                let case = match trigger {
                    Trigger::ReleaseRejected => ReportCase::DstackReleaseRejected,
                    Trigger::InvalidSignature => ReportCase::InvalidSignature,
                    Trigger::WrongNonce => ReportCase::WrongNonce,
                    _ => ReportCase::Good,
                };
                let evidence = if trigger == Trigger::DifferentTlsKey {
                    let mut manifest: Value = serde_json::from_slice(
                        &fixture
                            .response(nonce, ManifestVersion::V2, ReportCase::Good)
                            .evidence
                            .key_manifest,
                    )
                    .unwrap();
                    manifest["tls_spki_sha256"] = json!("55".repeat(32));
                    fixture.evidence_with_manifest(
                        nonce,
                        serde_json::to_vec(&manifest).unwrap(),
                        ReportCase::Good,
                    )
                } else {
                    fixture.response(nonce, ManifestVersion::V2, case).evidence
                };
                Reply::json(200, serde_json::to_value(evidence).unwrap())
            })
            .await;
        let stop_requested = Arc::new(AtomicBool::new(false));
        let called = Arc::new(AtomicBool::new(false));
        let confirmed = Arc::new(AtomicBool::new(false));
        let confirmed_for_peer = confirmed.clone();
        let called_for_peer = called.clone();
        let unconfirmed_poll_seen = Arc::new(tokio::sync::Notify::new());
        let unconfirmed_poll_seen_for_peer = unconfirmed_poll_seen.clone();
        let console = Peer::https(move |request| {
            let authorization = request.headers.get("authorization").unwrap();
            assert!(
                authorization == &format!("Bearer {TOKEN}")
                    || authorization == &format!("Bearer {SECOND_TOKEN}")
            );
            match (
                request.method.as_str(),
                request.target.split('?').next().unwrap(),
            ) {
                ("POST", "/v1/servers/123/stop") => {
                    assert!(request.body.is_empty());
                    stop_requested.store(true, Ordering::SeqCst);
                    match behavior {
                        StopBehavior::Rejected => Reply::json(503, json!({"error":TOKEN})),
                        StopBehavior::MalformedAck => Reply {
                            status: 200,
                            headers: vec![],
                            body: b"{".to_vec(),
                        },
                        StopBehavior::Redirect => Reply {
                            status: 307,
                            headers: vec![(
                                "location".to_owned(),
                                "/v1/servers/123/stop".to_owned(),
                            )],
                            body: b"{}".to_vec(),
                        },
                        StopBehavior::FalseAckUnconfirmed => {
                            Reply::json(200, server(456, false, true, "active"))
                        }
                        _ => Reply::json(200, server(456, true, true, "active")),
                    }
                }
                ("GET", "/v1/servers/123") => {
                    if stop_requested.load(Ordering::SeqCst) {
                        match behavior {
                            StopBehavior::PollFailure => {
                                return Reply::json(503, json!({"error":TOKEN}))
                            }
                            StopBehavior::WrongPollIdentity => {
                                let mut value = server(456, false, false, "active");
                                value["id"] = json!(124);
                                return Reply::json(200, value);
                            }
                            StopBehavior::MalformedPoll => {
                                let mut value = server(456, false, false, "active");
                                value["state"]["running"] = json!(0);
                                return Reply::json(200, value);
                            }
                            StopBehavior::Unconfirmed | StopBehavior::FalseAckUnconfirmed => {
                                unconfirmed_poll_seen_for_peer.notify_one();
                                return Reply::json(200, server(456, true, false, "active"));
                            }

                            _ => {
                                confirmed_for_peer.store(true, Ordering::SeqCst);
                                return Reply::json(200, server(456, false, false, "active"));
                            }
                        }
                    }
                    if behavior == StopBehavior::AlreadyStopped
                        && called_for_peer.load(Ordering::SeqCst)
                    {
                        confirmed_for_peer.store(true, Ordering::SeqCst);
                        return Reply::json(200, server(456, false, false, "active"));
                    }

                    Reply::json(200, server(456, true, false, "active"))
                }
                _ => Reply::json(404, json!({"error":"unexpected console operation"})),
            }
        })
        .await;
        let transport = Arc::new(StopTransport {
            inner: HttpFixtureTransport {
                client: miner.client.clone(),
                endpoint: miner.https_url("/v1/attest"),
                seen: Mutex::new(vec![]),
            },
            called,
            entered: Arc::new(tokio::sync::Notify::new()),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
            gated,
            issuance_pending: AtomicBool::new(false),
            attempts: Mutex::new(vec![]),
        });
        let stop_calls = Arc::new(Mutex::new(vec![]));
        let kds = Arc::new(KdsPeer::sink().await);
        let mut controls = options(kds.client_for_console(&console));
        controls.nonces = (0u8..64).map(|value| [value; 32]).collect();
        let deployment = Deployment::new_for_test(
            stop_inputs(trigger),
            vec![Box::new(StopPlugin {
                calls: stop_calls.clone(),
                behavior,
            })],
            Arc::new(FixtureAttestor::default()),
            transport.clone(),
            Origins::new,
            controls,
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = deployment.clone().operator_router();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            deployment,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            endpoint: format!("http://{address}"),
            console,
            _miner: miner,
            _kds: kds,
            transport,
            stop_calls,
            confirmed,
            unconfirmed_poll_seen,
            task,
        }
    }

    async fn status(&self) -> Value {
        let (status, body) = response_json(
            self.client
                .get(format!("{}/v1/status", self.endpoint))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        body
    }

    async fn activate(&self) -> Value {
        read_view(&self.deployment, delivered()).await;
        let status = self.status().await;
        assert_eq!(
            self.client
                .put(format!("{}/v1/operator", self.endpoint))
                .json(&binding_request(&owner(), &status))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let status = self.status().await;
        let request = secret_request(
            &owner(),
            &status,
            "provider_credential",
            "vpsbg",
            1,
            TOKEN.as_bytes(),
        );
        let (code, body) = response_json(self.post("/v1/secrets", &request).await).await;
        assert_eq!(code, 200, "{body}");
        self.status().await
    }

    async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        let request = if path == "/v1/recheck" {
            signed_post(&self.client, &self.endpoint, path, body).await
        } else {
            self.client
                .post(format!("{}{path}", self.endpoint))
                .json(body)
        };
        request.send().await.unwrap()
    }

    async fn deploy(&self) -> crate::answer::Answer {
        deploy_order(self.deployment.clone(), "vpsbg").await
    }

    fn stop_requests(&self) -> Vec<Observed> {
        self.console
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.target.ends_with("/stop"))
            .cloned()
            .collect()
    }

    fn assert_console_scope(&self) {
        for request in self.console.requests.lock().unwrap().iter() {
            assert!(
                matches!(
                    (request.method.as_str(), request.target.as_str()),
                    ("GET", "/v1/servers/123") | ("POST", "/v1/servers/123/stop")
                ),
                "unexpected console call, deletion or forceoff fallback"
            );
        }
    }
}

#[test]
fn stop_fixture_triggers_are_actual_shared_verifier_error_or_release_classes() {
    for trigger in [
        Trigger::MeasurementRejected,
        Trigger::ReleaseRejected,
        Trigger::OtherAdmittedRelease,
        Trigger::ReleaseNotBundled,
    ] {
        let inputs = stop_inputs(trigger);
        let case = if trigger == Trigger::ReleaseRejected {
            ReportCase::DstackReleaseRejected
        } else {
            ReportCase::Good
        };
        let evidence = target_fixture()
            .response([0x5a; 32], ManifestVersion::V2, case)
            .evidence;
        let result = verify_attestation(
            &evidence,
            &inputs.collateral[0],
            &inputs.policy,
            &VerificationContext {
                now_seconds: TARGET_NOW,
                expected_nonce: [0x5a; 32],
            },
        );
        if matches!(
            trigger,
            Trigger::MeasurementRejected | Trigger::ReleaseRejected
        ) {
            let expected = if trigger == Trigger::MeasurementRejected {
                VerifyError::MeasurementRejected
            } else {
                VerifyError::ReleaseRejected
            };
            assert!(matches!(result, Err(actual) if actual == expected));
        } else {
            let verified = result.unwrap();
            assert_ne!(verified.release_id, <[u8; 32]>::from(Sha256::digest(IMAGE)));
            assert_eq!(
                inputs
                    .releases
                    .iter()
                    .any(|release| release.release_id == verified.release_id),
                trigger == Trigger::OtherAdmittedRelease
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn stop_each_measurement_or_release_mismatch_confirms_exact_new_machine_before_409() {
    with_unconfirmed_stop_clock(async {
        for trigger in [
            Trigger::MeasurementRejected,
            Trigger::ReleaseRejected,
            Trigger::OtherAdmittedRelease,
            Trigger::ReleaseNotBundled,
        ] {
            let harness = StopHarness::start(trigger, StopBehavior::Confirmed, false).await;
            harness.activate().await;
            let deployment = harness.deployment.clone();
            let mut deployed = tokio::spawn(async move { deploy_order(deployment, "vpsbg").await });
            order_failure(finish(&mut deployed).await, "measurement_mismatch");
            assert!(harness.confirmed.load(Ordering::SeqCst));
            assert_eq!(*harness.stop_calls.lock().unwrap(), [MACHINE_ID.to_owned()]);
            assert_eq!(harness.stop_requests().len(), 1);
            harness.assert_console_scope();
        }
    })
    .await;
}

#[tokio::test]
async fn stop_already_confirmed_machine_returns_409_without_mutation() {
    let harness = StopHarness::start_ready(
        Trigger::MeasurementRejected,
        StopBehavior::AlreadyStopped,
        false,
    )
    .await;
    harness.activate().await;
    order_failure(harness.deploy().await, "measurement_mismatch");
    assert!(harness.confirmed.load(Ordering::SeqCst));
    assert_eq!(*harness.stop_calls.lock().unwrap(), [MACHINE_ID.to_owned()]);
    assert!(harness.stop_requests().is_empty());
    harness.assert_console_scope();
}

#[tokio::test(start_paused = true)]
async fn stop_accepted_but_unconfirmed_or_false_ack_returns_502_never_409_or_504() {
    with_unconfirmed_stop_clock(async {
        for behavior in [StopBehavior::Unconfirmed, StopBehavior::FalseAckUnconfirmed] {
            let harness = StopHarness::start(Trigger::MeasurementRejected, behavior, false).await;
            harness.activate().await;
            let deployment = harness.deployment.clone();
            let mut deployed = tokio::spawn(async move { deploy_order(deployment, "vpsbg").await });
            order_failure(finish(&mut deployed).await, "provider_error");
            // The shutdown was inspected and still reported running.
            harness.unconfirmed_poll_seen.notified().await;
            assert!(!harness.confirmed.load(Ordering::SeqCst));
            assert_eq!(harness.stop_requests().len(), 1);
            assert_eq!(harness.stop_calls.lock().unwrap().len(), 1);
            harness.assert_console_scope();
        }
    })
    .await;
}

struct KeepUnconfirmedClockStill(JoinHandle<()>);

impl Drop for KeepUnconfirmedClockStill {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Advances the held virtual clock until `task` ends, through the console
/// inspection waits that `test-fast-inspection` shortens.
async fn finish<T>(task: &mut JoinHandle<T>) -> T {
    loop {
        tokio::select! {
            biased;
            result = &mut *task => return result.unwrap(),
            () = settle_unconfirmed_https_io() => {
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        }
    }
}

async fn settle_unconfirmed_https_io() {
    for _ in 0..3 {
        tokio::task::spawn_blocking(|| std::thread::sleep(Duration::from_millis(1)))
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }
}

/// Real-time guard against a hung scenario only: the scenarios assert their
/// timing on the paused virtual clock, so a slow or loaded host must not trip
/// it.
const HANG_GUARD: Duration = Duration::from_secs(120);

pub(super) async fn with_unconfirmed_stop_clock(scenario: impl std::future::Future<Output = ()>) {
    // Callers start paused at runtime construction, on the timer tick.
    let clock = KeepUnconfirmedClockStill(tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    }));
    let (cancel_watchdog, watchdog_cancelled) = std::sync::mpsc::channel::<()>();
    let watchdog = tokio::task::spawn_blocking(move || watchdog_cancelled.recv_timeout(HANG_GUARD));
    tokio::select! {
        () = scenario => { let _ = cancel_watchdog.send(()); }
        _ = watchdog => panic!("unconfirmed stop clock exceeded its real-time test bound"),
    }
    drop(clock);
}

#[tokio::test]
async fn stop_failures_or_changed_poll_state_map_to_502_without_fallback_or_certificate() {
    for behavior in [
        StopBehavior::Rejected,
        StopBehavior::MalformedAck,
        StopBehavior::Redirect,
        StopBehavior::PollFailure,
        StopBehavior::WrongPollIdentity,
        StopBehavior::MalformedPoll,
    ] {
        let harness = StopHarness::start_ready(Trigger::MeasurementRejected, behavior, false).await;
        harness.activate().await;
        order_failure(harness.deploy().await, "provider_error");
        assert_eq!(harness.stop_requests().len(), 1);
        assert_eq!(harness.stop_calls.lock().unwrap().len(), 1);
        assert!(!harness.confirmed.load(Ordering::SeqCst));
        harness.assert_console_scope();
    }
}

#[tokio::test(start_paused = true)]
async fn stop_uses_a_separate_wait_budget_from_miner_readiness() {
    with_unconfirmed_stop_clock(async {
        let harness = StopHarness::start(
            Trigger::MeasurementRejected,
            StopBehavior::DelayedConfirmation,
            false,
        )
        .await;
        assert_eq!(
            harness.deployment.poll_interval(),
            Duration::from_millis(60)
        );
        harness.activate().await;
        let started = tokio::time::Instant::now();
        let deployment = harness.deployment.clone();
        let mut deployed = tokio::spawn(async move { deploy_order(deployment, "vpsbg").await });
        // Keep the 60 ms readiness round still until the mismatch reaches stop.
        while harness.stop_calls.lock().unwrap().is_empty() {
            assert!(!deployed.is_finished(), "deployment ended before shutdown");
            tokio::task::yield_now().await;
        }
        order_failure(finish(&mut deployed).await, "measurement_mismatch");
        assert!(started.elapsed() >= Duration::from_millis(80));
        assert!(started.elapsed() > harness.deployment.poll_interval());
        assert!(started.elapsed() < Duration::from_secs(180));
        assert!(harness.confirmed.load(Ordering::SeqCst));
        assert_eq!(*harness.stop_calls.lock().unwrap(), [MACHINE_ID.to_owned()]);
        assert_eq!(harness.stop_requests().len(), 1);
        harness.assert_console_scope();
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn stop_recheck_mismatch_never_shuts_down_an_existing_machine() {
    with_unconfirmed_stop_clock(async {
        for trigger in [
            Trigger::MeasurementRejected,
            Trigger::ReleaseRejected,
            Trigger::ReleaseNotBundled,
        ] {
            let harness = StopHarness::start(trigger, StopBehavior::Confirmed, false).await;
            harness.activate().await;
            assert_error(
                harness
                    .post(
                        "/v1/recheck",
                        &json!({"provider":"vpsbg","machine_id":MACHINE_ID}),
                    )
                    .await,
                409,
                "measurement_mismatch",
            )
            .await;
            assert!(harness.stop_requests().is_empty());
            assert!(harness.stop_calls.lock().unwrap().is_empty());
            assert!(harness
                .console
                .requests
                .lock()
                .unwrap()
                .iter()
                .all(|request| request.method == "GET"));
        }
    })
    .await;
}

#[tokio::test]
async fn stop_unrelated_verification_and_readiness_errors_never_trigger_shutdown() {
    for (trigger, code) in [
        (Trigger::InvalidSignature, "provider_error"),
        (Trigger::WrongNonce, "provider_error"),
        (Trigger::DifferentTlsKey, "provider_error"),
        (Trigger::Unavailable, "provider_error"),
    ] {
        // Invalid-response cases check the verifier result after real HTTPS,
        // so their readiness round only guards against a hung fixture. The
        // unavailable miner's wait ends when the console reports its machine
        // not running (technical section 22).
        let harness = if trigger == Trigger::Unavailable {
            StopHarness::start(trigger, StopBehavior::AlreadyStopped, false).await
        } else {
            StopHarness::start_ready(trigger, StopBehavior::Confirmed, false).await
        };
        harness.activate().await;
        order_failure(harness.deploy().await, code);
        assert!(harness.stop_requests().is_empty());
        assert!(harness.stop_calls.lock().unwrap().is_empty());
        harness.assert_console_scope();
    }
}

/// Real-time bound for a real-clock deployment to reach the miner. It only
/// catches a hang, so a slow or loaded host must not trip it.
const MINER_REACHED_GUARD: Duration = Duration::from_secs(30);

#[tokio::test]
async fn stop_retains_the_deployment_session_when_credentials_are_replaced() {
    let harness =
        StopHarness::start_ready(Trigger::MeasurementRejected, StopBehavior::Confirmed, true).await;
    let status = harness.activate().await;
    let deployment = harness.deployment.clone();
    let deployed = tokio::spawn(async move { deploy_order(deployment, "vpsbg").await });
    tokio::time::timeout(MINER_REACHED_GUARD, harness.transport.entered.notified())
        .await
        .unwrap();
    let replacement = secret_request(
        &owner(),
        &status,
        "provider_credential",
        "vpsbg",
        2,
        SECOND_TOKEN.as_bytes(),
    );
    let (code, body) = response_json(harness.post("/v1/secrets", &replacement).await).await;
    assert_eq!(code, 200, "{body}");
    harness.transport.release.add_permits(1);
    order_failure(deployed.await.unwrap(), "measurement_mismatch");
    assert!(harness.confirmed.load(Ordering::SeqCst));
    let requests = harness.stop_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers.get("authorization").unwrap(),
        &format!("Bearer {TOKEN}")
    );
    assert_eq!(*harness.stop_calls.lock().unwrap(), [MACHINE_ID.to_owned()]);
    read_view(&harness.deployment, delivered()).await;
    // The console reports the stopped machine not running (technical section 22).
    assert_error(
        harness
            .post(
                "/v1/recheck",
                &json!({"provider":"vpsbg","machine_id":MACHINE_ID}),
            )
            .await,
        502,
        "provider_error",
    )
    .await;
    assert_eq!(
        harness
            .console
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .headers
            .get("authorization")
            .unwrap(),
        &format!("Bearer {SECOND_TOKEN}")
    );
    assert_eq!(harness.stop_calls.lock().unwrap().len(), 1);
    harness.assert_console_scope();
}

/// `options` with the production first try and five-minute readiness round.
fn five_minute_options(client: reqwest::Client) -> TestOptions {
    TestOptions {
        first_try: Duration::from_secs(90),
        poll_interval: Duration::from_secs(300),
        ..options(client)
    }
}

async fn wait_for_console_requests(harness: &StopHarness, count: usize) {
    while harness.console.count() < count {
        tokio::task::yield_now().await;
    }
}

/// Technical section 22: the readiness wait has no deadline. It first tries the
/// miner 90 s after the start, then every five minutes, each time with a fresh
/// challenge and an inspection of the machine, so a miner that answers after
/// the earlier ten-minute deadline is certified.
#[tokio::test(start_paused = true)]
async fn readiness_has_no_deadline_and_retries_every_five_minutes_until_the_miner_answers() {
    with_unconfirmed_stop_clock(async {
        let harness = StopHarness::start_with(
            five_minute_options,
            Trigger::Match,
            StopBehavior::Confirmed,
            false,
        )
        .await;
        harness.activate().await;
        harness
            .transport
            .issuance_pending
            .store(true, Ordering::SeqCst);
        let deployment = harness.deployment.clone();
        let before = harness.console.count();
        let started = tokio::time::Instant::now();
        let deployed = tokio::spawn(async move { deploy_order(deployment, "vpsbg").await });
        // The console plugin's inspection of the started machine.
        wait_for_console_requests(&harness, before + 1).await;
        settle_unconfirmed_https_io().await;
        tokio::time::advance(Duration::from_millis(89_999)).await;
        settle_unconfirmed_https_io().await;
        assert!(
            harness.transport.attempts.lock().unwrap().is_empty(),
            "the miner was tried before 90 s"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        harness.transport.wait_for_attempts(1).await;
        let inspections = harness.console.count();
        for round in 1..=3 {
            // Each unanswered try is followed by one inspection of the machine.
            wait_for_console_requests(&harness, inspections + round).await;
            tokio::time::advance(Duration::from_millis(299_999)).await;
            assert_eq!(
                harness.transport.attempts.lock().unwrap().len(),
                round,
                "the miner was tried again before five minutes"
            );
            assert!(!deployed.is_finished());
            tokio::time::advance(Duration::from_millis(1)).await;
            harness.transport.wait_for_attempts(round + 1).await;
        }
        assert_eq!(started.elapsed(), Duration::from_secs(990));
        harness
            .transport
            .issuance_pending
            .store(false, Ordering::SeqCst);
        wait_for_console_requests(&harness, inspections + 4).await;
        tokio::time::advance(Duration::from_secs(300)).await;
        let body = order_success(deployed.await.unwrap());
        assert_eq!(started.elapsed(), Duration::from_secs(1290));
        assert!(body["deploy_cert"].is_object());
        assert_eq!(body["machine_id"], MACHINE_ID);
        let attempts = harness.transport.attempts.lock().unwrap().clone();
        assert_eq!(attempts.len(), 5);
        assert_eq!(
            attempts
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            attempts.len(),
            "every try has a fresh challenge"
        );
        assert_eq!(harness._miner.count(), 1);
        assert!(harness.stop_requests().is_empty());
    })
    .await;
}

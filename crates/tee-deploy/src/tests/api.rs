use super::support::*;
use super::tls_fixture::{
    ManifestVersion, ReportCase, SyntheticSnp, CHIP_ID as TARGET_CHIP_ID, NOW as TARGET_NOW,
};
use super::vcek_peer::KdsPeer;
use crate::tests::chain_fixture::{
    delivered, deploy as deploy_order, failure as order_failure, follow_view, read_view,
    success as order_success,
};
use crate::{Deployment, DeploymentInputs, MinerAttestation, MinerTransport, Release, TestOptions};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};
use tee_miner::Attestor;
use tee_miner_provider_api::{
    ConsolePlugin, DeployFailure, DeployStep, KeyOrigin, Machine, Origins, PluginError, Profile,
    Request, Session,
};
use tee_miner_verifier::EvidenceEnvelope;
use tokio::{net::TcpListener, task::JoinHandle};
use zeroize::Zeroizing;

#[path = "order_api.rs"]
mod order_api;

#[path = "vcek.rs"]
mod vcek;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Success,
    FullWorkflow,
    ConsoleFailure,
    NotReady,
    OtherRelease,
    TwoReleases,
    InvalidSignature,
    WrongNonce,
    NoBootImage,
}

struct HttpFixtureTransport {
    client: reqwest::Client,
    endpoint: String,
    seen: Mutex<Vec<(SocketAddr, [u8; 32])>>,
}

#[async_trait]
impl MinerTransport for HttpFixtureTransport {
    async fn attest(
        &self,
        address: SocketAddr,
        nonce: [u8; 32],
    ) -> Result<MinerAttestation, String> {
        self.seen.lock().unwrap().push((address, nonce));
        let response = self
            .client
            .post(&self.endpoint)
            .json(&json!({"nonce":hex::encode(nonce)}))
            .send()
            .await
            .map_err(|_| format!("fixture transport {TOKEN}"))?
            .error_for_status()
            .map_err(|_| format!("fixture status {TOKEN}"))?;
        let peer_certificate = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .filter(|certificate| !certificate.is_empty())
            .ok_or_else(|| "fixture peer certificate unavailable".to_owned())?
            .to_vec();
        let evidence: EvidenceEnvelope = response
            .json()
            .await
            .map_err(|_| format!("fixture body {TOKEN}"))?;
        Ok(MinerAttestation {
            evidence,
            peer_certificate,
        })
    }
    async fn daughter_boot(
        &self,
        _: SocketAddr,
        _: [u8; 32],
        _: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        unreachable!("the module called a daughter")
    }
}

struct Harness {
    deployment: Arc<Deployment>,
    client: reqwest::Client,
    endpoint: String,
    console: Peer,
    miner: Peer,
    transport: Arc<HttpFixtureTransport>,
    attestor: Arc<FixtureAttestor>,
    operator_task: JoinHandle<()>,
    _kds: Arc<KdsPeer>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.operator_task.abort();
    }
}

fn profiles(provider: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"v":1,"profiles":{provider:{"plugin":provider,
        "origins":{"api":"https://api.vpsbg.eu"},
        "params":{"plan":{"name":"test-miner","plan":"vps-test","billing_cycle":"1","image_id":1}}
    }}}))
    .unwrap()
}

fn inputs() -> DeploymentInputs {
    let fixture = target_fixture();
    DeploymentInputs {
        profiles_json: profiles("vpsbg"),
        releases: vec![Release {
            release_id: Sha256::digest(IMAGE).into(),
            image: IMAGE.to_vec(),
        }],
        daughters: vec![],
        policy: fixture.policy(Sha256::digest(IMAGE).into()),
        collateral: vec![fixture.collateral()],
        module_release_id: [0x71; 32],
        verifier_executables: vec![],
    }
}

fn target_fixture() -> &'static SyntheticSnp {
    static FIXTURE: OnceLock<SyntheticSnp> = OnceLock::new();
    FIXTURE.get_or_init(SyntheticSnp::new)
}

fn options(client: reqwest::Client) -> TestOptions {
    TestOptions {
        origins_client: client,
        nonces: vec![[0x5a; 32], [0x5b; 32], [0x5a; 32], [0x5b; 32]],
        now_seconds: TARGET_NOW,
        poll_interval: Duration::from_millis(60),
    }
}

/// `options` for real-clock tests that never observe a second readiness
/// round: a slow or loaded host cannot turn a prompt miner answer into a
/// retry or an inspection.
fn ready_options(client: reqwest::Client) -> TestOptions {
    TestOptions {
        poll_interval: Duration::from_secs(10),
        ..options(client)
    }
}

impl Harness {
    async fn start(scenario: Scenario) -> Self {
        let fixture = target_fixture();
        let miner =
            Peer::https_with_config(fixture.server_config(), &fixture.root_der, move |request| {
                assert_eq!(request.method, "POST");
                assert_eq!(request.target, "/v1/attest");
                let request: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(request.as_object().unwrap().len(), 1);
                if scenario == Scenario::NotReady {
                    return Reply::json(503, json!({"error":TOKEN}));
                }
                let case = if scenario == Scenario::InvalidSignature {
                    ReportCase::InvalidSignature
                } else if scenario == Scenario::WrongNonce {
                    ReportCase::WrongNonce
                } else {
                    ReportCase::Good
                };
                let nonce = decode(request["nonce"].as_str().unwrap());
                Reply::json(
                    200,
                    serde_json::to_value(
                        fixture.response(nonce, ManifestVersion::V2, case).evidence,
                    )
                    .unwrap(),
                )
            })
            .await;
        let selected = Arc::new(AtomicBool::new(false));
        let polls = Arc::new(AtomicUsize::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        // The server's name and launch data, as the console shows them.
        let shown = Mutex::new((json!("test-miner"), json!({"exists":false})));
        let console = Peer::https(move |request| {
            let server = |image_id, running, locked, status| {
                let mut server = server(image_id, running, locked, status);
                let (hostname, launch) = shown.lock().unwrap().clone();
                server["hostname"] = hostname;
                server["server_image"] = json!({"id":1});
                server["startup_script"] = launch;
                server
            };
            assert_eq!(
                request.headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {TOKEN}").as_str())
            );
            if scenario == Scenario::ConsoleFailure {
                return Reply::json(503, json!({"error":TOKEN}));
            }
            let path = request.target.split('?').next().unwrap();
            match (request.method.as_str(), path) {
                ("GET", "/v1/servers" | "/v1/measured-boot-images") => {
                    Reply::json(200, json!({"data":[]}))
                }
                ("GET", "/v1/servers/plans") => Reply::json(200, json!({"data":[
                    {"id":1,"key":"vps-test","name":"Synthetic plan","available":true}
                ]})),
                ("POST", "/v1/servers") => {
                    let mut body: Value = serde_json::from_slice(&request.body).unwrap();
                    let password = body.as_object_mut().unwrap().remove("password");
                    let password = password.and_then(|value| value.as_str().map(str::to_owned))
                        .map(Zeroizing::new).expect("bootstrap credential exists");
                    assert!(password.len() == 32 && password.bytes().all(|byte| byte.is_ascii_alphanumeric()),
                        "bootstrap credential format");
                    // Chain orders replace the configured name with their resource label.
                    let name = body["name"].as_str().unwrap();
                    assert_eq!(name.len(), 50);
                    assert!(name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()));
                    assert_eq!(body, json!({"name":name,"plan":"vps-test","billing_cycle":"1","image_id":1,"amd_sev_level":3}));
                    shown.lock().unwrap().0 = json!(name);
                    Reply::json(202, json!({"data":[server(1, false, true, "processing")]}))
                }
                ("POST", "/v1/servers/123/reinstall") => {
                    let body: Value = serde_json::from_slice(&request.body).unwrap();
                    let data = body["user_data"].as_str().unwrap();
                    let digest = hex::encode(Sha256::digest(data));
                    shown.lock().unwrap().1 = json!({"exists":true,"type":"cloud_init",
                        "bytes":data.len(),"sha256":digest});
                    Reply::json(202, server(1, false, true, "active"))
                }
                ("GET", "/v1/servers/123") if scenario == Scenario::NoBootImage => {
                    let mut machine = server(456, true, false, "active");
                    machine["state"]["measured_boot"]["kernel_image"] = Value::Null;
                    Reply::json(200, machine)
                }
                // The console reports the machine running at its first
                // inspection and stopped from the next one on.
                ("GET", "/v1/servers/123") if scenario == Scenario::NotReady => {
                    let running = polls.fetch_add(1, Ordering::SeqCst) == 0;
                    Reply::json(200, server(456, running, false, "active"))
                }
                ("GET", "/v1/servers/123") => {
                    if scenario != Scenario::FullWorkflow || selected.load(Ordering::SeqCst) {
                        Reply::json(200, server(456, !stopped.load(Ordering::SeqCst), false, "active"))
                    } else {
                        // The order is up at its first inspection: a processing
                        // order is inspected again only after an interval
                        // (technical section 22), which the plugin's own tests
                        // cover on a virtual clock.
                        Reply::json(200, server(1, true, false, "active"))
                    }
                }
                ("POST", "/v1/measured-boot-images") => {
                    assert!(request.body.windows(IMAGE.len()).any(|window| window == IMAGE));
                    assert!(request.headers.get("content-type").unwrap().starts_with("multipart/form-data;"));
                    Reply::json(201, json!({"id":456,"size":IMAGE.len(),"in_use":false,"name":TOKEN}))
                }
                ("POST", "/v1/servers/123/measured-boot") => {
                    assert_eq!(serde_json::from_slice::<Value>(&request.body).unwrap(), json!({"kernel_image_id":456}));
                    selected.store(true, Ordering::SeqCst);
                    Reply::json(200, server(456, false, true, "active"))
                }
                ("POST", "/v1/servers/123/stop") if scenario == Scenario::OtherRelease => {
                    assert!(request.body.is_empty());
                    stopped.store(true, Ordering::SeqCst);
                    Reply::json(200, server(456, true, true, "active"))
                }
                _ => Reply::json(404, json!({"error":"unexpected test console request"})),
            }
        })
        .await;
        let transport = Arc::new(HttpFixtureTransport {
            client: miner.client.clone(),
            endpoint: miner.https_url("/v1/attest"),
            seen: Mutex::new(vec![]),
        });
        let mut inputs = inputs();
        if matches!(scenario, Scenario::OtherRelease | Scenario::TwoReleases) {
            let image = b"MZ\0another test-only UKI".to_vec();
            let other_hash: [u8; 32] = Sha256::digest(&image).into();
            let mut requested_row = inputs.policy.snp.uki[0].clone();
            requested_row.measurement = [0x44; 48];
            if scenario == Scenario::OtherRelease {
                inputs.policy.snp.uki[0].release_id = other_hash;
            } else {
                requested_row.release_id = other_hash;
            }
            inputs.policy.snp.uki.push(requested_row);
            inputs.releases.push(Release {
                release_id: other_hash,
                image,
            });
        }
        let attestor = Arc::new(FixtureAttestor::default());
        let kds = Arc::new(KdsPeer::sink().await);
        let plugin: Box<dyn ConsolePlugin> = if scenario == Scenario::FullWorkflow {
            Box::new(tee_deploy_vpsbg::Vpsbg)
        } else {
            Box::new(crate::tests::console::TestConsole)
        };
        let deployment = Deployment::new_for_test(
            inputs,
            vec![plugin],
            attestor.clone(),
            transport.clone(),
            Origins::new,
            ready_options(kds.client_for_console(&console)),
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = deployment.clone().operator_router();
        let operator_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap(),
            deployment,
            endpoint: format!("http://{address}"),
            console,
            miner,
            transport,
            attestor,
            operator_task,
            _kds: kds,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.endpoint)
    }

    async fn status(&self) -> Value {
        let (status, body) = response_json(
            self.client
                .get(self.url("/v1/status"))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        body
    }

    async fn post(&self, path: &str, body: &Value) -> reqwest::Response {
        let request = if path == "/v1/recheck" {
            signed_post(&self.client, &self.endpoint, path, body).await
        } else {
            self.client.post(self.url(path)).json(body)
        };
        request.send().await.unwrap()
    }

    async fn bind(&self) -> Value {
        let status = self.status().await;
        let request = binding_request(&owner(), &status);
        let (code, result) = response_json(
            self.client
                .put(self.url("/v1/operator"))
                .json(&request)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(code, 200, "{result}");
        result
    }

    async fn activate(&self) -> Value {
        read_view(&self.deployment, delivered()).await;
        self.bind().await;
        let status = self.status().await;
        let request = secret_request(
            &owner(),
            &status,
            "provider_credential",
            "vpsbg",
            1,
            TOKEN.as_bytes(),
        );
        let (code, result) = response_json(self.post("/v1/secrets", &request).await).await;
        assert_eq!(code, 200, "{result}");
        self.status().await
    }

    async fn deploy(&self) -> crate::answer::Answer {
        deploy_order(self.deployment.clone(), "vpsbg").await
    }
}

#[tokio::test]
async fn market_http_malformed_json_parameters_and_extra_fields_return_400() {
    let harness = Harness::start(Scenario::Success).await;
    for body in [
        "{".to_owned(),
        json!({"nonce":"not-hex"}).to_string(),
        json!({"nonce":hex::encode([0x5a; 32]),"extra":true}).to_string(),
    ] {
        let response = harness
            .client
            .post(harness.url("/v1/attest"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_error(response, 400, "malformed").await;
    }
    assert_error(
        harness
            .client
            .get(harness.url("/v1/status?extra=true"))
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    assert_eq!(harness.status().await["last_seq"], 0);
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn a_recheck_fails_without_contacting_the_miner_when_the_console_names_no_boot_image() {
    let harness = Harness::start(Scenario::NoBootImage).await;
    harness.activate().await;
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
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn a_recheck_refuses_a_machine_id_longer_than_an_answer_carries_before_console_io() {
    let harness = Harness::start(Scenario::Success).await;
    harness.activate().await;
    let console = harness.console.count();
    // Leading zeros keep a valid VPSBG identifier, so the plugin would send this
    // 256-byte ID to the console: only the module's own bound keeps it local.
    let response = harness
        .post(
            "/v1/recheck",
            &json!({"provider":"vpsbg","machine_id":format!("{}1", "0".repeat(255))}),
        )
        .await;
    assert_eq!(harness.console.count(), console, "no console request");
    assert_error(response, 400, "malformed").await;
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn certification_refuses_a_console_machine_id_longer_than_an_answer_carries() {
    let harness = Harness::start(Scenario::Success).await;
    let machine = Machine {
        machine_id: "1".repeat(256),
        address: MACHINE_ADDRESS.into(),
        running: true,
        image_id: None,
        launch_sha256: None,
    };
    let error = harness
        .deployment
        .certify(
            "vpsbg",
            &crate::tests::support::unused_session(),
            machine,
            8700,
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "provider_error");
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn status_exposes_fixed_providers_and_no_inference_surface_before_credentials() {
    let harness = Harness::start(Scenario::Success).await;
    let status = harness.status().await;
    assert!(status.get("profiles").is_none());
    assert_eq!(status["providers"]["vpsbg"]["ready"], false);
    assert_eq!(
        status["providers"]["vpsbg"]["release_ids"],
        json!([hex::encode(Sha256::digest(IMAGE))])
    );
    assert_eq!(status["key_manifest"]["tools"], json!({}));
    assert_eq!(status["key_manifest"]["operator"], Value::Null);
    assert_eq!(status["owner_binding"], Value::Null);
    assert_eq!(status["last_seq"], 0);
    assert_eq!(
        hex::decode(status["bootstrap_nonce"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );
    assert_error(
        harness.post("/v1/infer", &json!({})).await,
        404,
        "not_found",
    )
    .await;
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn owner_binding_is_signed_once_and_exact_retry_is_idempotent() {
    let harness = Harness::start(Scenario::Success).await;
    let status = harness.status().await;
    let request = binding_request(&owner(), &status);
    let send = || {
        harness
            .client
            .put(harness.url("/v1/operator"))
            .json(&request)
            .send()
    };
    let (first_code, first) = response_json(send().await.unwrap()).await;
    let (retry_code, retry) = response_json(send().await.unwrap()).await;
    assert_eq!((first_code, retry_code), (200, 200));
    assert_eq!(first, retry);
    let binding = &first["owner_binding"];
    let digest = decode::<32>(binding["binding_hash"].as_str().unwrap());
    for (public, signature) in [
        (
            owner().verifying_key().to_bytes(),
            decode::<64>(binding["owner_sig"].as_str().unwrap()),
        ),
        (
            decode(status["key_manifest"]["sign"].as_str().unwrap()),
            decode(binding["miner_sig"].as_str().unwrap()),
        ),
    ] {
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify_strict(&digest, &Signature::from_bytes(&signature))
            .unwrap();
    }
    assert_eq!(
        harness.status().await["key_manifest"]["operator"],
        request["owner_pubkey"]
    );
    let other = binding_request(&ed25519_dalek::SigningKey::from_bytes(&[0x18; 32]), &status);
    assert_error(
        harness
            .client
            .put(harness.url("/v1/operator"))
            .json(&other)
            .send()
            .await
            .unwrap(),
        409,
        "operator_set",
    )
    .await;
    assert_eq!(harness.console.count(), 0);
}

#[tokio::test]
async fn invalid_owner_signature_or_bootstrap_nonce_never_initializes_owner() {
    let harness = Harness::start(Scenario::Success).await;
    let status = harness.status().await;
    let mut invalid = binding_request(&owner(), &status);
    invalid["owner_sig"] = json!("00".repeat(64));
    assert_error(
        harness
            .client
            .put(harness.url("/v1/operator"))
            .json(&invalid)
            .send()
            .await
            .unwrap(),
        401,
        "bad_signature",
    )
    .await;
    invalid = binding_request(&owner(), &status);
    invalid["nonce"] = json!("00".repeat(32));
    assert_error(
        harness
            .client
            .put(harness.url("/v1/operator"))
            .json(&invalid)
            .send()
            .await
            .unwrap(),
        400,
        "malformed",
    )
    .await;
    assert_eq!(harness.status().await["owner_binding"], Value::Null);
    assert_eq!(harness.console.count(), 0);
}

#[tokio::test]
async fn attest_dispatches_fixture_source_with_exact_manifest_bound_report_data() {
    let harness = Harness::start(Scenario::Success).await;
    follow_view(&harness.deployment).await;
    let nonce = [0x23; 32];
    let (status, evidence) = response_json(
        harness
            .post("/v1/attest", &json!({"nonce":hex::encode(nonce)}))
            .await,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(evidence["v"], 1);
    assert_eq!(evidence["nonce"], hex::encode(nonce));
    let manifest = STANDARD
        .decode(evidence["key_manifest"].as_str().unwrap())
        .unwrap();
    let value: Value = serde_json::from_slice(&manifest).unwrap();
    assert_eq!(manifest, serde_json::to_vec(&value).unwrap());
    let mut expected = Sha512::new();
    expected.update(b"tee-miner/v1/attest\0");
    expected.update(nonce);
    expected.update(Sha256::digest(&manifest));
    assert_eq!(
        harness.attestor.seen.lock().unwrap().as_slice(),
        &[<[u8; 64]>::from(expected.finalize())]
    );
    assert_eq!(
        hex::decode(evidence["attestation"].as_str().unwrap()).unwrap(),
        b"LOCAL FIXTURE SOURCE - NOT HARDWARE ATTESTATION"
    );
    harness.attestor.fail.store(true, Ordering::SeqCst);
    assert_error(
        harness
            .post("/v1/attest", &json!({"nonce":"22".repeat(32)}))
            .await,
        503,
        "attestation_unavailable",
    )
    .await;
}

#[tokio::test]
async fn concurrent_attestation_requests_are_serialized() {
    let harness = Harness::start(Scenario::Success).await;
    follow_view(&harness.deployment).await;
    let first_request = json!({"nonce":"11".repeat(32)});
    let second_request = json!({"nonce":"22".repeat(32)});
    let first = harness.post("/v1/attest", &first_request);
    let second = harness.post("/v1/attest", &second_request);
    let (first, second) = tokio::join!(first, second);
    assert_eq!(first.status(), 200);
    assert_eq!(second.status(), 200);
    assert_eq!(harness.attestor.max_active.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn credentials_require_owner_and_valid_target_before_console_side_effects() {
    let harness = Harness::start(Scenario::Success).await;
    let status = harness.status().await;
    let request = secret_request(
        &owner(),
        &status,
        "provider_credential",
        "vpsbg",
        1,
        b"unused",
    );
    assert_error(
        harness.post("/v1/secrets", &request).await,
        409,
        "no_operator",
    )
    .await;
    harness.bind().await;
    let request = secret_request(
        &owner(),
        &harness.status().await,
        "provider_credential",
        "foreign",
        1,
        b"unused",
    );
    assert_error(
        harness.post("/v1/secrets", &request).await,
        404,
        "not_found",
    )
    .await;
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.status().await["last_seq"], 0);
}

/// T §9.4, `handoff`: "A miner that does not seal (§6.1) and the deployment module answer
/// `409 unsupported`." A target other than `<host>:8700`, an empty host included, is refused in
/// step 2, a stale `seq` in step 3 and a foreign signature in step 4, each also when a later step
/// would fail too. A well-formed, signed and decryptable secret of any size passes steps 1-5;
/// step 7: on an error the state does not change.
#[tokio::test]
async fn handoff_secret_is_unsupported_by_the_module() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let status = harness.status().await;
    let owner = owner();
    let foreign = ed25519_dalek::SigningKey::from_bytes(&[0x18; 32]);
    // The §6.2 plaintext, padded with JSON whitespace to `len` bytes.
    let handoff = json!({"sign":"00".repeat(32),"measurements":"","collateral":""}).to_string();
    let plaintext = |len: usize| format!("{handoff:<len$}");
    let (valid, wrong_port) = ("miner.example:8700", "miner.example:1023");
    let over = 40 * 1024 + 1;
    for (target, seq, key, len, answer, code) in [
        (wrong_port, 0, &foreign, over, 400, "malformed"),
        (":8700", 1, &owner, 0, 400, "malformed"),
        (valid, 0, &foreign, over, 409, "stale_seq"),
        (valid, 1, &foreign, over, 401, "bad_signature"),
        (valid, 1, &owner, over, 409, "unsupported"),
        (valid, 1, &owner, 0, 409, "unsupported"),
        (valid, 1, &owner, 16 * 1024 + 1, 409, "unsupported"),
        (valid, 1, &owner, 40 * 1024, 409, "unsupported"),
    ] {
        let request = secret_request(
            key,
            &status,
            "handoff",
            target,
            seq,
            plaintext(len).as_bytes(),
        );
        assert_error(harness.post("/v1/secrets", &request).await, answer, code).await;
        assert_eq!(harness.status().await["last_seq"], 0);
        assert_eq!(harness.console.count(), 0);
    }
}

#[tokio::test]
async fn hpke_secret_replay_and_invalid_activation_leave_sequence_and_session_correct() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let status = harness.status().await;
    let invalid = secret_request(&owner(), &status, "provider_credential", "vpsbg", 1, b"");
    assert_error(
        harness.post("/v1/secrets", &invalid).await,
        400,
        "bad_secret",
    )
    .await;
    assert_eq!(harness.status().await["last_seq"], 0);
    let valid = secret_request(
        &owner(),
        &status,
        "provider_credential",
        "vpsbg",
        1,
        TOKEN.as_bytes(),
    );
    let (code, _) = response_json(harness.post("/v1/secrets", &valid).await).await;
    assert_eq!(code, 200);
    assert_error(harness.post("/v1/secrets", &valid).await, 409, "stale_seq").await;
    let ready = harness.status().await;
    assert_eq!(ready["last_seq"], 1);
    assert_eq!(ready["providers"]["vpsbg"]["ready"], true);
    assert_eq!(harness.console.count(), 0);
}

#[tokio::test]
async fn foreign_signature_and_foreign_kem_do_not_advance_secret_sequence() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let status = harness.status().await;
    let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x18; 32]);
    let foreign = secret_request(
        &other_key,
        &status,
        "provider_credential",
        "vpsbg",
        1,
        b"unused",
    );
    assert_error(
        harness.post("/v1/secrets", &foreign).await,
        401,
        "bad_signature",
    )
    .await;
    let other = Harness::start(Scenario::Success).await;
    let mut foreign_kem_status = status.clone();
    foreign_kem_status["key_manifest"]["kem"] = other.status().await["key_manifest"]["kem"].clone();
    let foreign = secret_request(
        &owner(),
        &foreign_kem_status,
        "provider_credential",
        "vpsbg",
        1,
        b"unused",
    );
    assert_error(
        harness.post("/v1/secrets", &foreign).await,
        400,
        "bad_secret",
    )
    .await;
    assert_eq!(harness.status().await["last_seq"], 0);
    assert_eq!(harness.console.count(), 0);
}

#[tokio::test]
async fn concurrent_equal_sequence_secrets_have_one_atomic_success() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let request = secret_request(
        &owner(),
        &harness.status().await,
        "provider_credential",
        "vpsbg",
        1,
        TOKEN.as_bytes(),
    );
    let (first, second) = tokio::join!(
        harness.post("/v1/secrets", &request),
        harness.post("/v1/secrets", &request)
    );
    let mut statuses = vec![first.status().as_u16(), second.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    assert_eq!(harness.status().await["last_seq"], 1);
    assert_eq!(harness.console.count(), 0);
}

#[tokio::test]
async fn unknown_provider_unknown_fields_and_unready_session_do_not_call_console() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    assert_error(
        harness
            .post(
                "/v1/deploy",
                &json!({"provider":"foreign","release_id":"11".repeat(32),"plan":{}}),
            )
            .await,
        404,
        "not_found",
    )
    .await;
    assert_error(
        harness
            .post(
                "/v1/recheck",
                &json!({"provider":"foreign","machine_id":"123"}),
            )
            .await,
        404,
        "not_found",
    )
    .await;
    assert_error(harness.post("/v1/deploy", &json!({"provider":"vpsbg","release_id":hex::encode(Sha256::digest(IMAGE)),"plan":{},"policy":{"is_valid":true}})).await, 404, "not_found").await;
    assert_eq!(harness.console.count(), 0);
    assert_eq!(harness.miner.count(), 0);
}

#[tokio::test]
async fn full_tcp_deployment_and_recheck_use_real_https_and_synthetic_v2_signed_evidence() {
    let harness = Harness::start(Scenario::FullWorkflow).await;
    let status = harness.activate().await;
    assert_error(
        harness.post("/v1/deploy", &json!({})).await,
        404,
        "not_found",
    )
    .await;
    let answer = harness.deploy().await;
    let label = crate::orders::order_label(&order_contract(), answer.order);
    let crate::answer::AnswerBody::Success { address, .. } = &answer.body else {
        panic!("{answer:?}")
    };
    let opened_answer = opened(&answer.wallet, address).unwrap();
    let result = order_success(answer);
    assert_eq!(result["image_id"], "456");
    assert_eq!(result["machine_id"], MACHINE_ID);
    assert_eq!(result["address"], MACHINE_ADDRESS);
    let certificate: crate::certificate::DeployCert =
        serde_json::from_value(result["deploy_cert"].clone()).unwrap();
    let raw = hex::decode(&certificate.preimage).unwrap();
    assert_eq!(raw.len(), 156);
    assert_eq!(&raw[..4], b"TDC1");
    assert_eq!(
        &raw[4..36],
        &decode::<32>(status["key_manifest"]["sign"].as_str().unwrap())
    );
    assert_eq!(&raw[36..68], &[0x71; 32]);
    assert_eq!(&raw[68..84], b"vpsbg\0\0\0\0\0\0\0\0\0\0\0");
    assert_eq!(
        &raw[84..116],
        Sha256::digest(MACHINE_ID.as_bytes()).as_slice()
    );
    assert_eq!(&raw[116..148], Sha256::digest(TARGET_CHIP_ID).as_slice());
    assert_eq!(&raw[148..156], &TARGET_NOW.to_be_bytes());
    VerifyingKey::from_bytes(&decode(status["key_manifest"]["sign"].as_str().unwrap()))
        .unwrap()
        .verify_strict(
            &Sha256::digest(&raw),
            &Signature::from_bytes(&decode(&certificate.sig)),
        )
        .unwrap();
    let before = harness.console.requests.lock().unwrap().clone();
    assert_eq!(
        before
            .iter()
            .filter(|request| request.method == "POST" && request.target == "/v1/servers")
            .count(),
        1
    );
    assert_eq!(
        before
            .iter()
            .filter(
                |request| request.method == "POST" && request.target == "/v1/measured-boot-images"
            )
            .count(),
        1
    );
    assert_eq!(
        before
            .iter()
            .filter(|request| request.method == "POST"
                && request.target == "/v1/servers/123/measured-boot")
            .count(),
        1
    );
    assert!(
        before
            .iter()
            .filter(|request| request.target == "/v1/servers/123")
            .count()
            >= 3
    );
    let creation = before
        .iter()
        .find(|request| request.method == "POST" && request.target == "/v1/servers")
        .unwrap();
    let creation: Value = serde_json::from_slice(&creation.body).unwrap();
    let name = creation["name"].as_str().unwrap().as_bytes();
    // Decode the submitted base-36 hostname independently of the plugin's encoder.
    let mut decoded_label = [0u8; 32];
    assert!((b'a'..=b'g').contains(&name[0]));
    decoded_label[31] = name[0].checked_sub(b'a').unwrap();
    for digit in &name[1..] {
        let mut carry = char::from(*digit).to_digit(36).unwrap() as u16;
        for byte in decoded_label.iter_mut().rev() {
            let value = u16::from(*byte) * 36 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        assert_eq!(carry, 0, "order hostname overflows the 32-byte label");
    }
    assert_eq!(
        decoded_label.as_slice(),
        hex::decode(&label).unwrap().as_slice()
    );
    let upload = before
        .iter()
        .find(|request| request.method == "POST" && request.target == "/v1/measured-boot-images")
        .unwrap();
    let filename = format!("filename=\"o{}\"", &label[..19]);
    assert!(upload
        .body
        .windows(filename.len())
        .any(|window| window == filename.as_bytes()));
    let (code, recheck) = response_json(
        harness
            .post(
                "/v1/recheck",
                &json!({"provider":"vpsbg","machine_id":MACHINE_ID}),
            )
            .await,
    )
    .await;
    assert_eq!(code, 200, "{recheck}");
    assert_eq!(recheck["machine_id"], MACHINE_ID);
    assert_eq!(recheck["address"], MACHINE_ADDRESS);
    let certificate: crate::certificate::DeployCert =
        serde_json::from_value(recheck["deploy_cert"].clone()).unwrap();
    let raw = hex::decode(&certificate.preimage).unwrap();
    assert_eq!(raw.len(), 156);
    assert_eq!(&raw[..4], b"TDC1");
    assert_eq!(
        &raw[4..36],
        &decode::<32>(status["key_manifest"]["sign"].as_str().unwrap())
    );
    assert_eq!(&raw[36..68], &[0x71; 32]);
    assert_eq!(&raw[68..84], b"vpsbg\0\0\0\0\0\0\0\0\0\0\0");
    assert_eq!(
        &raw[84..116],
        Sha256::digest(MACHINE_ID.as_bytes()).as_slice()
    );
    assert_eq!(&raw[116..148], Sha256::digest(TARGET_CHIP_ID).as_slice());
    assert_eq!(&raw[148..156], &TARGET_NOW.to_be_bytes());
    VerifyingKey::from_bytes(&decode(status["key_manifest"]["sign"].as_str().unwrap()))
        .unwrap()
        .verify_strict(
            &Sha256::digest(&raw),
            &Signature::from_bytes(&decode(&certificate.sig)),
        )
        .unwrap();
    let after = harness.console.requests.lock().unwrap().clone();
    assert_eq!(
        after
            .iter()
            .filter(|request| request.method == "POST")
            .count(),
        before
            .iter()
            .filter(|request| request.method == "POST")
            .count()
    );
    // The recheck finds the port of the delivery from the digest of the launch data.
    let port = opened_answer.port();
    assert!(port >= 1024);
    assert_eq!(opened_answer, machine_at(port));
    assert_eq!(
        harness.transport.seen.lock().unwrap().as_slice(),
        &[
            (machine_at(port), [0x5a; 32]),
            (machine_at(port), [0x5b; 32])
        ]
    );
    assert_eq!(harness.miner.count(), 2);
}

#[tokio::test]
async fn console_failure_maps_to_502_without_credential_or_certificate_disclosure() {
    let harness = Harness::start(Scenario::ConsoleFailure).await;
    harness.activate().await;
    order_failure(harness.deploy().await, "provider_error");
    assert_eq!(harness.console.count(), 1);
    assert_eq!(harness.miner.count(), 0);
}

/// Technical section 22: the readiness wait has no deadline; only the console
/// reporting the machine not running ends it, with `provider_error`.
#[tokio::test]
async fn market_http_recheck_ends_with_502_when_the_console_reports_the_machine_stopped() {
    let harness = Harness::start(Scenario::NotReady).await;
    harness.activate().await;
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
    assert!(harness.miner.count() >= 1);
    assert_eq!(harness.console.count(), 3);
}

#[tokio::test]
async fn miner_readiness_ends_only_when_the_console_reports_the_machine_stopped() {
    let harness = Harness::start(Scenario::NotReady).await;
    harness.activate().await;
    let stopped = harness.deploy().await;
    assert!(matches!(
        &stopped.body,
        crate::answer::AnswerBody::Failure {
            step: crate::answer::Step::Certify,
            ..
        }
    ));
    order_failure(stopped, "provider_error");
    assert!(harness.miner.count() >= 1);
    assert_eq!(
        harness
            .console
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.method == "GET" && request.target == "/v1/servers/123")
            .count(),
        3
    );
}

#[tokio::test]
async fn authenticated_different_release_returns_409_and_never_a_certificate() {
    let harness = Harness::start(Scenario::OtherRelease).await;
    harness.activate().await;
    order_failure(harness.deploy().await, "measurement_mismatch");
    assert_eq!(harness.miner.count(), 1);
    // Dedicated shutdown acceptance also requires exact-machine confirmation
    // before this mismatch can return 409.
}

#[tokio::test]
async fn invalid_signature_or_unissued_nonce_never_produces_a_deploy_certificate() {
    for scenario in [Scenario::InvalidSignature, Scenario::WrongNonce] {
        let harness = Harness::start(scenario).await;
        harness.activate().await;
        order_failure(harness.deploy().await, "provider_error");
        assert!(harness.miner.count() >= 1);
    }
}

#[test]
fn default_attestor_is_nitro() {
    let _: crate::runtime::NitroAttestor = crate::runtime::default_attestor();
}

#[test]
fn image_catalog_hash_and_provider_profile_are_checked_before_networking() {
    let attestor = Arc::new(FixtureAttestor::default());
    let transport = Arc::new(HttpFixtureTransport {
        client: reqwest::Client::new(),
        endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
        seen: Mutex::new(vec![]),
    });
    let mut invalid = inputs();
    invalid.releases[0].release_id = [0; 32];
    assert!(Deployment::new(
        invalid,
        vec![Box::new(crate::tests::console::TestConsole)],
        attestor.clone(),
        transport.clone(),
        Origins::new
    )
    .is_err());
    let mut invalid = inputs();
    let mut document: Value = serde_json::from_slice(&invalid.profiles_json).unwrap();
    document["profiles"]["vpsbg"]["origins"]["api"] = json!("https://attacker.invalid");
    invalid.profiles_json = serde_json::to_vec(&document).unwrap();
    assert!(Deployment::new(
        invalid,
        vec![Box::new(crate::tests::console::TestConsole)],
        attestor,
        transport.clone(),
        Origins::new
    )
    .is_err());
    assert!(transport.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn request_and_plaintext_limits_reject_before_provider_side_effects() {
    let harness = Harness::start(Scenario::Success).await;
    harness.bind().await;
    let large = harness
        .client
        .post(harness.url("/v1/secrets"))
        .header("content-type", "application/json")
        .body(vec![b' '; 64 * 1024 + 1])
        .send()
        .await
        .unwrap();
    assert_error(large, 413, "too_large").await;
    assert_eq!(harness.status().await["last_seq"], 0);
    assert_eq!(harness.console.count(), 0);
}

#[derive(Clone, Copy)]
enum Fault {
    UnknownOrigin,
    ForeignPath,
    InvalidSubdomain,
    Host,
    ContentLength,
    UserAgent,
    Panic,
}

struct GuardPlugin(Fault);

/// A test plugin's deployment failure; these plugins create nothing.
fn refused(error: PluginError) -> DeployFailure {
    DeployFailure {
        step: DeployStep::Request,
        error,
        machine_id: None,
        image_id: None,
    }
}

#[async_trait]
impl ConsolePlugin for GuardPlugin {
    fn name(&self) -> &'static str {
        "guard"
    }
    fn adapter(&self) -> &'static [u8] {
        b"console double"
    }
    fn check_profile(&self, _: &Profile) -> Result<(), String> {
        Ok(())
    }
    async fn activate(
        &self,
        _: &Origins,
        _: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        if credential.as_slice() == b"refused" {
            return Err(PluginError::BadCredential("refused".into()));
        }
        if credential.as_slice() == b"silent" {
            std::future::pending::<()>().await;
        }
        let tenant = credential
            .starts_with(b"tenant:")
            .then(|| Sha256::digest(&credential[..]).into());
        Ok((
            Session {
                key_origin: KeyOrigin::Operator,
                key_id: None,
                state: Box::new(credential),
            },
            tenant,
        ))
    }
    async fn deploy(
        &self,
        net: &Origins,
        _: &Session,
        _: &[u8],
        _: &Value,
        _: tee_miner_provider_api::OrderLabel<'_>,
        _: &dyn tee_miner_provider_api::DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        if matches!(self.0, Fault::Panic) {
            panic!("synthetic console panic");
        }
        let mut request = Request {
            origin: "api".to_owned(),
            subdomain: None,
            method: http::Method::GET,
            path: "/v1/forbidden".to_owned(),
            headers: vec![],
            body: vec![],
        };
        match self.0 {
            Fault::UnknownOrigin => request.origin = "foreign".to_owned(),
            Fault::ForeignPath => request.path = "https://attacker.invalid/v1/forbidden".to_owned(),
            Fault::InvalidSubdomain => request.subdomain = Some("bad.label".to_owned()),
            Fault::Host => request.headers.push((
                http::header::HOST,
                http::HeaderValue::from_static("attacker.invalid"),
            )),
            Fault::ContentLength => request.headers.push((
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static("0"),
            )),
            Fault::UserAgent => request.headers.push((
                http::header::USER_AGENT,
                http::HeaderValue::from_static("forbidden"),
            )),
            Fault::Panic => unreachable!(),
        }
        net.send(request).await.map_err(refused)?;
        Err(refused(PluginError::Transport(
            "guard request should never leave the module".to_owned(),
        )))
    }
    async fn inspect(
        &self,
        _: &Origins,
        _: &Session,
        machine_id: &str,
    ) -> Result<Machine, PluginError> {
        Ok(Machine {
            machine_id: machine_id.to_owned(),
            address: MACHINE_ADDRESS.to_owned(),
            running: true,
            image_id: None,
            launch_sha256: None,
        })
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
    async fn stop(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
}

#[tokio::test]
async fn origins_rule_violations_and_plugin_panics_return_500_without_any_egress() {
    let console = Peer::https(|_| Reply::json(200, json!({}))).await;
    let foreign = Peer::http(|_| Reply::json(200, json!({}))).await;
    for fault in [
        Fault::UnknownOrigin,
        Fault::ForeignPath,
        Fault::InvalidSubdomain,
        Fault::Host,
        Fault::ContentLength,
        Fault::UserAgent,
        Fault::Panic,
    ] {
        let mut inputs = inputs();
        inputs.profiles_json = profiles("guard");
        let transport = Arc::new(HttpFixtureTransport {
            client: foreign.client.clone(),
            endpoint: foreign.url("/v1/attest"),
            seen: Mutex::new(vec![]),
        });
        let deployment = Deployment::new_for_test(
            inputs,
            vec![Box::new(GuardPlugin(fault))],
            Arc::new(FixtureAttestor::default()),
            transport.clone(),
            Origins::new,
            options(console.client.clone()),
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = deployment.clone().operator_router();
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let client = &foreign.client;
        let base = format!("http://{address}");
        let status: Value = client
            .get(format!("{base}/v1/status"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let response = client
            .put(format!("{base}/v1/operator"))
            .json(&binding_request(&owner(), &status))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let credential = secret_request(
            &owner(),
            &status,
            "provider_credential",
            "guard",
            1,
            b"synthetic",
        );
        let response = client
            .post(format!("{base}/v1/secrets"))
            .json(&credential)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        order_failure(deploy_order(deployment.clone(), "guard").await, "internal");
        assert_eq!(
            client
                .get(format!("{base}/v1/status"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(console.count(), 0);
        assert_eq!(foreign.count(), 0);
        assert!(transport.seen.lock().unwrap().is_empty());
        task.abort();
    }
}

struct GatePlugin {
    started: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Semaphore>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[async_trait]
impl ConsolePlugin for GatePlugin {
    fn name(&self) -> &'static str {
        "guard"
    }
    fn adapter(&self) -> &'static [u8] {
        b"console double"
    }
    fn check_profile(&self, _: &Profile) -> Result<(), String> {
        Ok(())
    }
    async fn activate(
        &self,
        _: &Origins,
        _: &Profile,
        credential: Zeroizing<Vec<u8>>,
    ) -> Result<(Session, Option<[u8; 32]>), PluginError> {
        Ok((
            Session {
                key_origin: KeyOrigin::Operator,
                key_id: None,
                state: Box::new(credential),
            },
            None,
        ))
    }
    async fn deploy(
        &self,
        _: &Origins,
        session: &Session,
        _: &[u8],
        _: &Value,
        _: tee_miner_provider_api::OrderLabel<'_>,
        _: &dyn tee_miner_provider_api::DeployProgress,
    ) -> Result<Machine, DeployFailure> {
        self.started.notify_one();
        self.release.acquire().await.unwrap().forget();
        self.seen.lock().unwrap().push(
            session
                .state
                .downcast_ref::<Zeroizing<Vec<u8>>>()
                .unwrap()
                .to_vec(),
        );
        Err(refused(PluginError::Provider(503)))
    }
    async fn inspect(&self, _: &Origins, _: &Session, _: &str) -> Result<Machine, PluginError> {
        Err(PluginError::Provider(503))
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
    async fn stop(&self, _: &Origins, _: &Session, _: &str) -> Result<(), PluginError> {
        Err(PluginError::Provider(501))
    }
}

#[path = "stop.rs"]
mod stop;

#[path = "module_api.rs"]
mod module_api;

#[path = "module_tls.rs"]
mod module_tls;

#[path = "module_nonce.rs"]
mod module_nonce;

#[path = "nitro.rs"]
mod nitro;

#[tokio::test]
async fn replacing_credentials_preserves_started_deployment_session_and_selects_new_session_next() {
    let console = Peer::https(|_| Reply::json(200, json!({}))).await;
    let started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let seen = Arc::new(Mutex::new(vec![]));
    let transport = Arc::new(HttpFixtureTransport {
        client: console.client.clone(),
        endpoint: "http://127.0.0.1:1/v1/attest".to_owned(),
        seen: Mutex::new(vec![]),
    });
    let mut inputs = inputs();
    inputs.profiles_json = profiles("guard");
    let plugin = GatePlugin {
        started: started.clone(),
        release: release.clone(),
        seen: seen.clone(),
    };
    let deployment = Deployment::new_for_test(
        inputs,
        vec![Box::new(plugin)],
        Arc::new(FixtureAttestor::default()),
        transport,
        Origins::new,
        options(console.client.clone()),
    )
    .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = deployment.clone().operator_router();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let base = format!("http://{address}");
    let status: Value = client
        .get(format!("{base}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        client
            .put(format!("{base}/v1/operator"))
            .json(&binding_request(&owner(), &status))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let first_secret = secret_request(
        &owner(),
        &status,
        "provider_credential",
        "guard",
        1,
        TOKEN.as_bytes(),
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/secrets"))
            .json(&first_secret)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let first_module = deployment.clone();
    let first = tokio::spawn(async move { deploy_order(first_module, "guard").await });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    let second_secret = secret_request(
        &owner(),
        &status,
        "provider_credential",
        "guard",
        2,
        SECOND_TOKEN.as_bytes(),
    );
    assert_eq!(
        client
            .post(format!("{base}/v1/secrets"))
            .json(&second_secret)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    release.add_permits(1);
    order_failure(first.await.unwrap(), "provider_error");
    release.add_permits(1);
    order_failure(
        deploy_order(deployment.clone(), "guard").await,
        "provider_error",
    );
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        &[TOKEN.as_bytes().to_vec(), SECOND_TOKEN.as_bytes().to_vec()]
    );
    let status: Value = client
        .get(format!("{base}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["last_seq"], 2);
    assert_eq!(console.count(), 0);
    task.abort();
}

#[path = "certify_diagnostics.rs"]
mod certify_diagnostics;

/// T §22, Versions: a packaged image is the release whose ID is its SHA-256; it comes from the
/// release, not from a stranger, so its size has no cap.
#[test]
fn packaged_image_over_one_gib_is_valid_when_its_hash_matches() {
    let image = vec![0; (1 << 30) + 1];
    let id = <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(&image));
    assert!(crate::valid_image(&image, &id));
}

/// Canon change C5.3: `tenant_sha256` is the commitment stored with the active console
/// session; absent when the session did not prove the daughter scope, replaced with the
/// session on credential replacement (C5.11), and kept with the session when an activation
/// fails.
#[tokio::test]
async fn status_reports_the_tenant_commitment_of_the_active_session_only() {
    let foreign = Peer::http(|_| Reply::json(200, json!({}))).await;
    let console = Peer::https(|_| Reply::json(200, json!({}))).await;
    let mut inputs = inputs();
    inputs.profiles_json = profiles("guard");
    let transport = Arc::new(HttpFixtureTransport {
        client: foreign.client.clone(),
        endpoint: foreign.url("/v1/attest"),
        seen: Mutex::new(vec![]),
    });
    let deployment = Deployment::new_for_test(
        inputs,
        vec![Box::new(GuardPlugin(Fault::Panic))],
        Arc::new(FixtureAttestor::default()),
        transport,
        Origins::new,
        options(console.client.clone()),
    )
    .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = deployment.clone().operator_router();
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let client = &foreign.client;
    let base = format!("http://{address}");
    let status = || async {
        client
            .get(format!("{base}/v1/status"))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    let first = status().await;
    assert!(first["providers"]["guard"].get("tenant_sha256").is_none());
    let response = client
        .put(format!("{base}/v1/operator"))
        .json(&binding_request(&owner(), &first))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    for (seq, credential, tenant) in [
        (
            1,
            &b"tenant:one"[..],
            Some(hex::encode(Sha256::digest(b"tenant:one"))),
        ),
        (2, &b"plain"[..], None),
        (
            3,
            &b"tenant:two"[..],
            Some(hex::encode(Sha256::digest(b"tenant:two"))),
        ),
    ] {
        let current = status().await;
        let request = secret_request(
            &owner(),
            &current,
            "provider_credential",
            "guard",
            seq,
            credential,
        );
        let response = client
            .post(format!("{base}/v1/secrets"))
            .json(&request)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let provider = &status().await["providers"]["guard"];
        assert_eq!(provider["ready"], true);
        assert_eq!(
            provider
                .get("tenant_sha256")
                .and_then(Value::as_str)
                .map(str::to_owned),
            tenant
        );
    }
    let current = status().await;
    let request = secret_request(
        &owner(),
        &current,
        "provider_credential",
        "guard",
        4,
        b"refused",
    );
    let response = client
        .post(format!("{base}/v1/secrets"))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    assert_eq!(
        status().await["providers"]["guard"]["tenant_sha256"],
        hex::encode(Sha256::digest(b"tenant:two"))
    );
    // T section 9.4: a console that does not answer holds no later credential back.
    let send = |seq, credential: &[u8]| {
        let request = secret_request(
            &owner(),
            &current,
            "provider_credential",
            "guard",
            seq,
            credential,
        );
        client
            .post(format!("{base}/v1/secrets"))
            .json(&request)
            .send()
    };
    let silent = tokio::spawn(send(4, b"silent"));
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let limit = std::time::Duration::from_secs(10);
    let next = tokio::time::timeout(limit, send(5, b"tenant:three")).await;
    let next = next.expect("a silent console held the next credential");
    assert_eq!(next.unwrap().status(), 200);
    let silent = tokio::time::timeout(limit, silent).await.unwrap();
    assert_eq!(silent.unwrap().unwrap().status(), 409);
    let last = status().await;
    assert_eq!(last["last_seq"], 5);
    assert_eq!(
        last["providers"]["guard"]["tenant_sha256"],
        hex::encode(Sha256::digest(b"tenant:three"))
    );
    task.abort();
}

#[tokio::test]
async fn the_credential_changes_readiness_but_neither_admitted_release() {
    let harness = Harness::start(Scenario::TwoReleases).await;
    let before = harness.status().await;
    let after = harness.activate().await;
    let releases = [
        hex::encode(Sha256::digest(IMAGE)),
        hex::encode(Sha256::digest(b"MZ\0another test-only UKI")),
    ];
    for (status, ready) in [(before, false), (after, true)] {
        assert!(status.get("profiles").is_none());
        let provider = &status["providers"]["vpsbg"];
        assert_eq!(provider["ready"], ready);
        assert_eq!(provider["release_ids"].as_array().unwrap().len(), 2);
        for id in &releases {
            assert!(provider["release_ids"]
                .as_array()
                .unwrap()
                .contains(&json!(id)));
        }
    }
}

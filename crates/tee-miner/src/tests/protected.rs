//! X6, X6.2 and C7.1 through the real HTTP routes: the core tool route
//! `POST /v1/sandbox/qualify` and the protected `/v1/infer` headers, with
//! the dummy plugin's qualification over live TLS.

use super::{owner_binding, serve_dummy, DummyPlugin, MockAttestor, ProviderState};
use crate::{
    qualified::{fixture_profile, g1_context},
    Miner,
};
use axum::body::Body;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::StreamExt;
use http::{Method, StatusCode};
use sandbox_records::{
    protected::{Appraisal, AppraisalError, EvidenceBinding, VerifiedEvidence},
    Record,
};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tee_miner_provider_api::{
    KeyOrigin, ModelEntry, Origins, PluginError, Profile, Qualified, Request, Session,
    RECEIPT_ENVELOPE_BYTES,
};
use tokio_rustls::rustls;
use zeroize::Zeroizing;

mod ordinary_admission;

/// The test-only channel binding label of the dummy profile.
const LABEL: &[u8] = b"EXPORTER-test-qualification";

/// The exporter value of a dummy upstream connection.
pub(super) fn exporter(
    stream: &tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> [u8; 32] {
    let mut value = [0; 32];
    stream
        .get_ref()
        .1
        .export_keying_material(&mut value, LABEL, None)
        .unwrap();
    value
}

/// The dummy evidence: SHA-256 of the challenge and the exporter value of
/// the connection that carried its request.
fn evidence(challenge: &[u8], exporter: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(challenge)
        .chain_update(exporter)
        .finalize()
        .to_vec()
}

fn appraise(a: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
    let EvidenceBinding::Live {
        challenge,
        peer_certificate,
        exporter,
        session_descriptor,
        ..
    } = a.binding
    else {
        return Err(AppraisalError::Evidence);
    };
    if session_descriptor != b"dummy" {
        return Err(AppraisalError::Session);
    }
    if a.evidence != evidence(challenge, exporter) {
        return Err(AppraisalError::Evidence);
    }
    Ok(VerifiedEvidence {
        session_sha256: Sha256::digest(session_descriptor).into(),
        instance_sha256: Sha256::digest(exporter).into(),
        upstream_key: Sha256::digest(peer_certificate).to_vec(),
        receipt_key: Some(vec![2; 32]),
        valid_until: u64::MAX,
    })
}

/// The answer of `/evidence/<hex challenge>`.
pub(super) fn evidence_body(path: &str, exporter: &[u8; 32]) -> Vec<u8> {
    let challenge = hex::decode(&path["/evidence/".len()..]).unwrap_or_default();
    hex::encode(evidence(&challenge, exporter)).into_bytes()
}

/// The dummy plugin's `qualify`: the evidence of its own live connection.
pub(super) async fn qualify(
    net: &Origins,
    _: &Profile,
    _: &Session,
    _: &ModelEntry,
    challenge: &[u8; 32],
) -> Result<Qualified, PluginError> {
    let mut connection = net.connect_live("api", None, LABEL).await?;
    let request = Request {
        origin: "api".to_owned(),
        subdomain: None,
        method: Method::GET,
        path: format!("/evidence/{}", hex::encode(challenge)),
        headers: vec![],
        body: vec![],
    };
    let (_, mut body) = connection.send_qualified(request).await?;
    let mut text = Vec::new();
    while let Some(chunk) = body.next().await {
        text.extend_from_slice(&chunk?);
    }
    Ok(Qualified {
        connection,
        evidence: hex::decode(text).unwrap_or_default(),
        session_descriptor: b"dummy".to_vec(),
    })
}

struct Stand {
    miner: Arc<Miner>,
    state: Arc<ProviderState>,
    /// TCP connections the dummy upstream accepted.
    connections: Arc<AtomicUsize>,
    /// The miner's manifest signing key.
    sign: [u8; 32],
    /// The seller tool connection of `call`, open as long as the stand.
    tool: tokio::sync::watch::Sender<()>,
    _server: tokio::task::JoinHandle<()>,
}

impl Drop for Stand {
    fn drop(&mut self) {
        self._server.abort();
    }
}

const SPKI: [u8; 32] = [9; 32];
const DEAL: [u8; 64] = [2; 64];
const RELEASE: [u8; 32] = [0x22; 32];
const MEASUREMENTS: &[u8] = br#"{"os_images":[],"uki":[]}"#;

async fn call(stand: &Stand, mut request: http::Request<Body>) -> (StatusCode, Vec<u8>) {
    let connection = crate::ToolConnection(stand.tool.subscribe());
    request.extensions_mut().insert(connection);
    let mut router = stand.miner.clone().tool_router("seller");
    let response = tower_service::Service::call(&mut router, request)
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, body.to_vec())
}

fn json_request(method: Method, uri: &str, body: &Value) -> http::Request<Body> {
    http::Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// A stand with the seller tool, an owner binding, the seller's SPKI in the
/// manifest, an active dummy session and the dummy admitted profile.
async fn stand() -> Stand {
    stand_with("dummy", None).await
}

async fn stand_with(provider: &str, budgets: Option<crate::Budgets>) -> Stand {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = key.cert.der().clone();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let state = Arc::new(ProviderState::default());
    let connections = Arc::new(AtomicUsize::new(0));
    let (served, counted) = (state.clone(), connections.clone());
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let (acceptor, state) = (acceptor.clone(), served.clone());
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(socket).await {
                    serve_dummy(stream, state).await;
                }
            });
        }
    });
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .add_root_certificate(reqwest::Certificate::from_der(certificate.as_ref()).unwrap())
        .resolve("localhost", address)
        .build()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let profiles = json!({"v":1,"profiles":{provider:{
        "plugin":"dummy","origins":{"api":format!("https://localhost:{}", address.port())},
        "params":{},"request_overrides":{"models":null},"max_concurrent":4,
        "data_policy":"unspecified",
        "models":{"provider/model":{"provider_model":"provider/model","reported":["provider/model"]},
                  "other":{"provider_model":"other","reported":["other"]}}
    }}});
    let miner = Miner::new_for_test_live(
        &serde_json::to_vec(&profiles).unwrap(),
        vec!["seller".to_owned()],
        vec![
            Box::new(DummyPlugin(state.clone())),
            Box::new(tee_miner_provider_openai::OpenAiCompatible),
        ],
        Arc::new(MockAttestor::default()),
        client,
        (Arc::new(tls), address),
        budgets,
    )
    .unwrap();
    // P13: a current release and policy view without a deadline.
    {
        let mut admitted = miner.admitted.lock().unwrap();
        let view = admitted.as_mut().unwrap();
        view.valid_until = None;
        view.releases.push(crate::AdmittedRelease {
            release_id: hex::encode(RELEASE),
            measurements_sha256: hex::encode(Sha256::digest(MEASUREMENTS)),
            retire_at: None,
        });
    }
    let mut operator = miner.clone().operator_router();
    let status = tower_service::Service::call(
        &mut operator,
        http::Request::get("/v1/status")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let status: Value = serde_json::from_slice(
        &axum::body::to_bytes(status.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let owner = ed25519_dalek::SigningKey::from_bytes(&[0x17; 32]);
    let bound = tower_service::Service::call(
        &mut operator,
        json_request(
            Method::PUT,
            "/v1/operator",
            &owner_binding::signed_operator_request(&owner, &status),
        ),
    )
    .await
    .unwrap();
    assert_eq!(bound.status(), StatusCode::OK);
    *miner.profile(provider).unwrap().session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: Some("dummy-key-one".to_owned()),
        state: Box::new(Zeroizing::new("dummy-key-one".to_owned())),
    }));
    let mut admitted = fixture_profile("provider/model", appraise, None);
    admitted.profile.provider = provider.to_owned();
    miner.admitted_profiles.lock().unwrap().insert(
        (provider.to_owned(), "provider/model".to_owned()),
        Arc::new(admitted),
    );
    let mut sign = [0; 32];
    hex::decode_to_slice(status["key_manifest"]["sign"].as_str().unwrap(), &mut sign).unwrap();
    let stand = Stand {
        miner,
        state,
        connections,
        sign,
        tool: tokio::sync::watch::Sender::new(()),
        _server: server,
    };
    let (installed, _) = call(
        &stand,
        json_request(
            Method::PUT,
            "/v1/tool/admitted",
            &json!({
                "local_release": hex::encode(RELEASE),
                "measurements": STANDARD.encode(MEASUREMENTS),
                "collateral": STANDARD.encode(br#"{"kind":"nitro","data":{}}"#),
            }),
        ),
    )
    .await;
    assert_eq!(installed, StatusCode::OK);
    let (keyed, _) = call(
        &stand,
        json_request(
            Method::PUT,
            "/v1/tool/keys/tls_spki_sha256",
            &json!({"value":hex::encode(SPKI)}),
        ),
    )
    .await;
    assert_eq!(keyed, StatusCode::OK);
    stand
}

/// T §9.4, §10.13: the removal of a grant, as a replacement or a revocation, closes its connections
/// below TLS: an open live connection sends nothing more and a new one ends in its handshake.
#[tokio::test]
async fn tm13_a_removed_grant_writes_on_no_open_and_no_new_connection() {
    let request = || Request {
        origin: "api".to_owned(),
        subdomain: None,
        method: Method::GET,
        path: format!("/evidence/{}", hex::encode([5; 32])),
        headers: vec![],
        body: vec![],
    };
    for revoke in [false, true] {
        let stand = stand().await;
        let profile = stand.miner.profile("dummy").unwrap();
        let mut open = profile.net.connect_live("api", None, LABEL).await.unwrap();
        let (_, mut body) = open.send_qualified(request()).await.unwrap();
        while let Some(chunk) = body.next().await {
            chunk.unwrap();
        }
        profile.remove_grant(revoke);
        assert!(open.send_qualified(request()).await.is_err());
        let new = profile.net.connect_live("api", None, LABEL).await;
        assert!(new.is_err());
    }
}

fn qualify_input(stand: &Stand, spki: [u8; 32]) -> Value {
    let profiles = stand.miner.admitted_profiles.lock().unwrap();
    let digest = profiles[&("dummy".to_owned(), "provider/model".to_owned())]
        .profile
        .sha256();
    json!({
        "request": {
            "deal": hex::encode(DEAL),
            "book": hex::encode([4u8; 64]),
            "provider": "dummy",
            "model": "provider/model",
            "challenge": hex::encode([5u8; 32]),
        },
        "profile": "dummy",
        "network": hex::encode([1u8; 32]),
        "seller_wallet": hex::encode([6u8; 64]),
        "registration_sha256": hex::encode([8u8; 32]),
        "seller_tls_spki_sha256": hex::encode(spki),
        "seller_connection_sha256": hex::encode([12u8; 32]),
        "tee_profile_sha256": hex::encode(digest),
    })
}

/// C7.1: qualifies through the route and returns the qualification hash.
async fn qualified(stand: &Stand) -> [u8; 32] {
    qualified_with_challenge(stand, 5).await
}

async fn qualified_with_challenge(stand: &Stand, challenge: u8) -> [u8; 32] {
    let mut input = qualify_input(stand, SPKI);
    input["request"]["challenge"] = json!(hex::encode([challenge; 32]));
    let (status, body) = call(
        stand,
        json_request(Method::POST, "/v1/sandbox/qualify", &input),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    #[derive(serde::Deserialize)]
    struct Answer<'a> {
        #[serde(borrow)]
        binding: &'a RawValue,
        signature: String,
    }
    let answer: Answer = serde_json::from_slice(&body).unwrap();
    let hash: [u8; 32] = Sha256::digest(answer.binding.get().as_bytes()).into();
    let signature: [u8; 64] = hex::decode(answer.signature).unwrap().try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&stand.sign)
        .unwrap()
        .verify_strict(&hash, &ed25519_dalek::Signature::from_bytes(&signature))
        .unwrap();
    hash
}

async fn reached(what: &str, seen: impl Fn() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !seen() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

/// X6.2: a qualified route ends with the tool connection that made it: the
/// core closes its provider connection, and a request that already uses the
/// route still ends normally.
#[tokio::test]
async fn x6_2_a_qualified_route_ends_with_its_tool_connection() {
    let stand = stand().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("seller.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let serving = tokio::spawn(crate::runtime::serve_tools(
        listener,
        stand.miner.clone().tool_router("seller"),
    ));
    let tool = || {
        reqwest::Client::builder()
            .unix_socket(path.clone())
            .no_proxy()
            .build()
            .unwrap()
    };
    let mut routes = Vec::new();
    for challenge in [5, 6] {
        let mut input = qualify_input(&stand, SPKI);
        input["request"]["challenge"] = json!(hex::encode([challenge; 32]));
        let client = tool();
        let answer = client
            .post("http://miner/v1/sandbox/qualify")
            .json(&input)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        answer.bytes().await.unwrap();
        let known = stand.miner.protected.lock().unwrap();
        let mut fresh = known
            .keys()
            .filter(|hash| !routes.iter().any(|(h, _)| h == *hash));
        routes.push((*fresh.next().unwrap(), client));
    }
    let (used, used_connection) = routes.remove(0);
    let (_, idle_connection) = routes.remove(0);
    let request = infer_scenario(g1_context(&DEAL, 7), &protected(used, "7"), "hold_prepare");
    let response = call(&stand, request);
    tokio::pin!(response);
    tokio::select! {
        _ = stand.state.preparing.notified() => {}
        _ = &mut response => panic!("the fixture must block in preparation"),
    }
    drop(idle_connection);
    reached("the idle route ends with its tool connection", || {
        stand.state.qualified_drops.load(Ordering::SeqCst) == 1
    })
    .await;
    drop(used_connection);
    reached("no route is left", || {
        stand.miner.protected.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(stand.state.qualified_drops.load(Ordering::SeqCst), 1);
    stand.state.prepare_release.add_permits(1);
    stand.state.release.add_permits(1);
    let (status, _) = response.await;
    assert_eq!(status, StatusCode::OK, "the running request ends normally");
    reached("its route ends with it", || {
        stand.state.qualified_drops.load(Ordering::SeqCst) == 2
    })
    .await;
    serving.abort();
}

/// A `/v1/infer` of the seller tool with the given protected headers.
fn infer(context: [u8; 32], headers: &[(&str, String)]) -> http::Request<Body> {
    infer_scenario(context, headers, "pool_probe")
}

fn infer_scenario(
    context: [u8; 32],
    headers: &[(&str, String)],
    scenario: &str,
) -> http::Request<Body> {
    let mut request = http::Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/v1/infer?profile=dummy&model=provider/model&context={}&stream=true",
            hex::encode(context)
        ))
        .header("content-type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    request
        .body(Body::from(
            json!({"messages":[], "scenario":scenario}).to_string(),
        ))
        .unwrap()
}

fn protected(hash: [u8; 32], n: &str) -> Vec<(&'static str, String)> {
    vec![
        ("tee-qualification", hex::encode(hash)),
        ("tee-native-request", n.to_owned()),
    ]
}

/// X6.1 and P13: a cleared view gives no authority for a new qualification.
#[tokio::test]
async fn x6_withdrawn_view_refuses_qualification_before_connecting() {
    let stand = stand().await;
    stand.miner.clear_release_view();
    let (status, _) = call(
        &stand,
        json_request(
            Method::POST,
            "/v1/sandbox/qualify",
            &qualify_input(&stand, SPKI),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
}

/// X6.2: an observed withdrawal invalidates existing authority before private writes.
#[tokio::test]
async fn x6_withdrawn_view_refuses_private_dispatch() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    stand.miner.clear_release_view();
    let (status, _) = call(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 1);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
}

/// X6.1: discovery of another API model grants no authority to reuse this profile.
#[tokio::test]
async fn x6_another_discovered_model_cannot_reuse_the_profile() {
    let stand = stand().await;
    let mut input = qualify_input(&stand, SPKI);
    input["request"]["model"] = json!("other");
    let (status, _) = call(
        &stand,
        json_request(Method::POST, "/v1/sandbox/qualify", &input),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
}

/// X6: a protected request for another model than the qualified one is malformed, and its number
/// stays free.
#[tokio::test]
async fn x6_a_protected_request_for_another_model_is_malformed() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let request = || infer(g1_context(&DEAL, 7), &protected(hash, "7"));
    let mut other = request();
    let uri = other.uri().to_string();
    *other.uri_mut() = uri
        .replace("model=provider/model", "model=other")
        .parse()
        .unwrap();
    let (status, _) = call(&stand, other).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    let (status, _) = call(&stand, request()).await;
    assert_eq!(status, StatusCode::OK);
}

/// X6.1: the original policy hash must open to the appraiser's actual policy.
#[tokio::test]
async fn x6_an_altered_profile_opening_refuses_before_connecting() {
    let stand = stand().await;
    {
        let mut profiles = stand.miner.admitted_profiles.lock().unwrap();
        let profile = profiles
            .get_mut(&("dummy".to_owned(), "provider/model".to_owned()))
            .unwrap();
        Arc::make_mut(profile).openings.policy = b"other policy";
    }
    let (status, _) = call(
        &stand,
        json_request(
            Method::POST,
            "/v1/sandbox/qualify",
            &qualify_input(&stand, SPKI),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn x6_the_exact_current_k3_measurements_and_retirement_gate_dispatch() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let view = {
        let mut view = stand
            .miner
            .admitted
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();
        view.releases[0].retire_at = Some(view.now());
        view
    };
    stand.miner.set_admitted(view);
    let (status, _) = call(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    let (status, _) = call(
        &stand,
        json_request(
            Method::POST,
            "/v1/sandbox/qualify",
            &qualify_input(&stand, SPKI),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 1);
}

/// X6.1, P13: the running measurements must be those of the current release;
/// a release that names others gives no authority for a new qualification.
#[tokio::test]
async fn x6_a_release_with_other_measurements_qualifies_nothing() {
    let stand = stand().await;
    {
        let mut admitted = stand.miner.admitted.lock().unwrap();
        let release = &mut admitted.as_mut().unwrap().releases[0];
        release.measurements_sha256 = hex::encode([0x5a; 32]);
    }
    let input = qualify_input(&stand, SPKI);
    let request = json_request(Method::POST, "/v1/sandbox/qualify", &input);
    let (status, _) = call(&stand, request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
}

/// T §6.2: once a handoff may have moved the miner's key, the core signs no provider qualification
/// with it.
#[tokio::test]
async fn t6_2_no_qualification_is_signed_after_a_handoff() {
    let stand = stand().await;
    qualified(&stand).await;
    stand.miner.keys_left().insert([0x5b; 32]);
    let input = qualify_input(&stand, SPKI);
    let request = json_request(Method::POST, "/v1/sandbox/qualify", &input);
    let (status, body) = call(&stand, request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let answer: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["error"]["code"], "not_ready", "{answer}");
}

/// C7.1: a qualification serves only the tool that made it.
#[tokio::test]
async fn c7_1_another_tool_cannot_use_the_route() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let owner = |tool: &str| {
        let mut routes = stand.miner.protected.lock().unwrap();
        routes.get_mut(&hash).unwrap().0 = tool.to_owned();
    };
    let request = || infer(g1_context(&DEAL, 7), &protected(hash, "7"));
    owner("another");
    let (status, _) = call(&stand, request()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    owner("seller");
    assert_eq!(call(&stand, request()).await.0, StatusCode::OK);
}

/// A canonical endpoint, which `/v1/offer` needs as the provider.
const ENDPOINT: &str = "https://provider.example/v1";

/// M G12: the rates of one row: both times, the number of rows, its end and its five prices.
fn rates() -> Vec<u8> {
    let mut rates = vec![0u8; 32];
    rates.extend(5u16.to_be_bytes());
    for (kind, price) in (0..5).zip([100u64, 25, 125, 200, 300]) {
        rates.extend([kind, 0, 0]);
        rates.extend(4096u32.to_be_bytes());
        rates.extend(price.to_be_bytes());
    }
    rates
}

/// The stand of a seller that can offer its protected pair, and the
/// `/v1/offer` body of that pair.
async fn offering() -> (Stand, Value) {
    let stand = stand_with(ENDPOINT, None).await;
    let wallet = json!({"value": hex::encode([0x22; 32])});
    let request = json_request(Method::PUT, "/v1/tool/keys/wallet_id", &wallet);
    assert_eq!(call(&stand, request).await.0, StatusCode::OK);
    let profile = stand.miner.profile(ENDPOINT).unwrap();
    profile.probe.lock().unwrap().qualified = ["provider/model".to_owned()].into();
    let digest = {
        let profiles = stand.miner.admitted_profiles.lock().unwrap();
        profiles[&(ENDPOINT.to_owned(), "provider/model".to_owned())]
            .profile
            .sha256()
    };
    let body = json!({
        "book": hex::encode([0x11; 64]), "wallet_pubkey": hex::encode([0x22; 32]),
        "rates": hex::encode(rates()), "provider": ENDPOINT, "model": "provider/model",
        "add_slots": 3, "slot_backing": 7,
        "expires_at": 4_102_444_800u64,
        "boost_previous_signed_at": 0, "boost_through": 0,
        "tee_profile_sha256": hex::encode(digest),
    });
    (stand, body)
}

/// X6, C8: the core signs a protected offer over its own domain, the exact
/// offer and the digests of the selected profile and of the fresh evidence
/// that it returns.
#[tokio::test]
async fn x6_c8_a_protected_offer_is_signed_with_its_profile_and_fresh_evidence() {
    let (stand, body) = offering().await;
    let offer = |body: &Value| json_request(Method::POST, "/v1/offer", body);
    let (status, answer) = call(&stand, offer(&body)).await;
    assert_eq!(status, StatusCode::OK, "{answer:?}");
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    let mut names: Vec<_> = answer.as_object().unwrap().keys().collect();
    names.sort();
    let expected = "evidence offer_evidence_sha256 offer_sig signed_at tee_profile_sha256";
    assert_eq!(names, expected.split(' ').collect::<Vec<_>>());
    let evidence = hex::decode(answer["evidence"].as_str().unwrap()).unwrap();
    assert_eq!(evidence.len(), 32, "the evidence of the live connection");
    let evidence_sha256 = Sha256::digest(&evidence);
    assert_eq!(
        answer["offer_evidence_sha256"],
        hex::encode(evidence_sha256)
    );
    assert_eq!(answer["tee_profile_sha256"], body["tee_profile_sha256"]);
    let mut preimage = b"tee-market/v5/tee-offer\0".to_vec();
    preimage.extend([0x11; 64]);
    preimage.extend([0x22; 32]);
    preimage.extend(rates());
    preimage.push(ENDPOINT.len() as u8);
    preimage.extend(ENDPOINT.as_bytes());
    preimage.extend(3u32.to_be_bytes());
    preimage.extend(7u128.to_be_bytes());
    let signed_at = answer["signed_at"].as_u64().unwrap();
    for time in [4_102_444_800u64, 0, 0, signed_at] {
        preimage.extend(time.to_be_bytes());
    }
    preimage.extend(hex::decode(body["tee_profile_sha256"].as_str().unwrap()).unwrap());
    preimage.extend(evidence_sha256);
    let signature = hex::decode(answer["offer_sig"].as_str().unwrap()).unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&stand.sign)
        .unwrap()
        .verify_strict(
            &Sha256::digest(&preimage),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .unwrap();
    let mut other = body.clone();
    other["tee_profile_sha256"] = json!(hex::encode([0x5a; 32]));
    let (status, _) = call(&stand, offer(&other)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "another profile");
    assert_eq!(stand.connections.load(Ordering::SeqCst), 1);
}

/// T §10.10, X6: a protected offer ends no later than the evidence of its qualification.
#[tokio::test]
async fn t10_10_a_protected_offer_ends_no_later_than_its_evidence() {
    const DEADLINE: u64 = 4_102_444_800;
    let (stand, mut body) = offering().await;
    let until = |a: &Appraisal<'_>| {
        let verified = appraise(a)?;
        Ok(VerifiedEvidence {
            valid_until: DEADLINE,
            ..verified
        })
    };
    let pair = (ENDPOINT.to_owned(), "provider/model".to_owned());
    let mut admitted = fixture_profile(&pair.1, until, None);
    admitted.profile.provider = pair.0.clone();
    let profiles = &stand.miner.admitted_profiles;
    profiles.lock().unwrap().insert(pair, Arc::new(admitted));
    for (expires_at, signed) in [
        (DEADLINE, StatusCode::OK),
        (DEADLINE + 1, StatusCode::BAD_REQUEST),
    ] {
        body["expires_at"] = json!(expires_at);
        let (status, answer) = call(&stand, json_request(Method::POST, "/v1/offer", &body)).await;
        assert_eq!(status, signed, "{answer:?}");
    }
}

/// X6.1, K3: the admission of a release stands for the profile that its own code
/// holds, so the core of a release build answers to no other digest, model or
/// endpoint: neither the policy of another release nor another adapter's name.
#[test]
fn x6_1_the_core_holds_only_the_profile_of_its_own_code() {
    let (endpoint, model) = ("https://inference.tinfoil.sh/v1", "gpt-oss-120b");
    let profile = |model| {
        let admitted = tee_confidential_verify::release_profile(endpoint, model).unwrap();
        admitted.profile
    };
    let held = |endpoint, model, digest: [u8; 32]| {
        crate::runtime::evidence_profile(endpoint, model, &digest).is_some()
    };
    let own = profile(model);
    assert!(held(endpoint, model, own.sha256()));
    let mut policy = own.clone();
    policy.policy_sha256 = [0x5a; 32];
    let mut adapter = own.clone();
    adapter.plugin_release_id = [0x5a; 32];
    for other in [policy, adapter, profile("another-model")] {
        assert!(!held(endpoint, model, other.sha256()));
    }
    assert!(!held(endpoint, "another-model", own.sha256()));
    assert!(!held("https://inference.example/v1", model, own.sha256()));
}

/// X6, M §3.2 `rejected_by_plugin`: evidence that does not prove the pair signs
/// nothing and says so, unlike a miner that is not ready: the seller then
/// offers the pair as ordinary inference.
#[tokio::test]
async fn x6_evidence_that_does_not_prove_the_pair_is_rejected_by_the_plugin() {
    let (stand, body) = offering().await;
    {
        let mut profiles = stand.miner.admitted_profiles.lock().unwrap();
        let key = (ENDPOINT.to_owned(), "provider/model".to_owned());
        let profile = profiles.get_mut(&key).unwrap();
        Arc::make_mut(profile).evidence = |_| Err(AppraisalError::RouteProof);
    }
    let (status, answer) = call(&stand, json_request(Method::POST, "/v1/offer", &body)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["error"]["code"], "not_ready");
    let mut ordinary = body;
    ordinary
        .as_object_mut()
        .unwrap()
        .remove("tee_profile_sha256");
    let (status, _) = call(&stand, json_request(Method::POST, "/v1/offer", &ordinary)).await;
    assert_eq!(status, StatusCode::OK);
}

/// C8, P13: authority that ends while the evidence is read signs no
/// protected offer.
#[tokio::test]
async fn c8_a_protected_offer_needs_current_authority_after_its_evidence() {
    let (stand, body) = offering().await;
    *stand.state.probe_scenario.lock().unwrap() = "hold_evidence";
    let response = call(&stand, json_request(Method::POST, "/v1/offer", &body));
    tokio::pin!(response);
    tokio::select! {
        _ = stand.state.preparing.notified() => {}
        _ = &mut response => panic!("the fixture must hold the evidence"),
    }
    stand.miner.clear_release_view();
    stand.state.prepare_release.add_permits(1);
    let (status, answer) = response.await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
}

/// C7.1, X6: the qualify route returns the signed binding, and a protected
/// request goes on its qualified connection; its preparation opens no pool
/// connection, while an ordinary request's does.
#[tokio::test]
async fn x6_a_protected_request_uses_only_its_qualified_connection() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    assert_eq!(stand.connections.load(Ordering::SeqCst), 1);
    let (status, body) = call(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        stand.connections.load(Ordering::SeqCst),
        1,
        "no protected byte may open a pool connection"
    );
    let (status, _) = call(&stand, infer([0; 32], &[])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 2);
    assert!(stand.connections.load(Ordering::SeqCst) > 1);
}

/// The test upstream accepts only preparation state from the request's TLS socket.
#[tokio::test]
async fn x6_private_preparation_uses_only_its_own_qualification_state() {
    let stand = stand().await;
    let first = qualified(&stand).await;
    let second = qualified_with_challenge(&stand, 6).await;
    assert_ne!(first, second);
    for (hash, n) in [(second, 7), (first, 8)] {
        let (status, _) = call(
            &stand,
            infer_scenario(
                g1_context(&DEAL, n),
                &protected(hash, &n.to_string()),
                "qualified_state",
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the preparation state must come from this qualified socket"
        );
    }
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 2);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 2);
    let (status, body) = call(
        &stand,
        infer_scenario(
            g1_context(&DEAL, 9),
            &protected(first, "9"),
            "qualified_state",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let error = serde_json::from_slice::<Value>(&body).unwrap();
    assert_eq!(
        error["error"]["code"], "rejected_by_plugin",
        "a one-use nonce is already spent"
    );
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 2);
    assert_eq!(stand.state.qualified_drops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn x6_observed_invalidation_cancels_private_preparation() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let route = stand.miner.protected.lock().unwrap()[&hash].1.clone();
    let response = call(
        &stand,
        infer_scenario(g1_context(&DEAL, 7), &protected(hash, "7"), "hold_prepare"),
    );
    tokio::pin!(response);
    tokio::select! {
        _ = stand.state.preparing.notified() => {}
        _ = &mut response => panic!("the fixture must block in preparation"),
    }
    stand.miner.clear_release_view();
    let (status, _) = tokio::time::timeout(std::time::Duration::from_secs(2), response)
        .await
        .expect("observed invalidation must release the blocked preparation");
    assert_ne!(status, StatusCode::OK);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    assert_eq!(stand.state.qualified_drops.load(Ordering::SeqCst), 1);
    assert!(route.ended());
}

/// X6.2: an observed invalidation also ends a request that waits for its response head.
#[tokio::test]
async fn x6_observed_invalidation_cancels_a_waiting_dispatch() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let route = stand.miner.protected.lock().unwrap()[&hash].1.clone();
    let request = infer_scenario(g1_context(&DEAL, 7), &protected(hash, "7"), "no_head");
    let response = call(&stand, request);
    tokio::pin!(response);
    tokio::select! {
        _ = stand.state.started.notified() => {}
        _ = &mut response => panic!("the provider must have the request first"),
    }
    stand.miner.clear_release_view();
    let (status, _) = tokio::time::timeout(std::time::Duration::from_secs(2), response)
        .await
        .expect("observed invalidation must release the waiting dispatch");
    assert_ne!(status, StatusCode::OK);
    assert!(route.ended());
}

#[tokio::test]
async fn x6_reconnect_discards_the_closed_socket_preparation_state() {
    let stand = stand().await;
    let old = qualified(&stand).await;
    let route = stand.miner.protected.lock().unwrap()[&old].1.clone();
    let response = call(
        &stand,
        infer_scenario(g1_context(&DEAL, 7), &protected(old, "7"), "hold_prepare"),
    );
    tokio::pin!(response);
    tokio::select! {
        _ = stand.state.preparing.notified() => {}
        _ = &mut response => panic!("the fixture must block in preparation"),
    }
    stand.state.close_qualified.notify_one();
    let (status, _) = tokio::time::timeout(std::time::Duration::from_secs(2), response)
        .await
        .expect("closing the TLS socket must release the blocked preparation");
    assert_ne!(status, StatusCode::OK);
    assert_eq!(stand.state.qualified_drops.load(Ordering::SeqCst), 1);
    assert!(route.ended());
    let (status, _) = call(
        &stand,
        infer_scenario(
            g1_context(&DEAL, 8),
            &protected(old, "8"),
            "qualified_state",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        stand.connections.load(Ordering::SeqCst),
        1,
        "no automatic reconnect"
    );
    let fresh = qualified_with_challenge(&stand, 6).await;
    let (status, _) = call(
        &stand,
        infer_scenario(
            g1_context(&DEAL, 9),
            &protected(fresh, "9"),
            "qualified_state",
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 2);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 1);
}

/// X6: the next qualification forgets the routes that have ended.
#[tokio::test]
async fn x6_a_qualification_forgets_the_ended_routes() {
    let stand = stand().await;
    let old = qualified(&stand).await;
    stand.miner.protected.lock().unwrap()[&old].1.revoke();
    let new = qualified_with_challenge(&stand, 6).await;
    let known = stand.miner.protected.lock().unwrap();
    assert!(known.contains_key(&new) && known.len() == 1);
}

/// C7.1: a seller SPKI other than the manifest's makes no qualification.
#[tokio::test]
async fn c7_1_the_route_refuses_another_seller_spki() {
    let stand = stand().await;
    let (status, _) = call(
        &stand,
        json_request(
            Method::POST,
            "/v1/sandbox/qualify",
            &qualify_input(&stand, [8; 32]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(stand.miner.protected.lock().unwrap().is_empty());
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
}

/// X6: the two protected headers are both present and exact, name a
/// retained qualification and the M G1 context of its deal and `n`, once;
/// otherwise the request is refused before any provider byte.
#[tokio::test]
async fn x6_the_protected_headers_are_parsed_exactly() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let context = g1_context(&DEAL, 7);
    let mut two = protected(hash, "7");
    two.pop();
    let mut upper = protected(hash, "7");
    upper[0].1 = upper[0].1.to_uppercase();
    for (headers, context, expected) in [
        (two, context, StatusCode::BAD_REQUEST),
        (upper, context, StatusCode::BAD_REQUEST),
        (protected(hash, "07"), context, StatusCode::BAD_REQUEST),
        (protected([0; 32], "7"), context, StatusCode::NOT_FOUND),
        (
            protected(hash, "7"),
            g1_context(&DEAL, 8),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (status, body) = call(&stand, infer(context, &headers)).await;
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
    }
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    let (status, _) = call(&stand, infer(context, &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&stand, infer(context, &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "an n is claimed once");
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 1);
}

/// M P14, X6: the receipt-free `503 not_ready` before admission leaves the
/// native request `n` unused, so its retry is admitted.
#[tokio::test]
async fn x6_a_receipt_free_refusal_releases_the_claimed_n() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let context = g1_context(&DEAL, 7);
    let mut request = infer(context, &protected(hash, "7"));
    request.headers_mut().insert(
        http::header::CONTENT_LENGTH,
        (crate::inference::CORE_REQUEST + 1).into(),
    );
    let (status, _) = call(&stand, request).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    let (status, body) = call(&stand, infer(context, &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 1);
}

/// C7.1: the request's provider is the qualifying profile, so that the
/// route is invalidated with that provider (X6.2).
#[tokio::test]
async fn c7_1_the_route_refuses_another_provider() {
    let stand = stand().await;
    let mut input = qualify_input(&stand, SPKI);
    input["request"]["provider"] = json!("xai");
    let (status, _) = call(
        &stand,
        json_request(Method::POST, "/v1/sandbox/qualify", &input),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(stand.miner.protected.lock().unwrap().is_empty());
}

/// X6: a route ends with its handle on a credential generation change; a
/// later protected request finds no route.
#[tokio::test]
async fn x6_a_generation_change_ends_the_route() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let route = stand.miner.protected.lock().unwrap()[&hash].1.clone();
    *stand
        .miner
        .profile("dummy")
        .unwrap()
        .session
        .write()
        .unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: Some("dummy-key-two".to_owned()),
        state: Box::new(Zeroizing::new("dummy-key-two".to_owned())),
    }));
    let (status, _) = call(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(stand.miner.protected.lock().unwrap().is_empty());
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    assert_eq!(stand.state.qualified_drops.load(Ordering::SeqCst), 1);
    assert!(route.ended());
}

/// The core request id of a `/v1/infer` answer, after its body is read.
async fn request_id(stand: &Stand, request: http::Request<Body>) -> (StatusCode, String) {
    let mut router = stand.miner.clone().tool_router("seller");
    let response = tower_service::Service::call(&mut router, request)
        .await
        .unwrap();
    let status = response.status();
    let id = response.headers()["miner-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, id)
}

fn get(uri: &str) -> http::Request<Body> {
    http::Request::get(uri).body(Body::empty()).unwrap()
}

/// X6, X6.2: the private receipt handoff of a protected request is the
/// complete canonical package: the exact native envelope, the signed
/// ProtectedRequest over its digests and the original qualification and
/// evidence. It stays after the route ends until the seller's DELETE, and
/// an ordinary request keeps its envelope.
#[tokio::test]
async fn x6_the_receipt_handoff_is_the_complete_original_package() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let (status, id) = request_id(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::OK);
    stand.miner.invalidate_protected("dummy", None).await;
    let (status, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    #[derive(serde::Deserialize)]
    struct Package<'a> {
        #[serde(borrow)]
        protected: &'a RawValue,
        #[serde(borrow)]
        qualification: &'a RawValue,
        native_receipt: String,
        signature: String,
        evidence: String,
        provider_receipt: Option<String>,
    }
    let package: Package = serde_json::from_slice(&body).unwrap();
    let native = hex::decode(&package.native_receipt).unwrap();
    let envelope: Value = serde_json::from_slice(&native).unwrap();
    let (_, receipt) = super::verify_envelope(envelope, stand.sign, b"tee-miner/v1/receipt\0");
    assert_eq!(receipt["request_id"], id);
    let record: Value = serde_json::from_str(package.protected.get()).unwrap();
    // X6.2: the network of the qualification, the profile of the original one, and no other member.
    let input = qualify_input(&stand, SPKI);
    for member in ["network", "tee_profile_sha256"] {
        assert_eq!(record[member], input[member], "{member}");
    }
    let mut members: Vec<_> = record.as_object().unwrap().keys().collect();
    members.sort();
    assert_eq!(
        members,
        [
            "deal",
            "domain",
            "network",
            "provider_receipt_sha256",
            "qualification_sha256",
            "receipt_sha256",
            "request",
            "request_sha256",
            "response_sha256",
            "tee_profile_sha256"
        ]
    );
    // The exact bytes that the provider got: the plugin rewrote the body of the seller.
    let sent = serde_json::to_vec(stand.state.requests.lock().unwrap().last().unwrap()).unwrap();
    assert_eq!(record["request_sha256"], hex::encode(Sha256::digest(&sent)));
    assert_ne!(record["request_sha256"], receipt["request_sha256"]);
    assert_eq!(record["domain"], "gosh-sandbox/protected-request");
    assert_eq!(record["deal"], hex::encode(DEAL));
    assert_eq!(record["request"], "7");
    // X6: the record carries only the observed facts; it has no outcome summary.
    assert_eq!(record.get("outcome"), None);
    assert_eq!(record["provider_receipt_sha256"], Value::Null);
    assert_eq!(package.provider_receipt, None);
    assert_eq!(
        record["receipt_sha256"],
        hex::encode(Sha256::digest(&native))
    );
    assert_eq!(record["response_sha256"], receipt["response_sha256"]);
    assert_eq!(record["qualification_sha256"], hex::encode(hash));
    assert_eq!(
        Sha256::digest(package.qualification.get().as_bytes()).as_slice(),
        hash,
        "the original qualification"
    );
    let signature: [u8; 64] = hex::decode(&package.signature).unwrap().try_into().unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(&stand.sign)
        .unwrap()
        .verify_strict(
            &Sha256::digest(package.protected.get().as_bytes()),
            &ed25519_dalek::Signature::from_bytes(&signature),
        )
        .unwrap();
    let evidence = hex::decode(&package.evidence).unwrap();
    let binding: Value = serde_json::from_str(package.qualification.get()).unwrap();
    assert_eq!(
        binding["evidence_sha256"],
        hex::encode(Sha256::digest(&evidence))
    );
    // Test specification MP-05: the buyer's own reader takes the package of the real route, under
    // the key of this miner alone.
    let read = tee_buyer::evidence::package(&body).expect("the buyer reads the package");
    assert!(read.bound(&stand.sign));
    assert!(!read.bound(&[7; 32]));
    assert_eq!(read.evidence, evidence);
    assert_eq!(read.native_receipt, native);
    assert_eq!((read.protected.deal, read.protected.request), (DEAL, 7));
    let (status, again) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert_eq!((status, again), (StatusCode::OK, body), "a repeated read");
    let delete = http::Request::delete(format!("/v1/receipts/{id}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(&stand, delete).await.0, StatusCode::OK);
    assert_eq!(
        call(&stand, get(&format!("/v1/receipts/{id}"))).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, ordinary) = request_id(&stand, infer([0; 32], &[])).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = call(&stand, get(&format!("/v1/receipts/{ordinary}"))).await;
    let envelope: Value = serde_json::from_slice(&body).unwrap();
    assert!(envelope["payload"].is_string() && envelope.get("protected").is_none());
}

/// X6: a promised provider receipt that is missing leaves the evidence
/// incomplete: the handoff is the native receipt marked incomplete, never a
/// package with a fabricated null.
#[tokio::test]
async fn x6_a_missing_promised_receipt_is_incomplete_evidence() {
    let stand = stand().await;
    stand.miner.admitted_profiles.lock().unwrap().insert(
        ("dummy".to_owned(), "provider/model".to_owned()),
        Arc::new(fixture_profile(
            "provider/model",
            appraise,
            Some(|_, _| false),
        )),
    );
    let hash = qualified(&stand).await;
    let (status, id) = request_id(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let handoff: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(handoff["protected_status"], "incomplete");
    assert_eq!(handoff.as_object().unwrap().len(), 2);
    let native = hex::decode(handoff["native_receipt"].as_str().unwrap()).unwrap();
    super::verify_envelope(
        serde_json::from_slice(&native).unwrap(),
        stand.sign,
        b"tee-miner/v1/receipt\0",
    );
}

/// X6: a request withdrawn after its preparation, or stopped after the gate
/// permitted its write and before the socket had it, was never passed on. Its
/// evidence is incomplete, not a signed record of its body.
#[tokio::test]
async fn x6_a_request_ended_before_its_first_write_is_incomplete() {
    for withdrawn in [true, false] {
        let stand = stand().await;
        let hash = qualified(&stand).await;
        let (before, polled) = (stand.miner.clone(), stand.miner.clone());
        stand.miner.set_send_poll_hooks(
            move || {
                if withdrawn {
                    before.clear_release_view();
                }
            },
            move || {
                if !withdrawn {
                    polled.stopping.send_replace(true);
                }
            },
        );
        let request = infer(g1_context(&DEAL, 7), &protected(hash, "7"));
        let (status, id) = request_id(&stand, request).await;
        assert_ne!(status, StatusCode::OK);
        assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
        let (status, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
        assert_eq!(status, StatusCode::OK);
        let handoff: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(handoff["protected_status"], "incomplete", "{withdrawn}");
    }
}

/// X6: a request that its seller program ended while the qualified connection was
/// busy with an earlier answer was never passed on: its evidence is incomplete.
#[tokio::test]
async fn x6_a_request_that_never_had_the_connection_is_incomplete() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let first = infer_scenario(g1_context(&DEAL, 7), &protected(hash, "7"), "hold");
    let mut router = stand.miner.clone().tool_router("seller");
    let first = tower_service::Service::call(&mut router, first)
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let context = g1_context(&DEAL, 8);
    let second = request_id(&stand, infer(context, &protected(hash, "8")));
    let end = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let end = format!("/v1/infer?context={}", hex::encode(context));
        let end = http::Request::delete(end).body(Body::empty()).unwrap();
        assert_eq!(call(&stand, end).await.0, StatusCode::OK);
    };
    let ((status, id), ()) = tokio::join!(second, end);
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 1);
    let (_, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    let handoff: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(handoff["protected_status"], "incomplete");
    drop(first);
}

/// X6: a request that its seller program ended without a response head may have written nothing: its
/// evidence is incomplete.
#[tokio::test]
async fn x6_a_request_without_a_response_head_is_incomplete() {
    let stand = stand().await;
    let hash = qualified(&stand).await;
    let context = g1_context(&DEAL, 7);
    let request = infer_scenario(context, &protected(hash, "7"), "no_head");
    let end = async {
        stand.state.started.notified().await;
        let end = format!("/v1/infer?context={}", hex::encode(context));
        let end = http::Request::delete(end).body(Body::empty()).unwrap();
        assert_eq!(call(&stand, end).await.0, StatusCode::OK);
    };
    let ((status, id), ()) = tokio::join!(request_id(&stand, request), end);
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    let (status, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let handoff: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(handoff["protected_status"], "incomplete");
}

/// X6.2: the receipt package is reserved before protected inference; a
/// protected request without room for it is refused before any provider
/// byte, while an ordinary request still fits.
#[tokio::test]
async fn x6_2_no_room_for_the_package_refuses_admission() {
    let budgets = crate::Budgets {
        receipt_bytes: RECEIPT_ENVELOPE_BYTES * 2,
        ..crate::local_budgets()
    };
    let stand = stand_with("dummy", Some(budgets)).await;
    let hash = qualified(&stand).await;
    let (status, body) = call(&stand, infer(g1_context(&DEAL, 7), &protected(hash, "7"))).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    assert!(stand.miner.records.lock().unwrap().entries.is_empty());
    let (status, _) = call(&stand, infer([0; 32], &[])).await;
    assert_eq!(status, StatusCode::OK);
}

/// X6.2: a promised provider receipt that the plugin supplies is in the package byte for byte, and
/// the signed record carries the SHA-256 of exactly those bytes.
#[tokio::test]
async fn x6_a_supplied_promised_receipt_is_carried_and_hashed_exactly() {
    let stand = stand().await;
    stand.miner.admitted_profiles.lock().unwrap().insert(
        ("dummy".to_owned(), "provider/model".to_owned()),
        Arc::new(fixture_profile(
            "provider/model",
            appraise,
            Some(|_, _| true),
        )),
    );
    let hash = qualified(&stand).await;
    let infer = infer_scenario(
        g1_context(&DEAL, 7),
        &protected(hash, "7"),
        "provider_receipt",
    );
    let (status, id) = request_id(&stand, infer).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
    assert_eq!(status, StatusCode::OK);
    let package: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        package["provider_receipt"],
        hex::encode(super::PROVIDER_RECEIPT)
    );
    assert_eq!(
        package["protected"]["provider_receipt_sha256"],
        hex::encode(Sha256::digest(super::PROVIDER_RECEIPT))
    );
}

/// C7.1: a route whose evidence the appraiser refuses is `503 not_ready`, keeps no qualification
/// and gets no private byte.
#[tokio::test]
async fn c7_1_refused_evidence_is_not_ready() {
    fn evidence(_: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
        Err(AppraisalError::Evidence)
    }
    fn session(_: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
        Err(AppraisalError::Session)
    }
    type Appraise = fn(&Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError>;
    let refusing: [Appraise; 2] = [evidence, session];
    for refuse in refusing {
        let stand = stand().await;
        stand.miner.admitted_profiles.lock().unwrap().insert(
            ("dummy".to_owned(), "provider/model".to_owned()),
            Arc::new(fixture_profile("provider/model", refuse, None)),
        );
        let input = qualify_input(&stand, SPKI);
        let request = json_request(Method::POST, "/v1/sandbox/qualify", &input);
        let (status, body) = call(&stand, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let answer: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(answer["error"]["code"], "not_ready");
        assert_eq!(stand.connections.load(Ordering::SeqCst), 1);
        assert!(stand.miner.protected.lock().unwrap().is_empty());
        assert_eq!(stand.state.inference_count.load(Ordering::SeqCst), 0);
    }
}

/// X6.1: two requests of one qualification without their promised receipt: the incomplete answer of
/// each carries its own native receipt.
#[tokio::test]
async fn x6_1_an_incomplete_answer_carries_the_receipt_of_its_own_request() {
    let stand = stand().await;
    stand.miner.admitted_profiles.lock().unwrap().insert(
        ("dummy".to_owned(), "provider/model".to_owned()),
        Arc::new(fixture_profile(
            "provider/model",
            appraise,
            Some(|_, _| false),
        )),
    );
    let hash = qualified(&stand).await;
    let mut ids = Vec::new();
    for n in [7, 8] {
        let request = infer(g1_context(&DEAL, n), &protected(hash, &n.to_string()));
        let (status, id) = request_id(&stand, request).await;
        assert_eq!(status, StatusCode::OK);
        ids.push((n, id));
    }
    for (n, id) in ids {
        let (status, body) = call(&stand, get(&format!("/v1/receipts/{id}"))).await;
        assert_eq!(status, StatusCode::OK);
        let handoff: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(handoff["protected_status"], "incomplete");
        let native = hex::decode(handoff["native_receipt"].as_str().unwrap()).unwrap();
        let native = serde_json::from_slice(&native).unwrap();
        let (_, receipt) = super::verify_envelope(native, stand.sign, b"tee-miner/v1/receipt\0");
        assert_eq!(receipt["request_id"], id.as_str());
        assert_eq!(receipt["context"], hex::encode(g1_context(&DEAL, n)));
    }
}

#[path = "protected_package_rules.rs"]
mod package_rules;
async fn offering_with_faults(faults: &[&'static str]) -> Stand {
    let (stand, _) = offering().await;
    stand.state.evidence_faults.lock().unwrap().extend(faults);
    stand
}

async fn sign_offer(stand: &Stand) -> (StatusCode, Value) {
    let digest = {
        let profiles = stand.miner.admitted_profiles.lock().unwrap();
        profiles[&(ENDPOINT.to_owned(), "provider/model".to_owned())]
            .profile
            .sha256()
    };
    let body = json!({
        "book":hex::encode([0x11; 64]), "wallet_pubkey":hex::encode([0x22; 32]),
        "rates":hex::encode(rates()), "provider":ENDPOINT, "model":"provider/model",
        "add_slots":3, "slot_backing":7, "expires_at":4_102_444_800u64,
        "boost_previous_signed_at":0, "boost_through":0,
        "tee_profile_sha256":hex::encode(digest),
    });
    let signed = call(stand, json_request(Method::POST, "/v1/offer", &body));
    let (status, answer) = tokio::time::timeout(std::time::Duration::from_secs(30), signed)
        .await
        .expect("a silent provider held the offer");
    (status, serde_json::from_slice(&answer).unwrap())
}

fn asked(stand: &Stand) -> Vec<Vec<u8>> {
    stand.state.evidence_asked.lock().unwrap().clone()
}

/// The evidence of the answer, as the provider sent it.
fn sent(answer: &Value) -> Vec<u8> {
    let evidence = answer["evidence"].as_str().unwrap();
    let digest = Sha256::digest(hex::decode(evidence).unwrap());
    assert_eq!(answer["offer_evidence_sha256"], hex::encode(digest));
    evidence.as_bytes().to_vec()
}

/// T §10.10, §11.4: evidence that a provider never sends is asked for again beside the open
/// request, each time with an own challenge on an own connection; the offer has the chain time of
/// the attempt that passed. A broken connection does not count while another attempt is open.
#[tokio::test]
async fn t11_4_a_silent_evidence_is_asked_for_again_beside_the_open_request() {
    let stand = offering_with_faults(&["silent", "broken"]).await;
    let start = stand.miner.chain_now().unwrap();
    let (status, answer) = sign_offer(&stand).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let asked = asked(&stand);
    assert_eq!(asked.len(), 3);
    assert_eq!(stand.connections.load(Ordering::SeqCst), 3);
    // The dummy evidence is a digest of the challenge and the connection.
    assert!(asked[0] != asked[1] && asked[1] != asked[2] && asked[0] != asked[2]);
    assert_eq!(sent(&answer), asked[2]);
    assert!(answer["signed_at"].as_u64().unwrap() >= start + 3);
}

/// The first attempt that passes counts, also when it is the oldest one, with its own chain time.
#[tokio::test]
async fn t11_4_the_late_evidence_of_the_first_request_counts() {
    let stand = offering_with_faults(&["late", "silent", "silent"]).await;
    let start = stand.miner.chain_now().unwrap();
    let release = async {
        while asked(&stand).len() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        stand.state.evidence_release.add_permits(1);
    };
    let ((status, answer), ()) = tokio::join!(sign_offer(&stand), release);
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(sent(&answer), asked(&stand)[0]);
    assert!(answer["signed_at"].as_u64().unwrap() <= start + 1);
}

/// X6: a failed appraisal is a refusal and no further attempt hides it; neither is the only
/// attempt repeated when its connection breaks.
#[tokio::test]
async fn t11_4_a_failed_appraisal_refuses_the_offer_at_once() {
    for (faults, count) in [
        (&["wrong"][..], 1),
        (&["silent", "wrong"][..], 2),
        (&["broken"][..], 1),
    ] {
        let stand = offering_with_faults(faults).await;
        let (status, answer) = sign_offer(&stand).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{faults:?}");
        assert!(answer.get("offer_sig").is_none());
        assert_eq!(asked(&stand).len(), count, "{faults:?}");
    }
}

/// T §9.4: the attempts end with their grant.
#[tokio::test]
async fn t11_4_a_removed_grant_ends_the_attempts() {
    for revoke in [false, true] {
        let stand = offering_with_faults(&["silent"; 8]).await;
        let remove = async {
            while asked(&stand).len() < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            stand.miner.profile(ENDPOINT).unwrap().remove_grant(revoke);
        };
        let ended = async { tokio::join!(sign_offer(&stand), remove).0 };
        let (status, _) = tokio::time::timeout(std::time::Duration::from_secs(10), ended)
            .await
            .expect("the attempts outlive their grant");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(asked(&stand).len(), 2);
    }
}

//! Local test peers and an independent owner client. No real provider access.

pub(super) use super::operator::*;
use crate::orders::{ChainInputs, PackageIds};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tee_miner::Attestor;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::{
    rustls::{self, pki_types::PrivatePkcs8KeyDer},
    TlsAcceptor,
};

pub(super) const NOW: u64 = 1_793_463_366;
pub(super) const TOKEN: &str = "synthetic-console-token-do-not-echo";
pub(super) const SECOND_TOKEN: &str = "synthetic-replacement-token-do-not-echo";
pub(super) const FIXTURE_ROOT: &str = "../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31";
pub(super) const IMAGE: &[u8] = b"MZ\0test-only synthetic UKI\xff\r\n--boundary-like\0";
pub(super) const MACHINE_ID: &str = "123";
// A synthetic public label; every test transport still connects to loopback.
pub(super) const MACHINE_ADDRESS: &str = "8.8.8.8";

/// `MACHINE_ADDRESS` with a port.
pub(super) fn machine_at(port: u16) -> SocketAddr {
    SocketAddr::new(MACHINE_ADDRESS.parse().unwrap(), port)
}

/// The key of every ordering wallet of the test chains.
pub(super) fn ordering_key() -> SigningKey {
    SigningKey::from_bytes(&[0x39; 32])
}

/// The address that an answer to `wallet` names to the wallet's key.
pub(super) fn opened(wallet: &[u8; 64], sealed: &[u8]) -> Option<SocketAddr> {
    use tee_seller::address;
    address::open(&ordering_key(), address::ANSWER, wallet, sealed)
}

pub(super) fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(FIXTURE_ROOT)
            .join(name),
    )
    .unwrap()
}

pub(super) fn corpus() -> Value {
    serde_json::from_slice(&fixture("cases.json")).unwrap()
}

pub(super) fn owner() -> SigningKey {
    SigningKey::from_bytes(&[0x17; 32])
}

/// The module operator that `binding_request` names.
pub(super) const OPERATOR: [u8; 32] = [0x33; 32];

/// The code and descriptor hashes of the test wallet, whose package is the tenth packaged id.
pub(super) const WALLET_CODE: [[u8; 32]; 2] = [[0x61; 32], [0x62; 32]];

pub(super) fn wallet_package() -> [u8; 32] {
    tee_market_api::k1::child_code(&WALLET_CODE[0], &WALLET_CODE[1]).package_id
}

/// The K1 inputs of the local chain doubles.
pub(super) fn chain_inputs() -> ChainInputs {
    ChainInputs {
        nitro_verifier: [0x29; 64],
        code_store: std::array::from_fn(|i| if i < 32 { 0x49 } else { 0x4b }),
        package_ids: PackageIds::fresh(std::array::from_fn(|i| 1 + (i / 32) as u8)),
    }
}

/// The order contract of that operator.
pub(super) fn order_contract() -> [u8; 64] {
    chain_inputs().order_contract(&OPERATOR)
}

/// The network of the local bindings, which no contract checks.
pub(super) const NETWORK: [u8; 32] = [0x11; 32];

pub(super) fn binding_request(owner: &SigningKey, status: &Value) -> Value {
    binding_request_to(owner, status, NETWORK, [[0x22; 32], OPERATOR])
}

/// Independent operator signature over one deployment-module request.
pub(super) fn request_signature(
    key: &SigningKey,
    method: &str,
    path: &str,
    body: &[u8],
    nonce: &[u8; 32],
) -> String {
    hex::encode(
        key.sign(&request_digest(method, path, body, nonce))
            .to_bytes(),
    )
}

/// The digest that `request_signature` signs.
pub(super) fn request_digest(method: &str, path: &str, body: &[u8], nonce: &[u8; 32]) -> [u8; 32] {
    let mut preimage = b"tee-deploy/v1/request\0".to_vec();
    preimage.push(method.len().try_into().unwrap());
    preimage.extend_from_slice(method.as_bytes());
    preimage.push(path.len().try_into().unwrap());
    preimage.extend_from_slice(path.as_bytes());
    preimage.extend_from_slice(&Sha256::digest(body));
    preimage.extend_from_slice(nonce);
    Sha256::digest(preimage).into()
}

/// The same signature with `S` + L in place of `S`, where L is the order of the Ed25519 base
/// point: it satisfies the verification equation, but its scalar is not canonical (RFC 8032
/// §5.1.7), so `verify_strict` refuses it.
pub(super) fn non_canonical(mut signature: [u8; 64]) -> [u8; 64] {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0;
    for (byte, order) in signature[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes because S < L");
    signature
}

/// A signature over `message` that plain Ed25519 verification accepts and `verify_strict`
/// refuses under an ordinary key: `R` is the identity point, which has small order, and `S` is
/// k * a for k = SHA-512(`R` || `A` || `message`) mod L and the key's scalar a, so [S]B - [k]A is
/// the identity. Only the holder of the key can make it.
pub(super) fn identity_r(key: &SigningKey, message: &[u8]) -> [u8; 64] {
    // The digest as a little-endian number modulo L, in the scalar type of `a`.
    fn reduce<S: From<u64> + std::ops::Add<Output = S> + std::ops::Mul<Output = S>>(
        digest: &[u8],
        _: &S,
    ) -> S {
        digest.iter().rev().fold(S::from(0), |k, byte| {
            k * S::from(256) + S::from(u64::from(*byte))
        })
    }
    let mut signature = [0; 64];
    signature[0] = 1;
    let digest = sha2::Sha512::new()
        .chain_update(&signature[..32])
        .chain_update(key.verifying_key().as_bytes())
        .chain_update(message)
        .finalize();
    let a = key.to_scalar();
    signature[32..].copy_from_slice(&(reduce(&digest, &a) * a).to_bytes());
    let public = key.verifying_key();
    let lax = ed25519_dalek::Signature::from_bytes(&signature);
    assert!(ed25519_dalek::Verifier::verify(&public, message, &lax).is_ok());
    assert!(public.verify_strict(message, &lax).is_err());
    signature
}

/// A POST to `path` signed by `owner()` over the module's current request nonce.
pub(super) async fn signed_post(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    body: &Value,
) -> reqwest::RequestBuilder {
    let status: Value = client
        .get(format!("{base}/v1/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let nonce = decode::<32>(
        status["request_nonce"]
            .as_str()
            .expect("status publishes the current request nonce"),
    );
    let body = serde_json::to_vec(body).unwrap();
    client
        .post(format!("{base}{path}"))
        .header("content-type", "application/json")
        .header("request-nonce", hex::encode(nonce))
        .header(
            "request-sig",
            request_signature(&owner(), "POST", path, &body, &nonce),
        )
        .body(body)
}

#[derive(Default)]
pub(super) struct FixtureAttestor {
    pub seen: Mutex<Vec<[u8; 64]>>,
    pub fail: AtomicBool,
    pub active: AtomicUsize,
    pub max_active: AtomicUsize,
}

#[async_trait]
impl Attestor for FixtureAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        self.seen.lock().unwrap().push(report_data);
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2)).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(format!("fixture source error {TOKEN}"));
        }
        Ok(b"LOCAL FIXTURE SOURCE - NOT HARDWARE ATTESTATION".to_vec())
    }
}

#[derive(Clone, Debug)]
pub(super) struct Observed {
    pub method: String,
    pub target: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

pub(super) struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: serde_json::to_vec(&value).unwrap(),
        }
    }
}

type Handler = dyn Fn(&Observed) -> Reply + Send + Sync;

pub(super) struct OfflineDns;

impl reqwest::dns::Resolve for OfflineDns {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err("offline fixture forbids external DNS".into()) })
    }
}

pub(super) struct Peer {
    pub address: SocketAddr,
    pub requests: Arc<Mutex<Vec<Observed>>>,
    pub client: reqwest::Client,
    pub root_der: Option<Vec<u8>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Peer {
    pub async fn http(handler: impl Fn(&Observed) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = requests.clone();
        let handler: Arc<Handler> = Arc::new(handler);
        let listings = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                let handler = handler.clone();
                let listings = listings.clone();
                tokio::spawn(serve(stream, state, handler, listings));
            }
        });
        Self {
            address,
            requests,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .dns_resolver(Arc::new(OfflineDns))
                .build()
                .unwrap(),
            root_der: None,
            tasks: vec![task],
        }
    }

    pub async fn https(handler: impl Fn(&Observed) -> Reply + Send + Sync + 'static) -> Self {
        let certificate =
            rcgen::generate_simple_self_signed(vec!["api.vpsbg.eu".to_owned()]).unwrap();
        let der = certificate.cert.der().clone();
        let private = PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der());
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], private.into())
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self::https_with_config(config, der.as_ref(), handler).await
    }

    pub async fn https_with_config(
        config: rustls::ServerConfig,
        root_der: &[u8],
        handler: impl Fn(&Observed) -> Reply + Send + Sync + 'static,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let state = requests.clone();
        let handler: Arc<Handler> = Arc::new(handler);
        let listings = Arc::new(AtomicUsize::new(0));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                let handler = handler.clone();
                let listings = listings.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve(stream, state, handler, listings).await;
                    }
                });
            }
        });
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .tls_info(true)
            .dns_resolver(Arc::new(OfflineDns))
            .add_root_certificate(reqwest::Certificate::from_der(root_der).unwrap())
            .resolve("api.vpsbg.eu", address)
            .build()
            .unwrap();
        Self {
            address,
            requests,
            client,
            root_der: Some(root_der.to_vec()),
            tasks: vec![task],
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    pub fn https_url(&self, path: &str) -> String {
        format!("https://{}{path}", self.address)
    }

    pub fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

/// `listings`: the listings of the servers and images that an activation still has to read.
async fn serve<S>(
    mut stream: S,
    requests: Arc<Mutex<Vec<Observed>>>,
    handler: Arc<Handler>,
    listings: Arc<AtomicUsize>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw = Vec::new();
    let mut chunk = [0; 8192];
    let end = loop {
        if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(size) => raw.extend_from_slice(&chunk[..size]),
        }
    };
    let text = String::from_utf8(raw[..end].to_vec()).unwrap();
    let mut lines = text.lines();
    let first: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let headers: BTreeMap<String, String> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .map(|value| value.parse().unwrap())
        .unwrap_or(0);
    while raw.len() < end + length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(size) => raw.extend_from_slice(&chunk[..size]),
        }
    }
    let request = Observed {
        method: first[0].to_owned(),
        target: first[1].to_owned(),
        headers,
        body: raw[end..end + length].to_vec(),
    };
    // The console plugin's activation reads its account and then both listings (canon change
    // C5.11); a test's handler and records see only the requests that the test is about.
    let one_less = |left: usize| left.checked_sub(1);
    let reply = if request.target == "/v1/user" {
        listings.fetch_add(2, Ordering::SeqCst);
        Reply::json(200, json!({"id":4711}))
    } else if request.target.contains("?per_page=")
        && listings
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, one_less)
            .is_ok()
    {
        Reply::json(200, json!([]))
    } else {
        requests.lock().unwrap().push(request.clone());
        handler(&request)
    };
    let mut head = format!(
        "HTTP/1.1 {} Test\r\nconnection: close\r\ncontent-length: {}\r\n",
        reply.status,
        reply.body.len()
    );
    for (name, value) in reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).await.is_ok() {
        let _ = stream.write_all(&reply.body).await;
        let _ = stream.shutdown().await;
    }
}

pub(super) fn server(image_id: u64, running: bool, locked: bool, status: &str) -> Value {
    json!({
        "id":123,"hostname":"test-miner","status":status,"locked":locked,
        "ip_addresses":[{"ip_address":MACHINE_ADDRESS}],
        "state":{"running":running,"amd_sev_level":3,"measured_boot":{"kernel_image":{"id":image_id}}}
    })
}

pub(super) async fn response_json(response: reqwest::Response) -> (u16, Value) {
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    assert!(!text.contains(TOKEN));
    assert!(!text.contains(SECOND_TOKEN));
    (status, serde_json::from_str(&text).unwrap())
}

pub(super) async fn assert_error(response: reqwest::Response, expected_status: u16, code: &str) {
    let (status, body) = response_json(response).await;
    assert_eq!(status, expected_status, "{body}");
    assert_error_body(&body, code);
}

/// Requires the one error form of technical section 8.2: `error` is the only
/// key, so `deploy_cert` is absent, and it holds the exact `code`, a non-empty
/// `message` other than the code and, optionally, a non-empty object `metadata`.
pub(super) fn assert_error_body(body: &Value, code: &str) {
    let keys = |value: &Value| -> Vec<String> {
        value
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .unwrap_or_default()
    };
    assert_eq!(keys(body), ["error"], "{body}");
    let error = &body["error"];
    assert!(
        keys(error)
            .iter()
            .all(|key| ["code", "message", "metadata"].contains(&key.as_str())),
        "{body}"
    );
    assert_eq!(error["code"], code, "{body}");
    let message = error["message"].as_str().unwrap_or_default();
    assert!(!message.is_empty() && message != code, "{body}");
    if let Some(metadata) = error.get("metadata") {
        assert!(!keys(metadata).is_empty(), "{body}");
    }
}

/// A console session for direct certification calls whose miner answers in
/// the first readiness round, so the module never inspects the machine.
pub(super) fn unused_session() -> tee_miner_provider_api::Session {
    tee_miner_provider_api::Session {
        key_origin: tee_miner_provider_api::KeyOrigin::Operator,
        key_id: None,
        state: Box::new(()),
    }
}

/// The stand's current module registration and installed generation.
pub(crate) fn installed_module() -> tee_market_api::wallet_account::WalletAuthorityProof {
    tee_market_api::wallet_account::WalletAuthorityProof {
        wallet_id: chain_inputs().module_id(),
        owner: tee_market_api::k1::multisig(&chain_inputs().shared()),
        deployment_nonce: [0; 32],
        migrate_boosts: false,
        operational_key: [1; 32],
        generation: 1,
    }
}

/// W6: pending business state in the current public native Wallet format.
pub(crate) fn wallet_state(state: &tee_market_api::WalletState) -> Vec<u8> {
    use tee_market_api::{
        wallet_account::{MultisigAuthority, WalletAccount},
        Encode,
    };
    let auth = installed_module();
    let mut state = state.clone();
    state.key = auth.wallet_id;
    WalletAccount::MultisigWallet(
        Box::new(state),
        MultisigAuthority {
            owner: auth.owner,
            deployment_nonce: auth.deployment_nonce,
            operational_key: auth.operational_key,
            registration_current: false,
            key_generation: auth.generation,
            module_current: false,
        },
    )
    .to_bytes()
}

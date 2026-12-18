//! Local test peers and an independent owner client. No real provider access.

use crate::orders::{ChainInputs, PackageIds};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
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

pub(super) fn decode<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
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

/// The K1 inputs of the local chain doubles.
pub(super) fn chain_inputs() -> ChainInputs {
    ChainInputs {
        nitro_verifier: [0x29; 64],
        code_store: std::array::from_fn(|i| if i < 32 { 0x49 } else { 0x4b }),
        package_ids: PackageIds::Legacy(std::array::from_fn(|i| 1 + (i / 32) as u8)),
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

/// The binding request of `owner` to its contract at `[dapp_id, account_id]`.
pub(super) fn binding_request_to(
    owner: &SigningKey,
    status: &Value,
    network: [u8; 32],
    [dapp, account]: [[u8; 32]; 2],
) -> Value {
    let public = owner.verifying_key().to_bytes();
    let sign = decode::<32>(status["key_manifest"]["sign"].as_str().unwrap());
    let nonce = decode::<32>(status["bootstrap_nonce"].as_str().unwrap());
    let mut preimage = b"tee-miner/v1/owner-binding\0".to_vec();
    preimage.push(1);
    for part in [&network, &dapp, &account, &public, &sign, &nonce] {
        preimage.extend_from_slice(part);
    }
    assert_eq!(preimage.len(), 220);
    json!({
        "v":1,"network":hex::encode(network),
        "owner_contract":{"dapp_id":hex::encode(dapp),"account_id":hex::encode(account)},
        "owner_pubkey":hex::encode(public),"miner_pubkey":hex::encode(sign),"nonce":hex::encode(nonce),
        "owner_sig":hex::encode(owner.sign(&Sha256::digest(preimage)).to_bytes())
    })
}

pub(super) fn secret_request(
    owner: &SigningKey,
    status: &Value,
    kind: &str,
    target: &str,
    seq: u64,
    plaintext: &[u8],
) -> Value {
    let public = decode::<32>(status["key_manifest"]["kem"].as_str().unwrap());
    let recipient = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&public).unwrap();
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &recipient,
            b"tee-miner/v1/secret",
            &mut rand_core::OsRng,
        )
        .unwrap();
    let ciphertext = sender.seal(plaintext, b"").unwrap();
    let enc = enc.to_bytes();
    let mut preimage = b"tee-miner/v1/secret\0".to_vec();
    preimage.extend_from_slice(&decode::<32>(
        status["key_manifest"]["sign"].as_str().unwrap(),
    ));
    preimage.push(kind.len().try_into().unwrap());
    preimage.extend_from_slice(kind.as_bytes());
    preimage.push(target.len().try_into().unwrap());
    preimage.extend_from_slice(target.as_bytes());
    preimage.extend_from_slice(&seq.to_be_bytes());
    preimage.extend_from_slice(&enc);
    preimage.extend_from_slice(&ciphertext);
    json!({"kind":kind,"target":target,"seq":seq,"enc":hex::encode(enc),
        "ct":STANDARD.encode(ciphertext),"sig":hex::encode(owner.sign(&Sha256::digest(preimage)).to_bytes())})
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
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                let handler = handler.clone();
                tokio::spawn(serve(stream, state, handler));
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
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                let handler = handler.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(stream).await {
                        serve(stream, state, handler).await;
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

async fn serve<S>(mut stream: S, requests: Arc<Mutex<Vec<Observed>>>, handler: Arc<Handler>)
where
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
    requests.lock().unwrap().push(request.clone());
    let reply = handler(&request);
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

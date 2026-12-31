//! T §9: the miner's operator API at the machine's address, HTTPS with the miner's attested TLS
//! key (T §8.1).

use crate::{Failure, Miner};
use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{atomic::AtomicBool, Arc};
use tee_miner_provider_api::attested_tls::{client_config, spki_sha256};

/// T §9.4: the HPKE `info` and the domain of the operator's signature.
const SECRET: &[u8] = b"tee-miner/v1/secret";
const KIND: &str = "tool_data";
const TARGET: &str = "seller/config";
/// T §9.3, §14 step 3: the operator API's answer while the miner has no attestation yet.
const NOT_READY: &str = "not_ready";

/// T §9.4: the operator's request that sets `config` as the seller's tool data `seller/config`,
/// encrypted to the miner's `kem` and signed with the operator key over the miner's `sign`.
pub fn config_request(
    operator: &SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    seq: u64,
    config: &[u8],
) -> Result<Value, String> {
    secret_request(operator, sign, kem, KIND, TARGET, seq, config)
}

/// T §9.4: the operator's secret request `seq` of `kind` for `target`, `plaintext` encrypted to
/// the miner's `kem` and signed with the operator key over the miner's `sign`.
pub fn secret_request(
    operator: &SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    kind: &str,
    target: &str,
    seq: u64,
    plaintext: &[u8],
) -> Result<Value, String> {
    type K = X25519HkdfSha256;
    let recipient =
        <K as Kem>::PublicKey::from_bytes(&kem).map_err(|_| "the miner's kem key is invalid")?;
    let (enc, mut sender) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, K, _>(
        &OpModeS::Base,
        &recipient,
        SECRET,
        &mut rand_core::OsRng,
    )
    .map_err(|_| "HPKE setup failed")?;
    let ct = sender.seal(plaintext, b"").map_err(|_| "HPKE failed")?;
    let enc = enc.to_bytes();
    let digest = Sha256::new()
        .chain_update(SECRET)
        .chain_update([0])
        .chain_update(sign)
        .chain_update([kind.len() as u8])
        .chain_update(kind)
        .chain_update([target.len() as u8])
        .chain_update(target)
        .chain_update(seq.to_be_bytes())
        .chain_update(enc)
        .chain_update(&ct)
        .finalize();
    let sig = operator.sign(&digest).to_bytes();
    let (enc, ct, sig) = (hex::encode(enc), STANDARD.encode(ct), hex::encode(sig));
    Ok(json!({"kind":kind,"target":target,"seq":seq,"enc":enc,"ct":ct,"sig":sig}))
}

/// One answer of the operator API: its HTTP status, its body and the SHA-256 of the leaf
/// SubjectPublicKeyInfo of the TLS connection that carried it (T §14 step 3).
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    pub spki_sha256: Option<[u8; 32]>,
}

/// T §9: the operator API at `api`; `body` is a JSON request body, without one the request is a
/// `GET`.
#[async_trait]
pub trait OperatorApi: Send + Sync {
    /// Bind subsequent requests to the verified key before sending HTTP data.
    /// In-memory transports may rely on the additional answer check.
    fn pinned(&self, _pin: [u8; 32]) -> Result<Option<Arc<dyn OperatorApi>>, String> {
        Ok(None)
    }

    async fn request(
        &self,
        api: SocketAddr,
        method: http::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String>;
}

/// T §9.3: the read of the evidence, a `POST` that changes nothing.
const ATTEST: &str = "/v1/attest";

/// The HTTPS client of a machine with the attested TLS key `pin`, or of one with any key.
fn machine_client(pin: Option<[u8; 32]>) -> Result<reqwest::Client, String> {
    let client = crate::https_client()
        .use_preconfigured_tls(client_config(pin)?)
        .tls_info(true)
        .build();
    client.map_err(|_| "cannot build the HTTPS client".into())
}

/// The operator API over HTTPS at the machine's address (T §8.1, §9), which reports
/// the leaf key of each connection.
pub struct Https(reqwest::Client, Arc<AtomicBool>);

pub(crate) const REPLACED: &str = "the miner TLS key changed";
pub(crate) const REGISTERED: &str = "another miner is registered for this wallet";

/// Whether `reason` says that the miner was replaced.
pub(crate) fn replaced(reason: &str) -> bool {
    [REPLACED, REGISTERED].contains(&reason)
}

impl Https {
    pub fn new() -> Result<Self, String> {
        Ok(Self(machine_client(None)?, Arc::default()))
    }
}

#[async_trait]
impl OperatorApi for Https {
    fn pinned(&self, pin: [u8; 32]) -> Result<Option<Arc<dyn OperatorApi>>, String> {
        let changed = Arc::new(AtomicBool::new(false));
        let client = crate::https_client()
            .tls_info(true)
            .use_preconfigured_tls(tee_miner_provider_api::attested_tls::watched_client_config(
                pin,
                changed.clone(),
            )?)
            .build()
            .map_err(|_| "cannot build the pinned HTTPS client")?;
        Ok(Some(Arc::new(Self(client, changed))))
    }

    async fn request(
        &self,
        api: SocketAddr,
        method: http::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String> {
        let url = format!("https://{api}{path}");
        let request = self.0.request(method, &url);
        let request = match body {
            Some(body) => request.json(body),
            None => request,
        };
        if self.1.load(Ordering::Acquire) {
            return Err(REPLACED.into());
        }
        let response = request.send().await;
        if self.1.load(Ordering::Acquire) {
            return Err(REPLACED.into());
        }
        let response = response.map_err(|_| format!("{url} is unavailable"))?;
        let spki_sha256 = response
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(reqwest::tls::TlsInfo::peer_certificate)
            .and_then(spki_sha256);
        let status = response.status().as_u16();
        let body = response.bytes().await;
        let body = body.map_err(|_| format!("{url} broke off"))?.to_vec();
        Ok(Answer {
            status,
            body,
            spki_sha256,
        })
    }
}

/// The operator API of a miner that the owner bound (T §9.2, §14).
pub struct Operator {
    client: reqwest::Client,
    key: SigningKey,
    sign: [u8; 32],
    kem: [u8; 32],
    seq: AtomicU64,
}

impl Operator {
    /// `key` is the operator key of the owner binding; `sign`, `kem` and `tls_spki_sha256` are the
    /// miner's keys in its verified manifest (T §14 step 3); `seq` is the first secret number above
    /// the miner's `last_seq` (T §9.4).
    pub fn new(
        key: SigningKey,
        sign: [u8; 32],
        kem: [u8; 32],
        tls_spki_sha256: [u8; 32],
        seq: u64,
    ) -> Result<Self, String> {
        Ok(Self {
            client: machine_client(Some(tls_spki_sha256))?,
            key,
            sign,
            kem,
            seq: AtomicU64::new(seq),
        })
    }

    /// The status and the body of the answer of the operator API at the machine's address.
    async fn post(
        &self,
        api: SocketAddr,
        path: &str,
        body: &Value,
    ) -> Result<(StatusCode, Vec<u8>), Failure> {
        let url = format!("https://{api}{path}");
        let response = self.client.post(&url).json(body).send().await;
        let response = response.map_err(|_| Failure::Transient(format!("{url} is unavailable")))?;
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map_err(|_| Failure::Transient(format!("{url} broke off")))?;
        Ok((status, body.to_vec()))
    }
}

/// T §9.3: the evidence of a `200`, or `None` while the miner answers `503 not_ready`.
pub(crate) fn attested(status: StatusCode, body: &[u8]) -> Result<Option<Value>, Failure> {
    if status == StatusCode::OK {
        let evidence = serde_json::from_slice(body)
            .map_err(|_| Failure::Transient("the evidence is not JSON".into()))?;
        return Ok(Some(evidence));
    }
    let error: Value = serde_json::from_slice(body).unwrap_or_default();
    if status == StatusCode::SERVICE_UNAVAILABLE && error["error"]["code"] == NOT_READY {
        return Ok(None);
    }
    let text = format!("POST /v1/attest answered {status}");
    Err(Failure::of(status, text))
}

#[async_trait]
impl Miner for Operator {
    async fn attest(&self, api: SocketAddr, nonce: [u8; 32]) -> Result<Option<Value>, Failure> {
        let body = json!({"nonce":hex::encode(nonce)});
        let (status, body) = self.post(api, ATTEST, &body).await?;
        attested(status, &body)
    }

    async fn config(&self, api: SocketAddr, config: &[u8]) -> Result<(), Failure> {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let request = config_request(&self.key, self.sign, self.kem, seq, config)?;
        match self.post(api, "/v1/secrets", &request).await? {
            (StatusCode::OK, _) => Ok(()),
            (status, _) => {
                let text = format!("POST /v1/secrets answered {status}");
                Err(Failure::of(status, text))
            }
        }
    }
}

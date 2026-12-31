#![doc = include_str!("../README.md")]
//!
//! ## Internals
//!
//! The buyer client of market 5.9 (`TEE_Market.md` C0-C11): its rules, the one `Buyer` that
//! reaches the chain through `Wallet`, and the SDK facade `sdk::Client` over it. The market run
//! and the GOSH Sandbox test buyer (GOSH Sandbox §5 "Optional native inference policy and
//! wallet") use it too.

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeR,
    Serializable,
};
use num_bigint::{BigInt, BigUint};
use rand_core::RngCore;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sandbox_records::protected::AppraisalTime;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{btree_map::Entry, BTreeMap, BTreeSet},
    fs,
    future::Future,
    io::{self, Write},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
    time::{Duration, Instant},
};
use tee_confidential_verify::release_profile;
use tee_market_api::{
    book_call_funding, economics, method, BookState, Decode, Encode, Rates, ReclaimArgs,
    StreamTerms, Tmu5,
};
use tee_miner_provider_api::{
    endpoint::canonical_endpoint, form, sale::Sale, seller_config::valid_address,
};
use tee_seller::{
    k1, method_id,
    stream_opening::{ExtendedStream, S1_FIELD},
    Event, Fees,
};
use tokio::sync::{watch, Notify};

pub mod evidence;
#[cfg(test)]
mod evidence_bridge_tests;
#[cfg(test)]
mod evidence_tests;
pub mod network;
pub mod sdk;
#[cfg(test)]
mod sdk_tests;
mod usage;

/// T §10.11: the HPKE info of a deal's handover.
pub fn handover_info(stream: &[u8; 64]) -> Vec<u8> {
    let mut info = b"tee-market/v1/handover\0".to_vec();
    info.extend_from_slice(stream);
    info
}

/// C2: the fresh one-time keys of one deal.
#[derive(Clone)]
pub struct Keys {
    pub sign: SigningKey,
    pub box_secret: <X25519HkdfSha256 as Kem>::PrivateKey,
    pub box_public: [u8; 32],
}

impl Keys {
    pub fn fresh() -> Self {
        let (box_secret, box_public) = X25519HkdfSha256::gen_keypair(&mut rand_core::OsRng);
        Self {
            sign: SigningKey::generate(&mut rand_core::OsRng),
            box_secret,
            box_public: box_public.to_bytes().into(),
        }
    }
}

/// What the buyer keeps of its deal: the stream and, as C2 checked them, its keys and model.
pub struct Deal {
    pub stream: [u8; 64],
    pub model: String,
    pub miner: [u8; 32],
    pub tls_spki_sha256: [u8; 32],
    pub keys: Keys,
}

/// The fields of a request certificate (T §12.3) that follow its keys and hashes.
pub use tee_market_api::Tmu5 as Certificate;
use tee_miner_provider_api::endpoint::market_model;
use tee_miner_provider_api::prices::{key, kind, PriceList as _};

pub fn field(value: &Value, name: &str) -> Vec<u8> {
    hex::decode(value[name].as_str().unwrap_or_default()).unwrap_or_default()
}

pub fn signed_by(key: &[u8; 32], message: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (VerifyingKey::from_bytes(key), Signature::from_slice(sig)) else {
        return false;
    };
    key.verify_strict(&Sha256::digest(message), &sig).is_ok()
}

impl Deal {
    /// C2: the endpoint that the deal's `tee.stream.handover` gives this buyer.
    pub fn endpoint(&self, handover: &Value) -> Result<String, &'static str> {
        let [enc, ciphertext, sig] = ["enc", "ciphertext", "miner_sig"].map(|f| field(handover, f));
        let info = handover_info(&self.stream);
        if !signed_by(&self.miner, &[&info[..], &enc, &ciphertext].concat(), &sig) {
            return Err("signature");
        }
        if enc == [0; 32] && ciphertext == [0; 16] {
            return Err("void");
        }
        let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc).map_err(|_| "enc")?;
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &self.keys.box_secret,
            &enc,
            &info,
        )
        .and_then(|mut receiver| receiver.open(&ciphertext, b""))
        .map_err(|_| "ciphertext")
        .and_then(|address| endpoint(&address).ok_or("endpoint"))
    }
    /// G2: the one signature of all the deal's requests.
    pub fn signature(&self) -> String {
        let preimage = [b"tee-market/v1/request\0".as_slice(), &self.stream].concat();
        hex::encode(self.keys.sign.sign(&Sha256::digest(preimage)).to_bytes())
    }
    /// C3: request `n` to the deal's endpoint; the caller adds the body.
    pub fn request(&self, client: &reqwest::Client, at: &str, n: u64) -> reqwest::RequestBuilder {
        self.request_to(client, at, n, "/chat/completions")
    }
    fn request_to(
        &self,
        client: &reqwest::Client,
        at: &str,
        n: u64,
        path: &str,
    ) -> reqwest::RequestBuilder {
        client
            .post(format!("https://{at}/v1{path}"))
            .header("Tee-Deal", hex::encode(self.stream))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", self.signature())
    }
    /// C3: request `n` for an operation beside chat. Its answer is there with the head, because its
    /// body can be a whole file.
    pub async fn operation(
        &self,
        client: &reqwest::Client,
        at: &str,
        n: u64,
        operation: &Operation,
    ) -> Answer {
        let request = self
            .request_to(client, at, n, &operation.path)
            .header("content-type", &operation.content_type)
            .body(operation.body.clone());
        match request.send().await {
            Ok(response) if response.status() == 200 => Answer::Tokens(Vec::new(), response),
            Ok(response) => {
                let status = response.status().as_u16();
                Answer::Error(status, response.json().await.unwrap_or_default())
            }
            Err(error) if unread(&error) => unread_answer(),
            Err(_) => Answer::Nothing,
        }
    }
    /// The certificate of request `n`, checked as the stream contract checks it (S2, S4).
    pub fn certificate(&self, n: u64, cert: &Value) -> Result<Certificate, &'static str> {
        let preimage = field(cert, "preimage");
        let fields = Tmu5::parse(&preimage).ok_or("preimage")?;
        if fields.miner_pubkey != self.miner
            || !signed_by(&self.miner, &preimage, &field(cert, "sig"))
        {
            return Err("signature");
        }
        let context = [
            b"tee-market/v1/context\0".as_slice(),
            &self.stream,
            &n.to_be_bytes(),
        ]
        .concat();
        if fields.context != Sha256::digest(context)[..] {
            return Err("context");
        }
        if fields.model_hash != Sha256::digest(&self.model)[..] {
            return Err("model");
        }
        match fields.status {
            1 | 3..=6 => Ok(fields),
            _ => Err("status"),
        }
    }
    /// C5: the refusal or busy certificate of an error body or of a terminal stream error.
    pub fn refusal(&self, n: u64, error: &Value) -> Result<Certificate, &'static str> {
        let cert = self.certificate(n, &error["error"]["metadata"]["certificate"])?;
        matches!(cert.status, 3..=5).then_some(cert).ok_or("status")
    }
    /// C4: what the answer of request `n` does to its session, none after the first token.
    pub fn after(&self, n: u64, answer: &Answer) -> Option<Next> {
        let (status, cert) = match answer {
            Answer::Tokens(..) => return None,
            Answer::Nothing => return Some(Next::Move),
            Answer::Error(status, error) => (*status, self.refusal(n, error)),
        };
        // A terminal stream error counts by the code of its certificate.
        let code = cert.as_ref().map_or(status, |cert| match status {
            200 => cert.code,
            status => status,
        });
        Some(match code {
            410 if cert.is_err() => Next::NewDeal,
            429 | 500.. => Next::Move,
            code if cert.is_ok() && failed(4, code) => Next::Move,
            _ => Next::Application,
        })
    }
}

/// C0: a request beside chat, as the provider documents it.
#[derive(Clone, Debug)]
pub struct Operation {
    /// The path under the provider's base URL, such as `/images/generations`.
    pub path: String,
    /// `application/json`, or `multipart/form-data` with its boundary.
    pub content_type: String,
    /// The body; it names the model by its market identifier.
    pub body: Vec<u8>,
}

/// C4: an answer up to its first token.
#[derive(Debug)]
pub enum Answer {
    /// What came with the first token; the rest is still to be read.
    Tokens(Vec<u8>, reqwest::Response),
    /// The status and the body of an error answer, or 200 and the terminal error of a stream; the
    /// client's own `503` when the seller took no connection (P9).
    Error(u16, Value),
    /// A connection that broke before the first token, or a deal that was over before it.
    Nothing,
}

/// C4: what an answer does to the session of its call.
#[derive(Debug, PartialEq)]
pub enum Next {
    /// To another seller.
    Move,
    /// C7: to a new deal as a new session.
    NewDeal,
    /// The error goes to the application and the deal stays open.
    Application,
}

/// C4: the answer up to its first token, unless `over` comes first.
pub async fn first_token(
    request: reqwest::RequestBuilder,
    over: impl std::future::Future<Output = ()>,
) -> Answer {
    let mut refused = false;
    let sent = request.send();
    let sent = async {
        let sent = sent.await;
        refused = sent.as_ref().is_err_and(unread);
        sent.ok()
    };
    match answer_of(sent, over).await {
        Answer::Nothing if refused => unread_answer(),
        answer => answer,
    }
}

/// P9: whether `error` proves that the seller read no request: there was no connection, it closed
/// before the request went out, or the seller refused the deal's key in the handshake. In TLS 1.3
/// this refusal can come after the request went out.
fn unread(error: &reqwest::Error) -> bool {
    use rustls::{AlertDescription, Error::AlertReceived};
    let alert = |cause: &(dyn std::error::Error + 'static)| {
        let cause = cause.downcast_ref::<io::Error>()?.get_ref()?;
        cause.downcast_ref::<rustls::Error>().cloned()
    };
    let refused = Some(AlertReceived(AlertDescription::AccessDenied));
    let unsent = |cause: &(dyn std::error::Error + 'static)| {
        let cause = cause.downcast_ref::<hyper::Error>();
        cause.is_some_and(hyper::Error::is_canceled)
    };
    let mut causes = std::iter::successors(std::error::Error::source(error), |e| e.source());
    error.is_connect() || causes.any(|cause| unsent(cause) || alert(cause) == refused)
}

/// C4, C10: a request that no seller read is over like one with the seller's own `503` (P14).
fn unread_answer() -> Answer {
    let message = "the seller took no connection and read no request";
    let error = json!({"error":{"code":"not_ready","message":message}});
    Answer::Error(503, error)
}

/// C4: the answer of the response that `send` brings, up to its first token, unless `over` comes
/// first.
pub async fn answer_of(
    send: impl std::future::Future<Output = Option<reqwest::Response>>,
    over: impl std::future::Future<Output = ()>,
) -> Answer {
    let answer = async {
        let mut response = send.await?;
        let status = response.status().as_u16();
        if status != 200 {
            let body = response.json().await.unwrap_or_default();
            return Some(Answer::Error(status, body));
        }
        let mut read = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            read.extend_from_slice(&chunk);
            if events(&read).any(|event| content(&event)) {
                return Some(Answer::Tokens(read, response));
            }
        }
        Some(Answer::Error(status, terminal_error(&read)?))
    };
    let answer = tokio::select! {
        answer = answer => answer,
        () = over => None,
    };
    answer.unwrap_or(Answer::Nothing)
}

/// C4: one call of a session. A move excludes the offer that failed.
pub async fn call<'a, T, F: std::future::Future<Output = (T, Option<Next>)>>(
    mut offers: Vec<&'a Offer>,
    choose: impl Fn(&[&'a Offer]) -> Option<&'a Offer>,
    send: impl Fn(&'a Offer) -> F,
) -> Option<(T, Option<Next>)> {
    let mut last = None;
    while let Some(offer) = choose(&offers) {
        let (answer, next) = send(offer).await;
        if next != Some(Next::Move) {
            return Some((answer, next));
        }
        last = Some((answer, next));
        offers.retain(|other| {
            other.seller_wallet != offer.seller_wallet || other.provider != offer.provider
        });
    }
    last
}

/// C2, T §10.11: ASCII `<host>:<port>` of at most 283 bytes, with the host and the port of P2.
pub fn endpoint(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    valid_address(text).then(|| text.to_owned())
}

pub fn events(stream: &[u8]) -> impl Iterator<Item = Value> + '_ {
    stream
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice(line.strip_prefix(b"data: ")?).ok())
}

/// T §11.2: text, reasoning or a part of a function call.
pub fn content(event: &Value) -> bool {
    let choices = event["choices"].as_array();
    choices.is_some_and(|all| {
        all.iter()
            .any(|choice| tee_miner_provider_api::is_content(&choice["delta"]))
    })
}

/// The text of a Chat Completions message or delta without its reasoning: the content, which some
/// providers send as a list of parts, and the text of a refusal.
pub fn text(message: &Value) -> String {
    let content = &message["content"];
    let parts = content.as_array().into_iter().flatten();
    std::iter::once(content)
        .chain(parts.map(|part| &part["text"]))
        .chain([&message["refusal"]])
        .filter_map(Value::as_str)
        .collect()
}

/// T §10.6 step 11: the terminal error of a stream that ended with one.
pub fn terminal_error(stream: &[u8]) -> Option<Value> {
    events(stream)
        .filter(|event| event["error"].is_object())
        .last()
}

/// C3: TLS 1.3 to the server that holds the deal's TLS key, and to no other.
#[derive(Debug)]
pub struct Pinned {
    pub tls_spki_sha256: [u8; 32],
    pub algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match x509_parser::parse_x509_certificate(leaf) {
            Ok((_, leaf)) if Sha256::digest(leaf.public_key().raw)[..] == self.tls_spki_sha256 => {
                Ok(ServerCertVerified::assertion())
            }
            _ => Err(rustls::CertificateError::ApplicationVerificationFailure.into()),
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        leaf: &CertificateDer<'_>,
        sig: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, leaf, sig, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// C3, P9: the TLS 1.3 client configuration that is pinned to `tls_spki_sha256` and proves the
/// deal's one-time `key`.
pub fn tls(tls_spki_sha256: [u8; 32], key: &SigningKey) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            tls_spki_sha256,
            algorithms,
        }));
    let mut tls = tee_seller::client_key::proving(tls, key);
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls
}

pub fn client(tls_spki_sha256: [u8; 32], key: &SigningKey) -> reqwest::Client {
    let tls = tls(tls_spki_sha256, key);
    tee_miner_provider_api::watched_client()
        .no_proxy()
        .https_only(true)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .use_preconfigured_tls(tls)
        .build()
        .unwrap()
}

// Reader annotation from the Book account, never an input of an event.
const NATIVE_SLOTS: &str = "native_remaining_slots";

/// C1: the fields of a `tee.offer.stored` event that the choice uses.
#[derive(Clone)]
pub struct Offer {
    pub seller_wallet: [u8; 64],
    pub miner_pubkey: [u8; 32],
    pub tls_spki_sha256: [u8; 32],
    /// G3: its prices; the last ones of tokens end at the offered context length.
    pub rates: Rates,
    /// G12: the text whose hash is in the rates: how each price is counted.
    pub text: Vec<u8>,
    /// C1: what the call in hand costs here beside its tokens.
    pub ordered: u128,
    pub provider: String,
    pub signed_at: u64,
    pub expires_at: u64,
    /// X6, X11: the protected listing of the offer; none for an ordinary one.
    pub protected: Option<Arc<evidence::Listing>>,
}

/// M G12: an offer is the seller wallet's offer of one endpoint, which the compact events name by
/// its SHA-256.
pub type OfferId = ([u8; 64], [u8; 32]);
pub type OfferByStream = BTreeMap<[u8; 64], OfferId>;
pub type OfferFailure = ([u8; 64], OfferId, u64);
/// A policy's admission of an offer of a model for a call's body.
pub type Allow = Arc<dyn Fn(&str, &Offer, &Value) -> bool + Send + Sync>;

/// M G12: SHA-256 of the exact canonical endpoint, the compact provider reference.
pub fn digest(url: &str) -> [u8; 32] {
    Sha256::digest(url.as_bytes()).into()
}

/// C1: the exact DNS origin of a canonical endpoint (T §4) for a buyer's filter by origin:
/// `https://`, its host and its port unless the default. The canonical spelling is unique, so
/// equal origins are an equal host and port, never a substring or suffix; none for any other URL.
pub fn origin(url: &str) -> Option<&str> {
    let host = url.strip_prefix("https://")?;
    let end = host.find('/').map_or(url.len(), |at| at + "https://".len());
    canonical_endpoint(url).then(|| &url[..end])
}

impl Offer {
    /// C1, B2: the offer of a `tee.offer.stored` event with the exact endpoint of its
    /// `tee.offer.endpoint` and its protected listing; none unless the endpoint is the one that the
    /// event names by its digest.
    pub fn stored(data: &Value) -> Option<Self> {
        let (seller_wallet, reference) = offer_id(data)?;
        let provider = data["endpoint"].as_str()?.to_owned();
        (digest(&provider) == reference).then_some(())?;
        let list = field(data, "list");
        let mut reader = tee_market_api::Reader::new(&list);
        let rates: Rates = reader.get().ok()?;
        let text = reader.bytes(reader.remaining()).ok()?.to_vec();
        (field(data, "rates_sha256") == Sha256::digest(rates.to_bytes())[..]).then_some(())?;
        (rates.text_sha256 == Sha256::digest(&text)[..]).then_some(())?;
        Some(Offer {
            seller_wallet,
            miner_pubkey: field(data, "miner_pubkey").try_into().ok()?,
            tls_spki_sha256: field(data, "tls_spki_sha256").try_into().ok()?,
            rates,
            text,
            ordered: 0,
            provider,
            signed_at: data["signed_at"].as_u64()?,
            expires_at: data["expires_at"].as_u64()?,
            protected: evidence::listing(&data["protected"])?.map(Arc::new),
        })
    }

    pub fn id(&self) -> OfferId {
        (self.seller_wallet, digest(&self.provider))
    }
    /// C1: what the call with `body`, or the `operation` in its place, costs here beside its
    /// tokens; none if this offer does not sell it.
    fn ordered(&self, body: &Value, operation: Option<&Operation>) -> Option<u128> {
        let path = operation.map(|operation| operation.path.as_str());
        let tokens = Sale::only_tokens(&self.rates);
        if tokens && path.is_none_or(|path| form::TOKENS.op.iter().any(|op| op == path)) {
            return Some(0);
        }
        let sale = Sale::read(&self.rates.to_bytes(), &self.text)?;
        // A listing without a request.
        if operation.is_none() && body.is_null() {
            return Some(0);
        }
        sale.sells(path).then_some(())?;
        match operation {
            Some(operation) => sale.ordered_in(&operation.content_type, &operation.body),
            None => sale.ordered(&sale.asked_of(body)),
        }
    }
    /// C1: whether the offer that its book stored, so with a valid G10 signature (B1), is a candidate
    /// at `now`: unexpired and of a canonical endpoint; no network list admits or excludes an
    /// endpoint.
    pub fn candidate(&self, now: u64) -> bool {
        self.expires_at > now && canonical_endpoint(&self.provider)
    }
}

/// §2, "failure", and C1 item 1: whether a `tee.request.closed` event is a failure of its seller.
pub fn failed(status: u8, code: u16) -> bool {
    const SETUP: [u16; 11] = [401, 402, 404, 405, 408, 410, 421, 423, 424, 426, 498];
    status == 5 || status == 4 && (code / 100 == 5 || SETUP.contains(&code))
}

/// G3: the most that the tokens of a request can cost; a `max_tokens` above the context length,
/// which the seller refuses (`413`), counts as none. Work that is not priced by tokens has none.
pub fn reserve(rates: &Rates, max_tokens: Option<u32>) -> u128 {
    if rates.method() != Some(0) {
        return 0;
    }
    let length = rates.context_length();
    let max = max_tokens.filter(|m| *m <= length);
    rates.highest(length, max).expect("a bound in the context")
}

/// G3: without a token line the buyer brings the price of the requested units.
fn deposit(rates: &Rates, ordered: u128) -> Option<u128> {
    let price = rates.reserve(None)?;
    Some(if rates.lines.iter().any(|line| line.key().is_token()) {
        price
    } else {
        ordered
    })
}

/// C10: the count of a deal's free money (G8).
pub struct Money {
    pub rates: Rates,
    pub commission_bp: u32,
    /// G8: the native funding of a positive seller payout.
    pub payout_fee: u128,
    /// G8, S3: what the deal pays for the Book's report of one request.
    pub invoice_report: u128,
    /// X1, G8: the deal Stream's actual native balance at the authenticated read.
    pub balance: u128,
    pub manual_limit: Option<u128>,
    /// G3: what the dearest call of the deal's model costs beside its tokens.
    pub ordered: u128,
    pub fundings: u128,
    /// The costs of the buyer's admitted requests that have no terminal outcome.
    pub open: BTreeMap<u64, u128>,
    /// The funding of the `order` or of the last `next` came, and the deal is not closing.
    pub ready: bool,
}

impl Money {
    /// G8: the count of a deal with these `rates` and `commission_bp`; the deal's times fund no
    /// reserve.
    pub fn new(rates: Rates, commission_bp: u64, fees: &Fees) -> Self {
        let invoice_report = fees.report(&rates, 1, false);
        Money {
            rates,
            commission_bp: u32::try_from(commission_bp).unwrap_or(u32::MAX),
            payout_fee: fees.payout,
            invoice_report,
            balance: 0,
            manual_limit: None,
            ordered: 0,
            fundings: 0,
            open: BTreeMap::new(),
            ready: false,
        }
    }
    pub fn commission(&self, amount: u128) -> u128 {
        let bp = u128::from(self.commission_bp);
        let remainder = ((amount % 10_000) * bp).div_ceil(10_000);
        (amount / 10_000)
            .saturating_mul(bp)
            .saturating_add(remainder)
    }
    /// G8, S3: the G3 reserve, commission, required report and any seller payout.
    /// Work delivery is per epoch (S10), not per request.
    pub fn cost(&self, max_tokens: Option<u32>) -> u128 {
        self.checked_cost(max_tokens).unwrap_or(u128::MAX)
    }

    fn checked_cost(&self, max_tokens: Option<u32>) -> Option<u128> {
        let reserve = reserve(&self.rates, max_tokens).checked_add(self.ordered)?;
        self.funding(reserve)
    }

    fn funding(&self, reserve: u128) -> Option<u128> {
        let payout = if reserve > 0 { self.payout_fee } else { 0 };
        reserve
            .checked_add(self.commission(reserve))?
            .checked_add(payout)?
            .checked_add(self.invoice_report)
    }
    /// An event of the deal.
    pub fn event(&mut self, name: &str, data: &Value) {
        match name {
            "tee.stream.funded" => {
                self.fundings += 1;
                self.ready = true;
            }
            // G8: a closed request's payment is in the Stream's native balance.
            "tee.request.closed" => {
                if let Some(n) = data["n"].as_u64() {
                    self.open.remove(&n);
                }
            }
            "tee.stream.closing" => self.ready = false,
            _ => {}
        }
    }
    /// B6: acceptance at the Stream can precede (or outlive) publication
    /// by the Book. Only set bits prove inclusion. The replay floor also
    /// advances over holes and cannot certify a payment or usage.
    fn reconcile_usage(&mut self, stream: &tee_market_api::StreamState) {
        self.open
            .retain(|&n, _| !(stream.in_window(n) && stream.is_closed(n)));
    }

    /// G8, S3: actual balance less the closing reserve and unsettled exposure.
    fn exact_free(&self) -> BigInt {
        let start = BigInt::from(self.balance) - economics::invoice_keep();
        let start = match self.manual_limit {
            Some(limit) => start.min(limit.into()),
            None => start,
        };
        self.open.values().fold(start, |free, cost| free - cost)
    }

    /// The free balance, clamped to the reporting range of i128.
    pub fn free(&self) -> i128 {
        let free = self.exact_free();
        i128::try_from(&free).unwrap_or_else(|_| {
            if free.sign() == num_bigint::Sign::Minus {
                i128::MIN
            } else {
                i128::MAX
            }
        })
    }

    /// The deal money of the `next` (#20) that the deal needs now.
    pub fn top_up(&mut self) -> Option<u128> {
        if !self.ready {
            return None;
        }
        let free = self.exact_free();
        if free >= BigInt::from(self.checked_cost(None)?) {
            return None;
        }
        let target = self.funding(deposit(&self.rates, self.ordered)?)?;
        let amount = u128::try_from(BigInt::from(target) - free).ok()?;
        if amount == 0 {
            return None;
        }
        self.ready = false;
        Some(amount)
    }
}

/// K1: the pricing methods of the models on the buyer's `disk`.
fn read_methods(disk: &Path) -> BTreeMap<String, u64> {
    let text = fs::read(disk.join("methods.json"));
    text.map_or_else(
        |_| BTreeMap::new(),
        |text| serde_json::from_slice(&text).expect("the buyer's own file"),
    )
}

fn write_methods(disk: &Path, methods: &BTreeMap<String, u64>) -> io::Result<()> {
    write_record(&disk.join("methods.json"), &json!(methods))
}

/// C9: what the buyer client keeps of a deal on its disk.
#[derive(Clone)]
pub struct Kept {
    pub keys: Keys,
    /// C7: the session key and the model of its calls.
    pub session: String,
    pub model: String,
    /// The deal's stream once it passed C2 and until it is closed (C6); a record without it is of
    /// a deal never to be used.
    pub stream: Option<[u8; 64]>,
    /// The next request number.
    pub next: u64,
    /// C10: distinct requests whose terminal outcomes have yet to be observed.
    pub exposure: BTreeMap<u64, u128>,
    /// An explicit purchase's direct selection and manual funding; none for a C7 session.
    pub purchase: Option<(bool, bool)>,
    /// G11, C10: the funding count at the deal's pending `next` and that send's ingress nonce;
    /// a restart still waits for its outcome.
    pub topped: Option<(u128, Option<u64>)>,
}

impl Kept {
    pub fn file(&self, disk: &Path) -> std::path::PathBuf {
        Self::file_of(disk, &self.keys.sign.verifying_key().to_bytes())
    }

    fn file_of(disk: &Path, sign: &[u8; 32]) -> PathBuf {
        disk.join(hex::encode(sign))
    }

    pub fn write(&self, disk: &Path) {
        let mut kept = json!({"version":1,"sign":hex::encode(self.keys.sign.to_bytes()),
            "box":hex::encode(self.keys.box_secret.to_bytes()),"session":self.session,"model":self.model,
            "stream":self.stream.map(hex::encode),"next":self.next});
        if !self.exposure.is_empty() {
            kept["exposure"] = json!(self
                .exposure
                .iter()
                .map(|(n, cost)| { (*n, cost.to_string()) })
                .collect::<Vec<_>>());
        }
        if let Some((direct, manual)) = self.purchase {
            kept["purchase"] = json!([direct, manual]);
        }
        if let Some((fundings, nonce)) = self.topped {
            kept["topped"] = json!([fundings.to_string(), nonce]);
        }
        write_record(&self.file(disk), &kept).expect("cannot persist buyer deal");
    }

    /// The next request number, with its successor on disk. Zero means numbering is exhausted.
    pub fn number(&mut self, disk: &Path) -> u64 {
        let n = self.next;
        if let Some(next) = n.checked_add(1).filter(|_| n != 0) {
            self.next = next;
            self.write(disk);
            n
        } else {
            0
        }
    }

    fn admit(&mut self, disk: &Path, cost: u128) -> Option<u64> {
        let n = self.next;
        self.next = n.checked_add(1).filter(|_| n != 0)?;
        self.exposure.insert(n, cost);
        self.write(disk);
        Some(n)
    }
    /// The deal ended (S5).
    pub fn delete(&self, disk: &Path) {
        fs::remove_file(self.file(disk)).unwrap();
    }
    /// The deals on the disk, as a restart reads them.
    pub fn read(disk: &Path) -> Vec<Self> {
        Self::read_beside(disk).unwrap()
    }

    /// `read` beside the client that deletes a deal when it ends.
    fn read_beside(disk: &Path) -> io::Result<Vec<Self>> {
        let mut all = Vec::new();
        for file in fs::read_dir(disk)? {
            let path = file?.path();
            if path.extension().is_some() {
                continue;
            }
            match fs::read(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                kept => all.push(Self::parse(&kept?)),
            }
        }
        Ok(all)
    }

    fn parse(kept: &[u8]) -> Self {
        let kept: Value = serde_json::from_slice(kept).unwrap();
        let box_secret =
            <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&field(&kept, "box")).unwrap();
        Self {
            keys: Keys {
                sign: SigningKey::from_bytes(&field(&kept, "sign").try_into().unwrap()),
                box_public: X25519HkdfSha256::sk_to_pk(&box_secret).to_bytes().into(),
                box_secret,
            },
            session: kept["session"].as_str().unwrap().into(),
            model: kept["model"].as_str().unwrap().into(),
            stream: field(&kept, "stream").try_into().ok(),
            next: kept["next"].as_u64().unwrap(),
            exposure: kept["exposure"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|entry| {
                    (
                        entry[0].as_u64().unwrap(),
                        entry[1].as_str().unwrap().parse().unwrap(),
                    )
                })
                .collect(),
            purchase: kept["purchase"]
                .as_array()
                .map(|mode| (mode[0] == true, mode[1] == true)),
            topped: kept["topped"].as_array().map(|topped| {
                let fundings = topped[0].as_str().unwrap().parse().unwrap();
                (fundings, topped[1].as_u64())
            }),
        }
    }
}

/// The state directory, opened to lock it and to make its new names durable. Windows opens no
/// directory: there a file in it takes the lock, and the journal of NTFS keeps the names.
fn open_directory(path: &Path) -> io::Result<fs::File> {
    if cfg!(windows) {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        return options.open(path.join("state.lock"));
    }
    fs::File::open(path)
}

/// Only the user reads the file that `options` creates. On Windows it has the access rights of its
/// directory, which the user's own profile gives to that user alone.
pub(crate) fn private(options: &mut fs::OpenOptions) {
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(options, 0o600);
    #[cfg(not(unix))]
    let _ = options;
}

fn write_record(path: &Path, record: &Value) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("buyer record has no parent"))?;
    // Startup takes the same lock before removing abandoned temporary files.
    let directory = open_directory(directory)?;
    directory.lock()?;
    let mut suffix = [0; 16];
    rand_core::OsRng.fill_bytes(&mut suffix);
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.new", hex::encode(suffix)));
    let new = PathBuf::from(temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    private(&mut options);
    let mut file = options.open(&new)?;
    let result = file
        .write_all(record.to_string().as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&new, path))
        .and_then(|()| sync_record_directory(&directory));
    if result.is_err() {
        let _ = fs::remove_file(new);
    }
    result
}

#[cfg(test)]
thread_local! {
    static RECORD_DIRECTORY_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn sync_record_directory(directory: &fs::File) -> io::Result<()> {
    directory.sync_all()?;
    #[cfg(test)]
    RECORD_DIRECTORY_SYNCS.with(|calls| calls.set(calls.get() + 1));
    Ok(())
}

fn remove_abandoned_records(disk: &Path) -> io::Result<()> {
    let hex_name = |name: &str, len| {
        name.len() == len
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    for file in fs::read_dir(disk)? {
        let file = file?;
        let name = file.file_name();
        let Some((base, suffix)) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".new"))
            .and_then(|name| name.rsplit_once('.'))
        else {
            continue;
        };
        let record = match base.split_once('.') {
            None => hex_name(base, 64),
            Some(("methods", "json")) => true,
            Some((id, "purchase")) => hex_name(id, 64),
            Some((id, "close" | "reclaim" | "minimum")) => hex_name(id, 128),
            Some((id, "record")) => id
                .split_once('-')
                .is_some_and(|(stream, n)| hex_name(stream, 128) && n.parse::<u64>().is_ok()),
            _ => false,
        };
        if record && hex_name(suffix, 32) && file.file_type()?.is_file() {
            fs::remove_file(file.path())?;
        }
    }
    Ok(())
}

/// C6, C7, C9: the purchase survives its Stream. Only an automatic purchase can
/// authorize a successor, and only the recorded successor can be recovered as live.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PurchaseState {
    /// An order of a session without a durable purchase: of a call (C7), or of `Client::buy` until
    /// the Book deployed its deal.
    Implicit(PendingOrder),
    Automatic {
        protected: bool,
        order: Option<PendingOrder>,
    },
    Revoked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PendingOrder {
    sign: [u8; 32],
    submitted: Option<([u8; 64], u64)>,
}

type AbandonedOrder = ([u8; 32], OfferId);

impl PurchaseState {
    fn file(disk: &Path, key: &Session) -> PathBuf {
        disk.join(hex::encode(digest(&json!(key).to_string())))
            .with_extension("purchase")
    }

    fn encoded(self) -> Value {
        if self == Self::Revoked {
            Value::Null
        } else {
            let protected = match self {
                Self::Automatic { protected, .. } => Some(protected),
                _ => None,
            };
            let order = self.pending();
            let sign = order.map(|order| hex::encode(order.sign));
            match order.and_then(|order| order.submitted) {
                Some((book, nonce)) => {
                    json!([protected, sign, {"book":hex::encode(book),"nonce":nonce}])
                }
                None => json!([protected, sign]),
            }
        }
    }

    fn pending(self) -> Option<PendingOrder> {
        match self {
            Self::Implicit(order) => Some(order),
            Self::Automatic { order, .. } => order,
            Self::Revoked => None,
        }
    }

    fn read(path: &Path) -> (Session, Option<Self>, Vec<AbandonedOrder>) {
        let record: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let key = serde_json::from_value(record["session"].clone()).unwrap();
        let state = &record["state"];
        let order = state[1].as_str().map(|sign| PendingOrder {
            sign: hex::decode(sign).unwrap().try_into().unwrap(),
            submitted: field(&state[2], "book")
                .try_into()
                .ok()
                .zip(state[2]["nonce"].as_u64()),
        });
        let state = match state[0].as_bool() {
            Some(protected) => Some(Self::Automatic { protected, order }),
            None if state.is_null() => record.get("state").map(|_| Self::Revoked),
            None => Some(Self::Implicit(order.unwrap())),
        };
        let avoid = record["avoid"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|entry| {
                (
                    field(entry, "sign").try_into().unwrap(),
                    (
                        field(entry, "seller").try_into().unwrap(),
                        field(entry, "provider").try_into().unwrap(),
                    ),
                )
            })
            .collect();
        (key, state, avoid)
    }
}

#[derive(Default)]
struct Recovery {
    keys: BTreeMap<[u8; 32], Kept>,
    seen: BTreeSet<Vec<u8>>,
    keyless: BTreeMap<([u8; 64], [u8; 64]), Vec<u8>>,
}

/// S5: anyone may end a deal later than this after the seller's last message to its stream.
pub const SELLER_SILENCE_S: u64 = 1200;
/// S5: the time of the seller's last message that the stream contract accepted, from the events of
/// the deal; before the first message it is the time of the opening. A report does not say whether
/// the seller's bill or this buyer's refusal (S4) made it, so each one counts: the close then comes
/// later, never too early.
fn seller_heard<'a>(events: impl Iterator<Item = &'a Event>) -> Option<u64> {
    let mut opened = false;
    events
        .filter_map(|event| match event.name.as_str() {
            "tee.stream.empty_invoice" => event.data["last_activity"].as_u64(),
            // The Init of the deal counts first, and the stream contract's first event has its time.
            "tee.stream.funded" if !std::mem::replace(&mut opened, true) => Some(event.block_time),
            "tee.stream.handover" | "tee.request.closed" => Some(event.block_time),
            _ => None,
        })
        .max()
}

/// C6, G11: the two native submissions owed by a retired Stream.
#[derive(Clone, Copy)]
struct Closing {
    book: [u8; 64],
    sent: [Option<CloseSubmission>; 2],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CloseSubmission {
    Sent(Sent),
    Rejected { nonce: u64, status: u32 },
}

impl Closing {
    fn file(disk: &Path, stream: [u8; 64]) -> PathBuf {
        disk.join(hex::encode(stream)).with_extension("close")
    }

    fn write(self, disk: &Path, stream: [u8; 64]) {
        let sent = self.sent.map(|entry| match entry {
            Some(CloseSubmission::Rejected { nonce, status }) => json!([nonce, status]),
            Some(CloseSubmission::Sent(sent)) => encode_submission(Some(sent)),
            None => Value::Null,
        });
        write_record(
            &Self::file(disk, stream),
            &json!({"book":hex::encode(self.book),"sent":sent}),
        )
        .expect("cannot persist buyer close");
    }

    /// `allocates`: the Wallet gives every dispatched message's nonce before dispatch (W1).
    fn read(disk: &Path, stream: [u8; 64], allocates: bool) -> Option<Self> {
        let record: Value =
            serde_json::from_slice(&fs::read(Self::file(disk, stream)).ok()?).ok()?;
        let sent = [0, 1].map(|i| {
            let entry = &record["sent"][i];
            if let (Some(nonce), Some(status)) = (entry[0].as_u64(), entry[1].as_u64()) {
                let status = u32::try_from(status).ok().filter(|status| *status != 0)?;
                Some(CloseSubmission::Rejected { nonce, status })
            } else {
                // W1: a reservation without an allocated nonce never went out.
                decode_submission(entry)
                    .filter(|sent| !allocates || *sent != Sent::Unknown(None))
                    .map(CloseSubmission::Sent)
            }
        });
        Some(Self {
            book: field(&record, "book").try_into().ok()?,
            sent,
        })
    }
}

fn encode_submission(sent: Option<Sent>) -> Value {
    match sent {
        None => Value::Null,
        Some(Sent::Refused) => json!(false),
        Some(Sent::Unknown(nonce)) => json!([nonce]),
    }
}

fn decode_submission(value: &Value) -> Option<Sent> {
    match value {
        Value::Bool(false) => Some(Sent::Refused),
        Value::Array(values) => Some(Sent::Unknown(values.first().and_then(Value::as_u64))),
        _ => None,
    }
}

/// B14, C6: the original reclaim submission for one failed Stream.
fn reclaim_file(disk: &Path, stream: [u8; 64]) -> PathBuf {
    disk.join(hex::encode(stream)).with_extension("reclaim")
}

fn read_reclaim(disk: &Path, stream: [u8; 64]) -> Option<([u8; 64], Sent, Option<u32>)> {
    let record: Value = serde_json::from_slice(&fs::read(reclaim_file(disk, stream)).ok()?).ok()?;
    Some((
        field(&record, "book").try_into().ok()?,
        decode_submission(&record["sent"])?,
        record["refusal"]
            .as_u64()
            .and_then(|code| u32::try_from(code).ok()),
    ))
}

/// The receiver reserve of the last reclaim for `stream`; a record of an earlier release has none.
fn reclaim_fuel(disk: &Path, stream: [u8; 64]) -> u128 {
    fs::read(reclaim_file(disk, stream))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|record| record["fuel"].as_str()?.parse().ok())
        .unwrap_or(tee_market_api::FUEL)
}

/// AVM `errors.md`: the destination of a message has no account.
const ACCOUNT_NOT_FOUND: u32 = 10;

/// The AVM status of a call that ran out of its receiver reserve.
const OUT_OF_FUEL: u32 = 31;

fn permanent_reclaim_refusal(status: u32) -> bool {
    use tee_market_api::status::{BAD_CERT, BAD_HANDOVER, CLOSED, MALFORMED, UNAUTHORIZED};
    matches!(
        status,
        CLOSED | MALFORMED | UNAUTHORIZED | BAD_CERT | BAD_HANDOVER | OUT_OF_FUEL
    )
}

/// C1: an exact non-negative fraction, numerator and positive denominator, so that equal values
/// compare equal and unequal ones unequal.
pub type Fraction = (BigUint, BigUint);

/// C1: the fraction `numerator / denominator`.
pub fn fraction(numerator: u128, denominator: u128) -> Fraction {
    (numerator.into(), denominator.into())
}

/// C1: the exact order of two fractions, by their cross products.
pub fn compare(a: &Fraction, b: &Fraction) -> std::cmp::Ordering {
    (&a.0 * &b.1).cmp(&(&b.0 * &a.1))
}

/// C1: the exact median of fractions; of an even number, the mean of the middle two.
pub fn median(values: impl Iterator<Item = Fraction>) -> Option<Fraction> {
    median_without(&sorted(values), None)
}

fn sorted(values: impl Iterator<Item = Fraction>) -> Vec<Fraction> {
    let mut values: Vec<Fraction> = values.collect();
    values.sort_by(compare);
    values
}

/// The median of `sorted` without one value equal to `own`, which is one of them.
fn median_without(sorted: &[Fraction], own: Option<&Fraction>) -> Option<Fraction> {
    let before = |own: &Fraction| sorted.partition_point(|value| compare(value, own).is_lt());
    let own = own.map_or(sorted.len(), before);
    let value = |n: usize| &sorted[n + usize::from(n >= own)];
    let left = sorted.len() - usize::from(own < sorted.len());
    Some(match left {
        0 => return None,
        n if n % 2 == 0 => {
            let ((a, b), (c, d)) = (value(n / 2 - 1), value(n / 2));
            (a * d + c * b, 2u32 * b * d)
        }
        n => value(n / 2).clone(),
    })
}

/// C1 step 6: an order that the buyer may set the buyer client to sort by, instead of the default
/// choice; on an equal value the higher rank comes first.
#[derive(Clone, Copy, PartialEq)]
pub enum Sort {
    /// The lowest price first.
    Price,
    /// The highest median `1000 × output / generation_ms` first.
    Speed,
    /// The lowest median `first_token_ms` first.
    Latency,
}

/// C1: what the choice reads of the answers of the last `RANK_WINDOW`: each offer's median with
/// the number of its values.
#[derive(Default)]
pub struct Medians {
    /// `1000 × output / generation_ms`: tokens per second.
    pub speeds: BTreeMap<OfferId, (Fraction, u64)>,
    /// `first_token_ms`.
    pub first_tokens: BTreeMap<OfferId, (Fraction, u64)>,
    /// Step 3: the application's minimum speed in tokens per second.
    pub minimum: Option<u64>,
    /// Step 4: the typical request that the application states, in the order of `TYPICAL_REQUEST`.
    pub typical: Option<[u32; 5]>,
}

/// C1 step 4, M §6: the typical request by whose cost the offers are compared unless the
/// application states its own: its input tokens that the provider's cache has no part in, those read
/// from it, those written to it for the short and for the long time, and its output tokens.
pub const TYPICAL_REQUEST: [u32; 5] = [2_000, 80_000, 5_000, 1_000, 1_000];

/// C1: the choice among the candidates: the default one, or the first offer of the order `sort`
/// by the offers' `medians`. `history` has, for each offer, whether each of
/// its requests of the last `RANK_WINDOW` failed; `draw` gives uniform multiples of 2^-32 from 0
/// to 1, without 1: each one is 32 random bits, and a number between two multiples counts as the
/// upper one.
pub fn choose<'a>(
    candidates: &[&'a Offer],
    history: &BTreeMap<OfferId, Vec<bool>>,
    tuning: &Value,
    sort: Option<Sort>,
    medians: &Medians,
    mut draw: impl FnMut() -> f64,
) -> Option<&'a Offer> {
    if candidates.is_empty() {
        return None;
    }
    let mut word = || (draw() * 4_294_967_296.0).ceil() as u32;
    // A failure share as the exact fraction `(failed, requests)`, so that an offer at a bound of
    // `PAUSE_THRESHOLD` is paused.
    let share = |results: &Vec<bool>| -> Fraction {
        let failed = results.iter().filter(|failed| **failed).count();
        (failed.into(), results.len().into())
    };
    let own = |offer: &Offer| {
        let results = history.get(&offer.id());
        results.filter(|results| !results.is_empty()).map(share)
    };
    // 2, 3. The model's other offers are the other candidates, which the buyer's filters left,
    // before the pause: the history of any other offer does not count.
    let shares = sorted(candidates.iter().filter_map(|offer| own(offer)));
    // 2. The exact uptime `1 - failed / requests`; an offer without history has the median rank.
    let rank = |offer: &Offer| -> Fraction {
        let (failed, requests) = own(offer)
            .or_else(|| median_without(&shares, None))
            .unwrap_or_else(|| fraction(0, 1));
        (&requests - failed, requests)
    };
    let paused = |offer: &Offer| {
        let Some(own) = own(offer) else {
            return false;
        };
        median_without(&shares, Some(&own))
            .is_some_and(|others| meets_pause_threshold(&own, &others, &tuning["pause_threshold"]))
    };
    // 3. The speed: below the application's minimum or, without an order of step 6,
    // `ratio_percent` % of it at most the median of the other candidates' medians.
    let judged = |offer: &Offer| {
        let (speed, answers) = medians.speeds.get(&offer.id())?;
        let least = tuning["pause_threshold"]["min_requests"].as_u64().unwrap();
        (*answers >= least).then_some(speed)
    };
    let speeds = sorted(candidates.iter().filter_map(|offer| judged(offer).cloned()));
    let slow = |offer: &Offer| {
        let Some(own) = judged(offer) else {
            return false;
        };
        let under = |minimum: u64| compare(own, &fraction(minimum.into(), 1)).is_lt();
        medians.minimum.is_some_and(under)
            || (sort.is_none()
                && median_without(&speeds, Some(own)).is_some_and(|others| {
                    let ratio = tuning["pause_threshold"]["ratio_percent"].as_u64().unwrap();
                    compare(&(&own.0 * ratio, &own.1 * 100u32), &others).is_le()
                }))
    };
    let share = tuning["recovery_share_percent"].as_u64()?;
    let recovery = below(&100u32.into(), &mut word) < BigUint::from(share);
    let all = candidates.iter().copied();
    let (mut left_out, mut pool): (Vec<_>, Vec<_>) = all.partition(|offer| paused(offer));
    if pool.is_empty() {
        std::mem::swap(&mut left_out, &mut pool);
    }
    let (behind, quick): (Vec<_>, Vec<_>) = pool.iter().copied().partition(|offer| slow(offer));
    if !quick.is_empty() {
        left_out.extend(behind);
        pool = quick;
    }
    // 4. The exact cost of the typical request in millionths of a base unit, below 2^97, in the row of
    // its input. A write price below the input price counts as that one, as a provider without
    // cache writes reports none. Only an offer whose every price is 0 costs 0.
    let typical = medians.typical.unwrap_or(TYPICAL_REQUEST);
    let input = typical[..4].iter().map(|tokens| u64::from(*tokens)).sum();
    let price = |offer: &Offer| -> u128 {
        let rates = &offer.rates;
        // Work that is not priced by tokens costs what the call says; a listing without a call
        // compares the dearest price.
        if rates.method() != Some(0) {
            let dearest = rates.lines.iter().map(|line| line.price).max();
            return match offer.ordered {
                0 => dearest.unwrap_or(0).into(),
                cost => cost.saturating_mul(1_000_000),
            };
        }
        let of = |kind: u8| {
            let line = rates.find(key(kind, 0, 0), input);
            line.map_or(0, |(_, line)| line.price)
        };
        let plain = of(kind::INPUT);
        let prices = [
            plain,
            of(kind::CACHED),
            plain.max(of(kind::WRITE_SHORT)),
            plain.max(of(kind::WRITE_LONG)),
            of(kind::OUTPUT),
        ];
        let cost = typical.into_iter().zip(prices);
        let cost: u128 = cost.map(|(n, p)| u128::from(n) * u128::from(p)).sum();
        let free = rates.lines.iter().all(|line| line.price == 0);
        cost.max(u128::from(!free))
    };
    // 3. `RECOVERY_SHARE`, one for all the offers left out: one of those that cost no more than the
    // offer `usual` of step 5 or 6 takes its place.
    let mut settle = |usual: &'a Offer, mut word: &mut dyn FnMut() -> u32| {
        left_out.retain(|offer| recovery && price(offer) <= price(usual));
        match left_out.len() {
            0 => usual,
            len => left_out[index(len, &mut word)],
        }
    };
    // 6. The first offer in the order of the value, then of the higher rank; of the offers equal
    // in both, one at random, as in 5.
    if let Some(sort) = sort {
        // The highest speed or the lowest latency first; an offer without a median comes last.
        let medians = match sort {
            Sort::Latency => &medians.first_tokens,
            _ => &medians.speeds,
        };
        let by_median = |a: &Offer, b: &Offer| match (medians.get(&a.id()), medians.get(&b.id())) {
            (Some((a, _)), Some((b, _))) if sort == Sort::Speed => compare(b, a),
            (Some((a, _)), Some((b, _))) => compare(a, b),
            (a, b) => a.is_none().cmp(&b.is_none()),
        };
        let order = |a: &Offer, b: &Offer| {
            match sort {
                Sort::Price => price(a).cmp(&price(b)),
                _ => by_median(a, b),
            }
            .then_with(|| compare(&rank(b), &rank(a)))
        };
        let first = *pool.iter().min_by(|a, b| order(a, b))?;
        pool.retain(|offer| order(offer, first).is_eq());
        return Some(settle(pool[index(pool.len(), &mut word)], &mut word));
    }
    // 5. Zero-price candidates first, without a draw; otherwise the weighted draw.
    if pool.iter().any(|offer| price(offer) == 0) {
        pool.retain(|offer| price(offer) == 0);
    } else {
        // The weights 1/price² over their least common denominator: exact while it is short. Of a
        // longer one only the factors up to there are taken; the parts of the weights below 1 that
        // are then left out are less than 2^-800 of each weight, as no price is above 2^98.
        let squares: Vec<BigUint> = pool
            .iter()
            .map(|o| BigUint::from(price(o)).pow(2))
            .collect();
        let common = squares.iter().fold(BigUint::from(1u32), |common, square| {
            if common.bits() > 1024 {
                return common;
            }
            &common / gcd(common.clone(), square.clone()) * square
        });
        let weights: Vec<BigUint> = squares.iter().map(|square| &common / square).collect();
        let mut left = below(&weights.iter().sum::<BigUint>(), &mut word);
        let mut drawn = 0;
        while left >= weights[drawn] {
            left -= &weights[drawn];
            drawn += 1;
        }
        let drawn = price(pool[drawn]);
        pool.retain(|offer| price(offer) == drawn);
    }
    let best = pool.iter().map(|offer| rank(offer)).max_by(compare)?;
    pool.retain(|offer| compare(&rank(offer), &best).is_eq());
    Some(settle(pool[index(pool.len(), &mut word)], &mut word))
}

// C1 step 3 and N2: for shares f/n and p/q, multiply both sides of
// 100 f/n >= ratio p/q and 100 (f/n - p/q) >= margin by n*q.
fn meets_pause_threshold(
    (failed, requests): &Fraction,
    (peer_failed, peer_requests): &Fraction,
    threshold: &Value,
) -> bool {
    let limit = |name: &str| threshold[name].as_u64().unwrap();
    if requests < &BigUint::from(limit("min_requests")) {
        return false;
    }
    let own_percent_numerator = 100u32 * failed * peer_requests;
    let peer_numerator = peer_failed * requests;
    own_percent_numerator >= limit("ratio_percent") * &peer_numerator
        && own_percent_numerator
            >= 100u32 * peer_numerator + limit("margin_points") * requests * peer_requests
}

/// C1: a uniform integer below `bound`, at least 1: the integer part of `u × bound` for a uniform
/// `u` from 0 to 1, of which `word` gives the bits, 32 at a time, until they fix that part.
fn below(bound: &BigUint, word: &mut impl FnMut() -> u32) -> BigUint {
    let (mut bits, mut read) = (BigUint::default(), 0);
    loop {
        bits = (bits << 32u32) | BigUint::from(word());
        read += 32;
        let low = (&bits * bound) >> read;
        if low == ((&bits + 1u32) * bound - 1u32) >> read {
            return low;
        }
    }
}

/// C1: a uniform index below `len`, at least 1; a single one takes no bits.
fn index(len: usize, word: &mut impl FnMut() -> u32) -> usize {
    match len {
        1 => 0,
        len => usize::try_from(&below(&len.into(), word)).expect("below len"),
    }
}

fn gcd(mut a: BigUint, mut b: BigUint) -> BigUint {
    while b != BigUint::default() {
        (a, b) = (b.clone(), a % b);
    }
    a
}

/// W1, G11: the native outcome of one send as far as the wallet knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// Nothing went out: the node refused the message.
    Refused,
    /// The node took the message, with its W1 ingress nonce when the wallet knows it; its
    /// execution is read on chain, and only the wallet's `tee.call.failed` of that nonce is its
    /// definitive failure.
    Unknown(Option<u64>),
}

/// §5.9: how the buyer client reaches the chain: the buyer wallet (#18), the chain's events and,
/// before the wallet's first use, its deploy (K1).
#[async_trait]
pub trait Wallet: Send + Sync {
    /// W1: the current reason that a Wallet cannot sign.
    fn signer_status(&self) -> Option<String> {
        None
    }
    /// K1: deployment is independent of the buyer's signer.
    async fn deploy(&self);
    /// W1: one message through the buyer wallet, with its native outcome known so far (G11).
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent;
    /// W1, C9: `send` that gives the message's nonce to `allocated` before it dispatches the
    /// message, and dispatches nothing when `allocated` refuses it. The client keeps that nonce on
    /// its disk, so that a restart finds the outcome of an interrupted order (`not_consumed`). A
    /// wallet around another one forwards this method, `send_order`, `allocates`, `not_consumed` and `shortfall`.
    /// W1: preserve nonce allocation when supplying a receiver reserve.
    async fn send_funded(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        _fuel: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        self.send_allocated(to, method, fields, value, allocated)
            .await
    }

    async fn send_allocated(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        _allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        self.send(to, method, fields, value).await
    }
    /// M 3.1: whether the current view admits a new purchase. Network adapters
    /// and wallets wrapping them expose the event reader's decision here.
    fn admission_ready(&self) -> bool {
        true
    }
    /// G6: a Book order uses the reserve authorized for this exact attempt.
    /// A covered order already owns its nonce. None asks for a fresh authorization.
    async fn send_order(
        &self,
        book: [u8; 64],
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
        reserved: Option<u64>,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<Sent> {
        if fuel != tee_market_api::message_fuel(method::MARKET_ORDER, &fields) {
            // An adapter with no reserve parameter signs only the method's own reserve.
            return Some(Sent::Refused);
        }
        if let Some(nonce) = reserved {
            return self
                .submit_reserved(nonce, book, "market.order", fields, value)
                .await
                .map(|sent| {
                    if sent {
                        Sent::Unknown(Some(nonce))
                    } else {
                        Sent::Refused
                    }
                });
        }
        Some(
            self.send_allocated(book, "market.order", fields, value, allocated)
                .await,
        )
    }

    /// W1: whether `send_allocated` gives every dispatched message's nonce to `allocated` before it
    /// dispatches the message, so that a reservation without a nonce never went out. Only a wallet
    /// whose `send_allocated` does so may say true. Without it an order of `sdk::Client::buy` that
    /// the end of the program interrupted and that opens no deal stays `Ordering` for ever.
    fn allocates(&self) -> bool {
        false
    }
    /// X1: the native SHELL balance of `account` in the authenticated Block Manager account read;
    /// none when unknown.
    async fn balance(&self, account: [u8; 64]) -> Option<u128>;
    /// Balance and already charged unpaid storage from the same finalized account.
    async fn funds(&self, account: [u8; 64]) -> Option<(u128, u128)> {
        self.balance(account).await.map(|balance| (balance, 0))
    }
    /// G8: the balance and unpaid storage of the initialized account `account`, none for any other
    /// account; an error when the read had no answer. A wallet that does not answer it restores
    /// only its deals.
    async fn active_funds(&self, _account: [u8; 64]) -> Result<Option<(u128, u128)>, String> {
        Ok(None)
    }
    /// C6, S5: the money of a `close` of the deal `stream` at the chain time `now`, from one
    /// authenticated account read (`stream_opening::close_funding`); none when unknown.
    async fn close_funding(&self, _stream: [u8; 64], _now: u64) -> Option<u128> {
        Some(0)
    }
    /// W5: what a call with `value` takes now from the buyer wallet, with the network's fees and the
    /// wallet's storage rent, and the smaller balance that the wallet holds for it, as the
    /// authenticated account read shows it; none for a balance that is enough or not known. The
    /// client then gives `sdk::Error::NoFunds`, and `Failed` without it.
    async fn shortfall(&self, _value: u128) -> Option<(u128, u128)> {
        None
    }
    /// W5: exact funding of the attempted order. The network also charges rent.
    async fn order_shortfall(
        &self,
        value: u128,
        _fuel: u128,
        _fields: &[u8],
    ) -> Option<(u128, u128)> {
        self.shortfall(value).await
    }
    /// Every event of the chain, once one is new since the last answer, and the time of the newest
    /// block.
    async fn events(&self) -> (Vec<Event>, u64);
    /// A fresh authenticated view, or none if the read was unavailable.
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        Some(self.events().await)
    }
    /// B6: project authenticated reports after the compact and extended terms
    /// are available. In-process wallets can supply the verified results directly.
    async fn open_reports(&self, _view: &mut View) {}
    /// The network of the authenticated view used for X6; a wallet without one buys no protected
    /// offer.
    fn network_id(&self) -> Option<[u8; 32]>;
    /// 3.1: whether the client waits for the effect of a message of its own. Its wallet reads the
    /// events once per block production time then, and every 5 s otherwise.
    fn waiting_for_effect(&self, _waiting: bool) {}
    /// The exact public K4 WASM opening of this hash, from the approved release artifact; a wallet
    /// without it buys no protected offer. The buyer independently checks the bytes against the
    /// native selection.
    fn verifier_code(&self, package: &[u8; 32]) -> Option<Arc<[u8]>>;
    /// C11: the events of `account` from now on are needed: the parameters contract, a deal's
    /// stream or a book, with which come the registrations of the sellers of its offers. A wallet
    /// whose events cover every account ignores it.
    fn follow(&self, account: [u8; 64]);
    /// C11, B5: as `follow`, of a model's Book, whose deals of this wallet the view also proves
    /// and follows.
    fn follow_book(&self, book: [u8; 64]) {
        self.follow(book)
    }
    /// C11: whether the events leave `book` out because the network's Block Manager no longer serves
    /// its first ones, so that they show no offer of it.
    fn unserved(&self, _book: [u8; 64]) -> bool {
        false
    }
    /// X1: the data of `account` in the authenticated Block Manager account read; none when
    /// unknown.
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>>;
    /// X1: `account_data` for the opening of a deal, which never changes once it is there, so an
    /// answer that came late to the read before counts too.
    async fn opening_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.account_data(account).await
    }

    /// C2: the package and exact S1 bytes of the authenticated successful native Init; none while
    /// it is not read, and without it no compact purchase completes.
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)>;

    /// G11, P19, AVM SDK `statuses-and-errors.md`: whether the message sent to the account `to` at
    /// the ingress `nonce` did not run and never can: the node that queued it answers that it left
    /// the queue without being consumed, or the chain shows that the wallet executed a later nonce
    /// and not this one, or this one for another account, or that its finalized state past the
    /// message's end has not executed it. Any other answer decides nothing.
    async fn not_consumed(&self, _nonce: u64, _to: [u8; 64]) -> bool {
        false
    }
    /// Extensions X7.1, W1: reserves the wallet's next `count` ingress nonces for sends in that
    /// order; the first of them and the FUEL reserve each such send carries. None when the wallet
    /// cannot reserve them.
    async fn reserve(&self, _count: u64) -> Option<(u64, u128)> {
        None
    }
    /// Extensions X7.1, W1: one message at exactly the reserved ingress `nonce`; false when
    /// nothing went out, also when a later nonce of the wallet already went out.
    async fn send_at(
        &self,
        _nonce: u64,
        _to: [u8; 64],
        _method: &str,
        _fields: Vec<u8>,
        _value: u128,
    ) -> bool {
        false
    }

    /// W1: None only on a native refusal after waiting for a newer block.
    /// The caller must sign a fresh authorization covering the new nonce pair.
    async fn submit_funded(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        _fuel: u128,
    ) -> Option<bool> {
        self.submit_reserved(nonce, to, method, fields, value).await
    }
    async fn submit_reserved(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> Option<bool> {
        Some(self.send_at(nonce, to, method, fields, value).await)
    }
}

/// The slot of the refused authorization `order` in the state of a sandbox Order of the market
/// `packages`. sandbox-order State::to_bytes: the fixed part, which holds the whole K1 vector of the
/// market, followed by (digest, refused).
fn refused_authorization(
    state: &[u8],
    packages: &k1::PackageIds,
    order: &[u8; 32],
) -> Option<usize> {
    let refused = |entry: &[u8; 33]| entry[..32] == *order && entry[32] == 1;
    authorizations(state, packages)?.iter().position(refused)
}

/// The authorizations in the state of a sandbox Order of the market `packages`.
fn authorizations<'a>(state: &'a [u8], packages: &k1::PackageIds) -> Option<&'a [[u8; 33]]> {
    const FIXED: usize =
        1 + 32 + 3 * 32 + 64 + 32 + 33 + 1 + 24 + 8 + 16 + 8 + 64 + 32 + 8 + 8 + 8 + 3 * 32;
    let (entries, remainder) = state.get(FIXED + packages.len()..)?.as_chunks::<33>();
    remainder.is_empty().then_some(entries)
}

/// G11: a receiver reserve that was too small is an error of this release.
fn report_out_of_fuel(method: &str, to: [u8; 64], fuel: u128, status: u32) {
    let to = hex::encode(to);
    eprintln!("release error: {method} to {to} ran out of its receiver reserve of {fuel} SHELL base units (status {status}); it is not sent again");
}

/// Extensions X7.1: the measured buyer's one-use authorization of a covered B4.
pub trait Cover: Send + Sync {
    /// The exact Order address and canonical `sandbox.authorize_order{delivery,order,signature}`
    /// body for `purchase`, the canonical Interfaces §1 subset of the CoveredOrder that the lease
    /// signs; none when the lease does not authorize it.
    fn authorize(&self, purchase: &sandbox_records::Purchase) -> Option<([u8; 64], Vec<u8>)>;
}

/// C7: a session key and the model of its calls.
pub type Session = (String, String);

/// The chain as the buyer client read it last (C11).
#[derive(Default)]
pub struct View {
    pub events: Vec<Event>,
    pub now: u64,
}

impl View {
    fn referral_failure(
        &self,
        lease: [u8; 64],
        book: [u8; 64],
        handler: u64,
    ) -> Option<(&[u8], u64)> {
        let event = self.newest(lease, "tee.call.failed", |data| {
            data["method"].as_u64() == Some(handler)
                && field(data, "to") == book
                && data["status"].as_u64().is_some_and(|s| s != 0)
        })?;
        Some((&event.id, event.data["status"].as_u64()?))
    }

    /// The newest event `name` of `source` that `wanted` accepts.
    pub fn newest(
        &self,
        source: [u8; 64],
        name: &str,
        wanted: impl Fn(&Value) -> bool,
    ) -> Option<&Event> {
        let of = |e: &&Event| e.source == source && e.name == name && wanted(&e.data);
        self.events.iter().rev().find(of)
    }
    /// N4: a current value of the parameters contract.
    pub fn value(&self, parameters: [u8; 64], name: &str) -> &Value {
        let event = self.newest(parameters, &format!("tee.params.{name}"), |_| true);
        event.map_or(&Value::Null, |event| &event.data[name])
    }
    /// B5: the rates of the deal `stream` of `book`, whose event follows its deploy event directly.
    pub fn rates(&self, book: [u8; 64], stream: [u8; 64]) -> Option<Rates> {
        let hex = hex::encode(stream);
        let part = |part: u64| {
            let wanted = |data: &Value| data["stream"] == hex && data["part"] == part;
            self.newest(book, "tee.stream.rates", wanted)
        };
        let parts = part(1)?.data["parts"].as_u64()?;
        if parts == 0 || parts > self.events.len() as u64 {
            return None;
        }
        let mut rates = Vec::new();
        for at in 1..=parts {
            rates.extend(field(&part(at)?.data, "rates"));
        }
        Rates::from_bytes(&rates).ok()
    }
    /// The events of the deal `stream` of `book`.
    pub fn of_deal(&self, book: [u8; 64], stream: [u8; 64]) -> impl Iterator<Item = &Event> {
        let hex = hex::encode(stream);
        let of =
            move |e: &&Event| e.source == stream || e.source == book && e.data["stream"] == hex;
        self.events.iter().filter(of)
    }
    /// `of_deal` for each of `deals`, a stream with its book, in one walk over all events.
    pub(crate) fn of_deals(
        &self,
        deals: impl IntoIterator<Item = ([u8; 64], [u8; 64])>,
    ) -> BTreeMap<[u8; 64], Vec<&Event>> {
        let empty = |(stream, book)| (stream, (book, Vec::new()));
        let mut of: BTreeMap<_, _> = deals.into_iter().map(empty).collect();
        for event in &self.events {
            let mut stream = event.source;
            if !of.contains_key(&stream) {
                let named = event.data["stream"].as_str().unwrap_or_default();
                if hex::decode_to_slice(named, &mut stream).is_err() {
                    continue;
                }
            }
            if let Some((book, events)) = of.get_mut(&stream) {
                if [stream, *book].contains(&event.source) {
                    events.push(event);
                }
            }
        }
        let events = |(stream, (_, events))| (stream, events);
        of.into_iter().map(events).collect()
    }
}

/// B5: a number of a deal's `terms`.
pub fn number(terms: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(terms[at..at + 8].try_into().unwrap())
}

/// B5: the event omits the stream's DApp, which is the emitting book's DApp.
/// B5, X11.1: the compact terms of a deal that the Book opened: those of its
/// `tee.stream.deployed`, or of its `tee.stream.extended` with the S1 bytes that the reader
/// attached from the Book's retained record.
pub fn opened_terms(book: [u8; 64], event: &Event) -> Option<Vec<u8>> {
    match event.name.as_str() {
        "tee.stream.deployed" => decode_terms(book, &event.data),
        "tee.stream.extended" => {
            let init = hex::decode(event.data[S1_FIELD].as_str()?).ok()?;
            extended_terms(book, &event.data, &init)
        }
        _ => None,
    }
}

pub fn decode_terms(book: [u8; 64], data: &Value) -> Option<Vec<u8>> {
    let terms = [&book[..32], &field(data, "terms")].concat();
    check_compact_terms(terms)
}

fn check_compact_terms(terms: Vec<u8>) -> Option<Vec<u8>> {
    provider(&terms)?;
    if number(&terms, 320) > 10_000 {
        return None;
    }
    Some(terms)
}

/// B4, B14, C9: the buyer key of this Wallet's own order whose failed deploy the Book of the
/// `tee.stream.extended` event `opening` already paid back. The Book no longer has that deal's S1,
/// so the key comes from the event.
fn reclaimed_order(view: &View, opening: &Event) -> Option<[u8; 32]> {
    if opening.name != "tee.stream.extended" {
        return None;
    }
    view.newest(opening.source, "tee.stream.reclaimed", |data| {
        data["stream"] == opening.data["stream"]
    })?;
    field(&opening.data, "buyer_pubkey").try_into().ok()
}

/// X11.1: the decoded terms of a `tee.stream.extended` event whose S1 is `init`: its BLAKE3 is
/// the event's `init_data_hash`, and the compact terms are those of `tee.stream.deployed`.
pub fn extended_terms(book: [u8; 64], data: &Value, init: &[u8]) -> Option<Vec<u8>> {
    let opening = ExtendedStream::from_event(book, data)?;
    compact_terms(opening.stream, opening.counter, &opening.terms(init)?)
}

fn compact_terms(stream: [u8; 64], counter: u64, t: &StreamTerms) -> Option<Vec<u8>> {
    let mut terms = Vec::with_capacity(385);
    terms.extend_from_slice(&stream);
    terms.extend_from_slice(&t.seller.wallet.0);
    terms.extend_from_slice(&t.buyer_wallet.0);
    terms.extend_from_slice(&t.buyer_pubkey);
    terms.extend_from_slice(&t.buyer_box_pubkey);
    terms.extend_from_slice(&t.seller.miner_pubkey);
    terms.extend_from_slice(&t.seller.tls_spki_sha256);
    for v in [t.commission_bp.into(), counter] {
        terms.extend_from_slice(&v.to_be_bytes());
    }
    terms.extend_from_slice(&t.deal_money.to_be_bytes());
    terms.push(32);
    terms.extend(Sha256::digest(&t.seller.provider));
    check_compact_terms(terms)
}

/// B5, M G12: the endpoint digest at the end of the decoded terms of a compact deploy event.
pub fn provider(terms: &[u8]) -> Option<[u8; 32]> {
    let (&length, bytes) = terms.get(352..)?.split_first()?;
    (length == 32).then(|| bytes.try_into().ok())?
}

/// C0: what the application gets.
#[derive(Debug)]
pub enum Reply {
    /// The stream from its start, for an application that asked for one; the rest is still to be
    /// read.
    Stream(Vec<u8>, reqwest::Response),
    /// A status and one JSON body: the collected answer (C0) or an error.
    Json(u16, Value),
    /// No seller answered (C4), or the collected answer broke off.
    Nothing,
}

/// A deal of the buyer client: its terms (B5), its keys and what its disk keeps of it (C9).
pub struct Open {
    pub deal: Deal,
    pub terms: Vec<u8>,
    pub rates: Rates,
    pub book: [u8; 64],
    /// C2: the endpoint of the newest handover.
    pub at: Mutex<String>,
    pub client: reqwest::Client,
    pub kept: Mutex<Kept>,
    /// C10: the costs of its requests that have no terminal outcome.
    pub open: Mutex<BTreeMap<u64, u128>>,
    /// C10: the number of its fundings when its last `next` went out, and that send's nonce.
    pub topped: Mutex<Option<(u128, Option<u64>)>>,
    /// X1: the Stream's balance at its last read in the background.
    balance: Mutex<Option<u128>>,
    /// C6: this Stream takes no new calls.
    pub closed: AtomicBool,
    /// C6: each request whose answer runs holds one more.
    runs: Arc<()>,
    /// X6: the buyer's own connection to the seller and the qualification accepted on it.
    pub route: Mutex<Option<(Arc<evidence::Channel>, evidence::Accepted)>>,
    protected_offer: Mutex<Option<Offer>>,
    protected_deal: AtomicBool,
    /// X6.2: an incomplete package: the deal takes no new work.
    pub withheld: AtomicBool,
}

impl Open {
    pub fn seller(&self) -> [u8; 64] {
        self.terms[64..128].try_into().unwrap()
    }
    pub fn offer(&self) -> OfferId {
        (self.seller(), provider(&self.terms).unwrap())
    }
    /// C6: an answer of this deal runs.
    fn runs(&self) -> bool {
        Arc::strong_count(&self.runs) > 1
    }
    /// C8: the number that its next request takes.
    pub fn next(&self) -> u64 {
        self.kept.lock().unwrap().next
    }
}

/// W1: a cancelled `next` releases its begun funding when no nonce was allocated, as nothing went
/// out.
struct Unallocated<'a> {
    buyer: &'a Buyer,
    deal: &'a Arc<Open>,
    fundings: u128,
}

impl Drop for Unallocated<'_> {
    fn drop(&mut self) {
        let fundings = self.fundings;
        self.buyer.set_topped(self.deal, |topped| {
            topped.take_if(|begun| *begun == (fundings, None));
        });
    }
}

/// C2: the order that the calls of a session wait for, and its offer. Each of these calls holds it
/// and the one with the lock drives it, so that it goes on without the call that sent it and ends
/// with the last one.
type Opening = tokio::sync::Mutex<Option<(OfferId, Pin<Box<dyn Future<Output = Ordered> + Send>>)>>;

/// The ready deal of an order, and whether it became the deal of its session.
type Ordered = Option<(Arc<Open>, bool)>;

/// C2: an order that a call waits for; once none does before the deal is ready, the deal is closed
/// in the background and the next call of the session chooses without its offer.
pub struct Waiting {
    pub buyer: Arc<Buyer>,
    pub key: Session,
    pub offer: OfferId,
    pub book: [u8; 64],
    /// None once the deal is ready or ended its order.
    pub kept: Option<Kept>,
    pub deal: Option<Arc<Open>>,
    sent: Sent,
}

impl Waiting {
    fn resolved(&mut self) {
        if let Some(kept) = self.kept.take() {
            self.buyer
                .release_order(&self.key, kept.keys.sign.verifying_key().to_bytes());
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let Some(kept) = self.kept.take() else {
            return;
        };
        if self.sent == Sent::Refused {
            // W1: no nonce was allocated, so the order never went out.
            let Ok(running) = self.buyer.running.lock() else {
                return;
            };
            if *running {
                // C9: an order whose keys are gone is over at the next start, so they go first.
                kept.delete(&self.buyer.disk);
                let sign = kept.keys.sign.verifying_key().to_bytes();
                self.buyer.release_order(&self.key, sign);
            }
            return;
        }
        let (buyer, book, deal, sent) =
            (self.buyer.clone(), self.book, self.deal.take(), self.sent);
        {
            let Ok(mut running) = buyer.running.lock() else {
                return;
            };
            if !*running {
                return;
            }
            let purchases = buyer.purchases.lock().unwrap();
            let sign = kept.keys.sign.verifying_key().to_bytes();
            buyer
                .avoid
                .lock()
                .unwrap()
                .entry(self.key.clone())
                .or_default()
                .push(self.offer);
            buyer
                .abandoned
                .lock()
                .unwrap()
                .entry(self.key.clone())
                .or_default()
                .push((sign, self.offer));
            if let Err(error) = buyer.save_purchase(&self.key, purchases.get(&self.key).copied()) {
                buyer.stop_on_disk_error(&mut running, error);
                return;
            }
        }
        let session = self.key.clone();
        tokio::spawn(async move {
            let stopped = buyer.stopped.notified();
            if !*buyer.running.lock().unwrap() {
                return;
            }
            let sign = kept.keys.sign.verifying_key().to_bytes();
            let deal = match deal {
                Some(deal) => deal,
                None => match tokio::select! {
                    biased;
                    () = stopped => return,
                    deployed = buyer.deployed(book, &kept, sent) => deployed,
                } {
                    Some((terms, rates)) => buyer.open(terms, rates, book, kept),
                    None => {
                        let running = buyer.running.lock().unwrap();
                        if *running {
                            kept.delete(&buyer.disk);
                            buyer.release_order(&session, sign);
                        }
                        return;
                    }
                },
            };
            buyer.close_deal(deal);
            let running = buyer.running.lock().unwrap();
            if *running {
                buyer.release_order(&session, sign);
            }
        });
    }
}

/// The buyer client of §5.9.
pub struct Buyer {
    pub wallet: Arc<dyn Wallet>,
    /// The buyer wallet.
    pub address: [u8; 64],
    pub parameters: [u8; 64],
    /// K1: what the address of a book follows from.
    pub packages: k1::PackageIds,
    pub gosh: [u8; 32],
    pub fees: Fees,
    pub disk: PathBuf,
    pub view: Mutex<Arc<View>>,
    protected_clock: Mutex<(u64, Instant)>,
    /// One read of the chain at a time (C11).
    pub reading: tokio::sync::Mutex<()>,
    /// 3.1: how many calls wait for the next view, and whether a message sent in the background
    /// still waits for its effect.
    pace: Mutex<(usize, bool)>,
    /// Wakes the reads that wait for the reading lock once another read stores a newer view.
    pub stored: Notify,
    /// C11: the end and the length of the last read; none after one that failed.
    last_read: Mutex<Option<(Instant, Duration)>>,
    /// C7: the open deal of each session key and model.
    pub sessions: Mutex<BTreeMap<Session, Arc<Open>>>,
    /// C6, C7: durable order identity, successor permission or application revocation.
    purchases: Mutex<BTreeMap<Session, PurchaseState>>,
    order_resolved: Notify,
    /// C7, C2: one call owns a session's opening or replacement at a time.
    opening: Mutex<BTreeMap<Session, Weak<Opening>>>,
    books: Mutex<BTreeSet<[u8; 64]>>,
    /// K1: the pricing method by which each model is bought; without one it is 0, tokens.
    methods: Mutex<BTreeMap<String, u64>>,
    /// G3: what the dearest call of each model costs beside its tokens.
    ordered: Mutex<BTreeMap<String, u128>>,
    /// C2: the offers that the next call of a session chooses without.
    pub avoid: Mutex<BTreeMap<Session, Vec<OfferId>>>,
    /// C9: the exact cancelled keys and offers that must survive a restart.
    abandoned: Mutex<BTreeMap<Session, Vec<AbandonedOrder>>>,
    recovery: tokio::sync::Mutex<Recovery>,
    /// C9: the deals on the disk were recovered from a first authenticated view.
    recovered: AtomicBool,
    closing: Mutex<BTreeMap<[u8; 64], Closing>>,
    /// G11: the ingress nonces whose exhausted receiver reserve is reported.
    out_of_fuel: Mutex<BTreeSet<u64>>,
    // One funding decision per Stream at a time, including the native outcome read.
    restoring: Mutex<BTreeSet<[u8; 64]>>,
    /// G8: the chain time of the next balance read of the wallet's Boosts account.
    boosts_due: AtomicU64,
    /// C10, C11: the last round of the background work that began, and the last one after which it
    /// had nothing left to wait for. The work owns the sender, so its end shows too.
    rounds: Mutex<Option<watch::Sender<(u64, u64)>>>,
    round: watch::Receiver<(u64, u64)>,
    /// C10: this round lacks the balance of a deal or the outcome of a `next`.
    unfinished: AtomicBool,
    /// Fences persistent writers when the SDK releases this state directory.
    running: Mutex<bool>,
    stopped: Notify,
    /// The deals that have not ended.
    pub deals: Mutex<Vec<Arc<Open>>>,
    /// C1: the failures that the buyer client saw itself, by book, offer and time.
    pub failures: Mutex<Vec<OfferFailure>>,
    /// C1: the requests of these failures, by stream and `n`, with the time.
    failed_requests: Mutex<BTreeMap<([u8; 64], u64), u64>>,
    /// C8: the recorded requests whose answer can still bring its usage, by stream and `n`.
    attempts: Mutex<BTreeSet<([u8; 64], u64)>>,
    /// The wall-clock time of each step of its calls: an order, its deal and its handover read, a
    /// request and its answer up to the first token. The market run prints them.
    pub marks: Mutex<Vec<(Instant, String)>>,
    /// C1 step 6: the order that the buyer set the buyer client to sort by; none for the default
    /// choice.
    pub sort: Mutex<Option<Sort>>,
    /// C1 step 3: the minimum speed that the application set, in tokens per second.
    pub minimum_speed: Mutex<Option<u64>>,
    /// C1 step 4: the typical request that the application states, as in `Medians`.
    pub typical: Mutex<Option<[u32; 5]>>,
    /// The offers of a model that the buyer's own policy admits besides C1; none admits all.
    pub allow: Mutex<Option<Allow>>,
    /// GOSH Sandbox §5 `receipt_required`, X6: the buyer's protected routes.
    pub protected: Protected,
    /// Extensions X7.1: with a cover every order is a covered B4.
    pub cover: Mutex<Option<Arc<dyn Cover>>>,
    /// U4: the miner release with which the program of this client is published; none in a daughter,
    /// whose lease goes on after a retirement.
    pub release: Mutex<Option<String>>,
    /// M B14, C6: the failed deploys of its wallet without `tee.stream.reclaimed`, by stream.
    pub reclaims: Mutex<BTreeMap<[u8; 64], Reclaim>>,
}

/// M B14, C6: a failed deploy still to be paid back: its book, its terms and the native outcome
/// of its last `reclaim`, none before the first.
pub type Reclaim = ([u8; 64], Vec<u8>, Option<Sent>);

/// GOSH Sandbox §5 `receipt_required`, X6, X6.2: what the buyer requires and keeps of the
/// complete original package of each protected request.
#[derive(Default)]
pub struct Protected {
    /// Only qualified routes that supply the complete package are selected.
    pub required: AtomicBool,
    /// The packages not yet kept, by deal and request, and those found incomplete.
    pub packages: Mutex<BTreeMap<([u8; 64], u64), Package>>,
}

/// X6.2: one protected request's package.
pub struct Package {
    pub deal: Arc<Open>,
    pub accepted: evidence::Accepted,
    /// A background read runs.
    pub reading: bool,
    /// The seller refused the request without a certificate (P14).
    pub refused: bool,
    pub outcome: evidence::Outcome,
}

/// 3.1: a call that waits for the next view, which the wallet then reads at the next block.
struct Hurry<'a>(&'a Buyer);

impl<'a> Hurry<'a> {
    fn of(buyer: &'a Buyer) -> Self {
        buyer.paced(|pace| pace.0 += 1);
        Self(buyer)
    }
}

impl Drop for Hurry<'_> {
    fn drop(&mut self) {
        self.0.paced(|pace| pace.0 -= 1);
    }
}

impl Buyer {
    /// The buyer client of the buyer wallet `address`: it goes on with the deals on its disk that
    /// have their endpoint, closes every other open deal of its wallet and reclaims the money of
    /// each failed deploy (C2, C6, C9).
    pub async fn start(
        wallet: Arc<dyn Wallet>,
        address: [u8; 64],
        parameters: [u8; 64],
        packages: k1::PackageIds,
        gosh: [u8; 32],
        fees: Fees,
        disk: PathBuf,
    ) -> Arc<Self> {
        fs::create_dir_all(&disk).unwrap();
        {
            let disk_lock = open_directory(&disk).expect("cannot open buyer state directory");
            disk_lock.lock().expect("cannot lock buyer state directory");
            remove_abandoned_records(&disk).expect("cannot remove abandoned buyer records");
        }
        let methods = read_methods(&disk);
        let (rounds, round) = watch::channel((0, 0));
        let buyer = Arc::new(Self {
            wallet,
            address,
            parameters,
            packages,
            gosh,
            fees,
            disk,
            view: Mutex::default(),
            protected_clock: Mutex::new((0, Instant::now())),
            reading: tokio::sync::Mutex::default(),
            pace: Mutex::default(),
            stored: Notify::new(),
            last_read: Mutex::default(),
            sessions: Mutex::default(),
            purchases: Mutex::default(),
            order_resolved: Notify::new(),
            opening: Mutex::default(),
            books: Mutex::default(),
            methods: Mutex::new(methods),
            ordered: Mutex::default(),
            avoid: Mutex::default(),
            abandoned: Mutex::default(),
            recovery: tokio::sync::Mutex::default(),
            recovered: AtomicBool::default(),
            closing: Mutex::default(),
            out_of_fuel: Mutex::default(),
            restoring: Mutex::default(),
            boosts_due: AtomicU64::default(),
            rounds: Mutex::new(Some(rounds)),
            round,
            unfinished: AtomicBool::default(),
            running: Mutex::new(true),
            stopped: Notify::new(),
            deals: Mutex::default(),
            failures: Mutex::default(),
            failed_requests: Mutex::default(),
            attempts: Mutex::default(),
            marks: Mutex::default(),
            sort: Mutex::default(),
            minimum_speed: Mutex::default(),
            typical: Mutex::default(),
            allow: Mutex::default(),
            protected: Protected::default(),
            cover: Mutex::default(),
            release: Mutex::default(),
            reclaims: Mutex::default(),
        });
        buyer.wallet.follow(parameters);
        {
            let mut recovery = buyer.recovery.lock().await;
            for kept in Kept::read(&buyer.disk) {
                buyer.follow_book(buyer.book(&kept.model));
                if let Some(stream) = kept.stream {
                    buyer.wallet.follow(stream);
                }
                recovery
                    .keys
                    .insert(kept.keys.sign.verifying_key().to_bytes(), kept);
            }
        }
        for file in fs::read_dir(&buyer.disk).unwrap().filter_map(Result::ok) {
            let path = file.path();
            let ext = path.extension().and_then(|ext| ext.to_str());
            if let Some(request) = usage::recorded(&path) {
                if let Ok(Some((book, ..))) = usage::read_record(&path) {
                    buyer.follow_book(book);
                    // Its result can be older than those of the last `RANK_WINDOW`.
                    buyer.wallet.follow(request.stream);
                }
            }
            if ext == Some("purchase") {
                let (key, state, avoid) = PurchaseState::read(&path);
                buyer.follow_book(buyer.book(&key.1));
                if !avoid.is_empty() {
                    buyer
                        .avoid
                        .lock()
                        .unwrap()
                        .insert(key.clone(), avoid.iter().map(|(_, offer)| *offer).collect());
                    buyer.abandoned.lock().unwrap().insert(key.clone(), avoid);
                }
                if let Some(state) = state {
                    buyer.purchases.lock().unwrap().insert(key.clone(), state);
                    // C9: the keys of an order are written after it and deleted before it, so without
                    // them it never went out or is over.
                    let order = state.pending();
                    if let Some(order) =
                        order.filter(|order| !Kept::file_of(&buyer.disk, &order.sign).exists())
                    {
                        buyer.release_order(&key, order.sign);
                    }
                }
                continue;
            }
            if !matches!(ext, Some("close" | "reclaim")) {
                continue;
            }
            let stream = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .and_then(|stem| hex::decode(stem).ok())
                .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok());
            let Some(stream) = stream else { continue };
            if ext == Some("close") {
                if let Some(prior) = Closing::read(&buyer.disk, stream, buyer.wallet.allocates()) {
                    buyer.follow_book(prior.book);
                    buyer.wallet.follow(stream);
                    buyer.track_closing(prior.book, stream, Some(prior));
                }
            } else if let Some((book, ..)) = read_reclaim(&buyer.disk, stream) {
                buyer.follow_book(book);
            }
        }
        let previous = buyer.view.lock().unwrap().clone();
        if let Ok(view) = buyer.refresh(&previous).await {
            buyer.recover(&view).await;
            let closing: Vec<_> = buyer.closing.lock().unwrap().keys().copied().collect();
            for stream in closing {
                buyer.advance_closing(stream, &view).await;
            }
            buyer.set_pace(&view).await;
        }
        buyer
    }

    /// 3.1: tells the wallet the pace of its reads after `change`.
    fn paced(&self, change: impl FnOnce(&mut (usize, bool))) {
        let mut pace = self.pace.lock().unwrap();
        change(&mut pace);
        self.wallet.waiting_for_effect(pace.0 > 0 || pace.1);
    }

    /// 3.1: the pace that the messages sent in the background need after `view`.
    async fn set_pace(&self, view: &View) {
        let awaits = self.awaits_effect(view).await;
        self.paced(|pace| pace.1 = awaits);
    }

    /// 3.1, G11: whether an order from before the start, a close, a `next` or a `reclaim` went out
    /// and `view` shows neither its effect nor its refusal.
    async fn awaits_effect(&self, view: &View) -> bool {
        let order = {
            let recovery = self.recovery.lock().await;
            let purchases = self.purchases.lock().unwrap();
            let mut orders = purchases.values().filter_map(|state| state.pending());
            orders.any(|order| recovery.keys.contains_key(&order.sign))
        };
        let close = self.closing.lock().unwrap().iter().any(|(stream, close)| {
            let mut events = view.of_deal(close.book, *stream);
            let started = events.any(|event| event.name == "tee.stream.closing");
            matches!(
                close.sent[usize::from(started)],
                Some(CloseSubmission::Sent(Sent::Unknown(Some(_))))
            )
        });
        let deals = self.deals.lock().unwrap().clone();
        let next = deals.iter().any(|deal| {
            let topped = *deal.topped.lock().unwrap();
            !deal.closed.load(Ordering::SeqCst)
                && matches!(topped, Some((at, Some(_))) if self.money(deal, view).fundings <= at)
        });
        let reclaims = self.reclaims.lock().unwrap().clone();
        order
            || close
            || next
            || reclaims.values().any(|(book, _, sent)| {
                matches!(sent, Some(Sent::Unknown(Some(nonce)))
                    if self.refusal_status(view, *book, *nonce).is_none())
            })
    }

    fn purchase_state(&self, key: &Session) -> Option<PurchaseState> {
        self.purchases.lock().unwrap().get(key).copied()
    }

    /// C2, C9: the purchase and its one-call offer exclusion share one durable record.
    /// The caller holds the purchases lock.
    fn save_purchase(&self, key: &Session, state: Option<PurchaseState>) -> io::Result<()> {
        let path = PurchaseState::file(&self.disk, key);
        let avoid = self.abandoned.lock().unwrap();
        let excluded = avoid.get(key);
        if state.is_none() && excluded.is_none() {
            return match fs::remove_file(path) {
                Ok(()) => open_directory(&self.disk)?.sync_all(),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            };
        }
        let mut record = json!({"session":key});
        if let Some(state) = state {
            record["state"] = state.encoded();
        }
        if let Some(orders) = excluded {
            record["avoid"] = json!(orders.iter().map(|(sign, (seller, provider))| {
                json!({"sign":hex::encode(sign),"seller":hex::encode(seller),"provider":hex::encode(provider)})
            }).collect::<Vec<_>>());
        }
        write_record(&path, &record)
    }

    fn set_purchase(&self, key: &Session, state: PurchaseState) {
        let mut purchases = self.purchases.lock().unwrap();
        self.save_purchase(key, Some(state))
            .expect("cannot persist buyer purchase");
        purchases.insert(key.clone(), state);
    }

    fn release_order(&self, key: &Session, sign: [u8; 32]) {
        let mut purchases = self.purchases.lock().unwrap();
        let Some(state) = purchases.get(key).copied() else {
            return;
        };
        if !state.pending().is_some_and(|order| order.sign == sign) {
            return;
        }
        match state {
            PurchaseState::Automatic { protected, .. } => {
                let ready = PurchaseState::Automatic {
                    protected,
                    order: None,
                };
                self.save_purchase(key, Some(ready))
                    .expect("cannot persist buyer purchase");
                purchases.insert(key.clone(), ready);
            }
            PurchaseState::Implicit(_) => {
                self.save_purchase(key, None)
                    .expect("cannot release buyer purchase");
                purchases.remove(key);
                self.order_resolved.notify_waiters();
            }
            PurchaseState::Revoked => {}
        }
    }

    /// G11, C9: keep the original W1 identity before dispatch when the Wallet supplies it.
    fn record_order(&self, key: &Session, sign: [u8; 32], book: [u8; 64], sent: Sent) -> bool {
        let Sent::Unknown(Some(nonce)) = sent else {
            return *self.running.lock().unwrap();
        };
        let mut running = self.running.lock().unwrap();
        if !*running {
            return false;
        }
        let mut purchases = self.purchases.lock().unwrap();
        let Some(state) = purchases.get_mut(key) else {
            return true;
        };
        let order = match state {
            PurchaseState::Implicit(order)
            | PurchaseState::Automatic {
                order: Some(order), ..
            } => order,
            _ => return true,
        };
        if order.sign == sign && order.submitted != Some((book, nonce)) {
            order.submitted = Some((book, nonce));
            if let Err(error) = self.save_purchase(key, Some(*state)) {
                self.stop_on_disk_error(&mut running, error);
                return false;
            }
        }
        true
    }

    fn restore_successor(&self, kept: &Kept, stream: [u8; 64], protected: bool) {
        let key = (kept.session.clone(), kept.model.clone());
        let sign = kept.keys.sign.verifying_key().to_bytes();
        let mut purchases = self.purchases.lock().unwrap();
        // An older live automatic purchase can have no purchase record yet.
        if kept.purchase == Some((false, false))
            && kept.stream == Some(stream)
            && !Closing::file(&self.disk, stream).exists()
            && !purchases.contains_key(&key)
        {
            let state = PurchaseState::Automatic {
                protected,
                order: None,
            };
            self.save_purchase(&key, Some(state))
                .expect("cannot persist buyer purchase");
            purchases.insert(key.clone(), state);
        }
        drop(purchases);
        self.release_order(&key, sign);
    }

    async fn recover(self: &Arc<Self>, view: &View) {
        let mut recovery = self.recovery.lock().await;
        for event in &view.events {
            if recovery.seen.contains(&event.id) {
                continue;
            }
            if matches!(
                event.name.as_str(),
                "tee.stream.failed" | "tee.stream.ended"
            ) {
                if let Ok(stream) = field(&event.data, "stream").try_into() {
                    if let Some(terms) = recovery.keyless.remove(&(event.source, stream)) {
                        self.finish_closing(stream);
                        if event.name == "tee.stream.failed" {
                            self.reclaim(view, event.source, &terms).await;
                        }
                        recovery.seen.insert(event.id.clone());
                    }
                }
                continue;
            }
            if event.name == "tee.stream.reclaimed" {
                if let Ok(stream) = field(&event.data, "stream").try_into() {
                    let running = self.running.lock().unwrap();
                    if *running
                        && read_reclaim(&self.disk, stream)
                            .is_some_and(|(book, ..)| book == event.source)
                    {
                        let _ = fs::remove_file(reclaim_file(&self.disk, stream));
                        self.reclaims.lock().unwrap().remove(&stream);
                    }
                }
                recovery.seen.insert(event.id.clone());
                continue;
            }
            let book = event.source;
            let terms = match event.name.as_str() {
                "tee.stream.deployed" => decode_terms(book, &event.data),
                "tee.stream.extended" => match opened_terms(book, event) {
                    Some(terms) => Some(terms),
                    None => self.failed_extended_terms(view, event).await,
                },
                _ => continue,
            };
            let Some(terms) = terms else {
                if let Some(sign) = reclaimed_order(view, event) {
                    let running = self.running.lock().unwrap();
                    if !*running {
                        return;
                    }
                    // Without a record here, the waiting call owns the order.
                    if let Some(kept) = recovery.keys.remove(&sign) {
                        self.release_order(&(kept.session.clone(), kept.model.clone()), sign);
                        kept.delete(&self.disk);
                    }
                    recovery.seen.insert(event.id.clone());
                }
                continue;
            };
            if terms[128..192] != self.address {
                recovery.seen.insert(event.id.clone());
                continue;
            }
            let stream: [u8; 64] = terms[..64].try_into().unwrap();
            // B5: a view without the next event of the Book leaves the deal to the next one.
            let Some(rates) = view.rates(book, stream) else {
                continue;
            };
            recovery.seen.insert(event.id.clone());
            let sign: [u8; 32] = terms[192..224].try_into().unwrap();
            let named = |name: &str| view.of_deal(book, stream).any(|event| event.name == name);
            let protected = event.name == "tee.stream.extended"
                && StreamTerms::from_bytes(&field(&event.data, S1_FIELD))
                    .is_ok_and(|terms| terms.protected.is_some());
            let ours = recovery.keys.remove(&sign);
            if ours.is_none() && Kept::file_of(&self.disk, &sign).exists() {
                // An order submitted by this process is owned by its waiting call.
                continue;
            }
            if named("tee.stream.failed") || named("tee.stream.ended") {
                if let Some(kept) = ours {
                    let running = self.running.lock().unwrap();
                    if !*running {
                        return;
                    }
                    if named("tee.stream.ended") {
                        self.restore_successor(&kept, stream, protected);
                    } else {
                        self.release_order(&(kept.session.clone(), kept.model.clone()), sign);
                    }
                    kept.delete(&self.disk);
                }
                self.finish_closing(stream);
                if named("tee.stream.failed") && !named("tee.stream.reclaimed") {
                    self.reclaim(view, book, &terms).await;
                }
                continue;
            }
            self.wallet.follow(stream);
            let prior_close =
                Closing::read(&self.disk, stream, self.wallet.allocates()).or_else(|| {
                    let kept = ours.as_ref().filter(|kept| kept.stream.is_none())?;
                    let record: Value =
                        serde_json::from_slice(&fs::read(kept.file(&self.disk)).ok()?).ok()?;
                    // Older clients cleared the Stream before an unresolved close, so an
                    // unversioned record without a Stream cannot authorize another first close.
                    record["version"].is_null().then_some(Closing {
                        book,
                        sent: [Some(CloseSubmission::Sent(Sent::Unknown(None))), None],
                    })
                });
            let closing = named("tee.stream.closing");
            if let Some(kept) = ours {
                let key = (kept.session.clone(), kept.model.clone());
                let purchased = kept.purchase.is_some();
                // C2: an implicit order still pending at a restart had no call waiting for its
                // handover any more.
                let abandoned = self
                    .abandoned
                    .lock()
                    .unwrap()
                    .get(&key)
                    .is_some_and(|orders| orders.iter().any(|(cancelled, _)| *cancelled == sign))
                    || matches!(self.purchase_state(&key),
                        Some(PurchaseState::Implicit(order)) if order.sign == sign);
                let resumable =
                    kept.stream == Some(stream) && prior_close.is_none() && !closing && !abandoned;
                if closing {
                    let running = self.running.lock().unwrap();
                    if !*running {
                        return;
                    }
                    self.restore_successor(&kept, stream, protected);
                }
                let deal = self.open(terms, rates, book, kept);
                if resumable {
                    deal.protected_deal.store(protected, Ordering::SeqCst);
                    handed(&deal, view);
                    if !deal.at.lock().unwrap().is_empty() {
                        let running = self.running.lock().unwrap();
                        if !*running {
                            return;
                        }
                        let mut sessions = self.sessions.lock().unwrap();
                        let authorized =
                            match purchased.then(|| self.purchase_state(&key)).flatten() {
                                None => true,
                                Some(PurchaseState::Automatic { order, .. }) => {
                                    order.is_some_and(|order| order.sign == sign)
                                }
                                Some(PurchaseState::Implicit(_) | PurchaseState::Revoked) => false,
                            };
                        if authorized {
                            if !purchased {
                                self.release_order(&key, sign);
                            }
                            sessions.entry(key).or_insert(deal);
                            continue;
                        }
                    }
                }
                self.drop_session(&deal, false);
                let running = self.running.lock().unwrap();
                if !*running {
                    return;
                }
                self.track_closing(book, stream, prior_close);
                self.release_order(&key, sign);
            } else {
                // A Stream with finalized closing can proceed independently to its second close.
                let running = self.running.lock().unwrap();
                if !*running {
                    return;
                }
                self.track_closing(book, stream, prior_close);
                // C6: its Book can still report a failed Init after recovery started closing it.
                recovery.keyless.insert((book, stream), terms);
            }
        }
        let pending: Vec<_> = self
            .purchases
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(key, state)| Some((key.clone(), state.pending()?)))
            .filter(|(_, order)| recovery.keys.contains_key(&order.sign))
            .collect();
        let mut failed = Vec::new();
        for (key, order) in pending {
            let ended = match order.submitted {
                // An order submitted by this process is still owned by its waiting call.
                Some((book, nonce)) => self.failed(view, book, nonce).await,
                // W1: an order without an allocated nonce never went out.
                None => self.wallet.allocates(),
            };
            if ended {
                failed.push((key, order));
            }
        }
        let running = self.running.lock().unwrap();
        if !*running {
            return;
        }
        for (key, order) in failed {
            let Some(kept) = recovery.keys.remove(&order.sign) else {
                continue;
            };
            kept.delete(&self.disk);
            self.release_order(&key, order.sign);
        }
        if !self.recovered.swap(true, Ordering::SeqCst) {
            self.order_resolved.notify_waiters();
        }
    }

    /// B14, X11.1: a failed extended deploy still has its original S1 in the Book.
    async fn failed_extended_terms(&self, view: &View, opening: &Event) -> Option<Vec<u8>> {
        let book = opening.source;
        let matches = |data: &Value| data["stream"] == opening.data["stream"];
        if view.newest(book, "tee.stream.failed", matches).is_none()
            || view.newest(book, "tee.stream.reclaimed", matches).is_some()
        {
            return None;
        }
        let commitment = ExtendedStream::from_event(book, &opening.data)?;
        let state = self.wallet.opening_data(book).await?;
        let init = commitment.retained_init(&state)?;
        compact_terms(
            commitment.stream,
            commitment.counter,
            &commitment.terms(&init)?,
        )
    }

    pub fn mark(&self, what: String) {
        self.marks.lock().unwrap().push((Instant::now(), what));
    }

    /// K1: the deploy of the buyer wallet, before its first use.
    pub async fn deploy(&self) {
        self.wallet.deploy().await;
    }

    /// C11: one read of the chain.
    pub async fn read(&self) -> Arc<View> {
        let seen = self.view.lock().unwrap().clone();
        self.read_after(&seen).await
    }

    /// The view after `seen`: a read of the chain, unless another read brought one meanwhile.
    pub async fn read_after(&self, seen: &Arc<View>) -> Arc<View> {
        self.refresh(seen).await.unwrap_or_else(|retained| retained)
    }

    /// 3.1: the view after `seen` for a call that waits for it, so at the next block.
    async fn refresh(&self, seen: &Arc<View>) -> Result<Arc<View>, Arc<View>> {
        let _hurry = Hurry::of(self);
        self.next_view(seen).await
    }

    async fn next_view(&self, seen: &Arc<View>) -> Result<Arc<View>, Arc<View>> {
        // The holder may wait for the next block. A view it already stored can be shared.
        let stored = self.stored.notified();
        let newer = || {
            let current = self.view.lock().unwrap().clone();
            (!Arc::ptr_eq(&current, seen)).then_some(current)
        };
        if let Some(current) = newer() {
            return Ok(current);
        }
        let _reading = tokio::select! {
            reading = self.reading.lock() => reading,
            () = stored => return Ok(self.view.lock().unwrap().clone()),
        };
        if let Some(current) = newer() {
            return Ok(current);
        }
        self.read_network()
            .await
            .ok_or_else(|| self.view.lock().unwrap().clone())
    }

    async fn read_network(&self) -> Option<Arc<View>> {
        let started = Instant::now();
        let Some((mut events, now)) = self.wallet.event_view().await else {
            *self.last_read.lock().unwrap() = None;
            return None;
        };
        self.open_extended_deployments(&mut events).await;
        let mut view = View { events, now };
        self.wallet.open_reports(&mut view).await;
        let view = Arc::new(view);
        {
            let mut last = self.view.lock().unwrap();
            let mut clock = self.protected_clock.lock().unwrap();
            if now > clock.0 {
                *clock = (now, Instant::now());
            }
            *last = view.clone();
            *self.last_read.lock().unwrap() = Some((Instant::now(), started.elapsed()));
        }
        self.stored.notify_waiters();
        Some(view)
    }

    /// X11.1: waiters and offer capacity use the same validated S1 openings.
    async fn open_extended_deployments(&self, events: &mut [Event]) {
        let previous = self.view.lock().unwrap().clone();
        let known: BTreeMap<_, _> = previous
            .events
            .iter()
            .filter(|event| event.name == "tee.stream.extended")
            .filter_map(|event| {
                Some((
                    (event.source, event.id.as_slice()),
                    event.data[S1_FIELD].as_str()?,
                ))
            })
            .collect();
        let mut books = BTreeMap::new();
        let reclaimed: BTreeSet<_> = events
            .iter()
            .filter(|event| event.name == "tee.stream.reclaimed")
            .filter_map(|event| {
                let stream: [u8; 64] = field(&event.data, "stream").try_into().ok()?;
                Some((event.source, stream))
            })
            .collect();
        let mut missing = BTreeSet::new();
        for event in events
            .iter_mut()
            .filter(|event| event.name == "tee.stream.extended")
        {
            let book = event.source;
            let Some(opening) = ExtendedStream::from_event(book, &event.data) else {
                continue;
            };
            if opened_terms(book, event).is_some() {
                continue;
            }
            if let Some(init) = known.get(&(book, event.id.as_slice())) {
                if hex::decode(init).is_ok_and(|bytes| opening.terms(&bytes).is_some()) {
                    event.data[S1_FIELD] = json!(init);
                    continue;
                }
            }
            // An unresolved event stays eligible for the next finalized read.
            let state = match books.entry(book) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(self.wallet.account_data(book).await)
                }
            };
            let valid = |init: &Vec<u8>| opening.terms(init).is_some();
            let retained = state
                .as_deref()
                .and_then(|state| opening.retained_init(state));
            let reclaimed = reclaimed.contains(&(book, opening.stream));
            let init = match (retained.filter(valid), reclaimed) {
                (Some(init), _) => Some(init),
                (None, false) => self.stream_init(opening.stream).await.filter(valid),
                (None, true) => None,
            };
            if let Some(init) = init {
                event.data[S1_FIELD] = json!(hex::encode(init));
            } else if reclaimed {
                missing.insert(book);
            }
        }
        for book in missing {
            let Some(state) = books
                .get(&book)
                .and_then(|bytes| read_book_state(bytes.as_deref()?))
            else {
                continue;
            };
            if state.init.model_hash
                != <[u8; 32]>::from(Sha256::digest(state.init.model_name.as_bytes()))
                || k1::book(
                    &self.packages,
                    &self.gosh,
                    state.init.model_name.as_str(),
                    state.init.flags,
                ) != book
            {
                continue;
            }
            let newest_order = events
                .iter()
                .filter(|event| event.source == book)
                .filter_map(|event| match event.name.as_str() {
                    "tee.stream.extended" => {
                        ExtendedStream::from_event(book, &event.data).map(|row| row.counter)
                    }
                    "tee.stream.deployed" => {
                        decode_terms(book, &event.data).map(|terms| number(&terms, 328))
                    }
                    _ => None,
                })
                .max();
            if newest_order.is_some_and(|counter| counter > state.order_counter) {
                continue;
            }
            // B5 and B14: a reclaimed failed Init has lost its S1 opening, but the
            // Book still records each current offer's actual remaining allotments.
            let offers: BTreeMap<_, _> = state
                .offers
                .iter()
                .map(|offer| ((offer.seller_wallet.0, offer.provider_id), offer))
                .collect();
            for event in events
                .iter_mut()
                .filter(|event| event.source == book && event.name == "tee.offer.stored")
            {
                let Some(native) = offer_id(&event.data).and_then(|id| offers.get(&id)) else {
                    continue;
                };
                if event.data["signed_at"].as_u64() == Some(native.signed_at)
                    && field(&event.data, "rates_sha256") == native.rates_sha256
                    && field(&event.data, "miner_pubkey") == native.registration.miner_pubkey
                    && field(&event.data, "tls_spki_sha256") == native.registration.tls_spki_sha256
                    && event.data["endpoint"].as_str().map(str::as_bytes)
                        == Some(native.provider.as_slice())
                {
                    event.data[NATIVE_SLOTS] = json!(native.remaining_slots);
                }
            }
        }
    }

    fn follow_book(&self, book: [u8; 64]) -> bool {
        if self.books.lock().unwrap().insert(book) {
            self.wallet.follow_book(book);
            true
        } else {
            false
        }
    }

    async fn discovery_view(&self) -> Option<Arc<View>> {
        // Start after the caller registered the Book. An earlier concurrent read could
        // have taken its query set before the Book was registered.
        let _hurry = Hurry::of(self);
        let _reading = self.reading.lock().await;
        self.read_network().await
    }

    /// C11: the view of a Book followed just now: the one already read if the Book is in it.
    async fn first_view(&self, book: [u8; 64]) -> Option<Arc<View>> {
        let cached = self.view.lock().unwrap().clone();
        if cached.events.iter().any(|event| event.source == book) {
            return Some(cached);
        }
        self.discovery_view().await
    }

    /// C11: the view for a purchase in `book`: the background's last one, unless its read failed
    /// or the next one already takes longer than it did; then the next one.
    async fn purchase_view(&self, book: [u8; 64]) -> Option<Arc<View>> {
        self.follow_book(book);
        let view = self.view.lock().unwrap().clone();
        if !view.events.iter().any(|event| event.source == book) {
            return self.discovery_view().await;
        }
        let last = *self.last_read.lock().unwrap();
        if last.is_some_and(|(end, took)| end.elapsed() <= took) {
            return Some(view);
        }
        self.refresh(&view).await.ok()
    }

    async fn await_admission(&self) {
        self.wait(|_| self.wallet.admission_ready().then_some(()))
            .await
    }

    /// Waits until the buyer client's view gives what `wanted` finds.
    pub async fn wait<T>(&self, wanted: impl Fn(&View) -> Option<T>) -> T {
        let mut view = self.view.lock().unwrap().clone();
        loop {
            if let Some(found) = wanted(&view) {
                return found;
            }
            view = self.read_after(&view).await;
        }
    }

    /// C7: the open deal of a session.
    pub fn deal(&self, session: &str, model: &str) -> Option<Arc<Open>> {
        let key = (session.to_owned(), market_model(model).to_owned());
        self.sessions.lock().unwrap().get(&key).cloned()
    }

    /// C1 step 6: the buyer sets the buyer client to sort by `sort`, or to the default choice.
    pub fn set_sort(&self, sort: Option<Sort>) {
        *self.sort.lock().unwrap() = sort;
    }

    /// K1: the Book of a model and of the pricing method by which it is bought.
    pub fn book(&self, model: &str) -> [u8; 64] {
        let model = market_model(model);
        let method = self.methods.lock().unwrap().get(model).copied();
        k1::book(&self.packages, &self.gosh, model, method.unwrap_or(0))
    }

    /// C1: from now on `model` is bought by the pricing `method`, also after a restart; false while
    /// a deal or an order of the former one is open, which is found in the former Book.
    pub fn price_by(&self, model: &str, method: u64) -> io::Result<bool> {
        let model = market_model(model);
        let mut methods = self.methods.lock().unwrap();
        if methods.get(model).copied().unwrap_or(0) == method {
            return Ok(true);
        }
        if Kept::read_beside(&self.disk)?
            .iter()
            .any(|kept| kept.model == model)
        {
            return Ok(false);
        }
        methods.insert(model.to_owned(), method);
        write_methods(&self.disk, &methods)?;
        Ok(true)
    }

    fn ordered(&self, model: &str) -> u128 {
        let ordered = self.ordered.lock().unwrap();
        ordered.get(model).copied().unwrap_or(0)
    }

    /// C0: one call of the application: its body and its header `x-session-id`.
    pub async fn chat(self: &Arc<Self>, body: Value, header: Option<&str>) -> Reply {
        self.chat_as(body, header, false, None, &Arc::default())
            .await
            .1
    }

    /// C0 for the session `header` or the body's. With the reply goes the deal and the number
    /// of the request that went out for it, if one did. Each request is recorded with the `id`.
    /// `failed` gets why its last order opened no deal.
    pub(crate) async fn chat_as(
        self: &Arc<Self>,
        body: Value,
        header: Option<&str>,
        purchased: bool,
        id: Option<&str>,
        failed: &Arc<Mutex<Option<sdk::Error>>>,
    ) -> (Option<([u8; 64], u64)>, Reply) {
        self.call_as(body, None, header, purchased, id, failed)
            .await
    }

    /// `chat_as`, or the `operation` whose model is in `body`: it goes out in place of the body, and
    /// its answer comes as a stream.
    pub(crate) async fn call_as(
        self: &Arc<Self>,
        mut body: Value,
        operation: Option<Arc<Operation>>,
        header: Option<&str>,
        purchased: bool,
        id: Option<&str>,
        failed: &Arc<Mutex<Option<sdk::Error>>>,
    ) -> (Option<([u8; 64], u64)>, Reply) {
        let model = market_model(body["model"].as_str().unwrap_or_default());
        let key = (session(&body, header), model.to_owned());
        let streaming = body["stream"] == true || operation.is_some();
        body["stream"] = json!(true);
        let book = self.book(&key.1);
        let newly_followed = self.follow_book(book);
        let sent = |deal: &Open, n: u64| (n > 0).then_some((deal.deal.stream, n));
        let current = || self.sessions.lock().unwrap().get(&key).cloned();
        let lock = || {
            let mut sessions = self.opening.lock().unwrap();
            let opening = sessions.entry(key.clone()).or_default();
            opening.upgrade().unwrap_or_else(|| {
                let new = Arc::default();
                *opening = Arc::downgrade(&new);
                new
            })
        };
        let mut old = current();
        let mut answered = None;
        let mut reopen = false;
        // C4: every offer that moved this call, and those whose order of another call failed.
        let mut excluded = Vec::new();
        let mut held = loop {
            if let Some(deal) = old.take() {
                let mode = deal.kept.lock().unwrap().purchase;
                if purchased && mode.is_none() {
                    return (None, Reply::Nothing);
                }
                let (n, answer, next) = self.attempt(&deal, &body, operation.clone(), id).await;
                let fixed = mode.is_some_and(|(direct, manual)| direct || manual);
                if !matches!(next, Some(Next::Move | Next::NewDeal)) || fixed {
                    if next == Some(Next::NewDeal) {
                        self.drop_session(&deal, false);
                    }
                    return (
                        sent(&deal, n),
                        self.reply(&key, deal, n, answer, streaming).await,
                    );
                }
                reopen = next == Some(Next::NewDeal);
                if !reopen {
                    excluded.push(deal.offer());
                }
                answered = Some((deal, n, answer));
            }
            // Stable requests do not take the transition lock. Before retiring a deal, verify
            // that a concurrent caller has not already installed its successor.
            let mut held = lock().lock_owned().await;
            if let Some((offer, order)) = held.as_mut() {
                // C2: the call that sent this order has left.
                if order.await.is_none() {
                    excluded.push(*offer);
                }
                *held = None;
            }
            if let Some(live) = current().filter(|live| {
                answered
                    .as_ref()
                    .is_none_or(|(old, ..)| !Arc::ptr_eq(live, old))
            }) {
                old = Some(live);
                drop(held);
                continue;
            }
            let resolved = self.order_resolved.notified();
            if !*self.running.lock().unwrap() {
                return (None, Reply::Nothing);
            }
            // C9: no new deal before the deals on the disk are recovered.
            if !self.recovered.load(Ordering::SeqCst)
                || matches!(self.purchase_state(&key), Some(PurchaseState::Implicit(_)))
            {
                drop(held);
                resolved.await;
                continue;
            }
            break held;
        };

        let mut moving = answered
            .as_ref()
            .and_then(|(old, ..)| current().filter(|live| Arc::ptr_eq(live, old)));
        if reopen {
            if let Some(old) = moving.take() {
                self.drop_session(&old, true);
            }
        }
        let purchase = self.purchase_state(&key);
        let resume = match purchase {
            Some(PurchaseState::Automatic {
                protected,
                order: None,
            }) => Some(protected),
            _ => None,
        };
        let replacement_purchase = purchased
            || answered
                .as_ref()
                .is_some_and(|(old, ..)| old.kept.lock().unwrap().purchase.is_some());
        let pending = matches!(
            purchase,
            Some(PurchaseState::Automatic { order: Some(_), .. })
        );
        if moving.is_none() && (pending || replacement_purchase != resume.is_some()) {
            return match answered {
                Some((old, n, answer)) => {
                    drop(held);
                    (
                        sent(&old, n),
                        self.reply(&key, old, n, answer, streaming).await,
                    )
                }
                None => (None, Reply::Nothing),
            };
        }

        // C11: ordinary requests use the cached view. A new deal can start only after the
        // followed Book has been observed.
        let view = if newly_followed {
            self.first_view(book).await.unwrap_or_default()
        } else {
            self.view.lock().unwrap().clone()
        };
        let protected_call = self.protected.required.load(Ordering::SeqCst)
            || resume == Some(true)
            || answered
                .as_ref()
                .is_some_and(|(old, ..)| old.protected_deal.load(Ordering::SeqCst));
        let avoid = {
            let running = self.running.lock().unwrap();
            if !*running {
                return (None, Reply::Nothing);
            }
            let purchases = self.purchases.lock().unwrap();
            let avoid = self.avoid.lock().unwrap().remove(&key);
            let abandoned = self.abandoned.lock().unwrap().remove(&key);
            if abandoned.is_some() {
                self.save_purchase(&key, purchases.get(&key).copied())
                    .expect("cannot persist buyer purchase");
            }
            avoid.unwrap_or_default()
        };
        let offers = self.eligible(&view, &key.1, &body, operation.as_deref(), protected_call);
        if let Some(dearest) = offers.iter().map(|offer| offer.ordered).max() {
            self.expect_ordered(&key.1, dearest);
        }
        // C1-C4: no offer at the first selection is different from exhausting
        // the sellers of a call. Preserve the last answer on a move.
        if offers.is_empty()
            && answered.is_none()
            && avoid.is_empty()
            && excluded.is_empty()
            && !self.outdated(&view)
        {
            let error = if self.last_read.lock().unwrap().is_none() || self.wallet.unserved(book) {
                sdk::Error::Transport
            } else {
                sdk::Error::NoOffer
            };
            *failed.lock().unwrap() = Some(error);
            return (None, Reply::Nothing);
        }
        let mut left: Vec<_> = offers
            .iter()
            .filter(|offer| {
                let id = offer.id();
                !avoid.contains(&id) && !excluded.contains(&id)
            })
            .collect();
        // U4: with no successor to order, the deal stays in place.
        if self.outdated(&view) {
            left.clear();
            *failed.lock().unwrap() = Some(sdk::Error::Outdated);
        }
        let choose = self.chooser(&view, book);
        while let Some(offer) = choose(&left) {
            // With no replacement to order, deliver the last error and leave its deal in place.
            if let Some(old) = moving.take() {
                self.close_with_successor(old, true);
            }
            let (buyer, session, chosen) = (self.clone(), key.clone(), offer.clone());
            let failed = failed.clone();
            let order = Box::pin(async move {
                buyer
                    .order_for_session(&session, &chosen, replacement_purchase, &failed)
                    .await
            });
            let ordered = held.insert((offer.id(), order)).1.as_mut().await;
            *held = None;
            if let Some((deal, installed)) = ordered {
                if !installed {
                    break;
                }
                let (n, answer, next) = self.attempt(&deal, &body, operation.clone(), id).await;
                if next == Some(Next::Move) {
                    moving = Some(deal.clone());
                } else if next == Some(Next::NewDeal) {
                    self.drop_session(&deal, true);
                }
                answered = Some((deal, n, answer));
                if next != Some(Next::Move) {
                    break;
                }
            }
            let tried = offer.id();
            left.retain(|other| other.id() != tried);
        }
        drop(held);
        let Some((deal, n, answer)) = answered else {
            return (None, Reply::Nothing);
        };
        (
            sent(&deal, n),
            self.reply(&key, deal, n, answer, streaming).await,
        )
    }

    /// C2: `order` for the session `key` itself.
    async fn order_for_session(
        self: &Arc<Self>,
        key: &Session,
        offer: &Offer,
        replacement_purchase: bool,
        failed: &Mutex<Option<sdk::Error>>,
    ) -> Ordered {
        let purchase = replacement_purchase.then_some((false, None));
        let deal = self
            .order_with_purchase(key, offer, purchase, replacement_purchase, failed)
            .await?;
        // A close can revoke the suspended purchase while the order is in flight.
        let installed = {
            let mut sessions = self.sessions.lock().unwrap();
            if deal.closed.load(Ordering::SeqCst)
                || (replacement_purchase
                    && self.purchase_state(key) == Some(PurchaseState::Revoked))
            {
                false
            } else {
                sessions.insert(key.clone(), deal.clone());
                true
            }
        };
        if !installed {
            self.close_deal(deal.clone());
        }
        Some((deal, installed))
    }

    /// C1: the candidates of `model` that the protected requirement,
    /// the buyer's own policy for `body` and the model's protected listings admit and that can hold
    /// the typical request that the application states.
    fn eligible(
        &self,
        view: &View,
        model: &str,
        body: &Value,
        operation: Option<&Operation>,
        protected: bool,
    ) -> Vec<Offer> {
        let allow = self.allow.lock().unwrap().clone();
        let typical = *self.typical.lock().unwrap();
        let tokens: u64 = typical.into_iter().flatten().map(u64::from).sum();
        let mut offers = self.orderable(view, model);
        offers.retain_mut(|offer| {
            let Some(ordered) = offer.ordered(body, operation) else {
                return false;
            };
            offer.ordered = ordered;
            (!protected || offer.protected.is_some())
                && (offer.rates.method() != Some(0)
                    || tokens <= offer.rates.context_length().into())
                && allow.as_ref().is_none_or(|allow| allow(model, offer, body))
                && self.supports_model(offer, model, view)
        });
        offers
    }

    /// C1: the choice among the offers left of `book`, by its history in `view`.
    fn chooser<'o>(
        &self,
        view: &View,
        book: [u8; 64],
    ) -> impl Fn(&[&'o Offer]) -> Option<&'o Offer> {
        let streams = offers_by_stream(view, book);
        let ready = self.rank_since(view).is_some();
        let (history, answers) = if ready {
            self.history(view, book, &streams)
        } else {
            Default::default()
        };
        let sort = *self.sort.lock().unwrap();
        let minimum = *self.minimum_speed.lock().unwrap();
        let tuning = view.value(self.parameters, "tuning").clone();
        let mut medians = Medians {
            minimum,
            typical: *self.typical.lock().unwrap(),
            ..Default::default()
        };
        // An order by price or latency needs the speeds only for the application's minimum.
        if minimum.is_some() || matches!(sort, None | Some(Sort::Speed)) {
            medians.speeds = speeds(&answers);
        }
        if sort == Some(Sort::Latency) {
            medians.first_tokens = first_tokens(&answers);
        }
        move |left| {
            let draw = || f64::from(rand_core::OsRng.next_u32()) / 4_294_967_296.0;
            if ready && !left.is_empty() {
                choose(left, &history, &tuning, sort, &medians, draw)
            } else {
                None
            }
        }
    }

    /// C1, X6, GOSH Sandbox §5 `receipt_required`: whether only protected offers are taken. The view
    /// then follows the releases and the verifiers of the seller wallets (M W3: SNP and TDX) at
    /// once, so that the first choice already appraises its offers.
    pub fn require_protected(&self, required: bool) {
        if required {
            let platforms = ["snp", "tdx"].into_iter();
            let verifiers = platforms.filter_map(|p| k1::verifier(&self.packages, &self.gosh, p));
            for account in verifiers.chain([k1::code_store(&self.packages, &self.gosh)]) {
                self.wallet.follow(account);
            }
        }
        self.protected.required.store(required, Ordering::SeqCst);
    }

    /// GOSH Sandbox §5, X6.1: verify a protected offer of `model` before displaying its capability.
    pub fn supports(&self, model: &str, offer: &Offer) -> bool {
        let view = self.view.lock().unwrap().clone();
        self.supports_model(offer, model, &view)
    }

    fn supports_model(&self, offer: &Offer, model: &str, view: &View) -> bool {
        if offer.protected.is_none() {
            return !self.protected.required.load(Ordering::SeqCst);
        }
        self.protected_profile(model, offer, view)
            .is_some_and(|context| evidence::verify_listing(offer, model, &context))
    }

    fn protected_now(&self) -> u64 {
        let (block_time, observed) = *self.protected_clock.lock().unwrap();
        block_time.saturating_add(observed.elapsed().as_secs())
    }

    /// U4, K3: whether the miner release of this program is retired, by its newest `retire_at` in
    /// `view` and the running chain time.
    fn outdated(&self, view: &View) -> bool {
        let release = self.release.lock().unwrap();
        let Some(release) = release.as_deref() else {
            return false;
        };
        let k3 = k1::code_store(&self.packages, &self.gosh);
        let own = |data: &Value| data["release_id"] == release;
        view.newest(k3, "tee.release.retiring", own)
            .and_then(|event| event.data["retire_at"].as_u64())
            .is_some_and(|at| at <= self.protected_now().max(view.now))
    }

    fn protected_profile(
        &self,
        model: &str,
        offer: &Offer,
        view: &View,
    ) -> Option<evidence::ProfileContext> {
        let now = self.protected_now().max(view.now);
        let listing = offer.protected.as_deref()?;
        let profile = release_profile(&offer.provider, model)?;
        profile
            .matches(&offer.provider, model, &listing.tee_profile_sha256)
            .then_some(())?;
        let registration = view.newest(offer.seller_wallet, "tee.registration_v2", |_| true)?;
        // M W3: the wallet emits the platform's name as its data bytes.
        let platform = String::from_utf8(field(&registration.data, "platform")).ok()?;
        let platform = platform.as_str();
        let registration = tee_market_api::Registration {
            miner_pubkey: field(&registration.data, "miner_pubkey").try_into().ok()?,
            tls_spki_sha256: field(&registration.data, "tls_spki_sha256")
                .try_into()
                .ok()?,
            platform: match platform {
                "tdx" => tee_market_api::platform::TDX,
                "snp" => tee_market_api::platform::SNP,
                "nitro" => tee_market_api::platform::NITRO,
                _ => return None,
            },
            issued_at: registration.data["issued_at"].as_u64()?,
            expires_at: registration.data["expires_at"].as_u64()?,
            release_id: field(&registration.data, "release_id").try_into().ok()?,
        };
        (registration.miner_pubkey == offer.miner_pubkey
            && registration.tls_spki_sha256 == offer.tls_spki_sha256
            && registration.issued_at <= view.now
            && now < registration.expires_at)
            .then_some(())?;
        let k3 = k1::code_store(&self.packages, &self.gosh);
        self.wallet.follow(k3);
        let verifier = if platform == "nitro" {
            k1::nitro_verifier(&self.packages, &self.gosh)
        } else {
            k1::verifier(&self.packages, &self.gosh, platform)?
        };
        self.wallet.follow(verifier);
        let id = hex::encode(registration.release_id);
        let admission = view.newest(k3, "tee.release.admitted", |data| data["release_id"] == id)?;
        (admission.data["platform"] == platform && admission.block_time <= view.now)
            .then_some(())?;
        let mut valid_until = offer.expires_at.min(registration.expires_at);
        if let Some(retirement) =
            view.newest(k3, "tee.release.retiring", |data| data["release_id"] == id)
        {
            valid_until = valid_until.min(retirement.data["retire_at"].as_u64()?);
        }
        // X6.1: K3 admits a measured release with all its code, and its core signs a protected
        // offer only for a profile of that code. So this admission binds the profile.
        // Extensions X12: until its first upgrade a verifier runs the code of its deploy.
        let current = view
            .newest(verifier, "tee.code.selected", |_| true)
            .or_else(|| {
                view.newest(verifier, tee_seller::daughter_chain::ACCOUNT_INIT, |_| true)
            })?;
        (current.block_time <= view.now).then_some(())?;
        let package = tee_seller::daughter_chain::selected_package(&current.data)?;
        let code = self.wallet.verifier_code(&package)?;
        let code_hash = tee_market_api::blake3::hash(&code);
        let opening = tee_seller::policy_opening::policy_opening(&code, &code_hash)?;
        opening
            .scope
            .starts_with(&format!("{platform}:"))
            .then_some(())?;
        if opening.effective_at > now {
            valid_until = valid_until.min(opening.effective_at);
        }
        (now < valid_until).then_some(())?;
        Some(evidence::ProfileContext {
            profile,
            time: AppraisalTime {
                chain_time: now,
                policy_selection: field(&current.data, "selected_code_id").try_into().ok()?,
                policy_effective_at: if opening.effective_at <= now {
                    opening.effective_at
                } else {
                    0
                },
                release_id: registration.release_id,
                measurements_sha256: field(&admission.data, "measurements_sha256")
                    .try_into()
                    .ok()?,
            },
            registration_sha256: Sha256::digest(registration.to_bytes()).into(),
            network: self.wallet.network_id()?,
            valid_until,
        })
    }

    /// X6, X6.1: the deal's qualification on the buyer's own connection to its seller, before
    /// any prompt; none when it cannot be established.
    pub async fn qualify(&self, deal: &Open, offer: &Offer) -> bool {
        let view = self.view.lock().unwrap().clone();
        let Some(context) = self.protected_profile(&deal.deal.model, offer, &view) else {
            return false;
        };
        let at = deal.at.lock().unwrap().clone();
        let Some(channel) =
            evidence::Channel::connect(&at, deal.deal.tls_spki_sha256, &deal.deal.keys.sign).await
        else {
            return false;
        };
        let accepted = evidence::qualify(&channel, &deal.deal, &deal.book, offer, &context).await;
        let Some(accepted) = accepted else {
            return false;
        };
        if !self.qualification_current(&deal.deal.model, offer, &accepted) {
            return false;
        }
        *deal.protected_offer.lock().unwrap() = Some(offer.clone());
        deal.protected_deal.store(true, Ordering::SeqCst);
        *deal.route.lock().unwrap() = Some((channel, accepted));
        true
    }

    fn qualification_current(
        &self,
        model: &str,
        offer: &Offer,
        accepted: &evidence::Accepted,
    ) -> bool {
        #[cfg(test)]
        if let Some(current) = evidence::CURRENT.with(|c| c.borrow_mut().pop_front()) {
            return current;
        }
        let view = self.view.lock().unwrap().clone();
        self.protected_profile(model, offer, &view)
            .is_some_and(|context| {
                context.time.same_authority(accepted.appraisal)
                    && context.time.chain_time < accepted.valid_until
            })
    }

    /// X6.2: one background read of each package not yet kept; a verified one is stored before
    /// its acknowledgement, and an incomplete one withholds new work of its deal.
    pub fn retrieve(self: &Arc<Self>, reads: &mut tokio::task::JoinSet<()>) {
        let mut packages = self.protected.packages.lock().unwrap();
        for ((_, n), package) in packages.iter_mut() {
            if package.reading || package.outcome != evidence::Outcome::Pending {
                continue;
            }
            package.reading = true;
            let (buyer, deal, accepted, n) = (
                self.clone(),
                package.deal.clone(),
                package.accepted.clone(),
                *n,
            );
            reads.spawn(async move {
                let channel = deal.route.lock().unwrap().as_ref().map(|r| r.0.clone());
                let channel = match channel.filter(|channel| !channel.closed()) {
                    Some(channel) => Some(channel),
                    // X6: a read on a new connection signs again on it.
                    None => {
                        let at = deal.at.lock().unwrap().clone();
                        evidence::Channel::connect(
                            &at,
                            deal.deal.tls_spki_sha256,
                            &deal.deal.keys.sign,
                        )
                        .await
                    }
                };
                let outcome = match channel {
                    // X6.2: a package that the buyer's own disk does not take is a machine
                    // error, not an incomplete package.
                    Some(channel) => {
                        evidence::retrieve(&channel, &deal.deal, n, &accepted, &buyer.disk)
                            .await
                            .expect("the buyer's disk takes no package")
                    }
                    None => evidence::Outcome::Pending,
                };
                let mut packages = buyer.protected.packages.lock().unwrap();
                let key = (deal.deal.stream, n);
                // P14: a request refused before its admission has no package; another absent
                // package is missing evidence.
                let refused = packages.get(&key).is_some_and(|package| package.refused);
                let outcome = match outcome {
                    evidence::Outcome::Absent if refused => {
                        packages.remove(&key);
                        return;
                    }
                    evidence::Outcome::Absent => evidence::Outcome::Incomplete,
                    outcome => outcome,
                };
                if outcome == evidence::Outcome::Incomplete {
                    deal.withheld.store(true, Ordering::SeqCst);
                }
                match outcome {
                    evidence::Outcome::Kept => {
                        packages.remove(&key);
                    }
                    outcome => {
                        if let Some(package) = packages.get_mut(&key) {
                            package.reading = false;
                            package.outcome = outcome;
                        }
                    }
                }
            });
        }
    }

    /// C6: the buyer closes the session.
    pub fn close(self: &Arc<Self>, session: &str, model: &str) {
        if let Some(deal) = self.deal(session, model) {
            self.close_deal(deal);
        }
    }

    /// C11: follows the chain in the background and sends what the deals need (C6, C9, C10).
    pub async fn follow(self: Arc<Self>) {
        // X6.2: the background package reads end with this work.
        let mut reads = tokio::task::JoinSet::new();
        let rounds = self.rounds.lock().unwrap().take();
        let round = |change: fn(&mut (u64, u64))| {
            if let Some(rounds) = &rounds {
                rounds.send_modify(change);
            }
        };
        loop {
            let previous = self.view.lock().unwrap().clone();
            let Ok(view) = self.next_view(&previous).await else {
                continue;
            };
            self.unfinished.store(false, Ordering::SeqCst);
            round(|(begun, _)| *begun += 1);
            self.recover(&view).await;
            let deals = self.deals.lock().unwrap().clone();
            let closing: Vec<_> = self
                .closing
                .lock()
                .unwrap()
                .keys()
                .copied()
                .filter(|stream| !deals.iter().any(|deal| &deal.deal.stream == stream))
                .collect();
            self.follow_deals(&view, closing, deals).await;
            if !self.unfinished.load(Ordering::SeqCst) {
                round(|(begun, done)| *done = *begun);
            }
            self.restore_boosts(&view).await;
            let reclaims = self.reclaims.lock().unwrap().clone();
            for (book, terms, _) in reclaims.into_values() {
                self.reclaim(&view, book, &terms).await;
            }
            self.set_pace(&view).await;
            // X6.2: a machine error of the buyer's disk in a read ends the buyer.
            while let Some(read) = reads.try_join_next() {
                match read {
                    Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
                    _ => {}
                }
            }
            self.retrieve(&mut reads);
        }
    }

    /// C10: waits until the deals have the money that they need after what was asked before this call:
    /// for a whole round of the background work that leaves no balance unread and no `next` without
    /// its outcome, or for the end of that work.
    pub(crate) async fn settled(&self) {
        let _hurry = Hurry::of(self);
        let mut round = self.round.clone();
        let (begun, _) = *round.borrow();
        let _ = round.wait_for(|(_, done)| *done > begun).await;
    }

    /// C11, X1: observe independent streams together. W1 sends still
    /// take the wallet's nonce lock in submission order.
    async fn follow_deals(
        self: &Arc<Self>,
        view: &View,
        closing: Vec<[u8; 64]>,
        deals: Vec<Arc<Open>>,
    ) {
        use futures_util::future::join_all;

        tokio::join!(
            join_all(
                closing
                    .into_iter()
                    .map(|stream| self.advance_closing(stream, view))
            ),
            join_all(deals.iter().map(|deal| self.duties(deal, view))),
        );
    }

    pub async fn duties(self: &Arc<Self>, deal: &Arc<Open>, view: &View) {
        let events: Vec<_> = view.of_deal(deal.book, deal.deal.stream).collect();
        let newest = |name: &str| events.iter().rev().find(|e| e.name == name);
        let stream = hex::encode(deal.deal.stream);
        if view
            .newest(deal.book, "tee.stream.ended", |data| {
                data["stream"] == stream
            })
            .is_some()
        {
            self.forget_deal(deal, true);
            return;
        }
        if newest("tee.stream.failed").is_some() {
            return self.not_created(deal, view).await;
        }
        handed(deal, view);
        // G11: a definitively failed `next` lets the deal be topped up again. One that funded the
        // deal is over.
        let last = *deal.topped.lock().unwrap();
        let funded = events.iter().filter(|e| e.name == "tee.stream.funded");
        if let Some((_, Some(nonce))) = last.filter(|(at, _)| *at >= funded.count() as u128) {
            // The money of a call without a receiver stays at its address: it is not paid again.
            let refusal = self.refusal_status(view, deal.book, nonce);
            let gone = refusal == Some(ACCOUNT_NOT_FOUND);
            if !gone && self.failed(view, deal.book, nonce).await {
                // G11: the deal goes on with the money that it has.
                let fuel = tee_market_api::FUEL;
                if !self.out_of_fuel(view, deal.book, "market.next", fuel, nonce) {
                    self.set_topped(deal, |topped| {
                        topped.take_if(|(_, sent)| *sent == Some(nonce));
                    });
                }
            }
        }
        if newest("tee.stream.closing").is_some() {
            {
                let running = self.running.lock().unwrap();
                if !*running {
                    return;
                }
                self.drop_session(deal, true);
                self.track_closing(deal.book, deal.deal.stream, None);
            }
            self.advance_closing(deal.deal.stream, view).await;
            return;
        }
        if deal.closed.load(Ordering::SeqCst) {
            self.advance_closing(deal.deal.stream, view).await;
            return;
        }
        // G8, C10: do the authenticated state read only in the observer.
        // On a restart a report may still be in flight or never be published.
        let mut money = self.money(deal, view);
        let stream = deal.deal.stream;
        let snapshot = if money.open.is_empty() {
            None
        } else {
            self.stream_state(stream).await
        };
        if let Some(state) = &snapshot {
            // Admission can run during the read. Reconcile the current
            // set under the lock, retaining any newly admitted requests.
            let mut open = deal.open.lock().unwrap();
            money.open = std::mem::take(&mut *open);
            money.reconcile_usage(state);
            open.clone_from(&money.open);
        }
        self.settle_exposure(deal, None);
        if snapshot.as_ref().is_some_and(|s| s.done || s.ends_at != 0) {
            return;
        }
        // C6, S5: no answer runs, and the seller sent nothing for more than 1,200 s.
        let heard = seller_heard(view.of_deal(deal.book, stream));
        let silent = heard.is_some_and(|at| view.now > at.saturating_add(SELLER_SILENCE_S));
        if silent && !deal.runs() {
            let state = match snapshot {
                Some(state) => Some(state),
                None => self.stream_state(stream).await,
            };
            match state.map(|state| state.last_activity) {
                None => return,
                Some(at) if view.now > at.saturating_add(SELLER_SILENCE_S) => {
                    return self.close_with_successor(deal.clone(), true);
                }
                Some(_) => {}
            }
        }
        // C10: the guarded funding send rechecks that this deal is still live.
        let (live, manual) = {
            let sessions = self.sessions.lock().unwrap();
            let kept = deal.kept.lock().unwrap();
            let live = kept.stream.is_some()
                && sessions
                    .get(&(kept.session.clone(), kept.model.clone()))
                    .is_some_and(|live| Arc::ptr_eq(live, deal));
            (live, kept.purchase.is_some_and(|(_, manual)| manual))
        };
        if !live {
            return;
        }
        // X1: no top-up without the Stream's actual balance, read after the view's events.
        let Some((balance, debt)) = self.wallet.funds(deal.deal.stream).await else {
            self.unfinished.store(true, Ordering::SeqCst);
            return;
        };
        *deal.balance.lock().unwrap() = Some(balance);
        let current = self.view.lock().unwrap().clone();
        if deal.closed.load(Ordering::SeqCst)
            || current.of_deal(deal.book, deal.deal.stream).any(|event| {
                matches!(
                    event.name.as_str(),
                    "tee.stream.closing" | "tee.stream.ended" | "tee.stream.failed"
                )
            })
        {
            return;
        }
        if newest("tee.stream.handover").is_none() {
            return;
        }
        if balance.saturating_sub(debt) < tee_market_api::ACCOUNT_MINIMUM {
            self.restore_deal(deal.deal.stream, balance, debt, view)
                .await;
            return;
        }
        // A manually funded deal takes only its buyer's explicit `next`.
        if manual {
            return;
        }
        money.balance = balance;
        if let Some(value) = money
            .top_up()
            .and_then(|more| more.checked_add(book_call_funding(method::MARKET_NEXT)))
        {
            if self.uncovered(view, deal.book, method::MARKET_NEXT, value) {
                return;
            }
            if self.begin_funding(deal, money.fundings) {
                let sent = self.send_funding(deal, money.fundings, value).await;
                self.funding_sent(deal, money.fundings, sent);
                // A wallet that cannot pay or sign is an outcome, and any other refusal is sent again.
                if sent == Sent::Refused
                    && self.wallet.signer_status().is_none()
                    && self.no_funds(value).await.is_none()
                {
                    self.unfinished.store(true, Ordering::SeqCst);
                }
            }
            let topped = *deal.topped.lock().unwrap();
            let refused = |nonce| self.refusal_status(view, deal.book, nonce).is_some();
            if topped.is_some_and(|(at, sent)| at >= money.fundings && !sent.is_some_and(refused)) {
                self.unfinished.store(true, Ordering::SeqCst);
            }
        }
    }

    /// C9: removes a terminal deal and its keys, returning whether it was still followed.
    pub fn forget(&self, deal: &Arc<Open>) -> bool {
        self.forget_deal(deal, false)
    }

    fn forget_deal(&self, deal: &Arc<Open>, continue_session: bool) -> bool {
        let running = self.running.lock().unwrap();
        if !*running {
            return false;
        }
        let mut deals = self.deals.lock().unwrap();
        let Some(at) = deals.iter().position(|open| Arc::ptr_eq(open, deal)) else {
            return false;
        };
        deals.remove(at);
        drop(deals);
        self.drop_session(deal, continue_session);
        self.clear_closing(deal.deal.stream);
        deal.kept.lock().unwrap().delete(&self.disk);
        true
    }

    /// C2, C6, C9: a deal that was not created goes, and its money is reclaimed unless that was
    /// done.
    pub async fn not_created(&self, deal: &Arc<Open>, view: &View) {
        let mut events = view.of_deal(deal.book, deal.deal.stream);
        let reclaimed = events.any(|e| e.name == "tee.stream.reclaimed");
        if self.forget(deal) && !reclaimed {
            self.reclaim(view, deal.book, &deal.terms).await;
        }
    }

    /// G11: the definitive native failure of the buyer wallet's message at the ingress `nonce`:
    /// its `tee.call.failed`, or its node's answer that it was not consumed.
    async fn failed(&self, view: &View, to: [u8; 64], nonce: u64) -> bool {
        self.call_failed(view, to, nonce) || self.wallet.not_consumed(nonce, to).await
    }

    /// G11: the buyer wallet's `tee.call.failed` of the ingress nonce `nonce`.
    fn call_failed(&self, view: &View, to: [u8; 64], nonce: u64) -> bool {
        view.events.iter().any(|e| {
            e.source == self.address
                && e.name == "tee.call.failed"
                && e.data["nonce"].as_u64() == Some(nonce)
                && field(&e.data, "to") == to
        })
    }

    /// G6, P19: `to` refused a call of `method` with exactly this `value` as too small. The same
    /// money never covers it, so the client does not send it again.
    fn uncovered(&self, view: &View, to: [u8; 64], method: u64, value: u128) -> bool {
        let value = value.to_string();
        view.events.iter().any(|e| {
            e.source == self.address
                && e.name == "tee.wallet.sent"
                && e.data["method"].as_u64() == Some(method)
                && e.data["value"] == value
                && field(&e.data, "to") == to
                && e.data["nonce"].as_u64().is_some_and(|nonce| {
                    self.refusal_status(view, to, nonce)
                        == Some(tee_market_api::status::NOT_COVERED)
                })
        })
    }

    /// G6, G11: whether `to` refused the call of this nonce because its receiver reserve `fuel` was
    /// too small. The same amount never covers it, so the client reports it once as an error of
    /// this release and does not send the call again.
    fn out_of_fuel(&self, view: &View, to: [u8; 64], method: &str, fuel: u128, nonce: u64) -> bool {
        let refused = self.refusal_status(view, to, nonce) == Some(OUT_OF_FUEL);
        if refused && self.out_of_fuel.lock().unwrap().insert(nonce) {
            report_out_of_fuel(method, to, fuel, OUT_OF_FUEL);
        }
        refused
    }

    fn refusal_status(&self, view: &View, to: [u8; 64], nonce: u64) -> Option<u32> {
        view.events.iter().find_map(|e| {
            let status = u32::try_from(e.data["status"].as_u64()?).ok()?;
            (status != 0
                && e.source == self.address
                && e.name == "tee.call.failed"
                && e.data["nonce"].as_u64() == Some(nonce)
                && field(&e.data, "to") == to)
                .then_some(status)
        })
    }

    /// G11, C9, C10: changes the deal's pending `next`, which its record keeps too while the
    /// client follows the deal.
    pub fn set_topped(
        &self,
        deal: &Arc<Open>,
        change: impl FnOnce(&mut Option<(u128, Option<u64>)>),
    ) {
        let running = self.running.lock().unwrap();
        if !*running {
            return;
        }
        let deals = self.deals.lock().unwrap();
        if !deals.iter().any(|open| Arc::ptr_eq(open, deal)) {
            return;
        }
        let mut topped = deal.topped.lock().unwrap();
        change(&mut topped);
        let mut kept = deal.kept.lock().unwrap();
        if kept.topped != *topped {
            kept.topped = *topped;
            kept.write(&self.disk);
        }
    }

    fn begin_funding(&self, deal: &Arc<Open>, fundings: u128) -> bool {
        let mut started = false;
        self.set_topped(deal, |topped| {
            let latest = self.view.lock().unwrap();
            let closing = latest.of_deal(deal.book, deal.deal.stream).any(|event| {
                matches!(
                    event.name.as_str(),
                    "tee.stream.closing" | "tee.stream.ended" | "tee.stream.failed"
                )
            });
            if !closing
                && !self.outdated(&latest)
                && !deal.closed.load(Ordering::SeqCst)
                && topped.is_none_or(|(at, _)| at < fundings)
            {
                *topped = Some((fundings, None));
                started = true;
            }
        });
        started
    }

    /// W1, G11: the deal's begun `next`, whose record keeps its nonce before it goes out.
    pub(crate) async fn send_funding(&self, deal: &Arc<Open>, fundings: u128, value: u128) -> Sent {
        let mut reservation = (fundings, None);
        let mut allocated = |nonce| {
            let mut kept = false;
            self.set_topped(deal, |topped| {
                if *topped == Some(reservation) {
                    reservation = (fundings, Some(nonce));
                    *topped = Some(reservation);
                    kept = true;
                }
            });
            kept
        };
        let stream = deal.deal.stream.to_vec();
        // Only a Wallet that allocates proves that nothing went out before its nonce.
        let unallocated = if self.wallet.allocates() {
            Some(Unallocated {
                buyer: self,
                deal,
                fundings,
            })
        } else {
            None
        };
        let sent = self
            .wallet
            .send_funded(
                deal.book,
                "market.next",
                stream,
                value,
                tee_market_api::FUEL,
                &mut allocated,
            )
            .await;
        std::mem::forget(unallocated);
        sent
    }

    /// W5: the error of a call with `value` that did not go out, if the wallet does not hold enough.
    pub(crate) async fn no_funds(&self, value: u128) -> Option<sdk::Error> {
        let (needed, balance) = self.wallet.shortfall(value).await?;
        Some(sdk::Error::NoFunds { needed, balance })
    }

    fn funding_sent(&self, deal: &Arc<Open>, fundings: u128, sent: Sent) {
        self.set_topped(deal, |topped| {
            if let Some((at, nonce)) = *topped {
                if at == fundings {
                    *topped = match sent {
                        Sent::Unknown(sent) => Some((fundings, sent.or(nonce))),
                        Sent::Refused => None,
                    };
                }
            }
        });
    }

    /// C9: ends the buyer: no further purchase or record, and the background work of its orders
    /// stops. What is on the disk stays for the next start.
    pub fn stop(&self) {
        self.stop_running(&mut self.running.lock().unwrap());
    }

    fn stop_running(&self, running: &mut bool) {
        *running = false;
        self.stopped.notify_waiters();
        self.order_resolved.notify_waiters();
    }

    fn stop_on_disk_error(&self, running: &mut bool, error: io::Error) {
        eprintln!("cannot persist buyer purchase: {error}");
        self.stop_running(running);
    }

    pub fn close_deal(self: &Arc<Self>, deal: Arc<Open>) {
        self.close_with_successor(deal, false);
    }

    fn close_with_successor(self: &Arc<Self>, deal: Arc<Open>, continue_session: bool) {
        let running = self.running.lock().unwrap();
        if !*running || !self.drop_session(&deal, continue_session) {
            return;
        }
        self.schedule_close(&deal);
    }

    /// The caller owns the retirement and holds the running guard.
    fn schedule_close(self: &Arc<Self>, deal: &Arc<Open>) {
        let stream = deal.deal.stream;
        let deals = self.deals.lock().unwrap();
        if !deals.iter().any(|open| Arc::ptr_eq(open, deal)) {
            return;
        }
        self.track_closing(deal.book, stream, None);
        let mut kept = deal.kept.lock().unwrap();
        if kept.stream.take().is_some() {
            kept.write(&self.disk);
        }
        drop(kept);
        drop(deals);
        let buyer = self.clone();
        let view = self.view.lock().unwrap().clone();
        tokio::spawn(async move {
            buyer.advance_closing(stream, &view).await;
            buyer.set_pace(&view).await;
        });
    }

    fn track_closing(&self, book: [u8; 64], stream: [u8; 64], prior: Option<Closing>) {
        self.closing
            .lock()
            .unwrap()
            .entry(stream)
            .or_insert_with(|| {
                prior.unwrap_or_else(|| {
                    let closing = Closing {
                        book,
                        sent: [None; 2],
                    };
                    closing.write(&self.disk, stream);
                    closing
                })
            });
    }

    fn finish_closing(&self, stream: [u8; 64]) {
        let running = self.running.lock().unwrap();
        if *running {
            self.clear_closing(stream);
        }
    }

    /// The deal has ended: its usage (C8) goes too.
    fn clear_closing(&self, stream: [u8; 64]) {
        let mut closing = self.closing.lock().unwrap();
        closing.remove(&stream);
        self.restoring.lock().unwrap().remove(&stream);
        let _ = fs::remove_file(self.minimum_file(stream));
        let _ = fs::remove_file(Closing::file(&self.disk, stream));
        let _ = fs::remove_file(usage::file(&self.disk, &stream));
    }

    fn minimum_file(&self, stream: [u8; 64]) -> PathBuf {
        self.disk
            .join(hex::encode(stream))
            .with_extension("minimum")
    }

    /// G8: how many top-ups the Stream had when this client last sent a restoration.
    fn restored_after(&self, stream: [u8; 64]) -> Option<usize> {
        let record = fs::read(self.minimum_file(stream)).ok()?;
        let (count, _): (usize, Option<u64>) = serde_json::from_slice(&record).ok()?;
        Some(count)
    }

    /// G8: the Boosts account of the buyer wallet keeps its minimum balance too. It is read at the
    /// start and then every 300 seconds, and again with the next view after a read without an
    /// answer.
    pub(crate) async fn restore_boosts(&self, view: &View) {
        if view.now < self.boosts_due.load(Ordering::SeqCst) {
            return;
        }
        let Some(market) = tee_market_api::k1::shared_from_init(&self.gosh, self.packages.as_ref())
        else {
            return;
        };
        let boosts = tee_market_api::k1::boosts(&market, &tee_market_api::Address(self.address)).0;
        let Ok(funds) = self.wallet.active_funds(boosts).await else {
            return;
        };
        self.boosts_due.store(view.now + 300, Ordering::SeqCst);
        let Some((balance, debt)) = funds else {
            return;
        };
        if balance.saturating_sub(debt) >= tee_market_api::ACCOUNT_MINIMUM {
            let _ = fs::remove_file(self.minimum_file(boosts));
            return;
        }
        if *self.running.lock().unwrap() {
            self.restore_minimum(boosts, balance, debt, view).await;
        }
    }

    /// G8: the minimum balance of a deal's account. An ended deal gave its whole balance away and
    /// keeps what comes later, so the state is read after the balance.
    async fn restore_deal(&self, stream: [u8; 64], balance: u128, debt: u128, view: &View) {
        if balance.saturating_sub(debt) < tee_market_api::ACCOUNT_MINIMUM
            && self.stream_state(stream).await.is_some_and(|s| !s.done)
        {
            self.restore_minimum(stream, balance, debt, view).await;
        }
    }

    async fn restore_minimum(&self, stream: [u8; 64], balance: u128, debt: u128, view: &View) {
        let minimum = tee_market_api::ACCOUNT_MINIMUM;
        if balance.saturating_sub(debt) >= minimum {
            return;
        }
        // G8: rent can immediately debit a Stream restored to exactly one SHELL.
        let amount = tee_market_api::ACCOUNT_START
            .saturating_add(debt)
            .saturating_sub(balance);
        let count = view
            .events
            .iter()
            .filter(|e| e.source == stream && e.name == "tee.stream.topped_up")
            .count();
        let path = self.minimum_file(stream);
        if !self.restoring.lock().unwrap().insert(stream) {
            return;
        }
        let result = self
            .submit_minimum(stream, amount, count, &path, view)
            .await;
        self.restoring.lock().unwrap().remove(&stream);
        if let Err(error) = result {
            eprintln!(
                "Cannot record Stream funding for {}: {error}",
                hex::encode(stream)
            );
        }
    }

    async fn submit_minimum(
        &self,
        stream: [u8; 64],
        amount: u128,
        count: usize,
        path: &Path,
        view: &View,
    ) -> io::Result<()> {
        let fuel = if view
            .events
            .iter()
            .any(|e| e.source == stream && e.name.starts_with("tee.stream."))
        {
            self.stream_reserve(view, stream, "receive")
        } else {
            tee_market_api::FUEL
        };
        // G11: a restart or another balance read does not resolve an outstanding payment.
        match fs::read(path) {
            Ok(bytes) => {
                let (prior, nonce): (usize, Option<u64>) = serde_json::from_slice(&bytes)?;
                if prior > count {
                    return Ok(());
                }
                if prior == count {
                    match nonce {
                        // The money stays at an address without an account: it was paid.
                        Some(nonce)
                            if self.refusal_status(view, stream, nonce)
                                != Some(ACCOUNT_NOT_FOUND)
                                && self.failed(view, stream, nonce).await =>
                        {
                            if self.out_of_fuel(view, stream, "receive", fuel, nonce) {
                                return Ok(());
                            }
                        }
                        None if self.wallet.allocates() => {}
                        _ => return Ok(()),
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        write_record(path, &json!([count, null]))?;
        match self
            .wallet
            .send_funded(
                stream,
                "receive",
                b"{}".to_vec(),
                amount,
                fuel,
                &mut |nonce| write_record(path, &json!([count, nonce])).is_ok(),
            )
            .await
        {
            Sent::Refused => fs::remove_file(path),
            Sent::Unknown(_) => Ok(()),
        }
    }

    /// S1: the state that the account of the deal's stream contract holds now.
    async fn stream_state(&self, stream: [u8; 64]) -> Option<tee_market_api::StreamState> {
        let data = self.wallet.account_data(stream).await?;
        tee_seller::stream_opening::stream_state(&data)
    }

    fn stream_reserve(&self, view: &View, stream: [u8; 64], method: &str) -> u128 {
        let known = self
            .deals
            .lock()
            .unwrap()
            .iter()
            .find(|open| open.deal.stream == stream)
            .map(|open| open.rates.lines.len());
        let lines = known
            .or_else(|| {
                let book = self.closing.lock().unwrap().get(&stream)?.book;
                view.rates(book, stream).map(|rates| rates.lines.len())
            })
            .unwrap_or(tee_market_api::Rates::MAX_LINES);
        tee_market_api::stream_fuel(tee_seller::method_id(method), &[], lines)
    }

    async fn advance_closing(&self, stream: [u8; 64], view: &View) {
        let Some(Closing { book, sent }) = self.closing.lock().unwrap().get(&stream).copied()
        else {
            return;
        };
        if view.of_deal(book, stream).any(|event| {
            matches!(
                event.name.as_str(),
                "tee.stream.ended" | "tee.stream.failed"
            )
        }) {
            self.finish_closing(stream);
            return;
        }
        let named = |name| view.of_deal(book, stream).any(|event| event.name == name);
        let due = usize::from(named("tee.stream.closing"));
        if due == 1 {
            // G8: a closing deal still pays the bills of its running answers.
            if named("tee.stream.handover") {
                if let Some((balance, debt)) = self.wallet.funds(stream).await {
                    self.restore_deal(stream, balance, debt, view).await;
                }
            }
            // C6, S5: the seller's last bill ends the deal, and this client only after its silence
            // and when no answer runs.
            let heard = seller_heard(view.of_deal(book, stream));
            let deals = self.deals.lock().unwrap();
            let runs = |deal: &Arc<Open>| deal.deal.stream == stream && deal.runs();
            if heard.is_none_or(|at| view.now <= at.saturating_add(SELLER_SILENCE_S))
                || deals.iter().any(runs)
            {
                return;
            }
        }
        // S5: the contract's own time of the seller's last message decides.
        if due == 1
            && self.stream_state(stream).await.is_none_or(|state| {
                state.done || view.now <= state.last_activity.saturating_add(SELLER_SILENCE_S)
            })
        {
            return;
        }
        let fuel = self.stream_reserve(view, stream, "stream.close");
        let last = sent[due];
        match last {
            Some(CloseSubmission::Rejected {
                nonce,
                status: 56 | 12,
            }) => {
                // A fresh send requires new funding after this exact refusal.
                let Some(failed) = view.events.iter().find(|e| {
                    e.source == self.address
                        && e.name == "tee.call.failed"
                        && e.data["nonce"].as_u64() == Some(nonce)
                        && e.data["status"]
                            .as_u64()
                            .is_some_and(|s| matches!(s, 12 | 56))
                        && field(&e.data, "to") == stream
                }) else {
                    return;
                };
                // Opening funding predates every close.
                let mut opened = false;
                if !view.of_deal(book, stream).any(|e| {
                    if e.source == stream && e.name == "tee.stream.funded" && !opened {
                        opened = true;
                        return false;
                    }
                    e.source == stream
                        && e.block_time >= failed.block_time
                        && matches!(
                            e.name.as_str(),
                            "tee.stream.funded" | "tee.stream.topped_up"
                        )
                }) {
                    if due == 1 || !named("tee.stream.handover") {
                        return;
                    }
                    if let Some((balance, debt)) = self.wallet.funds(stream).await {
                        self.restore_deal(stream, balance, debt, view).await;
                    }
                    return;
                }
            }
            // S5: the seller was heard again before this close ran, or the shortfall changed.
            None
            | Some(CloseSubmission::Sent(Sent::Refused))
            | Some(CloseSubmission::Rejected {
                status: 1402 | 1007,
                ..
            }) => {}
            Some(CloseSubmission::Sent(Sent::Unknown(Some(nonce)))) => {
                if let Some(status) = self.refusal_status(view, stream, nonce) {
                    self.out_of_fuel(view, stream, "stream.close", fuel, nonce);
                    // The Stream refused this stage. Finalized closing can still make
                    // the second stage due, including when another party started it.
                    self.record_close(
                        stream,
                        due,
                        last,
                        CloseSubmission::Rejected { nonce, status },
                    );
                    return;
                }
                if !self.wallet.not_consumed(nonce, stream).await {
                    return;
                }
            }
            _ => return,
        }
        // S5: the close brings what the deal lacks now. Without the account's state it waits.
        let Some(value) = self.wallet.close_funding(stream, view.now).await else {
            return;
        };
        {
            let running = self.running.lock().unwrap();
            if !*running {
                return;
            }
            let latest = self.view.lock().unwrap();
            if latest.of_deal(book, stream).any(|event| {
                matches!(
                    event.name.as_str(),
                    "tee.stream.ended" | "tee.stream.failed"
                ) || (due == 0 && event.name == "tee.stream.closing")
            }) {
                return;
            }
            let mut work = self.closing.lock().unwrap();
            let Some(work) = work.get_mut(&stream).filter(|work| work.sent[due] == last) else {
                return;
            };
            // W1: the record keeps the nonce before the send goes out; a restart releases a
            // reservation without one, which never went out.
            work.sent[due] = Some(CloseSubmission::Sent(Sent::Unknown(None)));
            work.write(&self.disk, stream);
        }
        let mut reserved = Sent::Unknown(None);
        let mut allocated = |nonce| {
            let sent = Sent::Unknown(Some(nonce));
            let recorded = self.record_close(
                stream,
                due,
                Some(CloseSubmission::Sent(reserved)),
                CloseSubmission::Sent(sent),
            );
            if recorded {
                reserved = sent;
            }
            recorded
        };
        let sent = self
            .wallet
            .send_funded(stream, "stream.close", vec![], value, fuel, &mut allocated)
            .await;
        if sent != reserved {
            self.record_close(
                stream,
                due,
                Some(CloseSubmission::Sent(reserved)),
                CloseSubmission::Sent(sent),
            );
        }
    }

    fn record_close(
        &self,
        stream: [u8; 64],
        stage: usize,
        last: Option<CloseSubmission>,
        outcome: CloseSubmission,
    ) -> bool {
        let running = self.running.lock().unwrap();
        if !*running {
            return false;
        }
        let mut work = self.closing.lock().unwrap();
        let Some(work) = work
            .get_mut(&stream)
            .filter(|work| work.sent[stage] == last)
        else {
            return false;
        };
        work.sent[stage] = Some(outcome);
        work.write(&self.disk, stream);
        true
    }

    /// Retire this Stream and preserve only an eligible purchase's policy.
    fn drop_session(&self, deal: &Arc<Open>, continue_session: bool) -> bool {
        let mut sessions = self.sessions.lock().unwrap();
        let first = !deal.closed.swap(true, Ordering::SeqCst);
        sessions.retain(|key, open| {
            if !Arc::ptr_eq(open, deal) {
                return true;
            }
            if first {
                let purchase = deal.kept.lock().unwrap().purchase;
                if continue_session && purchase == Some((false, false)) {
                    let protected = deal.protected_deal.load(Ordering::SeqCst);
                    self.set_purchase(
                        key,
                        PurchaseState::Automatic {
                            protected,
                            order: None,
                        },
                    );
                }
            }
            false
        });
        first
    }

    /// C2, C6 and B14. Reclaim a failed deploy using the Book's exact retained S1 and backing.
    /// M B14, C6, G11: one `reclaim` pays back the actual returned funds in one book execution,
    /// so the client reads its native result before taking further action. The original Book and
    /// S1 fix the reclaim inputs. A permanent rejection is retained and reported.
    pub async fn reclaim(&self, view: &View, book: [u8; 64], terms: &[u8]) {
        let stream: [u8; 64] = terms[..64].try_into().expect("S1 stream address");
        if view
            .of_deal(book, stream)
            .any(|e| e.name == "tee.stream.reclaimed")
        {
            let running = self.running.lock().unwrap();
            if *running {
                let _ = fs::remove_file(reclaim_file(&self.disk, stream));
                self.reclaims.lock().unwrap().remove(&stream);
            }
            return;
        }
        let last = self
            .reclaims
            .lock()
            .unwrap()
            .entry(stream)
            .or_insert_with(|| {
                // W1: a reservation without an allocated nonce never went out.
                let sent = read_reclaim(&self.disk, stream)
                    .filter(|(original, sent, _)| {
                        *original == book
                            && (!self.wallet.allocates() || *sent != Sent::Unknown(None))
                    })
                    .map(|(_, sent, _)| sent);
                (book, terms.to_vec(), sent)
            })
            .2;
        let file = reclaim_file(&self.disk, stream);
        let due = match last {
            None | Some(Sent::Refused) => true,
            Some(sent @ Sent::Unknown(Some(nonce))) => {
                let status = self.refusal_status(view, book, nonce);
                if let Some(status) = status.filter(|status| permanent_reclaim_refusal(*status)) {
                    let running = self.running.lock().unwrap();
                    if *running
                        && self
                            .reclaims
                            .lock()
                            .unwrap()
                            .get(&stream)
                            .is_some_and(|entry| entry.0 == book && entry.2 == last)
                        && read_reclaim(&self.disk, stream) == Some((book, sent, None))
                    {
                        let fuel = reclaim_fuel(&self.disk, stream);
                        write_record(&file, &json!({
                            "book":hex::encode(book), "sent":encode_submission(last), "refusal":status
                        })).expect("cannot persist buyer reclaim refusal");
                        if !self.out_of_fuel(view, book, "market.reclaim", fuel, nonce)
                            && status != tee_market_api::status::CLOSED
                        {
                            eprintln!("market.reclaim refused for Stream {} at nonce {nonce}: native status {status}", hex::encode(stream));
                        }
                    }
                    false
                } else if read_reclaim(&self.disk, stream).is_some_and(
                    |(original, prior, refusal)| {
                        original == book && prior == sent && refusal.is_some()
                    },
                ) {
                    false
                } else {
                    status.is_some() || self.wallet.not_consumed(nonce, book).await
                }
            }
            Some(Sent::Unknown(None)) => false,
        };
        let fee = book_call_funding(method::MARKET_RECLAIM);
        if !due || self.uncovered(view, book, method::MARKET_RECLAIM, fee) {
            return;
        }
        // M B5, B14, Extensions X1: the original backing of the failed deploy, kept in the
        // book's retained record and read through the authenticated account view.
        let Some(state) = self
            .wallet
            .account_data(book)
            .await
            .as_deref()
            .and_then(read_book_state)
        else {
            return;
        };
        let Some(backing) = book_backing(&state, &stream[32..]) else {
            return;
        };
        let Some(fields) = self.reclaim_fields(view, book, terms, &state, backing) else {
            return;
        };
        let fuel = tee_market_api::message_fuel(method::MARKET_RECLAIM, &fields);
        let save = |sent| {
            write_record(
                &file,
                &json!({"book":hex::encode(book),"fuel":fuel.to_string(),
            "sent":encode_submission(Some(sent))}),
            )
            .expect("cannot persist buyer reclaim")
        };
        {
            let running = self.running.lock().unwrap();
            if !*running {
                return;
            }
            let latest = self.view.lock().unwrap();
            if latest
                .of_deal(book, stream)
                .any(|event| event.name == "tee.stream.reclaimed")
                || matches!(last, Some(Sent::Unknown(Some(nonce))) if self.refusal_status(&latest, book, nonce).is_some_and(permanent_reclaim_refusal))
            {
                return;
            }
            // A concurrent caller may have already submitted this reclaim.
            let mut reclaims = self.reclaims.lock().unwrap();
            let Some(entry) = reclaims.get_mut(&stream).filter(|entry| entry.2 == last) else {
                return;
            };
            entry.2 = Some(Sent::Unknown(None));
            save(Sent::Unknown(None));
        }
        // The Book's funding is all a reclaim carries; the record keeps the nonce before the send
        // goes out (W1).
        let record = |reserved: Sent, sent: Sent| {
            let running = self.running.lock().unwrap();
            let mut reclaims = self.reclaims.lock().unwrap();
            let entry = reclaims
                .get_mut(&stream)
                .filter(|entry| entry.2 == Some(reserved));
            let Some(entry) = entry.filter(|_| *running) else {
                return false;
            };
            entry.2 = Some(sent);
            save(sent);
            true
        };
        let mut reserved = Sent::Unknown(None);
        let mut allocated = |nonce| {
            let recorded = record(reserved, Sent::Unknown(Some(nonce)));
            if recorded {
                reserved = Sent::Unknown(Some(nonce));
            }
            recorded
        };
        let sent = self
            .wallet
            .send_funded(book, "market.reclaim", fields, fee, fuel, &mut allocated)
            .await;
        if sent != reserved {
            record(reserved, sent);
        }
    }

    fn reclaim_fields(
        &self,
        view: &View,
        book: [u8; 64],
        terms: &[u8],
        state: &BookState,
        backing: u128,
    ) -> Option<Vec<u8>> {
        let stream = terms.get(..64)?.try_into().ok()?;
        let counter = number(terms, 328);
        let init = retained_stream_init(state, counter, stream)?;
        let original = StreamTerms::from_bytes(&init).ok()?;
        if original.buyer_wallet.0 != self.address
            || original.handover_backing != backing
            || original.model_hash
                != <[u8; 32]>::from(Sha256::digest(original.model_name.as_bytes()))
            || original.seller.rates.method().is_none_or(|method| {
                let model = original.model_name.as_str();
                k1::book(&self.packages, &self.gosh, model, method) != book
            })
            || compact_terms(stream, counter, &original).as_deref() != Some(terms)
        {
            return None;
        }
        let extended = original.protected.is_some() || original.covered.is_some();
        let opening = view.events.iter().any(|event| {
            if event.source != book {
                return false;
            }
            if extended {
                event.name == "tee.stream.extended"
                    && ExtendedStream::from_event(book, &event.data).is_some_and(|opening| {
                        opening.counter == counter
                            && opening.stream == stream
                            && opening.terms(&init).is_some()
                    })
            } else {
                event.name == "tee.stream.deployed"
                    && decode_terms(book, &event.data).as_deref() == Some(terms)
            }
        });
        opening.then(|| {
            ReclaimArgs {
                counter,
                terms: original,
            }
            .to_bytes()
        })
    }

    /// Sandbox X7.1: the buyer observes the matching installed authorization in the exact book's
    /// authenticated account view (X1) before it submits the retained signed covered B4.
    pub async fn referral_installed(
        &self,
        book: [u8; 64],
        authorization_id: &[u8; 32],
        purchase_sha256: &[u8; 32],
    ) -> bool {
        match self.wallet.account_data(book).await {
            Some(state) => {
                referral_installed(&state, &self.address, authorization_id, purchase_sha256)
            }
            None => false,
        }
    }

    /// X7.1, G11: callback method = one plus the exact slot in the finalized Order.
    async fn referral_outcome<'v>(
        &self,
        view: &'v View,
        lease: [u8; 64],
        book: [u8; 64],
        body: &[u8],
    ) -> Option<(&'v [u8], u64)> {
        use sandbox_records::{AuthorizeOrder, Record};
        if !view
            .events
            .iter()
            .any(|e| e.source == lease && e.name == "tee.call.failed")
        {
            return None;
        }
        let call = AuthorizeOrder::from_canonical(body).ok()?;
        let hash = call.order.sha256();
        let state = self.wallet.account_data(lease).await?;
        let slot = refused_authorization(&state, &self.packages, &hash)?;
        view.referral_failure(lease, book, slot as u64 + 1)
    }

    /// Extensions X7.1: the covered B4 of `offer`. The wallet's sends are serialized by reserving
    /// ingress nonces: the first carries `sandbox.authorize_order` to the Order, the last
    /// is the B4's expected W1 nonce in its covered suffix. The signed B4 is retained unchanged
    /// and goes at that nonce only once the exact book's account view (X1) shows the installed
    /// authorization. A definitive refusal or an overtaken nonce ends the attempt; a new
    /// order then takes a new authorization rather than changing the signed one.
    #[allow(clippy::too_many_arguments)]
    async fn covered_order(
        &self,
        cover: &dyn Cover,
        fuel: u128,
        book: [u8; 64],
        offer: &Offer,
        kept: &Kept,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<Sent> {
        let (nonce, fields, fuel) = 'authorize: loop {
            self.await_admission().await;
            let Some((first, minimum)) = self.wallet.reserve(2).await else {
                return Some(Sent::Refused);
            };
            let fuel = minimum.max(fuel);
            let Some(nonce) = first.checked_add(1) else {
                return Some(Sent::Refused);
            };
            let mut id = [0; 32];
            rand_core::OsRng.fill_bytes(&mut id);
            let fields = order_fields(offer, &kept.keys, Some((id, nonce)));
            let fuel = fuel.max(tee_market_api::message_fuel(method::MARKET_ORDER, &fields));
            let mut amounts = Vec::new();
            let shell: &[(u32, u128)] = &[(tee_market_api::SHELL_CURRENCY_ID, value)];
            let shell = if value > 0 { shell } else { &[] };
            amounts.extend((shell.len() as u32).to_le_bytes());
            for (currency, amount) in shell {
                amounts.extend(currency.to_le_bytes());
                amounts.extend(amount.to_le_bytes());
            }
            let body = [&(fields.len() as u32).to_le_bytes()[..], &fields].concat();
            let purchase = sandbox_records::Purchase {
                buyer_wallet: self.address,
                nonce,
                book,
                method: method_id("market.order"),
                value: amounts,
                fuel_fee_shells: fuel,
                body_sha256: Sha256::digest(&body).into(),
                authorization_id: id,
            };
            let Some((lease, authorize)) = cover.authorize(&purchase) else {
                return Some(Sent::Refused);
            };
            self.wallet.follow(lease);
            let method = "sandbox.authorize_order";
            let mut view = self.view.lock().unwrap().clone();
            // X7.1: the work of the Order grows with the orders that its lease authorized before.
            let reserve = loop {
                if let Some(state) = self.wallet.account_data(lease).await {
                    // This release cannot read the Order.
                    let Some(entries) = authorizations(&state, &self.packages) else {
                        return Some(Sent::Refused);
                    };
                    break tee_seller::sandbox_fuel(method, entries.len());
                }
                view = self.read_after(&view).await;
            };
            let purchase_sha256 = sandbox_records::Record::sha256(&purchase);
            let attached = tee_market_api::SANDBOX_REFERRAL_FUNDING;
            match self
                .wallet
                .submit_funded(first, lease, method, authorize.clone(), attached, reserve)
                .await
            {
                Some(true) => {}
                Some(false) => return Some(Sent::Refused),
                None => continue 'authorize,
            }
            while !self.referral_installed(book, &id, &purchase_sha256).await {
                if self.failed(&view, lease, first).await {
                    self.out_of_fuel(&view, lease, method, reserve, first);
                    return Some(Sent::Refused);
                }
                if let Some((_, status)) =
                    self.referral_outcome(&view, lease, book, &authorize).await
                {
                    if !matches!(status, 31 | 56) {
                        continue 'authorize;
                    }
                    // The Order sends the notice with its own fixed reserve.
                    let fuel = tee_market_api::SANDBOX_REFERRAL_FUEL;
                    report_out_of_fuel("market.sandbox_referral", book, fuel, status as u32);
                    return Some(Sent::Refused);
                }
                view = self.read_after(&view).await;
            }
            break (nonce, fields, fuel);
        };
        // Keep the installed authorization and both nonces across a gap.
        self.await_admission().await;
        if !allocated(nonce) {
            return Some(Sent::Refused);
        }
        self.wallet
            .send_order(book, fields, value, fuel, Some(nonce), allocated)
            .await
    }

    /// The deal of `terms` and `rates` with what the disk keeps of it, which the client follows until it ends
    /// (C6, C9).
    pub fn open(&self, terms: Vec<u8>, rates: Rates, book: [u8; 64], mut kept: Kept) -> Arc<Open> {
        // W1: a `next` begun without an allocated nonce never went out.
        kept.topped = kept
            .topped
            .filter(|(_, nonce)| !self.wallet.allocates() || nonce.is_some());
        let topped = kept.topped;
        let exposure = kept.exposure.clone();
        let tls_spki_sha256 = terms[288..320].try_into().unwrap();
        let deal = Deal {
            stream: terms[..64].try_into().unwrap(),
            model: kept.model.clone(),
            miner: terms[256..288].try_into().unwrap(),
            tls_spki_sha256,
            keys: kept.keys.clone(),
        };
        self.wallet.follow(deal.stream);
        let deal = Arc::new(Open {
            deal,
            terms,
            rates,
            book,
            at: Mutex::default(),
            client: client(tls_spki_sha256, &kept.keys.sign),
            kept: Mutex::new(kept),
            open: Mutex::new(exposure),
            topped: Mutex::new(topped),
            balance: Mutex::default(),
            closed: Default::default(),
            runs: Arc::default(),
            route: Mutex::default(),
            protected_offer: Mutex::default(),
            protected_deal: AtomicBool::default(),
            withheld: AtomicBool::default(),
        });
        self.deals.lock().unwrap().push(deal.clone());
        deal
    }

    /// B4, B5: the terms and the rates of the deal of an order with the keys of `kept`, once its
    /// book deployed it; none once the order is refused or its deploy failed.
    pub async fn deployed(
        &self,
        book: [u8; 64],
        kept: &Kept,
        sent: Sent,
    ) -> Option<(Vec<u8>, Rates)> {
        let Sent::Unknown(nonce) = sent else {
            return None;
        };
        let buyer = kept.keys.sign.verifying_key().to_bytes();
        let mut view = self.view.lock().unwrap().clone();
        loop {
            let deployed = view
                .events
                .iter()
                .rev()
                .filter(|e| e.source == book)
                .filter_map(|e| opened_terms(book, e))
                .find(|terms| terms[192..224] == buyer);
            let deployed = deployed.and_then(|terms| {
                let rates = view.rates(book, terms[..64].try_into().unwrap())?;
                Some((terms, rates))
            });
            if deployed.is_some() {
                return deployed;
            }
            // B14: anyone can reclaim a failed deploy before this client reads its terms.
            if view
                .events
                .iter()
                .any(|e| e.source == book && reclaimed_order(&view, e) == Some(buyer))
            {
                return None;
            }
            if let Some(nonce) = nonce {
                if self.failed(&view, book, nonce).await {
                    return None;
                }
            }
            view = self.read_after(&view).await;
        }
    }

    /// X1: the S1 bytes of the deployed Stream `stream`, from its own state.
    async fn stream_init(&self, stream: [u8; 64]) -> Option<Vec<u8>> {
        let state = self.wallet.opening_data(stream).await?;
        ExtendedStream::committed_init(&state)
    }

    /// C2: a deal with the seller of `offer` for the session `key`, once it is ready; none when the
    /// order was refused, the deploy failed or the deal failed its check.
    pub async fn order(self: &Arc<Self>, key: &Session, offer: &Offer) -> Option<Arc<Open>> {
        self.order_with_purchase(key, offer, None, false, &Mutex::default())
            .await
    }

    /// C2 for an explicit `purchase` of a direct selection and a manual deal money, which C9
    /// keeps; a manual one orders exactly that money, and only once. `failed` gets the Book's
    /// refusal, the wallet's shortfall or the retirement of the program (U4) that ended the order.
    pub(crate) async fn order_funded(
        self: &Arc<Self>,
        key: &Session,
        offer: &Offer,
        purchase: Option<(bool, Option<u128>)>,
        failed: &Mutex<Option<sdk::Error>>,
    ) -> Option<Arc<Open>> {
        self.order_with_purchase(key, offer, purchase, false, failed)
            .await
    }

    async fn order_with_purchase(
        self: &Arc<Self>,
        key: &Session,
        offer: &Offer,
        purchase: Option<(bool, Option<u128>)>,
        successor: bool,
        failed: &Mutex<Option<sdk::Error>>,
    ) -> Option<Arc<Open>> {
        *failed.lock().unwrap() = None;
        let manual = purchase.and_then(|(_, manual)| manual);
        let book = self.book(&key.1);
        let view = self.view.lock().unwrap().clone();
        self.supports_model(offer, &key.1, &view).then_some(())?;
        loop {
            let view = self.view.lock().unwrap().clone();
            if self.outdated(&view) {
                *failed.lock().unwrap() = Some(sdk::Error::Outdated);
                return None;
            }
            if offer.expires_at <= view.now {
                return None;
            }
            // C2: the deal's money and, once, the Book's funding, which the Book keeps; an
            // attachment beyond u128 is refused before any record or send.
            let money = match manual {
                Some(amount) => amount,
                None => self.checked_deal_money(offer, &view)?,
            };
            let value = money.checked_add(book_call_funding(method::MARKET_ORDER))?;
            let kept = Kept {
                keys: Keys::fresh(),
                model: key.1.clone(),
                session: key.0.clone(),
                stream: None,
                next: 1,
                purchase: purchase.map(|(direct, manual)| (direct, manual.is_some())),
                exposure: Default::default(),
                topped: None,
            };
            {
                let running = self.running.lock().unwrap();
                if !*running {
                    return None;
                }
                let mut purchases = self.purchases.lock().unwrap();
                let pending = PendingOrder {
                    sign: kept.keys.sign.verifying_key().to_bytes(),
                    submitted: None,
                };
                let state = match (successor, purchases.get(key)) {
                    (false, None | Some(PurchaseState::Revoked)) => {
                        PurchaseState::Implicit(pending)
                    }
                    (
                        true,
                        Some(PurchaseState::Automatic {
                            protected,
                            order: None,
                        }),
                    ) => PurchaseState::Automatic {
                        protected: *protected,
                        order: Some(pending),
                    },
                    _ => return None,
                };
                self.save_purchase(key, Some(state))
                    .expect("cannot persist buyer purchase");
                purchases.insert(key.clone(), state);
                kept.write(&self.disk);
            }
            let mut waiting = Waiting {
                buyer: self.clone(),
                key: key.clone(),
                offer: offer.id(),
                book,
                kept: Some(kept.clone()),
                deal: None,
                // W1: nothing goes out before the Wallet allocates the order's nonce.
                sent: if self.wallet.allocates() {
                    Sent::Refused
                } else {
                    Sent::Unknown(None)
                },
            };
            self.mark("order".into());
            let cover = self.cover.lock().unwrap().clone();
            let sign = kept.keys.sign.verifying_key().to_bytes();
            let fields = order_fields(offer, &kept.keys, cover.as_ref().map(|_| ([0; 32], 0)));
            let fuel = tee_market_api::message_fuel(method::MARKET_ORDER, &fields);
            let (sent, deployed) = {
                let mut allocated = |nonce| {
                    let sent = Sent::Unknown(Some(nonce));
                    if !self.record_order(key, sign, book, sent) {
                        return false;
                    }
                    waiting.sent = sent;
                    true
                };
                let sent = match cover {
                    Some(ref cover) => {
                        // The authorization binds both nonces. Only definitive ingress
                        // refusal permits replacing the pair while this order is pending.
                        loop {
                            if let Some(sent) = self
                                .covered_order(
                                    &**cover,
                                    fuel,
                                    book,
                                    offer,
                                    &kept,
                                    value,
                                    &mut allocated,
                                )
                                .await
                            {
                                break sent;
                            }
                        }
                    }
                    None => {
                        self.await_admission().await;
                        let fields = order(offer, &kept.keys);
                        self.wallet
                            .send_order(book, fields, value, fuel, None, &mut allocated)
                            .await
                            .unwrap_or(Sent::Refused)
                    }
                };
                waiting.sent = sent;
                if !self.record_order(key, sign, book, sent) {
                    return None;
                }
                let deployed = self.deployed(book, &kept, sent).await;
                (sent, deployed)
            };
            let Some((terms, rates)) = deployed else {
                let why = match sent {
                    Sent::Unknown(Some(nonce)) => {
                        let view = self.view.lock().unwrap().clone();
                        self.out_of_fuel(&view, book, "market.order", fuel, nonce);
                        let status = self.refusal_status(&view, book, nonce);
                        status.map(sdk::Error::Refused)
                    }
                    Sent::Unknown(None) => None,
                    Sent::Refused => {
                        let covered = cover.as_ref().map(|_| ([0; 32], 0));
                        let fields = order_fields(offer, &kept.keys, covered);
                        self.wallet
                            .order_shortfall(value, fuel, &fields)
                            .await
                            .map(|(needed, balance)| sdk::Error::NoFunds { needed, balance })
                    }
                };
                *failed.lock().unwrap() = why;
                kept.delete(&self.disk);
                waiting.resolved();
                return None;
            };
            self.mark("deployed".into());
            // C9: from here on the recovery knows the deal of an explicit purchase by its terms.
            if purchase.is_some() && !successor {
                self.release_order(key, sign);
            }
            let stream = Some(terms[..64].try_into().unwrap());
            let revoked = || successor && self.purchase_state(key) == Some(PurchaseState::Revoked);
            // C2, C9: the stream is kept only once the deal passed its check below.
            let deal = self.open(terms, rates, book, kept);
            waiting.deal = Some(deal.clone());
            if revoked() {
                self.close_deal(deal);
                waiting.resolved();
                return None;
            }
            let view = self.view.lock().unwrap().clone();
            if let Some(listing) = &offer.protected {
                deal.protected_deal.store(true, Ordering::SeqCst);
                let expected = tee_market_api::Protected {
                    tee_profile_sha256: listing.tee_profile_sha256,
                    offer_evidence_sha256: listing.offer_evidence_sha256,
                };
                if self.protected_terms(book, &deal.deal.stream, &view).await
                    != Some(Some(expected))
                {
                    self.close_deal(deal);
                    waiting.resolved();
                    return None;
                }
            }
            let registration = view.newest(offer.seller_wallet, "tee.registration_v2", |_| true);
            let registration = registration.map(|event| &event.data);
            if deal.terms[128..192] != self.address
                || !checked(&deal, offer, registration, view.now)
            {
                self.close_deal(deal);
                waiting.resolved();
                return None;
            }
            if let Some(opening) = view.events.iter().rev().find(|event| {
                event.source == book && opened_terms(book, event).as_deref() == Some(&deal.terms)
            }) {
                let mut observed = view.clone();
                loop {
                    let stream = deal.deal.stream;
                    if observed
                        .of_deal(book, stream)
                        .any(|event| event.name == "tee.stream.failed")
                    {
                        waiting.resolved();
                        self.not_created(&deal, &observed).await;
                        return None;
                    }
                    if revoked()
                        || deal.closed.load(Ordering::SeqCst)
                        || observed.of_deal(book, stream).any(|event| {
                            matches!(
                                event.name.as_str(),
                                "tee.stream.ended" | "tee.stream.closing"
                            )
                        })
                    {
                        return None;
                    }
                    let counter = number(&deal.terms, 328);
                    if let Some((package, init)) =
                        self.wallet.initialized_stream(book, stream, counter).await
                    {
                        let latest = self.view.lock().unwrap().clone();
                        let registration = latest
                            .newest(offer.seller_wallet, "tee.registration_v2", |_| true)
                            .map(|event| &event.data);
                        let valid = if opening.name == "tee.stream.extended" {
                            valid_extended_opening(book, opening, &package, &init).is_some_and(
                                |s1| {
                                    s1.model_name.as_str() == key.1
                                        && s1.model_hash == <[u8; 32]>::from(Sha256::digest(&key.1))
                                        && s1.seller.provider == offer.provider.as_bytes()
                                        && s1.seller.rates == offer.rates
                                        && s1.handover_backing > 0
                                },
                            )
                        } else {
                            valid_stream_opening(book, &deal.terms, &key.1, offer, &package, &init)
                        } && checked(&deal, offer, registration, latest.now);
                        if !valid {
                            self.close_deal(deal);
                            waiting.resolved();
                            return None;
                        }
                        break;
                    }
                    observed = self.read_after(&observed).await;
                }
            }
            {
                let deals = self.deals.lock().unwrap();
                if deal.closed.load(Ordering::SeqCst)
                    || !deals.iter().any(|d| Arc::ptr_eq(d, &deal))
                {
                    return None;
                }
                let mut kept = deal.kept.lock().unwrap();
                kept.stream = stream;
                kept.write(&self.disk);
            }
            // The newest handover with an accepted or a void endpoint; another one waits for a
            // newer handover. A failed deploy ends the wait, and the background reclaims its money.
            let stream = hex::encode(deal.deal.stream);
            let outcome = self.wait(|view| {
                if revoked() {
                    return Some(Some(Err("closed")));
                }
                if view
                    .newest(book, "tee.stream.failed", |data| data["stream"] == stream)
                    .is_some()
                {
                    return Some(None);
                }
                if deal.closed.load(Ordering::SeqCst)
                    || view
                        .newest(book, "tee.stream.ended", |data| data["stream"] == stream)
                        .is_some()
                    || view
                        .newest(deal.deal.stream, "tee.stream.closing", |_| true)
                        .is_some()
                    || !self
                        .deals
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|d| Arc::ptr_eq(d, &deal))
                {
                    return Some(Some(Err("closed")));
                }
                let handover = view.newest(deal.deal.stream, "tee.stream.handover", |_| true)?;
                match deal.deal.endpoint(&handover.data) {
                    Err(error) if error != "void" => None,
                    endpoint => Some(Some(endpoint)),
                }
            });
            match outcome.await {
                Some(Ok(at)) => {
                    self.mark("handover".into());
                    *deal.at.lock().unwrap() = at;
                    // X6: with `receipt_required` no prompt goes before the qualification.
                    if offer.protected.is_some() && !self.qualify(&deal, offer).await {
                        self.close_deal(deal);
                        waiting.resolved();
                        return None;
                    }
                    if successor {
                        waiting.kept = None;
                    } else {
                        waiting.resolved();
                    }
                    return Some(deal);
                }
                // T §10.11: the buyer's own key was bad; a new order with fresh keys, unless the
                // order was manually funded.
                Some(Err(error)) => {
                    self.close_deal(deal);
                    waiting.resolved();
                    if manual.is_some() || error == "closed" {
                        return None;
                    }
                }
                None => {
                    waiting.resolved();
                    let view = self.view.lock().unwrap().clone();
                    self.not_created(&deal, &view).await;
                    return None;
                }
            }
        }
    }

    /// X6, B5: open the exact protected suffix from the proved S1 input.
    async fn protected_terms(
        &self,
        book: [u8; 64],
        stream: &[u8; 64],
        view: &Arc<View>,
    ) -> Option<Option<tee_market_api::Protected>> {
        let event = view.newest(book, "tee.stream.extended", |data| {
            field(data, "stream") == stream.as_slice()
        })?;
        let opening = ExtendedStream::from_event(book, &event.data)?;
        if let Some(terms) = opening.terms(&field(&event.data, S1_FIELD)) {
            return Some(terms.protected);
        }
        let mut view = view.clone();
        loop {
            let init = match self.stream_init(*stream).await {
                Some(init) => Some(init),
                None => {
                    let state = self.wallet.opening_data(book).await;
                    let state = state.and_then(|state| read_book_state(&state));
                    state.and_then(|state| retained_stream_init(&state, opening.counter, *stream))
                }
            };
            if let Some(init) = init {
                return Some(opening.terms(&init)?.protected);
            }
            // A read without an answer says nothing about the paid deal: it goes again.
            let failed = |event: &Event| event.name == "tee.stream.failed";
            if view.of_deal(book, *stream).any(failed) || !*self.running.lock().unwrap() {
                return None;
            }
            view = self.read_after(&view).await;
        }
    }

    /// G3, C10: the deals of `model` are funded for a call that costs `ordered` beside its tokens.
    fn expect_ordered(&self, model: &str, ordered: u128) {
        let mut known = self.ordered.lock().unwrap();
        let known = known.entry(model.to_owned()).or_default();
        *known = ordered.max(*known);
    }

    /// C2, G8: fund the G3 deposit and the Book's native obligations once.
    pub fn deal_money(&self, offer: &Offer, view: &View) -> u128 {
        self.checked_deal_money(offer, view).unwrap_or(u128::MAX)
    }

    fn checked_deal_money(&self, offer: &Offer, view: &View) -> Option<u128> {
        let market = view.value(self.parameters, "market");
        let commission_bp = u32::try_from(market["commission_bp"].as_u64()?).ok()?;
        // B4: never below what the Book asks of an order at these prices.
        let reserve = deposit(&offer.rates, offer.ordered)?;
        economics::checked_min_opening_money_for_rates_with_coverage(
            &offer.rates,
            reserve,
            commission_bp,
            self.covers(),
        )
    }

    /// Extensions X7.1: every order of this client is a covered one.
    pub(crate) fn covers(&self) -> bool {
        self.cover.lock().unwrap().is_some()
    }

    /// C10: the money of a deal, from its events and its own requests without a certificate on the
    /// chain.
    pub fn money(&self, deal: &Open, view: &View) -> Money {
        self.money_of(deal, view.of_deal(deal.book, deal.deal.stream))
    }

    /// `money` from the `events` of the deal.
    pub(crate) fn money_of<'a>(
        &self,
        deal: &Open,
        events: impl IntoIterator<Item = &'a Event>,
    ) -> Money {
        let commission_bp = number(&deal.terms, 320);
        let mut money = Money::new(deal.rates.clone(), commission_bp, &self.fees);
        money.invoice_report = self.fees.report(&deal.rates, 1, self.covers());
        money.ordered = self.ordered(&deal.deal.model);
        let manual = deal
            .kept
            .lock()
            .unwrap()
            .purchase
            .is_some_and(|(_, manual)| manual);
        let restored = manual
            .then(|| self.restored_after(deal.deal.stream))
            .flatten();
        let mut top_ups = 0;
        let amount = |value: &Value| {
            let text = value.as_str().and_then(|s| s.parse().ok());
            text.or_else(|| value.as_u64().map(u128::from)).unwrap_or(0)
        };
        let mut open = deal.open.lock().unwrap();
        money.open = std::mem::take(&mut *open);
        for event in events {
            money.event(&event.name, &event.data);
            // A restoration starts below the floor: after it a manual deal spends only what its
            // later explicit nexts bring. Anyone may top up a Stream, so only the top-up that
            // follows this client's own restoration counts.
            match event.name.as_str() {
                "tee.stream.topped_up" => {
                    if restored == Some(top_ups) {
                        money.manual_limit = Some(0);
                    }
                    top_ups += 1;
                }
                "tee.stream.funded" => {
                    if let Some(limit) = &mut money.manual_limit {
                        *limit = limit.saturating_add(amount(&event.data["amount"]));
                    }
                }
                "tee.request.closed" => {
                    if let Some(limit) = &mut money.manual_limit {
                        let paid = amount(&event.data["amount"])
                            .saturating_add(amount(&event.data["commission"]));
                        *limit = limit.saturating_sub(paid);
                    }
                }
                _ => {}
            }
        }
        open.clone_from(&money.open);
        money
    }

    /// C3, C4, C8, C10: the next request of the deal with the call's body; C5: the certificate of
    /// an error goes to the chain in the background. It runs on when its caller goes away.
    pub async fn request(
        self: &Arc<Self>,
        deal: &Arc<Open>,
        body: &Value,
    ) -> (u64, Answer, Option<Next>) {
        self.attempt(deal, body, None, None).await
    }

    /// `request`, recorded with the application's `id` before it goes out.
    async fn attempt(
        self: &Arc<Self>,
        deal: &Arc<Open>,
        body: &Value,
        operation: Option<Arc<Operation>>,
        id: Option<&str>,
    ) -> (u64, Answer, Option<Next>) {
        let (buyer, deal, mut body) = (self.clone(), deal.clone(), body.clone());
        // C7: the session key selects a deal locally. Every attempt sends only provider fields.
        if let Some(fields) = body.as_object_mut() {
            fields.remove("session_id");
        }
        let id = id.map(str::to_owned);
        let request =
            tokio::spawn(async move { buyer.send_request(&deal, &body, operation, id).await });
        request.await.expect("the request ran to its end")
    }

    async fn send_request(
        self: &Arc<Self>,
        deal: &Arc<Open>,
        body: &Value,
        operation: Option<Arc<Operation>>,
        id: Option<String>,
    ) -> (u64, Answer, Option<Next>) {
        let _runs = deal.runs.clone();
        // X6.2, GOSH Sandbox §5: without its qualification or custody the deal takes no new
        // work; the call moves to another qualified route.
        let required = self.protected.required.load(Ordering::SeqCst)
            || deal.protected_deal.load(Ordering::SeqCst);
        let route = deal.route.lock().unwrap().clone();
        let offer = deal.protected_offer.lock().unwrap().clone();
        let route = route.filter(|(channel, accepted)| {
            !channel.closed()
                && channel.binding(&deal.deal.stream)
                    == Some(accepted.qualification.seller_connection_sha256)
                && offer.as_ref().is_some_and(|offer| {
                    self.qualification_current(&deal.deal.model, offer, accepted)
                })
        });
        if required
            && (body["model"].as_str().map(market_model) != Some(&deal.deal.model)
                || route.is_none()
                || deal.withheld.load(Ordering::SeqCst))
        {
            return (0, Answer::Nothing, Some(Next::Move));
        }
        // X6: a protected route serves only chat.
        if required && operation.is_some() {
            return (0, Answer::Nothing, None);
        }
        // G3: a provider may answer up to a `max_completion_tokens` instead of `max_tokens`.
        let max_tokens = body["max_tokens"]
            .as_u64()
            .filter(|_| body["max_completion_tokens"].is_null())
            .and_then(|max| u32::try_from(max).ok());
        let view = self.view.lock().unwrap().clone();
        let mut money = self.money(deal, &view);
        if let Some(ordered) = ordered_at(deal, &view, body, operation.as_deref()) {
            self.expect_ordered(&deal.deal.model, ordered);
            money.ordered = ordered;
        }
        let Some(cost) = money.checked_cost(max_tokens) else {
            return (0, Answer::Nothing, None);
        };
        let (n, attempt) = {
            let running = self.running.lock().unwrap();
            if !*running {
                return (0, Answer::Nothing, None);
            }
            let deals = self.deals.lock().unwrap();
            let mut open = deal.open.lock().unwrap();
            let mut kept = deal.kept.lock().unwrap();
            if deal.closed.load(Ordering::SeqCst) || !deals.iter().any(|d| Arc::ptr_eq(d, deal)) {
                return (0, Answer::Nothing, None);
            }
            kept.exposure.clone_from(&open);
            let Some(n) = kept.admit(&self.disk, cost) else {
                return (0, Answer::Nothing, None);
            };
            open.insert(n, cost);
            (n, id.map(|id| self.record_attempt(deal, n, &id)))
        };
        let at = deal.at.lock().unwrap().clone();
        self.mark(format!("request {n}"));
        // §2: a request that the buyer's own view ends is no failure of the seller.
        let ended = Arc::new(AtomicBool::new(false));
        let holds = |ended: &AtomicBool, current: bool| {
            ended.fetch_or(!current, Ordering::SeqCst);
            current
        };
        // The end of the deal ends its request, as no failure of the seller.
        let over = async {
            self.over(deal).await;
            ended.store(true, Ordering::SeqCst);
        };
        let answer = match route.filter(|_| required) {
            // X6: the protected request goes on the qualified connection with its qualification,
            // and its package is read in the background.
            Some((channel, accepted)) => {
                let headers = [
                    ("Tee-Deal", hex::encode(deal.deal.stream)),
                    ("Tee-Request", n.to_string()),
                    ("Tee-Sig", deal.deal.signature()),
                    ("Tee-Qualification", hex::encode(accepted.sha256)),
                ];
                let body = body.to_string().into_bytes();
                let ended = ended.clone();
                let send = async move {
                    let offer = offer?;
                    let response = channel
                        .post_when("/v1/chat/completions", &headers, body, || {
                            let current = !deal.withheld.load(Ordering::SeqCst)
                                && self.qualification_current(&deal.deal.model, &offer, &accepted);
                            // Only a request that goes out has a package.
                            if current {
                                let package = Package {
                                    deal: deal.clone(),
                                    accepted: accepted.clone(),
                                    reading: false,
                                    refused: false,
                                    outcome: evidence::Outcome::Pending,
                                };
                                let mut packages = self.protected.packages.lock().unwrap();
                                packages.insert((deal.deal.stream, n), package);
                            }
                            holds(&ended, current)
                        })
                        .await?;
                    let buyer = self.clone();
                    let deal = deal.clone();
                    let mut view = buyer.view.lock().unwrap().clone();
                    let current = self.qualification_current(&deal.deal.model, &offer, &accepted);
                    holds(&ended, current).then_some(())?;
                    let response = response.map(|body| {
                        let mut guard = move || {
                            if deal.withheld.load(Ordering::SeqCst)
                                || buyer.protected_now() >= accepted.valid_until
                            {
                                return false;
                            }
                            let next = buyer.view.lock().unwrap().clone();
                            if Arc::ptr_eq(&view, &next) {
                                return true;
                            }
                            view = next;
                            buyer.qualification_current(&deal.deal.model, &offer, &accepted)
                        };
                        let guard = move || holds(&ended, guard());
                        let body = evidence::GuardedBody::new(body, guard);
                        reqwest::Body::wrap_stream(http_body_util::BodyDataStream::new(body))
                    });
                    Some(reqwest::Response::from(response))
                };
                answer_of(send, over).await
            }
            None => match &operation {
                Some(operation) => tokio::select! {
                    answer = deal.deal.operation(&deal.client, &at, n, operation) => answer,
                    () = over => Answer::Nothing,
                },
                None => first_token(deal.deal.request(&deal.client, &at, n).json(body), over).await,
            },
        };
        self.mark(match &answer {
            Answer::Tokens(..) => format!("first token {n}"),
            Answer::Error(status, _) => format!("answer {status} {n}"),
            Answer::Nothing => format!("no answer {n}"),
        });
        // A protected body can have executed even if the answer was lost.
        // Only pre-dispatch refusals may move this application call to another route.
        let next = if required {
            Some(Next::Application)
        } else {
            deal.deal.after(n, &answer)
        };
        let failure = match &answer {
            Answer::Error(status, error) => match deal.deal.refusal(n, error) {
                Ok(_) => {
                    self.refuse(deal, n, error);
                    false
                }
                // P10: an answer without a certificate costs nothing; of them, a 5xx is a failure
                // (§2): the seller program's own `503` (C1) or another 5xx, which P14 does not list.
                Err(_) => {
                    if !required {
                        self.settle_exposure(deal, Some(n));
                    } else if let Some(package) = self
                        .protected
                        .packages
                        .lock()
                        .unwrap()
                        .get_mut(&(deal.deal.stream, n))
                    {
                        package.refused = *status != 200;
                    }
                    (500..600).contains(status)
                }
            },
            Answer::Nothing => !ended.load(Ordering::SeqCst),
            Answer::Tokens(..) => false,
        };
        if failure {
            self.saw_failure(deal, n);
        }
        let answer = match answer {
            Answer::Tokens(read, rest) => {
                let request = (self.clone(), deal.clone(), n);
                let format = operation.is_some();
                let rest =
                    usage::Watched::answer(request, attempt, ended, required, format, &read, rest);
                Answer::Tokens(read, rest)
            }
            answer => answer,
        };
        (n, answer, next)
    }

    /// S5: waits until the event view shows that `deal` is over, or this client stops.
    async fn over(&self, deal: &Open) {
        loop {
            let (stored, stopped) = (self.stored.notified(), self.stopped.notified());
            if !*self.running.lock().unwrap() || self.is_over(deal) {
                return;
            }
            tokio::select! {
                () = stored => {}
                () = stopped => {}
            }
        }
    }

    fn is_over(&self, deal: &Open) -> bool {
        // C6: the first view with one of these events also closes the deal to new calls.
        if !deal.closed.load(Ordering::SeqCst) {
            return false;
        }
        let view = self.view.lock().unwrap().clone();
        let mut events = view.of_deal(deal.book, deal.deal.stream);
        events.any(|event| {
            matches!(
                event.name.as_str(),
                "tee.stream.ended" | "tee.stream.failed"
            )
        })
    }

    /// C1: a failure of request `n` that the buyer client saw itself, once for each request.
    fn saw_failure(&self, deal: &Open, n: u64) {
        let now = self.view.lock().unwrap().now;
        let mut failures = self.failures.lock().unwrap();
        let mut requests = self.failed_requests.lock().unwrap();
        if let Entry::Vacant(first) = requests.entry((deal.deal.stream, n)) {
            first.insert(now);
            failures.push((deal.book, deal.offer(), now));
        }
    }

    fn settle_exposure(&self, deal: &Arc<Open>, terminal: Option<u64>) {
        let running = self.running.lock().unwrap();
        if !*running {
            return;
        }
        let deals = self.deals.lock().unwrap();
        if !deals.iter().any(|open| Arc::ptr_eq(open, deal)) {
            return;
        }
        let mut open = deal.open.lock().unwrap();
        if let Some(n) = terminal {
            open.remove(&n);
        }
        let mut kept = deal.kept.lock().unwrap();
        if kept.exposure != *open {
            kept.exposure.clone_from(&open);
            kept.write(&self.disk);
        }
    }

    /// C5: `refusal` (#14) with the certificate of an error, in the background.
    pub fn refuse(self: &Arc<Self>, deal: &Open, n: u64, error: &Value) {
        let certificate = &error["error"]["metadata"]["certificate"];
        if deal.deal.refusal(n, error).is_err() {
            return;
        }
        let mut fields = n.to_le_bytes().to_vec();
        for part in ["preimage", "sig"] {
            fields.extend(field(certificate, part));
        }
        // S4, G8: the deal pays for the Book's report, so the message carries no money.
        let (buyer, stream) = (self.clone(), deal.deal.stream);
        let deal_book = deal.book;
        let lines = deal.rates.lines.len();
        tokio::spawn(async move {
            let method = "stream.refusal";
            let id = tee_seller::method_id(method);
            let fuel = tee_market_api::stream_fuel(id, &fields, lines);
            let sent = buyer
                .wallet
                .send_funded(stream, method, fields, 0, fuel, &mut |_| true)
                .await;
            let Sent::Unknown(Some(nonce)) = sent else {
                return;
            };
            loop {
                let changed = buyer.stored.notified();
                let view = buyer.view.lock().unwrap().clone();
                if buyer.out_of_fuel(&view, stream, method, fuel, nonce)
                    || buyer.refusal_status(&view, stream, nonce).is_some()
                    || !*buyer.running.lock().unwrap()
                    || view.events.iter().any(|e| {
                        e.source == stream && e.name == "tee.stream.ended"
                            || e.source == deal_book
                                && e.name == "tee.request.closed"
                                && field(&e.data, "stream") == stream
                                && e.data["n"] == n
                    })
                {
                    return;
                }
                changed.await;
            }
        });
    }

    /// C0, C7: the answer for the application; the deal stays the session's unless the client
    /// closed it (C4).
    pub async fn reply(
        &self,
        _key: &Session,
        deal: Arc<Open>,
        n: u64,
        answer: Answer,
        streaming: bool,
    ) -> Reply {
        // C0: a terminal error has the status of its certificate's code.
        let status = |status: u16, error: &Value| {
            deal.deal.refusal(n, error).map_or(status, |cert| cert.code)
        };
        match answer {
            Answer::Tokens(read, rest) if streaming => Reply::Stream(read, rest),
            Answer::Tokens(mut read, mut rest) => {
                let whole = loop {
                    match rest.chunk().await {
                        Ok(Some(chunk)) => read.extend_from_slice(&chunk),
                        end => break end.is_ok(),
                    }
                };
                match terminal_error(&read) {
                    Some(error) => Reply::Json(status(200, &error), error),
                    None if whole => Reply::Json(200, collect(&read)),
                    // G7: a broken answer is no answer, and after the first token nothing moves.
                    None => Reply::Nothing,
                }
            }
            Answer::Error(code, error) => Reply::Json(status(code, &error), error),
            Answer::Nothing => Reply::Nothing,
        }
    }

    /// C1: the offers of the model's canonical K1 book that are candidates; no Parameters
    /// listing gates a model (M B13).
    pub fn candidates(&self, view: &View, model: &str) -> Vec<Offer> {
        self.orderable(view, model)
    }

    /// C1, B5: the Book removes an offer when its last slot is sold.
    fn orderable(&self, view: &View, model: &str) -> Vec<Offer> {
        let book = self.book(model);
        // Each offer that the Book holds: B5 deletes an offer with its last slot.
        let mut offers: BTreeMap<OfferId, Offer> = BTreeMap::new();
        for event in view.events.iter().filter(|e| e.source == book) {
            let Some(id) = offer_id(&event.data) else {
                continue;
            };
            match event.name.as_str() {
                "tee.offer.stored" => {
                    offers.remove(&id);
                    offers.extend(Offer::stored(&event.data).map(|offer| (id, offer)));
                }
                "tee.offer.deleted" => {
                    let deleted = |offer: &Offer| deleted(&book, offer, event);
                    if offers.get(&id).is_some_and(deleted) {
                        offers.remove(&id);
                    }
                }
                _ => {}
            }
        }
        // C1: only an offer with a valid W3: the seller wallet's latest registration is
        // unexpired and has the offer's miner key and TLS hash.
        let mut registrations: BTreeMap<[u8; 64], &Value> = BTreeMap::new();
        for event in view
            .events
            .iter()
            .filter(|e| e.name == "tee.registration_v2")
        {
            registrations.insert(event.source, &event.data);
        }
        let registered = |offer: &Offer| {
            registrations.get(&offer.seller_wallet).is_some_and(|r| {
                field(r, "miner_pubkey") == offer.miner_pubkey
                    && field(r, "tls_spki_sha256") == offer.tls_spki_sha256
                    && r["expires_at"].as_u64().is_some_and(|at| at > view.now)
            })
        };
        offers
            .into_values()
            .filter(|offer| offer.candidate(view.now) && registered(offer))
            .collect()
    }

    /// C1: each offer's results of the last `RANK_WINDOW`: those that its TEE signed, its deals
    /// that ended without their handover and the failures that the buyer client saw itself; and its
    /// status 1 and 6 events of that time.
    pub fn history<'v>(
        &self,
        view: &'v View,
        book: [u8; 64],
        streams: &OfferByStream,
    ) -> (BTreeMap<OfferId, Vec<bool>>, Answers<'v>) {
        let since = self.since(view);
        let failures = self.failures.lock().unwrap();
        let failed_requests = self.failed_requests.lock().unwrap();
        let mut history: BTreeMap<_, Vec<bool>> = BTreeMap::new();
        let mut answers = Answers::new();
        for event in view
            .events
            .iter()
            .filter(|e| e.source == book && e.block_time >= since)
        {
            let data = &event.data;
            // §2 "rank": a request counts once, as a failure if the buyer client saw one itself.
            let seen = || {
                let stream = field(data, "stream").try_into().ok()?;
                failed_requests.get(&(stream, data["n"].as_u64()?))
            };
            let failure = match event.name.as_str() {
                "tee.request.closed" if seen().is_some_and(|at| *at >= since) => None,
                "tee.request.closed" => data["status"]
                    .as_u64()
                    .zip(data["code"].as_u64())
                    .and_then(|(status, code)| {
                        Some(failed(
                            u8::try_from(status).ok()?,
                            u16::try_from(code).ok()?,
                        ))
                    }),
                "tee.stream.ended" if data["handover"] == 0 => Some(true),
                _ => None,
            };
            let answered = event.name == "tee.request.closed"
                && matches!(data["status"].as_u64(), Some(1 | 6));
            if failure.is_none() && !answered {
                continue;
            }
            if let Some(offer) = streams.get(field(data, "stream").as_slice()) {
                if let Some(failure) = failure {
                    history.entry(*offer).or_default().push(failure);
                }
                if answered {
                    answers.entry(*offer).or_default().push(event);
                }
            }
        }
        for (source, offer, at) in failures.iter() {
            if *source == book && *at >= since {
                history.entry(*offer).or_default().push(true);
            }
        }
        (history, answers)
    }

    /// C1: the start of the last `RANK_WINDOW`.
    pub fn since(&self, view: &View) -> u64 {
        self.rank_since(view).unwrap_or(view.now)
    }

    fn rank_since(&self, view: &View) -> Option<u64> {
        let window = view.value(self.parameters, "tuning")["rank_window_s"].as_u64()?;
        Some(view.now.saturating_sub(window))
    }
}

/// C1: each offer's status 1 and 6 events of the last `RANK_WINDOW`.
pub type Answers<'v> = BTreeMap<OfferId, Vec<&'v Event>>;

/// C1 step 6: each offer's median `1000 × output / generation_ms`, which T §12.3 does not count at
/// `generation_ms = 0`, with the number of its values.
pub fn speeds(answers: &Answers) -> BTreeMap<OfferId, (Fraction, u64)> {
    medians(answers, |data| {
        let ms = data["generation_ms"].as_u64().filter(|ms| *ms > 0)?;
        // Work without tokens has no speed in tokens.
        let output = BigUint::from(data["output"].as_u64().filter(|n| *n > 0)?);
        Some((output * 1000u32, ms.into()))
    })
}

/// C1 step 6: each offer's median `first_token_ms` with the number of its values.
pub fn first_tokens(answers: &Answers) -> BTreeMap<OfferId, (Fraction, u64)> {
    medians(answers, |data| {
        Some((data["first_token_ms"].as_u64()?.into(), 1u32.into()))
    })
}

fn medians(
    answers: &Answers,
    value: impl Fn(&Value) -> Option<Fraction>,
) -> BTreeMap<OfferId, (Fraction, u64)> {
    answers
        .iter()
        .filter_map(|(offer, events)| {
            let values: Vec<_> = events.iter().filter_map(|e| value(&e.data)).collect();
            let count = values.len() as u64;
            Some((*offer, (median(values.into_iter())?, count)))
        })
        .collect()
}

/// C1: historical results match terms from the same book, including deployments before the rank window.
pub fn offers_by_stream(view: &View, book: [u8; 64]) -> OfferByStream {
    view.events
        .iter()
        .filter(|e| e.source == book)
        .filter_map(|e| opened_offer(book, e))
        .collect()
}

/// B5: the stream and the offer of a deal that the Book opened with `event`.
fn opened_offer(book: [u8; 64], event: &Event) -> Option<([u8; 64], OfferId)> {
    let terms = opened_terms(book, event)?;
    let stream = terms[..64].try_into().ok()?;
    let wallet = terms[64..128].try_into().ok()?;
    Some((stream, (wallet, provider(&terms)?)))
}

/// C2: the endpoint of the deal's newest handover.
pub fn handed(deal: &Open, view: &View) {
    let handover = view.newest(deal.deal.stream, "tee.stream.handover", |_| true);
    if let Some(Ok(at)) = handover.map(|event| deal.deal.endpoint(&event.data)) {
        *deal.at.lock().unwrap() = at;
    }
}

/// G3, C10: what the call costs beside its tokens at the rates of `deal`, as its seller counts it (P10);
/// none if no offer in the view tells the text of these rates or the text does not sell the call.
fn ordered_at(
    deal: &Open,
    view: &View,
    body: &Value,
    operation: Option<&Operation>,
) -> Option<u128> {
    if Sale::only_tokens(&deal.rates) {
        return Some(0);
    }
    let stored = |event: &&Event| event.source == deal.book && event.name == "tee.offer.stored";
    let mut offers = view.events.iter().rev().filter(stored);
    let offer = offers
        .find_map(|event| Offer::stored(&event.data).filter(|offer| offer.rates == deal.rates))?;
    offer.ordered(body, operation)
}

/// C2: whether the `deal` is the one that the order of `offer` with its keys asked for, and the
/// seller's latest registration is valid with the offer's miner key and TLS hash.
pub fn checked(deal: &Open, offer: &Offer, registration: Option<&Value>, now: u64) -> bool {
    let Some(registration) = registration else {
        return false;
    };
    let (terms, keys) = (&deal.terms, &deal.deal.keys);
    provider(terms) == Some(digest(&offer.provider))
        && terms[64..128] == offer.seller_wallet
        && terms[192..224] == keys.sign.verifying_key().to_bytes()
        && terms[224..256] == keys.box_public
        && terms[256..288] == offer.miner_pubkey
        && terms[288..320] == offer.tls_spki_sha256
        && deal.rates == offer.rates
        && field(registration, "miner_pubkey") == offer.miner_pubkey
        && field(registration, "tls_spki_sha256") == offer.tls_spki_sha256
        && registration["expires_at"]
            .as_u64()
            .is_some_and(|expires_at| expires_at > now)
}

fn valid_stream_opening(
    book: [u8; 64],
    compact: &[u8],
    model: &str,
    offer: &Offer,
    package: &[u8; 32],
    init: &[u8],
) -> bool {
    let Ok(s1) = StreamTerms::from_bytes(init) else {
        return false;
    };
    let stream = compact[..64].try_into().unwrap();
    let counter = number(compact, 328);
    let model_hash: [u8; 32] = Sha256::digest(model).into();
    s1.model_name.as_str() == model
        && s1.model_hash == model_hash
        && s1.seller.provider == offer.provider.as_bytes()
        && s1.seller.rates == offer.rates
        && s1.handover_backing > 0
        && s1.protected.is_none()
        && s1.covered.is_none()
        && compact_terms(stream, counter, &s1).as_deref() == Some(compact)
        && tee_market_api::k1::stream(&tee_market_api::Address(book), package, counter, &s1).0
            == stream
}

fn valid_extended_opening(
    book: [u8; 64],
    event: &Event,
    package: &[u8; 32],
    init: &[u8],
) -> Option<StreamTerms> {
    let opening = ExtendedStream::from_event(book, &event.data)?;
    let terms = opening.terms(init)?;
    let account = tee_market_api::k1::account_id(
        package,
        book[32..].try_into().ok()?,
        &opening.counter.to_le_bytes(),
        init,
    );
    (opening.stream[32..] == account).then_some(terms)
}

/// C7: the session key of a call: its `session_id`, as a body field or the header `x-session-id`,
/// else the SHA-256 of its first system or developer message and its first other message.
pub fn session(body: &Value, header: Option<&str>) -> String {
    if let Some(id) = body["session_id"].as_str().or(header) {
        return id.to_owned();
    }
    let messages = body["messages"].as_array().map_or(&[][..], Vec::as_slice);
    let system = |m: &&Value| matches!(m["role"].as_str(), Some("system" | "developer"));
    let first = [
        messages.iter().find(system),
        messages.iter().find(|m| !system(m)),
    ];
    hex::encode(Sha256::digest(json!(first).to_string()))
}

/// C0: `reasoning_details` with one more `part` of its stream. A provider cuts one text into many
/// parts: such a part continues the last entry of its type, unless that one is signed already.
/// Every other part is an entry of its own.
fn add_detail(details: &mut Vec<Value>, part: &Value) {
    let text = match part["type"].as_str() {
        Some("reasoning.text") => "text",
        Some("reasoning.summary") => "summary",
        _ => return details.push(part.clone()),
    };
    let absent = |value: &Value| value.is_null() || value == "";
    let open = |last: &&mut Value| last["type"] == part["type"] && absent(&last["signature"]);
    let Some(last) = details.last_mut().filter(open) else {
        return details.push(part.clone());
    };
    let more = part[text].as_str().unwrap_or_default();
    match &mut last[text] {
        Value::String(whole) => whole.push_str(more),
        none => *none = json!(more),
    }
    for (name, value) in part.as_object().into_iter().flatten() {
        if absent(&last[name]) {
            last[name] = value.clone();
        }
    }
}

/// Continues `to`, a text or a list of parts of a streamed answer, with `more` of it. A text after
/// a list goes on in the text part at its end.
fn append(to: &mut Value, more: &Value) {
    let part = |text: &str| json!({"type":"text","text":text});
    *to = match (to.take(), more) {
        (Value::Array(mut parts), Value::Array(more)) => {
            parts.extend_from_slice(more);
            parts.into()
        }
        (Value::Array(mut parts), more) => {
            match parts.last_mut().filter(|last| last["type"] == "text") {
                Some(last) => append(&mut last["text"], more),
                None => parts.extend(more.as_str().filter(|text| !text.is_empty()).map(part)),
            }
            parts.into()
        }
        (before, Value::Array(more)) => {
            let before = before.as_str().filter(|text| !text.is_empty()).map(part);
            before.into_iter().chain(more.iter().cloned()).collect()
        }
        (before, more) => {
            json!(
                before.as_str().unwrap_or_default().to_owned() + more.as_str().unwrap_or_default()
            )
        }
    };
}

/// C0: a stream as one Chat Completions answer: its choices, and the tool calls of each, in the
/// order of their indices, in whichever order they came. The signed reasoning of a provider stays
/// in the message and in its tool calls: the application returns it with its next call.
pub fn collect(stream: &[u8]) -> Value {
    let mut answer = json!({"object":"chat.completion"});
    // Each choice with its tool calls, by the index that the seller gave it.
    let mut choices: BTreeMap<u64, (Value, BTreeMap<u64, Value>)> = BTreeMap::new();
    for event in events(stream) {
        for name in ["id", "created", "model", "system_fingerprint", "usage"] {
            if !event[name].is_null() {
                answer[name] = event[name].clone();
            }
        }
        for choice in event["choices"].as_array().into_iter().flatten() {
            let index = choice["index"].as_u64().unwrap_or(0);
            let (out, calls) = choices.entry(index).or_insert_with(|| {
                let message = json!({"role":"assistant","content":""});
                let choice = json!({"index":index,"message":message,"finish_reason":null});
                (choice, BTreeMap::new())
            });
            let delta = &choice["delta"];
            for name in ["content", "refusal", "reasoning", "reasoning_content"] {
                if delta[name].is_string() || delta[name].is_array() {
                    append(&mut out["message"][name], &delta[name]);
                }
            }
            for name in ["name", "arguments"] {
                let more = &delta["function_call"][name];
                if more.is_string() {
                    append(&mut out["message"]["function_call"][name], more);
                }
            }
            if let Some(parts) = delta["reasoning_details"].as_array() {
                let details = &mut out["message"]["reasoning_details"];
                if details.is_null() {
                    *details = json!([]);
                }
                let details = details.as_array_mut().unwrap();
                parts.iter().for_each(|part| add_detail(details, part));
            }
            if !delta["extra_content"].is_null() {
                out["message"]["extra_content"] = delta["extra_content"].clone();
            }
            for call in delta["tool_calls"].as_array().into_iter().flatten() {
                // The format numbers each call. Google leaves the number out and sends each call
                // whole, so there a call that names its function is another one.
                let index = call["index"].as_u64().unwrap_or_else(|| {
                    let last = calls.last_key_value().map(|(index, _)| *index);
                    let named = call["function"]["name"]
                        .as_str()
                        .is_some_and(|n| !n.is_empty());
                    last.map_or(0, |last| last.saturating_add(named.into()))
                });
                let kept = calls
                    .entry(index)
                    .or_insert_with(|| json!({"function":{"name":"","arguments":""}}));
                for name in ["id", "type", "extra_content"] {
                    if !call[name].is_null() {
                        kept[name] = call[name].clone();
                    }
                }
                for name in ["name", "arguments"] {
                    if call["function"][name].is_string() {
                        append(&mut kept["function"][name], &call["function"][name]);
                    }
                }
            }
            if !choice["finish_reason"].is_null() {
                out["finish_reason"] = choice["finish_reason"].clone();
            }
        }
    }
    let choices = choices.into_values().map(|(mut choice, calls)| {
        if !calls.is_empty() {
            choice["message"]["tool_calls"] = calls.into_values().collect();
        }
        choice
    });
    answer["choices"] = choices.collect();
    answer
}

/// B4: the fields of the `order` (#11) of `offer` with these one-time keys.
/// M G12: the provider is the 32 raw bytes of the endpoint's digest.
pub fn order(offer: &Offer, keys: &Keys) -> Vec<u8> {
    order_fields(offer, keys, None)
}

/// B4, X11.1: the fields of `order`, with the covered suffix of the authorization id and the
/// expected W1 nonce when `covered` is present.
pub fn order_fields(offer: &Offer, keys: &Keys, covered: Option<([u8; 32], u64)>) -> Vec<u8> {
    let buyer = keys.sign.verifying_key().to_bytes();
    let mut order = offer.seller_wallet.to_vec();
    order.extend(32u32.to_le_bytes());
    order.extend(digest(&offer.provider));
    order.extend(buyer);
    order.extend(keys.box_public);
    order.extend(offer.rates.to_bytes());
    // X11.1: an order of a protected offer freezes its expected profile and evidence digests.
    let mask = u8::from(offer.protected.is_some()) | u8::from(covered.is_some()) << 1;
    if mask != 0 {
        order.extend([1, mask]);
    }
    if let Some(listing) = &offer.protected {
        order.extend(listing.tee_profile_sha256);
        order.extend(listing.offer_evidence_sha256);
    }
    if let Some((authorization_id, expected_w1_nonce)) = covered {
        order.extend(authorization_id);
        order.extend(expected_w1_nonce.to_le_bytes());
    }
    order
}

/// M B5, B14: original backing retained for this failed deployment.
pub fn retained_backing(state: &[u8], account: &[u8]) -> Option<u128> {
    book_backing(&read_book_state(state)?, account)
}

fn read_book_state(state: &[u8]) -> Option<BookState> {
    let (&tee_market_api::ROLE_BOOK, rest) = state.split_first()? else {
        return None;
    };
    BookState::from_bytes(rest).ok()
}

fn retained_stream_init(book: &BookState, counter: u64, stream: [u8; 64]) -> Option<Vec<u8>> {
    let (account, init) = tee_market_api::book::stream_init(&book.retained, counter)?;
    (account == stream[32..]).then_some(init)
}

fn book_backing(book: &BookState, account: &[u8]) -> Option<u128> {
    use tee_market_api::book::RetainedBookRecord;
    book.retained
        .iter()
        .copied()
        .find_map(|record| match record {
            RetainedBookRecord::FailedBacking {
                account: kept,
                handover_backing,
            } if kept == account => Some(handover_backing),
            _ => None,
        })
}

/// Sandbox X7.1, X1: whether the book's account data holds the installed one-use referral
/// authorization of `buyer_wallet` and `authorization_id` with the unconsumed purchase commitment
/// `purchase_sha256`, so that the retained signed covered B4 may be submitted.
pub fn referral_installed(
    state: &[u8],
    buyer_wallet: &[u8; 64],
    authorization_id: &[u8; 32],
    purchase_sha256: &[u8; 32],
) -> bool {
    use tee_market_api::book::RetainedBookRecord;
    let Some(book) = read_book_state(state) else {
        return false;
    };
    let key: [u8; 32] = Sha256::new()
        .chain_update(buyer_wallet)
        .chain_update(authorization_id)
        .finalize()
        .into();
    let authorized = book.retained.iter().any(|record| {
        matches!(record, RetainedBookRecord::ReferralAuthorization { key: k, .. } if *k == key)
    });
    let binding: [u8; 32] = Sha256::new()
        .chain_update(key)
        .chain_update(purchase_sha256)
        .finalize()
        .into();
    let purchase = book.retained.iter().any(|record| {
        matches!(record, RetainedBookRecord::ReferralPurchase { binding: b, consumed: false, .. }
            if *b == binding)
    });
    authorized && purchase
}

/// B3: whether the event says that the book deleted the offer.
pub fn deleted(book: &[u8; 64], offer: &Offer, event: &Event) -> bool {
    event.source == *book
        && event.name == "tee.offer.deleted"
        && event.data["seller_wallet"] == hex::encode(offer.seller_wallet)
        && event.data["provider"] == hex::encode(digest(&offer.provider))
        && event.data["signed_at"] == offer.signed_at
}

pub fn offer_id(data: &Value) -> Option<OfferId> {
    let wallet = field(data, "seller_wallet").try_into().ok()?;
    Some((wallet, field(data, "provider").try_into().ok()?))
}

#[cfg(test)]
mod referral_tests {
    use super::{referral_installed, retained_backing};
    use sha2::{Digest, Sha256};
    use tee_market_api::book::RetainedBookRecord;
    use tee_market_api::codec::Fixed;
    use tee_market_api::{BookBoosts, BookInit, BookState, Encode, FailedDeploys, Shared};

    fn state(retained: Vec<RetainedBookRecord>) -> Vec<u8> {
        let book = BookState {
            init: BookInit {
                shared: Shared::read(&[0; Shared::LEN]),
                model_hash: [1; 32],
                model_name: tee_market_api::ModelName::new(b"model").unwrap(),
                flags: 0,
            },
            offers: Vec::new(),
            order_counter: 0,
            fund_next: 0,
            market: None,
            boosts: BookBoosts::default(),
            deploying: 0,
            failed: FailedDeploys(Vec::new()),
            retained,
        };
        let mut raw = vec![tee_market_api::ROLE_BOOK];
        book.encode(&mut raw);
        raw
    }

    #[test]
    fn failed_backing_adapter_reads_only_current_records() {
        let account = [0x71; 32];
        let fresh = state(vec![RetainedBookRecord::FailedBacking {
            account,
            handover_backing: 123,
        }]);
        assert_eq!(retained_backing(&fresh, &account), Some(123));
        assert_eq!(retained_backing(&fresh, &[0x72; 32]), None);
        let mut wrong_role = fresh.clone();
        wrong_role[0] = tee_market_api::ROLE_WALLET;
        assert_eq!(retained_backing(&wrong_role, &account), None);
        assert_eq!(retained_backing(&fresh[..fresh.len() - 1], &account), None);
        assert_eq!(retained_backing(&[], &account), None);
    }

    #[test]
    fn x7_1_the_covered_order_waits_for_its_exact_installed_authorization() {
        let (buyer, id, purchase) = ([3; 64], [4; 32], [5; 32]);
        let key: [u8; 32] = Sha256::new()
            .chain_update(buyer)
            .chain_update(id)
            .finalize()
            .into();
        let authorization = RetainedBookRecord::ReferralAuthorization {
            key,
            beneficiary: [6; 32],
            ends_at: 3_600,
        };
        let binding: [u8; 32] = Sha256::new()
            .chain_update(key)
            .chain_update(purchase)
            .finalize()
            .into();
        let commitment = |consumed| RetainedBookRecord::ReferralPurchase {
            binding,
            lease: [7; 32],
            ends_at: 3_600,
            consumed,
        };
        let installed = state(vec![commitment(false), authorization]);
        assert!(referral_installed(&installed, &buyer, &id, &purchase));
        // Another buyer, id or purchase, a consumed commitment or nothing installed.
        assert!(!referral_installed(&installed, &[8; 64], &id, &purchase));
        assert!(!referral_installed(&installed, &buyer, &[8; 32], &purchase));
        assert!(!referral_installed(&installed, &buyer, &id, &[8; 32]));
        let consumed = state(vec![commitment(true), authorization]);
        assert!(!referral_installed(&consumed, &buyer, &id, &purchase));
        assert!(!referral_installed(
            &state(Vec::new()),
            &buyer,
            &id,
            &purchase
        ));
        assert!(!referral_installed(&[], &buyer, &id, &purchase));
    }
}

#[cfg(test)]
mod collect_tests {
    use super::collect;
    use serde_json::{json, Value};

    /// C0: what the next call with `tools` has to return stays in the answer: the parts of one text
    /// in `reasoning_details` as one entry with its signature, every signed or opaque block as its
    /// own, and the `extra_content` of the message and of a tool call; a plain answer gets neither.
    #[test]
    fn c0_the_signed_reasoning_of_a_provider_stays_in_the_answer() {
        let text = |text: &str, signature: Value| {
            json!({"type":"reasoning.text","text":text,"signature":signature,
                "format":"f","index":0})
        };
        let opaque = |data: &str| json!({"type":"reasoning.encrypted","data":data,"id":data});
        let summary = |text: &str| json!({"type":"reasoning.summary","summary":text,"index":0});
        let signed = json!({"google":{"thought_signature":"s"}});
        let call = |arguments: &str| json!({"index":0,"function":{"arguments":arguments}});
        let mut first = call("{\"a\":");
        first["id"] = json!("c");
        first["extra_content"] = signed.clone();
        let deltas = [
            json!({"reasoning":"look ","reasoning_details":[text("look ", Value::Null)]}),
            json!({"reasoning":"up","reasoning_details":[text("up", Value::Null)]}),
            json!({"reasoning_details":[text("", json!("one"))]}),
            json!({"reasoning_details":[text("again", json!("two")), opaque("x")]}),
            json!({"reasoning_details":[opaque("y"), summary("so "), summary("on")]}),
            json!({"tool_calls":[first]}),
            json!({"tool_calls":[call("1}")]}),
            json!({"extra_content":signed}),
        ];
        let event = |delta: Value| {
            let choice = json!({"index":0,"delta":delta});
            format!("data: {}\n\n", json!({"choices":[choice]}))
        };
        let plain = collect(event(json!({"content":"a","extra_content":null})).as_bytes());
        let bare = json!({"role":"assistant","content":"a"});
        assert_eq!(plain["choices"][0]["message"], bare);
        let answer = collect(deltas.map(event).concat().as_bytes());
        let message = &answer["choices"][0]["message"];
        assert_eq!(
            message["reasoning_details"],
            json!([
                text("look up", json!("one")),
                text("again", json!("two")),
                opaque("x"),
                opaque("y"),
                summary("so on")
            ])
        );
        assert_eq!(message["reasoning"], "look up");
        assert_eq!(message["extra_content"], signed);
        assert_eq!(
            message["tool_calls"],
            json!([{"id":"c","function":{"name":"","arguments":"{\"a\":1}"},"extra_content":signed}])
        );
    }

    /// C0: the entries come in any order and stand in the answer in the order of their indices;
    /// an index of the seller's stream never sizes the buyer's memory.
    #[test]
    fn c0_an_entry_is_found_by_its_index_in_whichever_order_it_comes() {
        let collected = |choices: Value| {
            collect(format!("data: {}\n\n", json!({"choices":choices})).as_bytes())
        };
        for index in [1, 2, 4_000_000_000, u64::MAX] {
            let choice = |index: u64, text: &str| json!({"index":index,"delta":{"content":text}});
            let answer = collected(json!([
                choice(index, "b"),
                choice(0, "a"),
                choice(index, "B"),
                choice(0, "A")
            ]));
            let choices = answer["choices"].as_array().unwrap();
            let read: Vec<_> = choices
                .iter()
                .map(|c| (&c["index"], &c["message"]["content"]))
                .collect();
            assert_eq!(
                read,
                [(&json!(0), &json!("aA")), (&json!(index), &json!("bB"))]
            );

            let call =
                |index: u64, text: &str| json!({"index":index,"function":{"arguments":text}});
            let calls = json!([
                call(index, "b"),
                call(0, "a"),
                call(index, "B"),
                call(0, "A")
            ]);
            let answer = collected(json!([{"index":0,"delta":{"tool_calls":calls}}]));
            let calls = answer["choices"][0]["message"]["tool_calls"].as_array();
            let read: Vec<_> = calls
                .unwrap()
                .iter()
                .map(|c| &c["function"]["arguments"])
                .collect();
            assert_eq!(read, [&json!("aA"), &json!("bB")]);
        }
    }

    /// C0: no part of the content is lost: the reasoning under each name, a refusal, a call of the
    /// older form, and reasoning in lists of parts before the text.
    #[test]
    fn c0_the_whole_answer_has_every_part_of_the_content() {
        let message = |deltas: Value| {
            let deltas = deltas.as_array().unwrap().iter();
            let event = |delta| format!("data: {}\n\n", json!({"choices":[{"delta":delta}]}));
            let stream: String = deltas.map(event).collect();
            collect(stream.as_bytes())["choices"][0]["message"].clone()
        };
        assert_eq!(
            message(json!([
                {"role":"assistant","content":null,"reasoning_content":"th","reasoning_details":[1]},
                {"reasoning_content":"ink","reasoning":"a","refusal":null},
                {"reasoning_details":[2,3],"reasoning":"b"},
                {"refusal":"I "},
                {"refusal":"cannot"},
                {"function_call":{"name":"f","arguments":""}},
                {"function_call":{"arguments":"{}"}},
            ])),
            json!({"role":"assistant","content":"","reasoning_content":"think","reasoning":"ab",
                "reasoning_details":[1,2,3],"refusal":"I cannot",
                "function_call":{"name":"f","arguments":"{}"}})
        );
        let thinking = json!({"type":"thinking","thinking":[{"type":"text","text":"hm"}]});
        let text = |text: &str| json!({"type":"text","text":text});
        let listed = message(json!([
            {"content":""},
            {"content":[thinking]},
            {"content":[thinking, text("4")]},
            {"content":"2"},
            {"content":""},
        ]));
        assert_eq!(listed["content"], json!([thinking, thinking, text("42")]));
        let after = message(json!([{"content":"a"}, {"content":[thinking]}, {"content":"b"}]));
        assert_eq!(after["content"], json!([text("a"), thinking, text("b")]));
    }

    /// C0: Google sends each call whole and without `index`: in one chunk, in several, also with one
    /// `id` for all. Each stays its own call. An unnamed part continues the last call.
    #[test]
    fn c0_calls_without_an_index_stay_apart() {
        let call = |id: &str, name: &str| {
            json!({"id":id,"type":"function",
                "function":{"name":name,"arguments":format!("{{\"of\":\"{name}\"}}")}})
        };
        let mut signed = call("1", "a");
        signed["extra_content"] = json!({"google":{"thought_signature":"s"}});
        let collected = |deltas: &[&Value]| {
            let event = |calls: &Value| {
                let choice = json!({"index":0,"delta":{"tool_calls":calls}});
                format!("data: {}\n\n", json!({"choices":[choice]}))
            };
            let stream: String = deltas.iter().copied().map(event).collect();
            collect(stream.as_bytes())["choices"][0]["message"]["tool_calls"].clone()
        };
        let whole = json!([signed, call("2", "b")]);
        assert_eq!(collected(&[&whole]), whole);
        assert_eq!(
            collected(&[&json!([signed]), &json!([call("2", "b")])]),
            whole
        );
        let same = json!([call("", "a"), call("", "a")]);
        assert_eq!(collected(&[&same]), same);

        let part = |text: &str| json!({"function":{"arguments":text}});
        let mut opened = part("{");
        opened["function"]["name"] = json!("a");
        let parts = [json!([opened, part("}")]), json!([part(" ")])];
        let one = json!([{"function":{"name":"a","arguments":"{} "}}]);
        assert_eq!(collected(&[&parts[0], &parts[1]]), one);
    }

    /// C0: the answer keeps the reasoning under the name that the provider gave it, because some
    /// providers refuse the next call with `tools` whose messages lack it.
    #[test]
    fn c0_the_reasoning_keeps_the_name_of_its_provider() {
        for name in ["reasoning", "reasoning_content"] {
            let deltas = [
                json!({"role":"assistant","content":null,name:""}),
                json!({name:"look "}),
                json!({name:"it up"}),
                json!({"tool_calls":[{"index":0,"id":"a","type":"function",
                    "function":{"name":"read","arguments":"{}"}}]}),
            ];
            let stream = deltas.map(|delta| {
                let choice = json!({"index":0,"delta":delta});
                format!("data: {}\n\n", json!({"choices":[choice]}))
            });
            let answer = collect(stream.concat().as_bytes());
            assert_eq!(
                answer["choices"][0]["message"],
                json!({"role":"assistant","content":"",name:"look it up","tool_calls":[
                    {"id":"a","type":"function","function":{"name":"read","arguments":"{}"}}]})
            );
        }
    }
}

#[cfg(test)]
mod choice_tests {
    use super::{choose, meets_pause_threshold, Medians, Offer, Sort};
    use serde_json::json;

    #[test]
    fn c1_an_offer_exactly_at_the_pause_threshold_is_paused() {
        let offer = |seller: u8, output_price: u64| Offer {
            seller_wallet: [seller; 64],
            miner_pubkey: [seller; 32],
            tls_spki_sha256: [0; 32],
            rates: crate::sdk_tests::one_row([1_000_000, 250_000, output_price], 100),
            provider: "provider".into(),
            text: vec![],
            ordered: 0,
            signed_at: 0,
            expires_at: 0,
            protected: None,
        };
        let (cheap, dear, other) = (
            offer(1, 2_000_000),
            offer(2, 4_000_000),
            offer(3, 8_000_000),
        );
        let tuning = json!({"pause_threshold":{"min_requests":10,"ratio_percent":200,
            "margin_points":5},"recovery_share_percent":5});
        // M PAUSE_THRESHOLD: the cheap offer failed 3 of 10 requests, the others 1 and 2 of 10, so
        // their median is 3/20: 30 % is exactly twice 15 % and 15 points above it.
        let history = [(1, 3), (2, 1), (3, 2)]
            .into_iter()
            .map(|(seller, failed)| (offer(seller, 0).id(), (0..10).map(|i| i < failed).collect()))
            .collect();
        let mut draws = [0.05].into_iter();
        let chosen = choose(
            &[&cheap, &dear, &other],
            &history,
            &tuning,
            Some(Sort::Price),
            &Medians::default(),
            || draws.next().unwrap(),
        );
        assert_eq!(chosen.map(|o| o.seller_wallet[0]), Some(2));
    }

    #[test]
    fn c1_pause_cross_products_are_exact() {
        let n = 1u128 << 42;
        // The target failed every request. Two peers each failed half of n requests.
        // Their even median is n^2 / (2 * n^2), and the margin comparison exceeds u128.
        let peer_failed = n * n;
        let peer_requests = 2 * peer_failed;
        let threshold = json!({"min_requests": 1, "ratio_percent": 100, "margin_points": 1});
        assert!(meets_pause_threshold(
            &(n.into(), n.into()),
            &(peer_failed.into(), peer_requests.into()),
            &threshold,
        ));
    }
}

#[cfg(test)]
mod first_token_tests {
    use super::{first_token, Answer};
    use std::{future::pending, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const LONG: Duration = Duration::from_secs(30 * 86_400);

    /// A request to a seller that `serve` plays, until its first token or `over`.
    async fn asked<F: std::future::Future<Output = ()> + Send + 'static>(
        over: impl std::future::Future<Output = ()>,
        serve: impl FnOnce(TcpStream) -> F + Send + 'static,
    ) -> Answer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.read_u8().await.unwrap();
            serve(stream).await;
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        first_token(client.post(format!("http://{address}/")), over).await
    }

    /// C4: a first token counts however late it comes.
    #[tokio::test]
    async fn c4_a_late_first_token_is_the_answer() {
        let answer = asked(pending(), |mut stream| async move {
            tokio::time::pause();
            tokio::time::advance(LONG).await;
            tokio::time::resume();
            let event = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n";
            let head = "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(event.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        });
        assert!(matches!(answer.await, Answer::Tokens(..)));
    }

    /// C4: an error answer and a broken connection end the wait at once.
    #[tokio::test]
    async fn c4_an_error_or_a_broken_connection_ends_the_wait() {
        let answer = asked(pending(), |mut stream| async move {
            let head = "HTTP/1.1 503 X\r\ncontent-length: 2\r\n\r\n{}";
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
        });
        assert!(matches!(answer.await, Answer::Error(503, _)));
        let answer = asked(pending(), |stream| async move { drop(stream) });
        assert!(matches!(answer.await, Answer::Nothing));
    }

    /// C4, S5: a seller that never answers holds the call until its deal is over.
    #[tokio::test]
    async fn c4_a_silent_seller_holds_the_call_until_the_deal_is_over() {
        let (end, ended) = tokio::sync::oneshot::channel();
        let over = async { ended.await.unwrap() };
        let mut answer = Box::pin(asked(over, |stream| async move {
            let _open = stream;
            pending().await
        }));
        tokio::select! {
            answer = &mut answer => panic!("{answer:?}"),
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        end.send(()).unwrap();
        assert!(matches!(answer.await, Answer::Nothing));
    }
}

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
    io::{self, Write},
    net::Ipv6Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tee_confidential_verify::release_profile;
use tee_market_api::{economics, BookState, Decode, Encode, Prices, ReclaimArgs, StreamTerms};
use tee_miner_provider_api::endpoint::canonical_endpoint;
use tee_seller::{
    k1, method_id,
    stream_opening::{ExtendedStream, S1_FIELD},
    Event, Fees,
};
use tokio::sync::Notify;

const NATIVE_SLOTS: &str = "native_remaining_slots";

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
#[derive(Debug)]
pub struct Certificate {
    pub input: u32,
    pub output: u32,
    pub cached: u32,
    pub first_token_ms: u32,
    pub generation_ms: u32,
    pub status: u8,
    pub code: u16,
}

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
        client
            .post(format!("https://{at}/v1/chat/completions"))
            .header("Tee-Deal", hex::encode(self.stream))
            .header("Tee-Request", n.to_string())
            .header("Tee-Sig", self.signature())
    }
    /// The certificate of request `n`, checked as the stream contract checks it (S2, S4).
    pub fn certificate(&self, n: u64, cert: &Value) -> Result<Certificate, &'static str> {
        let preimage = field(cert, "preimage");
        if preimage.len() != 123 || !preimage.starts_with(b"TMU3") {
            return Err("preimage");
        }
        if preimage[4..36] != self.miner || !signed_by(&self.miner, &preimage, &field(cert, "sig"))
        {
            return Err("signature");
        }
        let context = [
            b"tee-market/v1/context\0".as_slice(),
            &self.stream,
            &n.to_be_bytes(),
        ]
        .concat();
        if preimage[36..68] != Sha256::digest(context)[..] {
            return Err("context");
        }
        if preimage[68..100] != Sha256::digest(&self.model)[..] {
            return Err("model");
        }
        let number = |at: usize| u32::from_be_bytes(preimage[at..at + 4].try_into().unwrap());
        let certificate = Certificate {
            input: number(100),
            output: number(104),
            cached: number(108),
            first_token_ms: number(112),
            generation_ms: number(116),
            status: preimage[120],
            code: u16::from_be_bytes([preimage[121], preimage[122]]),
        };
        let tokens = [certificate.input, certificate.output, certificate.cached];
        match certificate.status {
            1 | 6 if certificate.cached <= certificate.input => Ok(certificate),
            3..=5 if tokens == [0; 3] => Ok(certificate),
            1 | 3..=6 => Err("tokens"),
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

/// C4: an answer up to its first token.
#[derive(Debug)]
pub enum Answer {
    /// What came with the first token; the rest is still to be read.
    Tokens(Vec<u8>, reqwest::Response),
    /// The status and the body of an error answer, or 200 and the terminal error of a stream.
    Error(u16, Value),
    /// No connection, no answer or no first token in time.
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

/// C4: the first-token wait, T (T §17).
pub const FIRST_TOKEN: Duration = Duration::from_secs(20);

/// C4: the answer up to its first token, with `wait` for it from here.
pub async fn first_token(request: reqwest::RequestBuilder, wait: Duration) -> Answer {
    answer_of(async { request.send().await.ok() }, wait).await
}

/// C4: the answer of the response that `send` brings, up to its first token, with `wait` for it.
pub async fn answer_of(
    send: impl std::future::Future<Output = Option<reqwest::Response>>,
    wait: Duration,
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
    let answer = tokio::time::timeout(wait, answer).await;
    answer.ok().flatten().unwrap_or(Answer::Nothing)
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

/// C2, T §10.11: ASCII `<host>:8701` of at most 283 bytes, with the host of P2.
pub fn endpoint(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let host = text.strip_suffix(":8701")?;
    let ipv6 = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let host = match ipv6 {
        Some(ipv6) => ipv6.parse::<Ipv6Addr>().is_ok(),
        None => !host.is_empty() && !host.contains(|c: char| c <= ' ' || "/?#@:\x7f".contains(c)),
    };
    (host && text.is_ascii() && text.len() <= 283).then(|| text.to_owned())
}

pub fn events(stream: &[u8]) -> impl Iterator<Item = Value> + '_ {
    stream
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice(line.strip_prefix(b"data: ")?).ok())
}

/// T §11.2: text, reasoning or a part of a function call.
pub fn content(event: &Value) -> bool {
    event["choices"].as_array().is_some_and(|choices| {
        choices.iter().any(|choice| {
            ["content", "reasoning"].iter().any(|name| {
                choice["delta"][name]
                    .as_str()
                    .is_some_and(|t| !t.is_empty())
            }) || choice["delta"]["tool_calls"]
                .as_array()
                .is_some_and(|calls| !calls.is_empty())
        })
    })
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

/// C3: the TLS 1.3 client configuration pinned to `tls_spki_sha256`.
pub fn tls(tls_spki_sha256: [u8; 32]) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            tls_spki_sha256,
            algorithms,
        }))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls
}

pub fn client(tls_spki_sha256: [u8; 32]) -> reqwest::Client {
    let tls = tls(tls_spki_sha256);
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .http1_only()
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .use_preconfigured_tls(tls)
        .build()
        .unwrap()
}

/// C1: the fields of a `tee.offer.stored` event that the choice uses.
#[derive(Clone)]
pub struct Offer {
    pub seller_wallet: [u8; 64],
    pub wallet_pubkey: [u8; 32],
    pub miner_pubkey: [u8; 32],
    pub tls_spki_sha256: [u8; 32],
    pub prices: [u64; 3],
    pub provider: String,
    pub context_length: u32,
    pub signed_at: u64,
    pub offer_sig: [u8; 64],
    pub expires_at: u64,
    /// G10, B2: the signed fields that the event omits, from its linked original `sell`.
    pub add_slots: u32,
    pub slot_backing: u128,
    pub boost: [u64; 2],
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
    /// C1, B2: the offer of a `tee.offer.stored` event, opened with the authenticated original
    /// `sell` input linked to it; without that opening, none.
    pub fn stored(data: &Value) -> Option<Self> {
        let prices: [u8; 24] = field(data, "prices").try_into().ok()?;
        let price = |at: usize| number(&prices, at);
        let (seller_wallet, reference) = offer_id(data)?;
        Offer {
            seller_wallet,
            wallet_pubkey: field(data, "wallet_pubkey").try_into().ok()?,
            miner_pubkey: field(data, "miner_pubkey").try_into().ok()?,
            tls_spki_sha256: field(data, "tls_spki_sha256").try_into().ok()?,
            prices: [price(0), price(8), price(16)],
            provider: String::new(),
            context_length: u32::try_from(data["context_length"].as_u64()?).ok()?,
            signed_at: data["signed_at"].as_u64()?,
            offer_sig: field(data, "offer_sig").try_into().ok()?,
            expires_at: data["expires_at"].as_u64()?,
            add_slots: 0,
            slot_backing: 0,
            boost: [0; 2],
            protected: None,
        }
        .opened(&field(data, "input"), &reference)
    }

    /// B2, G12, C1: the offer with the exact canonical endpoint and the signed fields of its linked
    /// `sell` input, one ABI `bytes` value, whose other fields are those of the event and whose
    /// endpoint has the event's digest `reference`; none for any other input.
    pub fn opened(self, input: &[u8], reference: &[u8; 32]) -> Option<Self> {
        fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (head, tail) = rest.split_at_checked(n)?;
            *rest = tail;
            Some(head)
        }
        let u32le = |rest: &mut &[u8]| Some(u32::from_le_bytes(take(rest, 4)?.try_into().ok()?));
        let u64le = |rest: &mut &[u8]| Some(u64::from_le_bytes(take(rest, 8)?.try_into().ok()?));
        let mut rest = input;
        if u32le(&mut rest)? as usize != rest.len() {
            return None;
        }
        let wallet_pubkey = take(&mut rest, 32)?;
        let registration = take(&mut rest, 113)?;
        let prices = [u64le(&mut rest)?, u64le(&mut rest)?, u64le(&mut rest)?];
        let length = u32le(&mut rest)? as usize;
        let provider = std::str::from_utf8(take(&mut rest, length)?).ok()?;
        let context_length = u32le(&mut rest)?;
        let add_slots = u32le(&mut rest)?;
        let slot_backing = u128::from_le_bytes(take(&mut rest, 16)?.try_into().ok()?);
        let expires_at = u64le(&mut rest)?;
        let boost = [u64le(&mut rest)?, u64le(&mut rest)?];
        let signed_at = u64le(&mut rest)?;
        let offer_sig = take(&mut rest, 64)?;
        // X11.1: the protected extension, if any, follows the ordinary fields.
        let protected = evidence::listing(rest, registration)?;
        (wallet_pubkey == self.wallet_pubkey
            && registration[..32] == self.miner_pubkey
            && registration[32..64] == self.tls_spki_sha256
            && prices == self.prices
            && canonical_endpoint(provider)
            && digest(provider) == *reference
            && context_length == self.context_length
            && expires_at == self.expires_at
            && signed_at == self.signed_at
            && offer_sig == self.offer_sig)
            .then(|| Offer {
                provider: provider.to_owned(),
                add_slots,
                slot_backing,
                boost,
                protected: protected.map(Arc::new),
                ..self
            })
    }

    pub fn id(&self) -> OfferId {
        (self.seller_wallet, digest(&self.provider))
    }
    /// C1: whether the offer of this book is a candidate at `now`: unexpired, of a canonical
    /// endpoint, with a valid G10 v3 signature; no network list admits or excludes an endpoint.
    pub fn candidate(&self, book: &[u8; 64], now: u64) -> bool {
        // G10: the v3 preimage; an older signature authorizes no new slots. X6: a protected
        // offer signs the tee-offer domain and appends its profile and evidence digests.
        let domain = match self.protected {
            Some(_) => b"tee-market/v3/tee-offer\0".as_slice(),
            None => b"tee-market/v3/offer\0".as_slice(),
        };
        let mut signed = [domain, book, &self.wallet_pubkey].concat();
        signed.extend(self.prices.iter().flat_map(|price| price.to_be_bytes()));
        signed.push(self.provider.len() as u8);
        signed.extend_from_slice(self.provider.as_bytes());
        signed.extend_from_slice(&self.context_length.to_be_bytes());
        signed.extend_from_slice(&self.add_slots.to_be_bytes());
        signed.extend_from_slice(&self.slot_backing.to_be_bytes());
        for value in [
            self.expires_at,
            self.boost[0],
            self.boost[1],
            self.signed_at,
        ] {
            signed.extend_from_slice(&value.to_be_bytes());
        }
        if let Some(listing) = &self.protected {
            signed.extend_from_slice(&listing.tee_profile_sha256);
            signed.extend_from_slice(&listing.offer_evidence_sha256);
        }
        self.expires_at > now
            && canonical_endpoint(&self.provider)
            && signed_by(&self.miner_pubkey, &signed, &self.offer_sig)
    }
}

/// §2, "failure", and C1 item 1: whether a `tee.request.closed` event is a failure of its seller.
pub fn failed(status: u8, code: u16) -> bool {
    const SETUP: [u16; 11] = [401, 402, 404, 405, 408, 410, 421, 423, 424, 426, 498];
    status == 5 || status == 4 && (code / 100 == 5 || SETUP.contains(&code))
}

/// G3: the most that a request can cost (`economics::reserve`); a `max_tokens` above the context
/// length, which the seller refuses (`413`), counts as none.
pub fn reserve(prices: [u64; 3], length: u32, max_tokens: Option<u32>) -> u128 {
    let [input, cached, output] = prices;
    let prices = Prices {
        input,
        cached,
        output,
    };
    economics::reserve(&prices, length, max_tokens.filter(|m| *m <= length))
        .expect("u64 prices and u32 tokens fit u128")
}

/// C10: the count of a deal's free money (G8).
#[derive(Default)]
pub struct Money {
    pub prices: [u64; 3],
    pub context_length: u32,
    pub commission_bp: u32,
    /// G8: the native funding of a positive seller payout.
    pub payout_fee: u128,
    /// G8, S3: the required `market.closed` route for each invoice.
    pub invoice_report: u128,
    /// X1, G8: the deal Stream's actual native balance at the authenticated read.
    pub balance: u128,
    pub fundings: u128,
    /// The costs of the buyer's admitted requests that have no terminal outcome.
    pub open: BTreeMap<u64, u128>,
    /// The funding of the `order` or of the last `next` came, and the deal is not closing.
    pub ready: bool,
}

impl Money {
    /// G8: the count of a deal with these prices, `context_length` and
    /// `commission_bp`; the deal's times fund no reserve.
    pub fn new(
        prices: [u64; 3],
        context_length: u32,
        commission_bp: u64,
        _times: [u64; 2],
        fees: &Fees,
    ) -> Self {
        Money {
            prices,
            context_length,
            commission_bp: u32::try_from(commission_bp).unwrap_or(u32::MAX),
            payout_fee: fees.payout,
            invoice_report: fees.invoice_report,
            ..Money::default()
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
        let reserve = reserve(self.prices, self.context_length, max_tokens);
        let payout = if reserve > 0 { self.payout_fee } else { 0 };
        reserve
            .checked_add(self.commission(reserve))?
            .checked_add(payout)?
            .checked_add(self.invoice_report)
    }
    /// An event of the deal.
    pub fn event(&mut self, name: &str, data: &Value) {
        // An amount of money is a decimal string.
        let number = |name: &str| match data[name].as_str() {
            Some(amount) => amount.parse().unwrap(),
            None => data[name].as_u64().unwrap(),
        };
        match name {
            "tee.stream.funded" => {
                self.fundings += 1;
                self.ready = true;
            }
            // G8: a closed request's payment is in the Stream's native balance.
            "tee.request.closed" => {
                self.open.remove(&number("n"));
            }
            "tee.stream.closing" => self.ready = false,
            _ => {}
        }
    }
    /// G8, S3: actual balance less the closing reserve and unsettled exposure.
    fn exact_free(&self) -> BigInt {
        let start = BigInt::from(self.balance) - economics::invoice_keep();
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
    pub fn top_up(&mut self, deal_ahead: u32) -> Option<u128> {
        if !self.ready || deal_ahead == 0 {
            return None;
        }
        let ahead = BigInt::from(self.checked_cost(None)?) * deal_ahead;
        let free = self.exact_free();
        if ahead == BigInt::ZERO || free >= ahead {
            return None;
        }
        let amount = u128::try_from(ahead * 2u32 - free).ok()?;
        self.ready = false;
        Some(amount)
    }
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

fn write_record(path: &Path, record: &Value) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("buyer record has no parent"))?;
    // Startup takes the same lock before removing abandoned temporary files.
    let directory = fs::File::open(directory)?;
    directory.lock()?;
    let mut suffix = [0; 16];
    rand_core::OsRng.fill_bytes(&mut suffix);
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.new", hex::encode(suffix)));
    let new = PathBuf::from(temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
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
            Some((id, "purchase")) => hex_name(id, 64),
            Some((id, "close" | "reclaim")) => hex_name(id, 128),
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

fn permanent_reclaim_refusal(status: u32) -> bool {
    use tee_market_api::status::{BAD_CERT, BAD_HANDOVER, CLOSED, MALFORMED, UNAUTHORIZED};
    matches!(
        status,
        CLOSED | MALFORMED | UNAUTHORIZED | BAD_CERT | BAD_HANDOVER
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
    let mut values: Vec<Fraction> = values.collect();
    values.sort_by(compare);
    let middle = values.len() / 2;
    Some(match values.len() {
        0 => return None,
        n if n % 2 == 0 => {
            let ((a, b), (c, d)) = (&values[middle - 1], &values[middle]);
            (a * d + c * b, 2u32 * b * d)
        }
        _ => values.swap_remove(middle),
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

/// C1: the choice among the candidates: the default one, or the first offer of the order `sort`
/// with each offer's median of it in `medians`. `history` has, for each offer, whether each of
/// its requests of the last `RANK_WINDOW` failed; `draw` gives uniform multiples of 2^-32 from 0
/// to 1, without 1: each one is 32 random bits, and a number between two multiples counts as the
/// upper one.
pub fn choose<'a>(
    candidates: &[&'a Offer],
    history: &BTreeMap<OfferId, Vec<bool>>,
    tuning: &Value,
    sort: Option<Sort>,
    medians: &BTreeMap<OfferId, Fraction>,
    mut draw: impl FnMut() -> f64,
) -> Option<&'a Offer> {
    let mut word = || (draw() * 4_294_967_296.0).ceil() as u32;
    // A failure share as the exact fraction `(failed, requests)`, so that an offer at a bound of
    // `PAUSE_THRESHOLD` is paused.
    let share = |results: &Vec<bool>| -> Fraction {
        let failed = results.iter().filter(|failed| **failed).count();
        (failed.into(), results.len().into())
    };
    let own = |offer: &Offer| history.get(&offer.id()).filter(|r| !r.is_empty());
    // 2, 3. The model's other offers are the other candidates, which the buyer's filters left,
    // before the pause: the history of any other offer does not count.
    let others = |offer: &Offer| {
        median(
            candidates
                .iter()
                .filter(|other| other.id() != offer.id())
                .filter_map(|other| own(other))
                .map(share),
        )
    };
    // 2. The exact uptime `1 - failed / requests`; an offer without history has the median rank.
    let rank = |offer: &Offer| -> Fraction {
        let (failed, requests) = own(offer)
            .map(share)
            .or_else(|| others(offer))
            .unwrap_or_else(|| fraction(0, 1));
        (&requests - failed, requests)
    };
    let paused = |offer: &Offer| {
        let (Some(results), Some(peer_median)) = (own(offer), others(offer)) else {
            return false;
        };
        meets_pause_threshold(&share(results), &peer_median, &tuning["pause_threshold"])
    };
    let share = tuning["recovery_share_percent"].as_u64()?;
    let recovery = below(&100u32.into(), &mut word) < BigUint::from(share);
    let mut pool = candidates.to_vec();
    pool.retain(|offer| recovery || !paused(offer));
    if pool.is_empty() {
        pool = candidates.to_vec();
    }
    // 4.
    let length = pool.iter().map(|offer| offer.context_length).min()?;
    let price = |offer: &Offer| reserve(offer.prices, length, None);
    // 6. The first offer in the order of the value, then of the higher rank; of the offers equal
    // in both, one at random, as in 5.
    if let Some(sort) = sort {
        // The highest speed or the lowest latency first; an offer without a median comes last.
        let by_median = |a: &Offer, b: &Offer| match (medians.get(&a.id()), medians.get(&b.id())) {
            (Some(a), Some(b)) if sort == Sort::Speed => compare(b, a),
            (Some(a), Some(b)) => compare(a, b),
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
        return Some(pool[index(pool.len(), &mut word)]);
    }
    // 5. Zero-price candidates first, without a draw; otherwise the weighted draw.
    if pool.iter().any(|offer| price(offer) == 0) {
        pool.retain(|offer| price(offer) == 0);
    } else {
        // The exact weights 1/price² over their least common denominator.
        let squares: Vec<BigUint> = pool
            .iter()
            .map(|o| BigUint::from(price(o)).pow(2))
            .collect();
        let common = squares.iter().fold(BigUint::from(1u32), |common, square| {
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
    Some(pool[index(pool.len(), &mut word)])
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
    /// K1: the owner deploys the buyer wallet with its key.
    async fn deploy(&self);
    /// W1: one message through the buyer wallet, with its native outcome known so far (G11).
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent;
    /// W1, C9: `send` that gives the message's nonce to `allocated` before it dispatches the
    /// message, and dispatches nothing when `allocated` refuses it. The client keeps that nonce on
    /// its disk, so that a restart finds the outcome of an interrupted order (`not_consumed`). A
    /// wallet around another one forwards this method, `allocates`, `not_consumed` and `shortfall`.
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
    /// W5: what a call with `value` takes now from the buyer wallet, with the network's fees and the
    /// wallet's storage rent, and the smaller balance that the wallet holds for it, as the
    /// authenticated account read shows it; none for a balance that is enough or not known. The
    /// client then gives `sdk::Error::NoFunds`, and `Failed` without it.
    async fn shortfall(&self, _value: u128) -> Option<(u128, u128)> {
        None
    }
    /// Every event of the chain, once one is new since the last answer, and the time of the newest
    /// block.
    async fn events(&self) -> (Vec<Event>, u64);
    /// A fresh authenticated view, or none if the read was unavailable.
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        Some(self.events().await)
    }
    /// The network of the authenticated view used for X6.
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    /// The exact public K4 WASM opening of this hash, from the approved release artifact.
    /// The buyer independently checks the bytes against the native selection.
    fn verifier_code(&self, _hash: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    /// C11: the events of `account` from now on are needed: the parameters contract, a deal's
    /// stream or a book, with which come the registrations of the sellers of its offers. A wallet
    /// whose events cover every account ignores it.
    fn follow(&self, _account: [u8; 64]) {}
    /// C11, B5: as `follow`, of a model's Book, whose deals of this wallet the view also proves
    /// and follows.
    fn follow_book(&self, book: [u8; 64]) {
        self.follow(book)
    }
    /// X1: the data of `account` in the authenticated Block Manager account read; none when
    /// unknown.
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>>;

    /// C2: the package and exact S1 bytes of the authenticated successful native Init.
    async fn initialized_stream(
        &self,
        _book: [u8; 64],
        _stream: [u8; 64],
        _counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
    }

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
    let valid_u32 = |at| u32::try_from(number(&terms, at)).is_ok_and(|value| value > 0);
    if ![344, 352, 360].into_iter().all(valid_u32)
        || number(&terms, 368) > 10_000
        || number(&terms, 328) > number(&terms, 320)
    {
        return None;
    }
    Some(terms)
}

/// X11.1: the decoded terms of a `tee.stream.extended` event whose S1 is `init`: its BLAKE3 is
/// the event's `init_data_hash`, and the compact terms are those of `tee.stream.deployed`.
pub fn extended_terms(book: [u8; 64], data: &Value, init: &[u8]) -> Option<Vec<u8>> {
    let opening = ExtendedStream::from_event(book, data)?;
    compact_terms(opening.stream, opening.counter, &opening.terms(init)?)
}

fn compact_terms(stream: [u8; 64], counter: u64, t: &StreamTerms) -> Option<Vec<u8>> {
    let mut terms = Vec::with_capacity(433);
    terms.extend_from_slice(&stream);
    terms.extend_from_slice(&t.seller.wallet.0);
    terms.extend_from_slice(&t.buyer_wallet.0);
    terms.extend_from_slice(&t.buyer_pubkey);
    terms.extend_from_slice(&t.buyer_box_pubkey);
    terms.extend_from_slice(&t.seller.miner_pubkey);
    terms.extend_from_slice(&t.seller.tls_spki_sha256);
    for v in [
        t.seller.prices.input,
        t.seller.prices.cached,
        t.seller.prices.output,
        t.seller.context_length.into(),
        t.closing_s.into(),
        t.stream_idle_s.into(),
        t.commission_bp.into(),
        counter,
    ] {
        terms.extend_from_slice(&v.to_be_bytes());
    }
    terms.extend_from_slice(&t.deal_money.to_be_bytes());
    terms.push(32);
    terms.extend(Sha256::digest(&t.seller.provider));
    check_compact_terms(terms)
}

/// B5, M G12: the endpoint digest at the end of the decoded terms of a compact deploy event.
pub fn provider(terms: &[u8]) -> Option<[u8; 32]> {
    let (&length, bytes) = terms.get(400..)?.split_first()?;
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
                    terms = buyer.deployed(book, &kept, sent) => terms,
                } {
                    Some(terms) => buyer.open(terms, book, kept),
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
    /// Wakes the reads that wait for the reading lock once another read stores a newer view.
    pub stored: Notify,
    /// C7: the open deal of each session key and model.
    pub sessions: Mutex<BTreeMap<Session, Arc<Open>>>,
    /// C6, C7: durable order identity, successor permission or application revocation.
    purchases: Mutex<BTreeMap<Session, PurchaseState>>,
    order_resolved: Notify,
    /// C7, C2: one call owns a session's opening or replacement at a time.
    opening: Mutex<BTreeMap<Session, Arc<tokio::sync::Mutex<()>>>>,
    books: Mutex<BTreeSet<[u8; 64]>>,
    /// C2: the offers that the next call of a session chooses without.
    pub avoid: Mutex<BTreeMap<Session, Vec<OfferId>>>,
    /// C9: the exact cancelled keys and offers that must survive a restart.
    abandoned: Mutex<BTreeMap<Session, Vec<AbandonedOrder>>>,
    recovery: tokio::sync::Mutex<Recovery>,
    /// C9: the deals on the disk were recovered from a first authenticated view.
    recovered: AtomicBool,
    closing: Mutex<BTreeMap<[u8; 64], Closing>>,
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
    /// The offers of a model that the buyer's own policy admits besides C1; none admits all.
    pub allow: Mutex<Option<Allow>>,
    /// GOSH Sandbox §5 `receipt_required`, X6: the buyer's protected routes.
    pub protected: Protected,
    /// Extensions X7.1: with a cover every order is a covered B4.
    pub cover: Mutex<Option<Arc<dyn Cover>>>,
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
    pub outcome: evidence::Outcome,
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
            let disk_lock = fs::File::open(&disk).expect("cannot open buyer state directory");
            disk_lock.lock().expect("cannot lock buyer state directory");
            remove_abandoned_records(&disk).expect("cannot remove abandoned buyer records");
        }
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
            stored: Notify::new(),
            sessions: Mutex::default(),
            purchases: Mutex::default(),
            order_resolved: Notify::new(),
            opening: Mutex::default(),
            books: Mutex::default(),
            avoid: Mutex::default(),
            abandoned: Mutex::default(),
            recovery: tokio::sync::Mutex::default(),
            recovered: AtomicBool::default(),
            closing: Mutex::default(),
            running: Mutex::new(true),
            stopped: Notify::new(),
            deals: Mutex::default(),
            failures: Mutex::default(),
            failed_requests: Mutex::default(),
            attempts: Mutex::default(),
            marks: Mutex::default(),
            sort: Mutex::default(),
            allow: Mutex::default(),
            protected: Protected::default(),
            cover: Mutex::default(),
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
            if usage::recorded(&path).is_some() {
                if let Ok(Some((book, ..))) = usage::read_record(&path) {
                    buyer.follow_book(book);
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
        }
        buyer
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
                Ok(()) => fs::File::open(&self.disk)?.sync_all(),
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
            let Some(terms) = terms else { continue };
            recovery.seen.insert(event.id.clone());
            if terms[128..192] != self.address {
                continue;
            }
            let stream: [u8; 64] = terms[..64].try_into().unwrap();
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
                let deal = self.open(terms, book, kept);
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
        let state = self.wallet.account_data(book).await?;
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

    async fn refresh(&self, seen: &Arc<View>) -> Result<Arc<View>, Arc<View>> {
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
        let (mut events, now) = self.wallet.event_view().await?;
        self.open_extended_deployments(&mut events).await;
        let view = Arc::new(View { events, now });
        {
            let mut last = self.view.lock().unwrap();
            let mut clock = self.protected_clock.lock().unwrap();
            if now > clock.0 {
                *clock = (now, Instant::now());
            }
            *last = view.clone();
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
            if state.init.flags != 0
                || k1::book_of_hash(&self.packages, &self.gosh, &state.init.model_hash) != book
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
                        decode_terms(book, &event.data).map(|terms| number(&terms, 376))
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
                    && field(&event.data, "offer_sig") == native.offer_sig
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
        let key = (session.to_owned(), model.to_owned());
        self.sessions.lock().unwrap().get(&key).cloned()
    }

    /// C1 step 6: the buyer sets the buyer client to sort by `sort`, or to the default choice.
    pub fn set_sort(&self, sort: Option<Sort>) {
        *self.sort.lock().unwrap() = sort;
    }

    /// K1: the book of a canonical model and flags 0.
    pub fn book(&self, model: &str) -> [u8; 64] {
        k1::book(&self.packages, &self.gosh, model)
    }

    /// C0: one call of the application: its body and its header `x-session-id`.
    pub async fn chat(self: &Arc<Self>, body: Value, header: Option<&str>) -> Reply {
        self.chat_as(body, header, false, None, &Mutex::default())
            .await
            .1
    }

    /// C0 for the session `header` or the body's. With the reply goes the deal and the number
    /// of the request that went out for it, if one did. Each request is recorded with the `id`.
    /// `failed` gets the wallet's shortfall that ended its last order.
    pub(crate) async fn chat_as(
        self: &Arc<Self>,
        mut body: Value,
        header: Option<&str>,
        purchased: bool,
        id: Option<&str>,
        failed: &Mutex<Option<sdk::Error>>,
    ) -> (Option<([u8; 64], u64)>, Reply) {
        let model = body["model"].as_str().unwrap_or_default().to_owned();
        let key = (session(&body, header), model);
        let streaming = body["stream"] == true;
        body["stream"] = json!(true);
        let book = self.book(&key.1);
        let newly_followed = self.follow_book(book);
        let sent = |deal: &Open, n: u64| (n > 0).then_some((deal.deal.stream, n));
        let current = || self.sessions.lock().unwrap().get(&key).cloned();
        let lock = || {
            self.opening
                .lock()
                .unwrap()
                .entry(key.clone())
                .or_default()
                .clone()
        };
        let mut old = current();
        let mut answered = None;
        let mut reopen = false;
        let held = loop {
            if let Some(deal) = old.take() {
                let mode = deal.kept.lock().unwrap().purchase;
                if purchased && mode.is_none() {
                    return (None, Reply::Nothing);
                }
                let (n, answer, next) = self.attempt(&deal, &body, id).await;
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
                answered = Some((deal, n, answer));
            }
            // Stable requests do not take the transition lock. Before retiring a deal, verify
            // that a concurrent caller has not already installed its successor.
            let held = lock().lock_owned().await;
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
        let moved = answered
            .as_ref()
            .filter(|_| !reopen)
            .map(|(old, ..)| old.offer());
        let offers = self.eligible(&view, &key.1, &body, protected_call);
        // C1-C4: only the initial selection can report an absent offer.
        if offers.is_empty() && answered.is_none() && avoid.is_empty() && resume.is_none() {
            *failed.lock().unwrap() = Some(if view.now == 0 {
                sdk::Error::Transport
            } else {
                sdk::Error::NoOffer
            });
            return (None, Reply::Nothing);
        }
        let mut left: Vec<_> = offers
            .iter()
            .map(|(offer, _)| offer)
            .filter(|offer| {
                let id = offer.id();
                !avoid.contains(&id) && moved != Some(id)
            })
            .collect();
        let choose = self.chooser(&view, book);
        while let Some(offer) = choose(&left) {
            // With no replacement to order, deliver the last error and leave its deal in place.
            if let Some(old) = moving.take() {
                self.close_with_successor(old, true);
            }
            let purchase = replacement_purchase.then_some((false, None));
            let deal = self
                .order_with_purchase(&key, offer, purchase, replacement_purchase, failed)
                .await;
            if let Some(deal) = deal {
                // A close can revoke the suspended purchase while the order is in flight.
                let installed = {
                    let mut sessions = self.sessions.lock().unwrap();
                    if deal.closed.load(Ordering::SeqCst)
                        || (replacement_purchase
                            && self.purchase_state(&key) == Some(PurchaseState::Revoked))
                    {
                        false
                    } else {
                        sessions.insert(key.clone(), deal.clone());
                        true
                    }
                };
                if !installed {
                    self.close_deal(deal);
                    break;
                }
                let (n, answer, next) = self.attempt(&deal, &body, id).await;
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

    /// C1: the candidates of `model` with their remaining slots that the protected requirement,
    /// the buyer's own policy for `body` and the model's protected listings admit.
    fn eligible(
        &self,
        view: &View,
        model: &str,
        body: &Value,
        protected: bool,
    ) -> Vec<(Offer, u64)> {
        let allow = self.allow.lock().unwrap().clone();
        let mut offers = self.orderable(view, model);
        offers.retain(|(offer, _)| {
            (!protected || offer.protected.is_some())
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
        let history = if ready {
            self.history(view, book, &streams)
        } else {
            BTreeMap::new()
        };
        let sort = *self.sort.lock().unwrap();
        let medians = sort.filter(|_| ready).map_or_else(BTreeMap::new, |sort| {
            self.medians(view, book, sort, &streams)
        });
        let tuning = view.value(self.parameters, "tuning").clone();
        move |left| {
            let draw = || f64::from(rand_core::OsRng.next_u32()) / 4_294_967_296.0;
            if ready && !left.is_empty() {
                choose(left, &history, &tuning, sort, &medians, draw)
            } else {
                None
            }
        }
    }

    /// GOSH Sandbox §5, X6.1: verify a protected offer before displaying its capability.
    pub fn supports(&self, offer: &Offer) -> bool {
        if offer.protected.is_none() {
            return !self.protected.required.load(Ordering::SeqCst);
        }
        let view = self.view.lock().unwrap().clone();
        view.events.iter().any(|event| {
            event.name == "tee.offer.stored"
                && self
                    .protected_profile(event.source, offer, &view)
                    .is_some_and(|context| {
                        evidence::verify_listing(
                            offer,
                            &event.source,
                            &context.profile.profile.model,
                            &context,
                        )
                    })
        })
    }

    fn supports_model(&self, offer: &Offer, model: &str, view: &View) -> bool {
        if offer.protected.is_none() {
            return !self.protected.required.load(Ordering::SeqCst);
        }
        self.protected_profile(self.book(model), offer, view)
            .is_some_and(|context| {
                evidence::verify_listing(offer, &self.book(model), model, &context)
            })
    }

    fn protected_now(&self) -> u64 {
        let (block_time, observed) = *self.protected_clock.lock().unwrap();
        block_time.saturating_add(observed.elapsed().as_secs())
    }

    fn protected_profile(
        &self,
        book: [u8; 64],
        offer: &Offer,
        view: &View,
    ) -> Option<evidence::ProfileContext<'static>> {
        let now = self.protected_now().max(view.now);
        let listing = offer.protected.as_deref()?;
        let profile = tee_confidential_verify::RELEASE_PROFILES
            .iter()
            .find(|candidate| {
                candidate.matches(
                    &offer.provider,
                    &candidate.profile.model,
                    &listing.tee_profile_sha256,
                ) && self.book(&candidate.profile.model) == book
            })?;
        let profile = release_profile(&offer.provider, &profile.profile.model)?;
        let original = view.newest(book, "tee.offer.stored", |data| {
            Offer::stored(data).is_some_and(|original| {
                original.provider == offer.provider
                    && original.seller_wallet == offer.seller_wallet
                    && original.offer_sig == offer.offer_sig
                    && original.protected == offer.protected
            })
        })?;
        (original.block_time <= view.now).then_some(())?;
        let protected = view.newest(book, "tee.offer.protected", |data| {
            offer_id(data) == Some(offer.id())
                && data["signed_at"].as_u64() == Some(offer.signed_at)
        })?;
        let input = field(&original.data, "input");
        let payload = tee_market_api::codec::body_bytes(&input).ok()?;
        (protected.block_time == original.block_time
            && field(&protected.data, "offer_sha256") == Sha256::digest(payload).as_slice())
        .then_some(())?;
        let registration = view.newest(offer.seller_wallet, "tee.registration", |_| true)?;
        let platform = registration.data["platform"].as_str()?;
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
            && now < registration.expires_at
            && <[u8; 32]>::from(Sha256::digest(registration.to_bytes()))
                == listing.registration_sha256)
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
        let (add, measurements, added_at) = view
            .events
            .iter()
            .rev()
            .filter(|event| event.source == k3 && event.name == "tee.release.added")
            .find_map(|event| {
                let input = field(&event.data, "input");
                let add = tee_market_api::AddArgs::from_bytes(
                    tee_market_api::codec::body_bytes(&input).ok()?,
                )
                .ok()?;
                let miner = add.miner_releases.into_iter().find(|miner| {
                    miner.release.release_id == registration.release_id
                        && miner.platform == registration.platform
                })?;
                (event.data["snapshot_hash"] == hex::encode(add.snapshot_hash)).then_some((
                    add.snapshot_hash,
                    miner.release.measurements,
                    event.block_time,
                ))
            })?;
        (Some(add) == profile.source_snapshot
            && added_at <= admission.block_time
            && field(&admission.data, "measurements_sha256")
                == Sha256::digest(measurements).as_slice())
        .then_some(())?;
        let current = view.newest(verifier, "tee.code.selected", |_| true)?;
        (current.block_time <= view.now).then_some(())?;
        let code_hash = field(&current.data, "code_hash").try_into().ok()?;
        let code = self.wallet.verifier_code(&code_hash)?;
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
            network: self.wallet.network_id()?,
            valid_until,
        })
    }

    /// X6, X6.1: the deal's qualification on the buyer's own connection to its seller, before
    /// any prompt; none when it cannot be established.
    pub async fn qualify(&self, deal: &Open, offer: &Offer) -> bool {
        let view = self.view.lock().unwrap().clone();
        let Some(context) = self.protected_profile(deal.book, offer, &view) else {
            return false;
        };
        let at = deal.at.lock().unwrap().clone();
        let Some(channel) = evidence::Channel::connect(&at, deal.deal.tls_spki_sha256).await else {
            return false;
        };
        let accepted = evidence::qualify(&channel, &deal.deal, &deal.book, offer, &context).await;
        let Some(accepted) = accepted else {
            return false;
        };
        if !self.qualification_current(deal.book, offer, &accepted) {
            return false;
        }
        *deal.protected_offer.lock().unwrap() = Some(offer.clone());
        deal.protected_deal.store(true, Ordering::SeqCst);
        *deal.route.lock().unwrap() = Some((channel, accepted));
        true
    }

    fn qualification_current(
        &self,
        book: [u8; 64],
        offer: &Offer,
        accepted: &evidence::Accepted,
    ) -> bool {
        #[cfg(test)]
        if let Some(current) = evidence::CURRENT.with(|c| c.borrow_mut().pop_front()) {
            return current;
        }
        let view = self.view.lock().unwrap().clone();
        self.protected_profile(book, offer, &view)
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
                        evidence::Channel::connect(&at, deal.deal.tls_spki_sha256).await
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
                if outcome == evidence::Outcome::Incomplete {
                    deal.withheld.store(true, Ordering::SeqCst);
                }
                let key = (deal.deal.stream, n);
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
        loop {
            let previous = self.view.lock().unwrap().clone();
            let Ok(view) = self.refresh(&previous).await else {
                continue;
            };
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
            for stream in closing {
                self.advance_closing(stream, &view).await;
            }
            for deal in deals {
                self.duties(&deal, &view).await;
            }
            let reclaims = self.reclaims.lock().unwrap().clone();
            for (book, terms, _) in reclaims.into_values() {
                self.reclaim(&view, book, &terms).await;
            }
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
            if self.failed(view, deal.book, nonce).await {
                self.set_topped(deal, |topped| {
                    topped.take_if(|(_, sent)| *sent == Some(nonce));
                });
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
        // C6: the idle time since its last funding, invoice or refusal.
        let active = ["tee.stream.funded", "tee.request.closed"];
        let last = events.iter().filter(|e| active.contains(&e.name.as_str()));
        let idle = last.map(|e| e.block_time).max();
        if idle.is_some_and(|last| view.now >= last.saturating_add(number(&deal.terms, 360))) {
            return self.close_with_successor(deal.clone(), true);
        }
        // C10: the guarded funding send rechecks that this deal is still live.
        let mut money = self.money(deal, view);
        self.settle_exposure(deal, None);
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
        let Some(balance) = self.wallet.balance(deal.deal.stream).await else {
            return;
        };
        *deal.balance.lock().unwrap() = Some(balance);
        // A manually funded deal takes only its buyer's explicit `next`.
        if manual {
            return;
        }
        money.balance = balance;
        let Some(ahead) = view.value(self.parameters, "tuning")["deal_ahead"]
            .as_u64()
            .and_then(|ahead| u32::try_from(ahead).ok())
        else {
            return;
        };
        if let Some(value) = money
            .top_up(ahead)
            .and_then(|more| more.checked_add(tee_market_api::BOOK_FEE))
        {
            if !self.begin_funding(deal, money.fundings) {
                return;
            }
            let sent = self.send_funding(deal, money.fundings, value).await;
            self.funding_sent(deal, money.fundings, sent);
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

    /// G11: only a native nonzero status can resolve a known closure or reclaim submission.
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
            .send_allocated(deal.book, "market.next", stream, value, &mut allocated)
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

    fn stop(&self) {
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
        tokio::spawn(async move { buyer.advance_closing(stream, &view).await });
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
        let _ = fs::remove_file(Closing::file(&self.disk, stream));
        let _ = fs::remove_file(usage::file(&self.disk, &stream));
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
        let due = match view
            .of_deal(book, stream)
            .find(|event| event.name == "tee.stream.closing")
        {
            None => 0,
            Some(event)
                if event.data["ends_at"]
                    .as_u64()
                    .is_some_and(|end| view.now > end) =>
            {
                1
            }
            Some(_) => return,
        };
        let last = sent[due];
        match last {
            None | Some(CloseSubmission::Sent(Sent::Refused)) => {}
            Some(CloseSubmission::Sent(Sent::Unknown(Some(nonce)))) => {
                if let Some(status) = self.refusal_status(view, stream, nonce) {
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
            .send_allocated(stream, "stream.close", vec![0], 0, &mut allocated)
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
    /// S1 fix the reclaim inputs. A permanent rejection is retained and reported. A legacy
    /// record with a payout still in flight is not reclaimed until that payout's outcome.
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
                        write_record(&file, &json!({
                            "book":hex::encode(book), "sent":encode_submission(last), "refusal":status
                        })).expect("cannot persist buyer reclaim refusal");
                        if status != tee_market_api::status::CLOSED {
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
        if !due {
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
        let Some((backing, pending)) = book_backing(&state, &stream[32..]) else {
            return;
        };
        if pending != 0 {
            return;
        }
        let Some(fields) = self.reclaim_fields(view, book, terms, &state, backing) else {
            return;
        };
        let save = |sent| {
            write_record(
                &file,
                &json!({"book":hex::encode(book),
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
        // The Book's tariff is all a reclaim carries; the record keeps the nonce before the send
        // goes out (W1).
        let fee = tee_market_api::BOOK_FEE;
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
            .send_allocated(book, "market.reclaim", fields, fee, &mut allocated)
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
        let counter = number(terms, 376);
        let init = retained_stream_init(state, counter, stream)?;
        let original = StreamTerms::from_bytes(&init).ok()?;
        if original.buyer_wallet.0 != self.address
            || original.handover_backing != backing
            || k1::book_of_hash(&self.packages, &self.gosh, &original.model_hash) != book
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

    /// Extensions X7.1: the covered B4 of `offer`. The wallet's sends are serialized by reserving
    /// two ingress nonces: the first carries `sandbox.authorize_order` to the Order, the second
    /// is the B4's expected W1 nonce in its covered suffix. The signed B4 is retained unchanged
    /// and goes at that nonce only once the exact book's account view (X1) shows the installed
    /// authorization. A definitive refusal or an overtaken nonce ends the attempt; a new
    /// order then takes a new authorization rather than changing the signed one.
    async fn covered_order(
        &self,
        cover: &dyn Cover,
        book: [u8; 64],
        offer: &Offer,
        kept: &Kept,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<Sent> {
        let Some((first, fuel)) = self.wallet.reserve(2).await else {
            return Some(Sent::Refused);
        };
        let Some(nonce) = first.checked_add(1) else {
            return Some(Sent::Refused);
        };
        let mut id = [0; 32];
        rand_core::OsRng.fill_bytes(&mut id);
        let fields = order_fields(offer, &kept.keys, Some((id, nonce)));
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
        let to_order = self
            .wallet
            .submit_reserved(first, lease, "sandbox.authorize_order", authorize, 0)
            .await?;
        if !to_order {
            return Some(Sent::Refused);
        }
        let purchase_sha256 = sandbox_records::Record::sha256(&purchase);
        let mut view = self.view.lock().unwrap().clone();
        while !self.referral_installed(book, &id, &purchase_sha256).await {
            if self.failed(&view, lease, first).await {
                return Some(Sent::Refused);
            }
            view = self.read_after(&view).await;
        }
        if !allocated(nonce) {
            return Some(Sent::Refused);
        }
        if self
            .wallet
            .submit_reserved(nonce, book, "market.order", fields, value)
            .await?
        {
            Some(Sent::Unknown(Some(nonce)))
        } else {
            Some(Sent::Refused)
        }
    }

    /// The deal of `terms` with what the disk keeps of it, which the client follows until it ends
    /// (C6, C9).
    pub fn open(&self, terms: Vec<u8>, book: [u8; 64], mut kept: Kept) -> Arc<Open> {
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
            book,
            at: Mutex::default(),
            client: client(tls_spki_sha256),
            kept: Mutex::new(kept),
            open: Mutex::new(exposure),
            topped: Mutex::new(topped),
            balance: Mutex::default(),
            closed: Default::default(),
            route: Mutex::default(),
            protected_offer: Mutex::default(),
            protected_deal: AtomicBool::default(),
            withheld: AtomicBool::default(),
        });
        self.deals.lock().unwrap().push(deal.clone());
        deal
    }

    /// B4, B5: the terms of the deal of an order with the keys of `kept`, once its book deployed
    /// it; none once the order is refused or its deploy failed.
    pub async fn deployed(&self, book: [u8; 64], kept: &Kept, sent: Sent) -> Option<Vec<u8>> {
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
            if let Some(terms) = deployed {
                return Some(terms);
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
        let state = self.wallet.account_data(stream).await?;
        ExtendedStream::committed_init(&state)
    }

    /// C2: a deal with the seller of `offer` for the session `key`, once it is ready; none when the
    /// order was refused, the deploy failed or the deal failed its check.
    pub async fn order(self: &Arc<Self>, key: &Session, offer: &Offer) -> Option<Arc<Open>> {
        self.order_with_purchase(key, offer, None, false, &Mutex::default())
            .await
    }

    /// C2 for an explicit `purchase` of a direct selection and a manual deal money, which C9
    /// keeps; a manual one orders exactly that money, and only once. `failed` gets the wallet's
    /// shortfall that ended the order.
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
            if offer.expires_at <= view.now || offer.slot_backing < self.minimum_backing(&view)? {
                return None;
            }
            // C2: the deal's money and, once, the Book's tariff, which the Book keeps; an
            // attachment beyond u128 is refused before any record or send.
            let money = match manual {
                Some(amount) => amount,
                None => self.checked_deal_money(offer, &view)?,
            };
            let value = money.checked_add(tee_market_api::BOOK_FEE)?;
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
            let mut allocated = |nonce| {
                let sent = Sent::Unknown(Some(nonce));
                if !self.record_order(key, sign, book, sent) {
                    return false;
                }
                waiting.sent = sent;
                true
            };
            let sent = match cover {
                Some(cover) => {
                    // The authorization binds both nonces. Only definitive ingress
                    // refusal permits replacing the pair while this order is pending.
                    loop {
                        if let Some(sent) = self
                            .covered_order(&*cover, book, offer, &kept, value, &mut allocated)
                            .await
                        {
                            break sent;
                        }
                    }
                }
                None => {
                    let fields = order(offer, &kept.keys);
                    self.wallet
                        .send_allocated(book, "market.order", fields, value, &mut allocated)
                        .await
                }
            };
            waiting.sent = sent;
            if !self.record_order(key, sign, book, sent) {
                return None;
            }
            let deployed = self.deployed(book, &kept, sent).await;
            let Some(terms) = deployed else {
                if sent == Sent::Refused {
                    *failed.lock().unwrap() = self.no_funds(value).await;
                }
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
            let deal = self.open(terms, book, kept);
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
            let registration = view.newest(offer.seller_wallet, "tee.registration", |_| true);
            let registration = registration.map(|event| &event.data);
            if deal.terms[128..192] != self.address
                || !checked(&deal.terms, offer, &deal.deal.keys, registration, view.now)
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
                    let counter = number(&deal.terms, 376);
                    if let Some((package, init)) =
                        self.wallet.initialized_stream(book, stream, counter).await
                    {
                        let latest = self.view.lock().unwrap().clone();
                        let registration = latest
                            .newest(offer.seller_wallet, "tee.registration", |_| true)
                            .map(|event| &event.data);
                        let valid = if opening.name == "tee.stream.extended" {
                            valid_extended_opening(book, opening, &package, &init).is_some_and(
                                |s1| {
                                    s1.model_hash == <[u8; 32]>::from(Sha256::digest(&key.1))
                                        && s1.seller.provider == offer.provider.as_bytes()
                                        && s1.handover_backing > 0
                                },
                            )
                        } else {
                            valid_stream_opening(book, &deal.terms, &key.1, offer, &package, &init)
                        } && checked(
                            &deal.terms,
                            offer,
                            &deal.deal.keys,
                            registration,
                            latest.now,
                        );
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
        view: &View,
    ) -> Option<Option<tee_market_api::Protected>> {
        let event = view.newest(book, "tee.stream.extended", |data| {
            field(data, "stream") == stream.as_slice()
        })?;
        let opening = ExtendedStream::from_event(book, &event.data)?;
        if let Some(terms) = opening.terms(&field(&event.data, S1_FIELD)) {
            return Some(terms.protected);
        }
        let init = match self.stream_init(*stream).await {
            Some(init) => init,
            None => {
                let state = self.wallet.account_data(book).await?;
                let state = read_book_state(&state)?;
                retained_stream_init(&state, opening.counter, *stream)?
            }
        };
        Some(opening.terms(&init)?.protected)
    }

    /// C2, G8: fund `2 × DEAL_AHEAD` requests and the Book's native obligations once.
    pub fn deal_money(&self, offer: &Offer, view: &View) -> u128 {
        self.checked_deal_money(offer, view).unwrap_or(u128::MAX)
    }

    fn minimum_backing(&self, view: &View) -> Option<u128> {
        let market = view.value(self.parameters, "market");
        let seconds = |name: &str| {
            u32::try_from(market[name].as_u64()?)
                .ok()
                .filter(|s| *s > 0)
        };
        Some(economics::deal_network_fee(
            seconds("closing_s")?,
            seconds("stream_idle_s")?,
        ))
    }

    fn checked_deal_money(&self, offer: &Offer, view: &View) -> Option<u128> {
        let market = view.value(self.parameters, "market");
        let commission_bp = u32::try_from(market["commission_bp"].as_u64()?).ok()?;
        let native = self.minimum_backing(view)?;
        let ahead =
            u32::try_from(view.value(self.parameters, "tuning")["deal_ahead"].as_u64()?).ok()?;
        let requests = (2 * u128::from(ahead)).max(1);
        let reserve = reserve(offer.prices, offer.context_length, None);
        let commission = economics::commission_for(reserve, commission_bp);
        let payout = economics::request_payout_funding(reserve);
        let request = reserve
            .checked_add(commission)?
            .checked_add(payout)?
            .checked_add(self.fees.invoice_report)?;
        native.checked_add(requests.checked_mul(request)?)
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
        let terms = &deal.terms;
        let prices = [320, 328, 336].map(|at| number(terms, at));
        let times = [number(terms, 352), number(terms, 360)];
        let length = u32::try_from(number(terms, 344)).expect("checked Stream context length");
        let mut money = Money::new(prices, length, number(terms, 368), times, &self.fees);
        let mut open = deal.open.lock().unwrap();
        money.open = std::mem::take(&mut *open);
        for event in events {
            money.event(&event.name, &event.data);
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
        self.attempt(deal, body, None).await
    }

    /// `request`, recorded with the application's `id` before it goes out.
    async fn attempt(
        self: &Arc<Self>,
        deal: &Arc<Open>,
        body: &Value,
        id: Option<&str>,
    ) -> (u64, Answer, Option<Next>) {
        let (buyer, deal, mut body) = (self.clone(), deal.clone(), body.clone());
        // C7: the session key selects a deal locally. Every attempt sends only provider fields.
        if let Some(fields) = body.as_object_mut() {
            fields.remove("session_id");
        }
        let id = id.map(str::to_owned);
        let request = tokio::spawn(async move { buyer.send_request(&deal, &body, id).await });
        request.await.expect("the request ran to its end")
    }

    async fn send_request(
        self: &Arc<Self>,
        deal: &Arc<Open>,
        body: &Value,
        id: Option<String>,
    ) -> (u64, Answer, Option<Next>) {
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
                && offer
                    .as_ref()
                    .is_some_and(|offer| self.qualification_current(deal.book, offer, accepted))
        });
        if required
            && (body["model"] != deal.deal.model
                || route.is_none()
                || deal.withheld.load(Ordering::SeqCst))
        {
            return (0, Answer::Nothing, Some(Next::Move));
        }
        let max_tokens = body["max_tokens"]
            .as_u64()
            .and_then(|max| u32::try_from(max).ok());
        let Some(cost) = self
            .money(deal, &self.view.lock().unwrap())
            .checked_cost(max_tokens)
        else {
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
        let answer = match route.filter(|_| required) {
            // X6: the protected request goes on the qualified connection with its qualification,
            // and its package is read in the background.
            Some((channel, accepted)) => {
                self.protected.packages.lock().unwrap().insert(
                    (deal.deal.stream, n),
                    Package {
                        deal: deal.clone(),
                        accepted: accepted.clone(),
                        reading: false,
                        outcome: evidence::Outcome::Pending,
                    },
                );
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
                                && self.qualification_current(deal.book, &offer, &accepted);
                            holds(&ended, current)
                        })
                        .await?;
                    let buyer = self.clone();
                    let deal = deal.clone();
                    let mut view = buyer.view.lock().unwrap().clone();
                    let current = self.qualification_current(deal.book, &offer, &accepted);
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
                            buyer.qualification_current(deal.book, &offer, &accepted)
                        };
                        let guard = move || holds(&ended, guard());
                        let body = evidence::GuardedBody::new(body, guard);
                        reqwest::Body::wrap_stream(http_body_util::BodyDataStream::new(body))
                    });
                    Some(reqwest::Response::from(response))
                };
                answer_of(send, FIRST_TOKEN).await
            }
            None => {
                first_token(
                    deal.deal.request(&deal.client, &at, n).json(body),
                    FIRST_TOKEN,
                )
                .await
            }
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
                let rest = usage::Watched::answer(request, attempt, ended, required, &read, rest);
                Answer::Tokens(read, rest)
            }
            answer => answer,
        };
        (n, answer, next)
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
        let mut fields = n.to_le_bytes().to_vec();
        for part in ["preimage", "sig"] {
            fields.extend(field(certificate, part));
        }
        let (buyer, stream) = (self.clone(), deal.deal.stream);
        tokio::spawn(async move { buyer.wallet.send(stream, "stream.refusal", fields, 0).await });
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
        let offers = self.orderable(view, model);
        offers.into_iter().map(|(offer, _)| offer).collect()
    }

    /// C1, B5: the candidates with their remaining slots.
    fn orderable(&self, view: &View, model: &str) -> Vec<(Offer, u64)> {
        let Some(minimum_backing) = self.minimum_backing(view) else {
            return Vec::new();
        };
        let book = self.book(model);
        // Each current offer with its remaining funded slots (B2, B5).
        let mut offers: BTreeMap<OfferId, (Offer, u64)> = BTreeMap::new();
        let mut unresolved = BTreeSet::new();
        let mut native_slots = BTreeMap::new();
        for event in view.events.iter().filter(|e| e.source == book) {
            match event.name.as_str() {
                "tee.offer.stored" => {
                    let Some(id) = offer_id(&event.data) else {
                        continue;
                    };
                    native_slots.remove(&id);
                    if let Some(slots) = event.data[NATIVE_SLOTS].as_u64() {
                        native_slots.insert(id, slots);
                    }
                    // B1 and B2: only a predecessor still active when this sell executed
                    // contributes its remaining slots.
                    let prior = offers
                        .remove(&id)
                        .filter(|(old, _)| old.expires_at > event.block_time);
                    if prior.is_none() {
                        unresolved.remove(&id);
                    }
                    let left = prior.map_or(0, |(_, left)| left);
                    if let Some(offer) = Offer::stored(&event.data) {
                        if let Some(left) = left.checked_add(u64::from(offer.add_slots)) {
                            offers.insert(id, (offer, left));
                        }
                    }
                }
                "tee.offer.deleted" => {
                    let Some(id) = offer_id(&event.data) else {
                        continue;
                    };
                    if offers
                        .get(&id)
                        .is_some_and(|(offer, _)| deleted(&book, offer, event))
                    {
                        offers.remove(&id);
                        unresolved.remove(&id);
                    }
                }
                // B5: each order consumes one slot of its offer, also one that the Book opened
                // as an extended deal.
                "tee.stream.deployed" | "tee.stream.extended" => {
                    let Some(terms) = opened_terms(book, event) else {
                        if event.name == "tee.stream.extended"
                            && ExtendedStream::from_event(book, &event.data).is_some()
                        {
                            // The unopened order may have consumed any offer then live.
                            unresolved.extend(offers.iter().filter_map(|(id, (offer, _))| {
                                (offer.expires_at > event.block_time).then_some(*id)
                            }));
                        }
                        continue;
                    };
                    let Some(provider) = provider(&terms) else {
                        continue;
                    };
                    let id = (terms[64..128].try_into().unwrap(), provider);
                    if let Some((_, left)) = offers.get_mut(&id) {
                        *left = left.saturating_sub(1);
                    }
                }
                _ => {}
            }
        }
        // C1: only an offer with a valid W3: the seller wallet's latest registration is
        // unexpired and has the offer's miner key and TLS hash.
        let mut registrations: BTreeMap<[u8; 64], &Value> = BTreeMap::new();
        for event in view.events.iter().filter(|e| e.name == "tee.registration") {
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
            .filter_map(|(offer, left)| {
                let id = offer.id();
                if unresolved.contains(&id) {
                    Some((offer, *native_slots.get(&id)?))
                } else {
                    Some((offer, left))
                }
            })
            .filter(|(offer, left)| {
                *left > 0
                    && offer.slot_backing >= minimum_backing
                    && offer.candidate(&book, view.now)
                    && registered(offer)
            })
            .collect()
    }

    /// C1: each offer's results of the last `RANK_WINDOW`: those that its TEE signed, its deals
    /// that ended without their handover and the failures that the buyer client saw itself.
    pub fn history(
        &self,
        view: &View,
        book: [u8; 64],
        streams: &OfferByStream,
    ) -> BTreeMap<OfferId, Vec<bool>> {
        let since = self.since(view);
        let failures = self.failures.lock().unwrap();
        let failed_requests = self.failed_requests.lock().unwrap();
        let mut history: BTreeMap<_, Vec<bool>> = BTreeMap::new();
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
            let Some(failure) = failure else {
                continue;
            };
            if let Some(offer) = streams.get(field(data, "stream").as_slice()) {
                history.entry(*offer).or_default().push(failure);
            }
        }
        for (source, offer, at) in failures.iter() {
            if *source == book && *at >= since {
                history.entry(*offer).or_default().push(true);
            }
        }
        history
    }

    /// C1: the start of the last `RANK_WINDOW`.
    pub fn since(&self, view: &View) -> u64 {
        self.rank_since(view).unwrap_or(view.now)
    }

    fn rank_since(&self, view: &View) -> Option<u64> {
        let window = view.value(self.parameters, "tuning")["rank_window_s"].as_u64()?;
        Some(view.now.saturating_sub(window))
    }

    /// C1 step 6: each offer's median of what `sort` orders by over its status 1 and 6 events of
    /// the last `RANK_WINDOW`: `1000 × output / generation_ms`, which T §12.3 does not count at
    /// `generation_ms = 0`, or `first_token_ms`; none for the price.
    pub fn medians(
        &self,
        view: &View,
        book: [u8; 64],
        sort: Sort,
        streams: &OfferByStream,
    ) -> BTreeMap<OfferId, Fraction> {
        if sort == Sort::Price {
            return BTreeMap::new();
        }
        let since = self.since(view);
        let mut values: BTreeMap<_, Vec<Fraction>> = BTreeMap::new();
        for event in view
            .events
            .iter()
            .filter(|e| e.source == book && e.block_time >= since && e.name == "tee.request.closed")
        {
            let number = |name: &str| event.data[name].as_u64();
            if !matches!(number("status"), Some(1 | 6)) {
                continue;
            }
            let value = match sort {
                Sort::Speed => number("output")
                    .zip(number("generation_ms").filter(|ms| *ms > 0))
                    .map(|(output, ms)| (BigUint::from(output) * 1000u32, BigUint::from(ms))),
                Sort::Latency => number("first_token_ms").map(|ms| (ms.into(), 1u32.into())),
                _ => None,
            };
            let Some(value) = value else {
                continue;
            };
            if let Some(offer) = streams.get(field(&event.data, "stream").as_slice()) {
                values.entry(*offer).or_default().push(value);
            }
        }
        values
            .into_iter()
            .filter_map(|(seller, measured)| Some((seller, median(measured.into_iter())?)))
            .collect()
    }
}

/// C1: historical results match terms from the same book, including deployments before the rank window.
pub fn offers_by_stream(view: &View, book: [u8; 64]) -> OfferByStream {
    view.events
        .iter()
        .filter(|e| e.source == book)
        .filter_map(|e| {
            let terms = opened_terms(book, e)?;
            let stream = terms[..64].try_into().ok()?;
            let wallet = terms[64..128].try_into().ok()?;
            Some((stream, (wallet, provider(&terms)?)))
        })
        .collect()
}

/// C2: the endpoint of the deal's newest handover.
pub fn handed(deal: &Open, view: &View) {
    let handover = view.newest(deal.deal.stream, "tee.stream.handover", |_| true);
    if let Some(Ok(at)) = handover.map(|event| deal.deal.endpoint(&event.data)) {
        *deal.at.lock().unwrap() = at;
    }
}

/// C2: whether the deal of `terms` is the one that the order of `offer` with `keys` asked for, and
/// the seller's latest registration is valid with the offer's miner key and TLS hash.
pub fn checked(
    terms: &[u8],
    offer: &Offer,
    keys: &Keys,
    registration: Option<&Value>,
    now: u64,
) -> bool {
    let Some(registration) = registration else {
        return false;
    };
    provider(terms) == Some(digest(&offer.provider))
        && terms[64..128] == offer.seller_wallet
        && terms[192..224] == keys.sign.verifying_key().to_bytes()
        && terms[224..256] == keys.box_public
        && terms[256..288] == offer.miner_pubkey
        && terms[288..320] == offer.tls_spki_sha256
        && [320, 328, 336].map(|at| number(terms, at)) == offer.prices
        && number(terms, 344) == u64::from(offer.context_length)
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
    let counter = number(compact, 376);
    let model_hash: [u8; 32] = Sha256::digest(model).into();
    s1.model_hash == model_hash
        && s1.seller.provider == offer.provider.as_bytes()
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

/// C0: a stream as one Chat Completions answer: its choices, and the tool calls of each, in the
/// order of their indices, in whichever order they came.
pub fn collect(stream: &[u8]) -> Value {
    let append = |to: &mut Value, text: &str| {
        let before = to.as_str().unwrap_or_default().to_owned();
        *to = json!(before + text);
    };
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
            for name in ["content", "reasoning"] {
                if let Some(text) = delta[name].as_str() {
                    append(&mut out["message"][name], text);
                }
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
                for name in ["id", "type"] {
                    if !call[name].is_null() {
                        kept[name] = call[name].clone();
                    }
                }
                for name in ["name", "arguments"] {
                    if let Some(text) = call["function"][name].as_str() {
                        append(&mut kept["function"][name], text);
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
    order.extend(offer.prices.iter().flat_map(|price| price.to_le_bytes()));
    order.extend(offer.context_length.to_le_bytes());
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

/// M B5, B14: the original backing retained for this failed deployment, with the charge of a
/// legacy payout still in flight (zero for a fresh record).
pub fn retained_backing(state: &[u8], account: &[u8]) -> Option<(u128, u64)> {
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

fn book_backing(book: &BookState, account: &[u8]) -> Option<(u128, u64)> {
    use tee_market_api::book::RetainedBookRecord;
    book.retained
        .iter()
        .copied()
        .find_map(|record| match record {
            RetainedBookRecord::FailedBacking {
                account: kept,
                handover_backing,
            } if kept == account => Some((handover_backing, 0)),
            RetainedBookRecord::LegacyFailedBacking {
                account: kept,
                handover_backing,
                pending,
                ..
            } if kept == account => Some((handover_backing, pending)),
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
    fn failed_backing_adapter_distinguishes_fresh_from_actual_legacy_outcomes() {
        let account = [0x71; 32];
        let fresh = state(vec![RetainedBookRecord::FailedBacking {
            account,
            handover_backing: 123,
        }]);
        assert_eq!(retained_backing(&fresh, &account), Some((123, 0)));
        let legacy = state(vec![RetainedBookRecord::LegacyFailedBacking {
            account,
            handover_backing: 123,
            paid: 17,
            pending: 9,
            sends: 4,
        }]);
        assert_eq!(retained_backing(&legacy, &account), Some((123, 9)));
        for raw in [&fresh, &legacy] {
            assert_eq!(retained_backing(raw, &[0x72; 32]), None);
            let mut wrong_role = raw.clone();
            wrong_role[0] = tee_market_api::ROLE_WALLET;
            assert_eq!(retained_backing(&wrong_role, &account), None);
            assert_eq!(retained_backing(&raw[..raw.len() - 1], &account), None);
        }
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

    /// C0: Google sends each call whole and without `index`: in one chunk, in several, also with one
    /// `id` for all. Each stays its own call. An unnamed part continues the last call.
    #[test]
    fn c0_calls_without_an_index_stay_apart() {
        let call = |id: &str, name: &str| {
            json!({"id":id,"type":"function",
                "function":{"name":name,"arguments":format!("{{\"of\":\"{name}\"}}")}})
        };
        let collected = |deltas: &[&Value]| {
            let event = |calls: &Value| {
                let choice = json!({"index":0,"delta":{"tool_calls":calls}});
                format!("data: {}\n\n", json!({"choices":[choice]}))
            };
            let stream: String = deltas.iter().copied().map(event).collect();
            collect(stream.as_bytes())["choices"][0]["message"]["tool_calls"].clone()
        };
        let whole = json!([call("1", "a"), call("2", "b")]);
        assert_eq!(collected(&[&whole]), whole);
        assert_eq!(
            collected(&[&json!([call("1", "a")]), &json!([call("2", "b")])]),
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
}

#[cfg(test)]
mod choice_tests {
    use super::{choose, meets_pause_threshold, Offer, Sort};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn c1_an_offer_exactly_at_the_pause_threshold_is_paused() {
        let offer = |seller: u8, output_price: u64| Offer {
            seller_wallet: [seller; 64],
            wallet_pubkey: [seller; 32],
            miner_pubkey: [seller; 32],
            tls_spki_sha256: [0; 32],
            prices: [1_000_000, 250_000, output_price],
            provider: "provider".into(),
            context_length: 100,
            signed_at: 0,
            offer_sig: [0; 64],
            expires_at: 0,
            add_slots: 0,
            slot_backing: 0,
            boost: [0; 2],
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
            &BTreeMap::new(),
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
    use std::io::Read;
    use std::time::{Duration, Instant};

    /// Market C4: the first-token wait T runs from opening the TLS connection to the seller. A
    /// seller that accepts the connection and never answers the TLS handshake gives no answer
    /// once T has passed, so the wait covers the opening.
    #[tokio::test]
    async fn c4_the_first_token_wait_runs_from_opening_the_tls_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, first_byte) = std::sync::mpsc::channel();
        let (release, done) = std::sync::mpsc::channel::<()>();
        let seller = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut byte = [0; 1];
            stream.read_exact(&mut byte).unwrap();
            sender.send(byte[0]).unwrap();
            // The handshake is never answered while the client waits.
            let _ = done.recv();
        });
        let wait = Duration::from_millis(500);
        let started = Instant::now();
        let answer = first_token(
            reqwest::Client::new().post(format!("https://{address}/v1/chat/completions")),
            wait,
        )
        .await;
        let waited = started.elapsed();
        release.send(()).unwrap();
        seller.join().unwrap();
        assert!(matches!(answer, Answer::Nothing));
        assert!(waited >= wait);
        assert_eq!(
            first_byte.recv().unwrap(),
            0x16,
            "the client opened TLS: a handshake record"
        );
    }
}

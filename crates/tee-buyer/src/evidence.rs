//! Extensions X6, X6.1, X6.2 and GOSH Sandbox §5 `receipt_required`: the buyer's protected
//! routes. An offer qualifies only with its protected listing and an admitted profile; the deal
//! qualifies on the buyer's own TLS connection to the seller, and every protected request goes
//! on that connection with the accepted `Tee-Qualification`. The complete original package of
//! each request is read in the background on that connection, verified, stored and only then
//! acknowledged. Missing or invalid evidence is incomplete, and the deal takes no new work.

use crate::{tls, Deal, Offer};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rand_core::RngCore;
use sandbox_records::protected::{
    g1_context, receipt_accepted, AdmittedProfile, AppraisalTime, CoreBodyDigests, EvidenceBinding,
    Package, ProtectedRequest, Qualification, QualificationAnswer, ReceiptCheck, ReceiptContext,
    VerifiedEvidence, NATIVE_RECEIPT_BOUND, PACKAGE_BOUND,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tee_seller::evidence::Connection;
use tokio::net::TcpStream;

type ClientTls = tokio_rustls::client::TlsStream<TcpStream>;

/// X6, X11: the protected listing of an offer: its profile and its original non-secret offer
/// evidence.
#[derive(Debug, PartialEq, Eq)]
pub struct Listing {
    pub tee_profile_sha256: [u8; 32],
    pub offer_evidence_sha256: [u8; 32],
    pub evidence: Vec<u8>,
}

/// X11.1: the listing of the `tee.offer.protected` event `data` with the evidence of its parts, or
/// none without one: the evidence has the length and the SHA-256 `offer_evidence_sha256`. `None`
/// refuses the listing.
pub fn listing(data: &Value) -> Option<Option<Listing>> {
    if data.is_null() {
        return Some(None);
    }
    let listing = Listing {
        tee_profile_sha256: hex_of(data, "tee_profile_sha256")?,
        offer_evidence_sha256: hex_of(data, "offer_evidence_sha256")?,
        evidence: hex::decode(data["evidence"].as_str()?).ok()?,
    };
    let evidence = &listing.evidence;
    (!evidence.is_empty()
        && evidence.len() <= PACKAGE_BOUND / 2
        && Sha256::digest(evidence)[..] == listing.offer_evidence_sha256)
        .then_some(Some(listing))
}

/// X6: the buyer's own TLS 1.3 connection to the seller of a deal, pinned to the deal's TLS
/// key, with the exporters of its evidence reads and its qualification binding.
pub struct Channel {
    connection: Connection<ClientTls>,
    send: tokio::sync::Mutex<SendRequest<Full<Bytes>>>,
    host: String,
}

impl Channel {
    /// C3, P9: a connection to `at` (`<host>:<port>`) that holds the TLS key `tls_spki_sha256` and is
    /// opened with the one-time `key` of the deal.
    pub async fn connect(
        at: &str,
        tls_spki_sha256: [u8; 32],
        key: &SigningKey,
    ) -> Option<Arc<Self>> {
        let host = at.rsplit_once(':')?.0;
        let name = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let name = rustls::pki_types::ServerName::try_from(name).ok()?;
        let tcp = TcpStream::connect(at).await.ok()?;
        // A seller that is gone breaks its connection, after the system's own times.
        socket2::SockRef::from(&tcp).set_keepalive(true).ok()?;
        let config = Arc::new(tls(tls_spki_sha256, key));
        let stream = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .ok()?;
        let connection = Connection::new(stream);
        let io = TokioIo::new(connection.clone());
        let (send, driver) = hyper::client::conn::http1::handshake(io).await.ok()?;
        tokio::spawn(async move {
            let _ = driver.await;
        });
        Some(Arc::new(Self {
            connection,
            send: tokio::sync::Mutex::new(send),
            host: host.to_owned(),
        }))
    }

    /// Whether the connection ended; a new one needs its own qualification.
    pub fn closed(&self) -> bool {
        self.send.try_lock().is_ok_and(|send| send.is_closed())
    }

    /// X6.1: `seller_connection_sha256` of this connection for `deal`.
    pub fn binding(&self, deal: &[u8; 64]) -> Option<[u8; 32]> {
        self.connection.binding(deal)
    }

    /// X6: the `Tee-Evidence-Sig` of `body` on `path` by the deal's C2 key on this connection.
    pub fn evidence_sig(&self, deal: &Deal, path: &str, body: &[u8]) -> Option<String> {
        let body_hash: [u8; 32] = Sha256::digest(body).into();
        let exporter = self.connection.evidence_read(&deal.stream, &body_hash)?;
        let digest = sandbox_records::protected::evidence_read_digest(
            &deal.stream,
            &deal.tls_spki_sha256,
            path,
            &body_hash,
            &exporter,
        );
        Some(hex::encode(deal.keys.sign.sign(&digest).to_bytes()))
    }

    /// One POST on this connection, after the answer before it ended (HTTP/1.1).
    pub async fn post(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Option<http::Response<hyper::body::Incoming>> {
        self.post_when(path, headers, body, || true).await
    }

    pub(crate) async fn post_when(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: Vec<u8>,
        permitted: impl FnOnce() -> bool,
    ) -> Option<http::Response<hyper::body::Incoming>> {
        let mut request = http::Request::post(path)
            .header(http::header::HOST, &self.host)
            .header(http::header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        let request = request.body(Full::new(Bytes::from(body))).ok()?;
        let mut send = self.send.lock().await;
        send.ready().await.ok()?;
        permitted().then_some(())?;
        send.send_request(request).await.ok()
    }

    /// X6: an evidence read of `body` on `path`: its status and its complete body, at most
    /// `PACKAGE_BOUND` bytes; a longer announced length is refused before it is read.
    pub async fn evidence(&self, deal: &Deal, path: &str, body: Vec<u8>) -> Option<(u16, Bytes)> {
        self.bounded_evidence(deal, path, body, PACKAGE_BOUND).await
    }

    async fn bounded_evidence(
        &self,
        deal: &Deal,
        path: &str,
        body: Vec<u8>,
        limit: usize,
    ) -> Option<(u16, Bytes)> {
        let limit = limit.min(PACKAGE_BOUND);
        let signature = self.evidence_sig(deal, path, &body)?;
        let response = self
            .post(path, &[("Tee-Evidence-Sig", signature)], body)
            .await?;
        let announced = response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
        if announced.is_some_and(|length| length > limit as u64) {
            return Some((413, Bytes::new()));
        }
        let status = response.status().as_u16();
        let body = Limited::new(response.into_body(), limit);
        match body.collect().await {
            Ok(body) => Some((status, body.to_bytes())),
            Err(_) => Some((413, Bytes::new())),
        }
    }
}

/// A `Xn` lowercase hex member.
fn hex_of<const N: usize>(value: &Value, name: &str) -> Option<[u8; N]> {
    hex::decode(value[name].as_str()?).ok()?.try_into().ok()
}

fn text(value: &Value, name: &str) -> Option<String> {
    value[name].as_str().map(str::to_owned)
}

/// X6.2: stop delivering protected output when its authority no longer holds.
pub(crate) struct GuardedBody<F> {
    body: Option<hyper::body::Incoming>,
    permitted: F,
}

impl<F: FnMut() -> bool + Unpin> GuardedBody<F> {
    pub(crate) fn new(body: hyper::body::Incoming, permitted: F) -> Self {
        Self {
            body: Some(body),
            permitted,
        }
    }
}

impl<F: FnMut() -> bool + Unpin> hyper::body::Body for GuardedBody<F> {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if self.body.is_none() {
            return Poll::Ready(None);
        }
        if !(self.permitted)() {
            self.body = None;
            return Poll::Ready(Some(Err(std::io::ErrorKind::ConnectionAborted.into())));
        }
        Pin::new(self.body.as_mut().expect("a live response"))
            .poll_frame(cx)
            .map(|frame| frame.map(|frame| frame.map_err(std::io::Error::other)))
    }
}

/// X6: the Qualification of a canonical object; the caller checks the exact bytes.
fn qualification(value: &Value) -> Option<Qualification> {
    (value["domain"] == Qualification::DOMAIN).then_some(())?;
    Some(Qualification {
        network: hex_of(value, "network")?,
        deal: hex_of(value, "deal")?,
        book: hex_of(value, "book")?,
        seller_wallet: hex_of(value, "seller_wallet")?,
        provider: text(value, "provider")?,
        model: text(value, "model")?,
        registration_sha256: hex_of(value, "registration_sha256")?,
        seller_tls_spki_sha256: hex_of(value, "seller_tls_spki_sha256")?,
        seller_connection_sha256: hex_of(value, "seller_connection_sha256")?,
        tee_profile_sha256: hex_of(value, "tee_profile_sha256")?,
        upstream_session_sha256: hex_of(value, "upstream_session_sha256")?,
        evidence_sha256: hex_of(value, "evidence_sha256")?,
        challenge: hex_of(value, "challenge")?,
    })
}

fn nullable(value: &Value, name: &str) -> Option<Option<[u8; 32]>> {
    match &value[name] {
        Value::Null => Some(None),
        _ => hex_of(value, name).map(Some),
    }
}

/// X6: the package of exactly these canonical bytes, else none.
pub fn package(bytes: &[u8]) -> Option<Package> {
    if bytes.len() > PACKAGE_BOUND {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let p = &value["protected"];
    (p["domain"] == ProtectedRequest::DOMAIN).then_some(())?;
    let request = text(p, "request")?.parse().ok()?;
    let native_receipt = value["native_receipt"].as_str()?;
    if native_receipt.len() > 2 * NATIVE_RECEIPT_BOUND {
        return None;
    }
    let package = Package {
        evidence: hex::decode(value["evidence"].as_str()?).ok()?,
        native_receipt: hex::decode(native_receipt).ok()?,
        protected: ProtectedRequest {
            network: hex_of(p, "network")?,
            deal: hex_of(p, "deal")?,
            request,
            qualification_sha256: hex_of(p, "qualification_sha256")?,
            tee_profile_sha256: hex_of(p, "tee_profile_sha256")?,
            request_sha256: hex_of(p, "request_sha256")?,
            response_sha256: nullable(p, "response_sha256")?,
            receipt_sha256: hex_of(p, "receipt_sha256")?,
            provider_receipt_sha256: nullable(p, "provider_receipt_sha256")?,
        },
        provider_receipt: match &value["provider_receipt"] {
            Value::Null => None,
            receipt => Some(hex::decode(receipt.as_str()?).ok()?),
        },
        qualification: qualification(&value["qualification"])?,
        qualification_signature: text(&value, "qualification_signature")?,
        signature: text(&value, "signature")?,
    };
    (package.canonical()? == bytes).then_some(package)
}

/// X6: the original evidence and its independently verified facts, retained for the receipt.
#[derive(Clone)]
pub struct Accepted {
    pub sha256: [u8; 32],
    pub(crate) qualification: Qualification,
    pub(crate) evidence: Arc<[u8]>,
    pub(crate) verified: VerifiedEvidence,
    pub(crate) receipt: Option<ReceiptCheck>,
    pub(crate) package_bytes: usize,
    pub(crate) appraisal: AppraisalTime,
    pub(crate) valid_until: u64,
}

/// Exact profile and context resolved from the buyer's authenticated view.
pub(crate) struct ProfileContext {
    pub profile: AdmittedProfile,
    pub time: AppraisalTime,
    /// The digest of the seller's current registration.
    pub registration_sha256: [u8; 32],
    pub network: [u8; 32],
    pub valid_until: u64,
}

pub(crate) fn verify_listing(offer: &Offer, model: &str, context: &ProfileContext) -> bool {
    offer.protected.as_ref().is_some_and(|listing| {
        offer.candidate(context.time.chain_time)
            && context
                .profile
                .matches(&offer.provider, model, &listing.tee_profile_sha256)
            && listing.offer_evidence_sha256 == <[u8; 32]>::from(Sha256::digest(&listing.evidence))
            && context
                .profile
                .appraise(context.time, &listing.evidence, EvidenceBinding::Listing)
                .is_ok()
    })
}

/// B6: a protected call may have an independent original after the
/// session keys were deleted. A mismatching or unreadable copy cannot
/// authenticate a statement. No receipt is needed for an ordinary call.
pub(crate) fn matches_report(
    disk: &Path,
    stream: &[u8; 64],
    n: u64,
    row: &Value,
) -> std::io::Result<bool> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let kept = match std::fs::read(custody_file(disk, stream, n)) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        other => other?,
    };
    let compare = || -> Option<bool> {
        let pkg = package(&kept)?;
        let envelope: Value = serde_json::from_slice(&pkg.native_receipt).ok()?;
        let payload = STANDARD.decode(envelope["payload"].as_str()?).ok()?;
        let receipt: Value = serde_json::from_slice(&payload).ok()?;
        let cert = &receipt["certificate"];
        let preimage = crate::field(cert, "preimage");
        let usage = tee_market_api::Tmu5::parse(&preimage)?;
        Some(
            pkg.protected.deal == *stream
                && pkg.protected.request == n
                && usage.context == g1_context(stream, n)
                && usage.model_hash == Sha256::digest(receipt["model"].as_str()?.as_bytes())[..]
                && crate::signed_by(&usage.miner_pubkey, &preimage, &crate::field(cert, "sig"))
                && crate::field(row, "signed_usage") == preimage[100..],
        )
    };
    Ok(compare() == Some(true))
}

/// X6: the original T §12 envelope of request `n` of the deal: its payload signed by the
/// deal's miner key, for the deal's context and model, with its TMU5 certificate.
fn native_receipt(deal: &Deal, n: u64, envelope: &[u8]) -> bool {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let check = || -> Option<bool> {
        let envelope: Value = serde_json::from_slice(envelope).ok()?;
        (envelope.as_object()?.len() == 2).then_some(())?;
        let payload = STANDARD.decode(envelope["payload"].as_str()?).ok()?;
        let sig = hex::decode(envelope["sig"].as_str()?).ok()?;
        let signed = [b"tee-miner/v1/receipt\0".as_slice(), &payload].concat();
        let receipt: Value = serde_json::from_slice(&payload).ok()?;
        Some(
            crate::signed_by(&deal.miner, &signed, &sig)
                && receipt["signer"] == hex::encode(deal.miner)
                && receipt["context"] == hex::encode(g1_context(&deal.stream, n))
                && receipt["model"] == deal.model
                && deal.certificate(n, &receipt["certificate"]).is_ok(),
        )
    };
    check() == Some(true)
}

/// X6, X6.2: whether `bytes` are the complete original package of request `n` of the deal
/// under the qualification it was sent with: exact, within the bound, both signatures of the
/// deal's registered miner key, every digest, the original native receipt and the receipt the
/// admitted profile requires.
pub fn verified(bytes: &[u8], deal: &Deal, n: u64, accepted: &Accepted) -> bool {
    if bytes.len() > accepted.package_bytes {
        return false;
    }
    let Some(package) = package(bytes) else {
        return false;
    };
    let p = &package.protected;
    package.bound(&deal.miner)
        && package.qualification == accepted.qualification
        && package.evidence.as_slice() == accepted.evidence.as_ref()
        && p.qualification_sha256 == accepted.sha256
        && p.deal == deal.stream
        && p.request == n
        && receipt_accepted(
            accepted.receipt,
            package.provider_receipt.as_deref(),
            &ReceiptContext {
                qualification: &accepted.qualification,
                evidence: &accepted.evidence,
                verified: &accepted.verified,
                core: CoreBodyDigests {
                    request: &p.request_sha256,
                    response: p.response_sha256.as_ref(),
                },
            },
        )
        && native_receipt(deal, n, &package.native_receipt)
}

/// X6: the exact canonical qualification request.
pub fn qualify_body(deal: &Deal, book: &[u8; 64], provider: &str, challenge: &[u8; 32]) -> String {
    let string = |text: &str| serde_json::to_string(text).unwrap_or_default();
    format!(
        r#"{{"book":"{}","challenge":"{}","deal":"{}","model":{},"provider":{}}}"#,
        hex::encode(book),
        hex::encode(challenge),
        hex::encode(deal.stream),
        string(&deal.model),
        string(provider),
    )
}

/// X6, X6.1: qualifies the deal of `offer` in `book` on `channel`: a fresh one-use challenge,
/// and a Qualification signed by the deal's miner key for exactly this deal, book, seller,
/// endpoint, model, registration, TLS key, connection, listed profile and returned evidence.
pub(crate) async fn qualify(
    channel: &Channel,
    deal: &Deal,
    book: &[u8; 64],
    offer: &Offer,
    context: &ProfileContext,
) -> Option<Accepted> {
    verify_listing(offer, &deal.model, context).then_some(())?;
    let listing = offer.protected.as_ref()?;
    let mut challenge = [0; 32];
    rand_core::OsRng.fill_bytes(&mut challenge);
    let body = qualify_body(deal, book, &offer.provider, &challenge);
    let (status, answer) = channel
        .bounded_evidence(
            deal,
            "/v1/sandbox/qualify",
            body.into_bytes(),
            context.profile.package_bytes,
        )
        .await?;
    (status == 200).then_some(())?;
    let answer = QualificationAnswer::open(&answer, context.profile.package_bytes).ok()?;
    let q = &answer.binding;
    let binding = channel.binding(&deal.stream)?;
    (answer.authenticated_by(&deal.miner)
        && q.deal == deal.stream
        && q.book == *book
        && q.network == context.network
        && q.seller_wallet == offer.seller_wallet
        && q.provider == offer.provider
        && q.model == deal.model
        && q.registration_sha256 == context.registration_sha256
        && q.seller_tls_spki_sha256 == deal.tls_spki_sha256
        && q.seller_connection_sha256 == binding
        && q.tee_profile_sha256 == listing.tee_profile_sha256
        && !channel.closed())
    .then_some(())?;
    let verified = answer
        .appraise(&context.profile, context.time, &challenge)
        .ok()?;
    let valid_until = context.valid_until.min(verified.valid_until);
    (context.time.chain_time < valid_until).then_some(Accepted {
        sha256: q.sha256()?,
        qualification: answer.binding,
        evidence: answer.evidence.into(),
        verified,
        receipt: context.profile.receipt,
        package_bytes: context.profile.package_bytes,
        appraisal: context.time,
        valid_until,
    })
}

/// X6.2: the exact receipt read of request `n`, or its acknowledgement.
pub fn receipt_body(deal: &[u8; 64], n: u64, ack: Option<&[u8; 32]>) -> Vec<u8> {
    match ack {
        None => format!(r#"{{"deal":"{}","request":"{n}"}}"#, hex::encode(deal)),
        Some(ack) => format!(
            r#"{{"ack_sha256":"{}","deal":"{}","request":"{n}"}}"#,
            hex::encode(ack),
            hex::encode(deal)
        ),
    }
    .into_bytes()
}

/// X6.2: where the buyer keeps the complete package of request `n` of the deal.
pub fn custody_file(disk: &Path, deal: &[u8; 64], n: u64) -> PathBuf {
    disk.join(format!("{}-{n}.package", hex::encode(deal)))
}

#[cfg(test)]
thread_local! {
    /// The number of next attempts to store a package that fail.
    pub(crate) static FAILING_STORES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// The next answers of the buyer's own view whether a qualification is current; without one
    /// the view answers.
    pub(crate) static CURRENT: std::cell::RefCell<std::collections::VecDeque<bool>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

/// X6.2: stores the complete package durably, trying once more if that fails; an error is a
/// machine error of the buyer's own disk.
pub fn store(disk: &Path, deal: &[u8; 64], n: u64, bytes: &[u8]) -> std::io::Result<()> {
    let file = custody_file(disk, deal, n);
    let new = file.with_extension("package-new");
    let write = || {
        #[cfg(test)]
        if FAILING_STORES.with(|f| f.replace(f.get().saturating_sub(1))) > 0 {
            return Err(std::io::ErrorKind::Other.into());
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        crate::private(&mut options);
        let mut out = options.open(&new)?;
        out.write_all(bytes)?;
        out.sync_all()?;
        fs::rename(&new, &file)
    };
    write().or_else(|_| write())
}

/// X6.2: what the buyer knows of the package of one protected request.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Not served yet (`503 not_ready`) or not read: not verified.
    Pending,
    /// Verified, stored and acknowledged.
    Kept,
    /// `404`, or `401 unknown_deal` once the deal has ended: the seller has no package of the
    /// request.
    Absent,
    /// Missing or invalid: explicitly incomplete, never verified TEE evidence.
    Incomplete,
}

/// M §3.2: the seller has no such deal.
fn unknown_deal(error: &[u8]) -> bool {
    serde_json::from_slice::<Value>(error)
        .is_ok_and(|error| error["error"]["code"] == "unknown_deal")
}

/// X6.2: one background read of request `n`'s package on `channel`: verified and stored before
/// its acknowledgement. An error is a machine error of the buyer's own disk.
pub async fn retrieve(
    channel: &Channel,
    deal: &Deal,
    n: u64,
    accepted: &Accepted,
    disk: &Path,
) -> std::io::Result<Outcome> {
    let path = "/v1/sandbox/receipt";
    let read = channel
        .bounded_evidence(
            deal,
            path,
            receipt_body(&deal.stream, n, None),
            accepted.package_bytes,
        )
        .await;
    let package = match read {
        None => return Ok(Outcome::Pending),
        Some((503, _)) => return Ok(Outcome::Pending),
        Some((200, package)) => package,
        // The seller answers `unknown_deal` before it looks at the signature, and only without a
        // package; a refused signature says nothing about the package.
        Some((401, error)) if !unknown_deal(&error) => return Ok(Outcome::Pending),
        // The seller released the stored package; only the answer of its acknowledgement was lost.
        Some((401 | 404, _)) if custody_file(disk, &deal.stream, n).exists() => {
            return Ok(Outcome::Kept)
        }
        Some((401 | 404, _)) => return Ok(Outcome::Absent),
        Some(_) => return Ok(Outcome::Incomplete),
    };
    if !verified(&package, deal, n, accepted) {
        return Ok(Outcome::Incomplete);
    }
    store(disk, &deal.stream, n, &package)?;
    let ack: [u8; 32] = Sha256::digest(&package).into();
    let answer = channel
        .evidence(deal, path, receipt_body(&deal.stream, n, Some(&ack)))
        .await;
    Ok(match answer {
        Some((200, answer)) if &answer[..] == b"{}" => Outcome::Kept,
        // The package is kept; the acknowledgement is read again.
        _ => Outcome::Pending,
    })
}

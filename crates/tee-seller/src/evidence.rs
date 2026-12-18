//! X6, X6.2: the buyer's evidence reads on the seller's TLS transport: the
//! per-connection exporters, the `Tee-Evidence-Sig` check, the exact bodies
//! of `POST /v1/sandbox/qualify` and `POST /v1/sandbox/receipt`, and the
//! qualifications this seller program obtained from its core.

use crate::{state::decode_hex, SellerError};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

type Tls = tokio_rustls::server::TlsStream<TcpStream>;

/// A TLS 1.3 stream whose keying material the evidence reads export.
pub trait Exporting {
    /// TLS-Exporter(`label`, `context`, 32); `None` before TLS 1.3.
    fn export(&self, label: &[u8], context: &[u8]) -> Option<[u8; 32]>;
}

fn export13<D>(
    connection: &rustls::ConnectionCommon<D>,
    label: &[u8],
    context: &[u8],
) -> Option<[u8; 32]> {
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return None;
    }
    let mut value = [0; 32];
    connection
        .export_keying_material(&mut value, label, Some(context))
        .ok()?;
    Some(value)
}

impl Exporting for Tls {
    fn export(&self, label: &[u8], context: &[u8]) -> Option<[u8; 32]> {
        export13(self.get_ref().1, label, context)
    }
}

impl Exporting for tokio_rustls::client::TlsStream<TcpStream> {
    fn export(&self, label: &[u8], context: &[u8]) -> Option<[u8; 32]> {
        export13(self.get_ref().1, label, context)
    }
}

/// The accepted buyer TLS connection (or the buyer's own one to the seller),
/// shared between hyper's I/O and the exporters of its requests.
pub struct Connection<S = Tls>(Arc<Mutex<S>>);

impl<S> Clone for Connection<S> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<S: Exporting> Connection<S> {
    pub fn new(stream: S) -> Self {
        Self(Arc::new(Mutex::new(stream)))
    }

    fn export(&self, label: &[u8], context: &[u8]) -> Option<[u8; 32]> {
        let stream = self.0.lock().unwrap_or_else(|e| e.into_inner());
        stream.export(label, context)
    }

    /// X6: `connection_binding` = SHA-256(TLS-Exporter(
    /// "EXPORTER-gosh-sandbox-qualification", deal, 32)) of this connection.
    pub fn binding(&self, deal: &[u8; 64]) -> Option<[u8; 32]> {
        let exporter = self.export(SELLER_CONNECTION_LABEL, deal)?;
        Some(seller_connection_sha256(&exporter))
    }

    /// X6: the evidence-read exporter of `deal` and `body_hash`.
    pub fn evidence_read(&self, deal: &[u8; 64], body_hash: &[u8; 32]) -> Option<[u8; 32]> {
        let mut context = deal.to_vec();
        context.extend_from_slice(body_hash);
        self.export(EVIDENCE_READ_LABEL, &context)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Connection<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *stream).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Connection<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut stream = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *stream).poll_write(context, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *stream).poll_flush(context)
    }
    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Pin::new(&mut *stream).poll_shutdown(context)
    }
}

pub(crate) use sandbox_records::protected::evidence_read_digest as signed_digest;
use sandbox_records::protected::{
    seller_connection_sha256, AdmittedProfile, AppraisalTime, EvidenceBinding, QualificationAnswer,
    VerifiedEvidence, EVIDENCE_READ_LABEL, PACKAGE_BOUND, SELLER_CONNECTION_LABEL,
};
use sandbox_records::Record as _;
use tee_market_api::{Protected, ProtectedSell};

/// X6: checks the request's `Tee-Evidence-Sig` (lowercase hex) by the deal's
/// C2 buyer key on this connection, before any lookup or disclosure.
pub(crate) fn verify(
    connection: &Connection,
    signature: &str,
    buyer: &[u8; 32],
    deal: &[u8; 64],
    spki_sha256: &[u8; 32],
    path: &str,
    body: &[u8],
) -> Result<(), SellerError> {
    let unauthorized = || SellerError::new(401, "bad_signature");
    if signature.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(unauthorized());
    }
    let signature = decode_hex::<64>(signature).map_err(|_| unauthorized())?;
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let exporter = connection
        .evidence_read(deal, &body_hash)
        .ok_or_else(unauthorized)?;
    let digest = signed_digest(deal, spki_sha256, path, &body_hash, &exporter);
    VerifyingKey::from_bytes(buyer)
        .map_err(|_| unauthorized())?
        .verify_strict(&digest, &Signature::from_bytes(&signature))
        .map_err(|_| unauthorized())
}

/// An exact canonical evidence-read body: the members `names` in sorted
/// order, each a lowercase hex or decimal string, with no other bytes.
fn exact(body: &[u8], names: &[&str]) -> Option<Value> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let object = value.as_object()?;
    if object.len() != names.len() {
        return None;
    }
    let mut canonical = Vec::new();
    for name in names {
        let member = object.get(*name).filter(|member| member.is_string())?;
        canonical.push(format!(
            "\"{name}\":{}",
            serde_json::to_string(member).ok()?
        ));
    }
    (format!("{{{}}}", canonical.join(",")).as_bytes() == body).then_some(value)
}

/// X6: the qualification request {deal,book,provider,model,challenge}.
pub(crate) struct QualifyRequest {
    pub deal: [u8; 64],
    pub book: [u8; 64],
    pub provider: String,
    pub model: String,
    pub challenge: [u8; 32],
    pub value: Value,
}

pub(crate) fn qualify_request(body: &[u8]) -> Option<QualifyRequest> {
    let value = exact(body, &["book", "challenge", "deal", "model", "provider"])?;
    let text = |name: &str| value[name].as_str().unwrap_or_default().to_owned();
    let lower = |name: &str| !text(name).bytes().any(|byte| byte.is_ascii_uppercase());
    if !["book", "challenge", "deal"].into_iter().all(lower) {
        return None;
    }
    Some(QualifyRequest {
        deal: decode_hex::<64>(&text("deal")).ok()?,
        book: decode_hex::<64>(&text("book")).ok()?,
        provider: text("provider"),
        model: text("model"),
        challenge: decode_hex::<32>(&text("challenge")).ok()?,
        value,
    })
}

/// X6.2: the receipt read {deal,request} or its acknowledgement
/// {ack_sha256,deal,request}.
pub(crate) struct ReceiptRequest {
    pub deal: [u8; 64],
    pub n: u64,
    pub ack_sha256: Option<[u8; 32]>,
}

pub(crate) fn receipt_request(body: &[u8]) -> Option<ReceiptRequest> {
    let value = exact(body, &["deal", "request"])
        .or_else(|| exact(body, &["ack_sha256", "deal", "request"]))?;
    let text = |name: &str| value[name].as_str().map(str::to_owned);
    let request = text("request")?;
    let n: u64 = request.parse().ok()?;
    let lower = |text: &str| !text.bytes().any(|byte| byte.is_ascii_uppercase());
    let deal = text("deal")?;
    let ack = text("ack_sha256");
    if n.to_string() != request || !lower(&deal) || !ack.as_deref().is_none_or(lower) {
        return None;
    }
    Some(ReceiptRequest {
        deal: decode_hex::<64>(&deal).ok()?,
        n,
        ack_sha256: match ack {
            Some(ack) => Some(decode_hex::<32>(&ack).ok()?),
            None => None,
        },
    })
}

/// The protected facts of one endpoint and model: the selected measured
/// evidence profile and the identities that the core's qualification signs
/// (X6.1). There is no per-pair admission or revision.
#[derive(Clone)]
pub(crate) struct ProtectedFacts {
    pub tee_profile_sha256: [u8; 32],
    pub network: [u8; 32],
    pub registration_sha256: [u8; 32],
    pub authority: Authority,
}

#[derive(Clone, Copy)]
pub(crate) enum Authority {
    Current {
        profile: &'static AdmittedProfile,
        time: AppraisalTime,
    },
    #[cfg(test)]
    Fixture,
}

impl Authority {
    pub(crate) fn package_limit(self) -> usize {
        match self {
            Self::Current { profile, .. } => profile.package_bytes.min(PACKAGE_BOUND),
            #[cfg(test)]
            Self::Fixture => PACKAGE_BOUND,
        }
    }
}

/// X6.1: the network, the registration digest and H(EvidenceProfile) that a
/// qualification signs.
#[cfg(test)]
pub(crate) type Signed = ([u8; 32], [u8; 32], [u8; 32]);

/// X6.1: H(EvidenceProfile) of the admitted measured release's profile for
/// the exact canonical endpoint and model; `None` while this release commits
/// none, which disables protected claims only, never ordinary inference.
pub(crate) fn selected_profile(provider: &str, model: &str) -> Option<[u8; 32]> {
    let profile = sandbox_records::protected::release_profile(provider, model)?;
    Some(profile.profile.sha256())
}

/// Open the exact public X11 suffix before assembling the native sell.
pub(crate) fn protected_sell(value: &Value) -> Result<ProtectedSell, SellerError> {
    let bad = SellerError::malformed;
    let fields = value.as_object().ok_or_else(bad)?;
    if fields.len() != 3
        || !["evidence", "offer_evidence_sha256", "tee_profile_sha256"]
            .into_iter()
            .all(|field| fields.contains_key(field))
    {
        return Err(bad());
    }
    let raw = value["evidence"].as_str().ok_or_else(bad)?;
    if raw.is_empty() || raw.len() > PACKAGE_BOUND || raw.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(bad());
    }
    let hash = |field: &str| {
        let text = value[field].as_str().ok_or_else(bad)?;
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(bad());
        }
        decode_hex::<32>(text)
    };
    let evidence = hex::decode(raw).map_err(|_| bad())?;
    let protected = Protected {
        tee_profile_sha256: hash("tee_profile_sha256")?,
        offer_evidence_sha256: hash("offer_evidence_sha256")?,
    };
    if Sha256::digest(&evidence)[..] != protected.offer_evidence_sha256 {
        return Err(bad());
    }
    Ok(ProtectedSell {
        protected,
        evidence,
    })
}

pub(crate) fn appraise_offer(
    opened: &ProtectedSell,
    profile: &AdmittedProfile,
    time: AppraisalTime,
) -> Result<VerifiedEvidence, SellerError> {
    if opened.protected.tee_profile_sha256 != profile.profile.sha256() {
        return Err(SellerError::not_ready());
    }
    profile
        .appraise(time, &opened.evidence, EvidenceBinding::Listing)
        .map_err(|_| SellerError::not_ready())
}

pub(crate) fn appraise_qualification(
    bytes: &[u8],
    request: &QualifyRequest,
    facts: &ProtectedFacts,
    identities: &crate::Identities,
    connection: &[u8; 32],
) -> Result<([u8; 32], u64), SellerError> {
    let bad = SellerError::not_ready;
    let (profile, time) = match facts.authority {
        Authority::Current { profile, time } => (profile, time),
        #[cfg(test)]
        Authority::Fixture => {
            // Legacy transport fixtures exercise the TLS and native custody paths.
            #[derive(serde::Deserialize)]
            struct Fixture<'a> {
                #[serde(borrow)]
                binding: &'a serde_json::value::RawValue,
            }
            let answer: Fixture = serde_json::from_slice(bytes).map_err(|_| bad())?;
            return Ok((Sha256::digest(answer.binding.get()).into(), u64::MAX));
        }
    };
    let answer = QualificationAnswer::open(bytes, profile.package_bytes).map_err(|_| bad())?;
    let q = &answer.binding;
    if !answer.authenticated_by(&identities.miner)
        || q.deal != request.deal
        || q.book != request.book
        || q.provider != request.provider
        || q.model != request.model
        || q.network != facts.network
        || q.seller_wallet != identities.wallet_address
        || q.registration_sha256 != facts.registration_sha256
        || q.seller_tls_spki_sha256 != identities.tls_spki_sha256
        || q.seller_connection_sha256 != *connection
        || q.tee_profile_sha256 != facts.tee_profile_sha256
    {
        return Err(bad());
    }
    let verified = answer
        .appraise(profile, time, &request.challenge)
        .map_err(|_| bad())?;
    Ok((q.sha256().ok_or_else(bad)?, verified.valid_until))
}

/// X6, M W3, G12: the network's id and the digest of the wallet's exact
/// registration that the qualification signs; `None` while either is
/// unknown, which refuses new protected work.
#[cfg(test)]
pub(crate) fn signed_identities(
    chain: &dyn crate::Chain,
    seller: &crate::state::Shared,
) -> Option<([u8; 32], [u8; 32])> {
    chain.network_id().zip(seller.registration_sha256())
}

/// X6: the qualifications this seller program obtained, by H(Qualification):
/// the deal and the buyer-seller connection binding they were made for. A
/// challenge of a deal is used once.
/// A qualification's deal and connection binding.
type Made = ([u8; 64], [u8; 32]);

#[derive(Default)]
pub(crate) struct Qualifications {
    bindings: Mutex<HashMap<[u8; 32], Qualified>>,
    /// The used (deal, challenge) pairs.
    challenges: Mutex<std::collections::HashSet<Made>>,
}

struct Qualified {
    made: Made,
    profile: [u8; 32],
    registration: [u8; 32],
    authority: Authority,
    valid_until: u64,
}

impl Qualifications {
    /// Claims `challenge` of `deal` once.
    pub(crate) fn claim(&self, deal: [u8; 64], challenge: [u8; 32]) -> bool {
        self.challenges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((deal, challenge))
    }

    pub(crate) fn insert(
        &self,
        hash: [u8; 32],
        deal: [u8; 64],
        binding: [u8; 32],
        facts: &ProtectedFacts,
        valid_until: u64,
    ) {
        self.bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                hash,
                Qualified {
                    made: (deal, binding),
                    profile: facts.tee_profile_sha256,
                    registration: facts.registration_sha256,
                    authority: facts.authority,
                    valid_until,
                },
            );
    }

    /// X6: the qualification `hash` was made for `deal` on a connection with
    /// this `binding`.
    pub(crate) fn matches(&self, hash: &[u8; 32], deal: &[u8; 64], binding: &[u8; 32]) -> bool {
        self.bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .is_some_and(|known| known.made == (*deal, *binding))
    }

    pub(crate) fn current(&self, hash: &[u8; 32], facts: &ProtectedFacts) -> bool {
        self.bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .is_some_and(|known| {
                known.profile == facts.tee_profile_sha256
                    && known.registration == facts.registration_sha256
                    && match (known.authority, facts.authority) {
                        (
                            Authority::Current { time, .. },
                            Authority::Current { time: current, .. },
                        ) => {
                            time.same_authority(current)
                                && current.chain_time >= time.chain_time
                                && current.chain_time < known.valid_until
                        }
                        #[cfg(test)]
                        (Authority::Fixture, Authority::Fixture) => true,
                        #[cfg(test)]
                        _ => false,
                    }
            })
    }

    /// The deal's entries end with the deal.
    pub(crate) fn forget(&self, ended: impl Fn(&[u8; 64]) -> bool) {
        self.bindings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, known| !ended(&known.made.0));
        self.challenges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(deal, _)| !ended(deal));
    }
}

/// X6 private receipt handoff of the core: the complete package, or the
/// native receipt marked incomplete.
pub(crate) enum Handoff {
    Ordinary,
    Complete { envelope: Value, package: Vec<u8> },
    Incomplete { envelope: Value },
}

pub(crate) fn handoff(body: &[u8]) -> Option<Handoff> {
    use sandbox_records::protected::{NATIVE_RECEIPT_BOUND, PACKAGE_BOUND};
    let value: Value = serde_json::from_slice(body).ok()?;
    let Some(native) = value.get("native_receipt") else {
        return Some(Handoff::Ordinary);
    };
    let native = native.as_str()?;
    if body.len() > PACKAGE_BOUND || native.len() > 2 * NATIVE_RECEIPT_BOUND {
        return None;
    }
    let envelope: Value = serde_json::from_slice(&hex::decode(native).ok()?).ok()?;
    if value.get("protected_status").is_some() {
        return (value.as_object()?.len() == 2 && value["protected_status"] == "incomplete")
            .then_some(Handoff::Incomplete { envelope });
    }
    Some(Handoff::Complete {
        envelope,
        package: body.to_vec(),
    })
}

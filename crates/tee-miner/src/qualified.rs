//! X6: the core's qualified live upstream handle. The handle pins the one
//! authenticated upstream connection of a qualification, the activated
//! credential generation and the model; private bytes go only on that
//! connection, and the handle is destroyed on its closure or a change.

use futures_util::StreamExt;
use sandbox_records::Record;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Weak};
use tee_miner_provider_api::{
    Head, LiveConnection, LiveWriteGuard, ModelEntry, OperationHandle, Origins, PluginError,
    Prepared, Profile, ProviderBody, ProviderPlugin, QualifiedPreparation, QualifiedState, Request,
    Session,
};
use tokio::sync::{watch, MutexGuard};

pub use sandbox_records::protected::{
    g1_context, seller_connection_sha256, AdmittedProfile, AppraisalTime, EvidenceBinding,
    Qualification, ReceiptCheck, PACKAGE_BOUND, SELLER_CONNECTION_LABEL,
};
use sandbox_records::protected::{
    receipt_accepted, CoreBodyDigests, Package, ProtectedRequest, ReceiptContext, VerifiedEvidence,
};

/// X6: the opaque core-owned handle; no clone and no serialization.
pub struct QualifiedHandle {
    connection: LiveConnection,
    session: Weak<Session>,
    model: String,
    plugin_release_id: [u8; 32],
    evidence: Vec<u8>,
    verified: VerifiedEvidence,
    state: Option<QualifiedState>,
}

impl QualifiedHandle {
    /// The exact public evidence of this qualification.
    pub fn evidence(&self) -> &[u8] {
        &self.evidence
    }

    pub(crate) fn current(&self, authority: &Authority) -> bool {
        !self.connection.is_closed() && authority.permits(&self.verified)
    }

    /// T §10.10: an offer may last until `expires_at` on this evidence.
    pub(crate) fn lasts_until(&self, expires_at: u64) -> bool {
        expires_at <= self.verified.valid_until
    }

    fn matches(&self, session: Option<&Arc<Session>>, model: &str) -> bool {
        self.model == model
            && session.is_some_and(|session| Weak::ptr_eq(&self.session, &Arc::downgrade(session)))
    }
}

fn unqualified() -> PluginError {
    PluginError::BadRequest("unqualified".to_owned())
}

/// X6: runs the plugin's qualification on the activated `session` and keeps
/// its connection only when `admitted` accepts the exact evidence on it.
#[allow(clippy::too_many_arguments)]
pub async fn qualify(
    plugin: &dyn ProviderPlugin,
    net: &Origins,
    profile: &Profile,
    admitted: &AdmittedProfile,
    session: &Arc<Session>,
    model: &ModelEntry,
    challenge: &[u8; 32],
    time: AppraisalTime,
) -> Result<QualifiedHandle, PluginError> {
    if model.canonical != model.provider_model
        || admitted.profile.model != model.provider_model
        || admitted.profile.provider != profile.id
        || plugin.protected_release_id() != Some(admitted.profile.plugin_release_id)
        || !admitted.openings.matches(&admitted.profile)
    {
        return Err(unqualified());
    }
    let (qualified, state) = plugin
        .qualify_with_state(net, profile, session, model, challenge)
        .await?;
    let verified = admitted
        .appraise(
            time,
            &qualified.evidence,
            EvidenceBinding::Live {
                challenge,
                peer_origin: qualified.connection.peer_origin(),
                session_descriptor: &qualified.session_descriptor,
                peer_certificate: qualified.connection.peer_certificate(),
                exporter: qualified.connection.exporter(),
            },
        )
        .map_err(|_| unqualified())?;
    Ok(QualifiedHandle {
        connection: qualified.connection,
        session: Arc::downgrade(session),
        model: model.canonical.clone(),
        plugin_release_id: admitted.profile.plugin_release_id,
        evidence: qualified.evidence,
        verified,
        state,
    })
}

/// X6 `send_qualified`: writes `request` only on the handle's own live
/// connection while `current` is the session it was qualified on and
/// `model` its model; otherwise, or when the connection fails, the handle is
/// destroyed and nothing is sent elsewhere.
#[cfg(test)]
pub async fn send_qualified(
    slot: &mut Option<QualifiedHandle>,
    current: Option<&Arc<Session>>,
    model: &str,
    request: Request,
) -> Result<(Head, ProviderBody), PluginError> {
    send_qualified_when(slot, current, model, request, || true).await
}

async fn send_qualified_when(
    slot: &mut Option<QualifiedHandle>,
    current: Option<&Arc<Session>>,
    model: &str,
    request: Request,
    permitted: impl FnOnce() -> bool,
) -> Result<(Head, ProviderBody), PluginError> {
    let Some(handle) = slot.as_mut() else {
        return Err(unqualified());
    };
    if !handle.matches(current, model) {
        *slot = None;
        return Err(unqualified());
    }
    let sent = handle
        .connection
        .send_qualified_when(request, permitted)
        .await;
    if sent.is_err() {
        *slot = None;
    }
    sent
}

/// X6: what the core observed of one concluded protected request.
pub struct Observed<'a> {
    pub n: u64,
    /// The exact native receipt envelope bytes (T §12).
    pub native_receipt: &'a [u8],
    /// SHA-256 of the exact request body bytes the core passed.
    pub request_sha256: [u8; 32],
    /// SHA-256 of the response bytes the core delivered; `None` without any.
    pub response_sha256: Option<[u8; 32]>,
    pub provider_receipt: Option<&'a [u8]>,
}

/// X6: one protected route of the core: its qualified handle and the
/// invalidations observed. Dispatch and invalidation are
/// serialized on the handle.
pub struct ProtectedRoute {
    qualification: Qualification,
    /// The original qualification signature and evidence of the package.
    signature: String,
    evidence: Vec<u8>,
    verified: VerifiedEvidence,
    receipt: Option<ReceiptCheck>,
    package_bytes: usize,
    handle: tokio::sync::Mutex<Option<QualifiedHandle>>,
    writes: LiveWriteGuard,
    revoked: watch::Sender<()>,
    authority: Authority,
    /// X6: the native request number `n` of each protected request and its
    /// core request id.
    requests: std::sync::Mutex<std::collections::BTreeMap<u64, String>>,
}

/// The current authenticated view of the measured miner. Each dispatch and output
/// checks the selection and time independently of the original qualification.
#[derive(Clone)]
pub(crate) struct Authority {
    pub time: AppraisalTime,
    pub current: Arc<dyn Fn() -> Option<AppraisalTime> + Send + Sync>,
}

impl Authority {
    fn permits(&self, evidence: &VerifiedEvidence) -> bool {
        (self.current)().is_some_and(|current| self.admitted_in(current, evidence))
    }

    fn admitted_in(&self, time: AppraisalTime, evidence: &VerifiedEvidence) -> bool {
        time.same_authority(self.time)
            && time.chain_time >= self.time.chain_time
            && time.chain_time < evidence.valid_until
    }
}

impl ProtectedRoute {
    pub(crate) fn new(
        qualification: Qualification,
        mut handle: QualifiedHandle,
        admitted: &AdmittedProfile,
        signature: String,
        authority: Authority,
    ) -> Self {
        let check = authority.clone();
        let verified = handle.verified.clone();
        let writes = handle
            .connection
            .restrict_writes(move || check.permits(&verified));
        Self {
            qualification,
            signature,
            evidence: handle.evidence.clone(),
            verified: handle.verified.clone(),
            receipt: admitted.receipt,
            package_bytes: admitted.package_bytes.min(PACKAGE_BOUND),
            handle: tokio::sync::Mutex::new(Some(handle)),
            writes,
            revoked: watch::channel(()).0,
            authority,
            requests: std::sync::Mutex::default(),
        }
    }

    /// X6.2: the protected storage of one receipt package of this route.
    pub fn package_bytes(&self) -> usize {
        self.package_bytes
    }

    /// X6, X6.2: the complete canonical receipt package of a concluded
    /// request, signed with `sign` over H(ProtectedRequest); `None` when the
    /// evidence is incomplete: a missing or unbound promised provider
    /// receipt, or a package over its bound.
    pub fn package(
        &self,
        observed: &Observed<'_>,
        sign: &dyn Fn(&[u8]) -> String,
    ) -> Option<Vec<u8>> {
        let response = observed.response_sha256;
        let q = &self.qualification;
        if !receipt_accepted(
            self.receipt,
            observed.provider_receipt,
            &ReceiptContext {
                qualification: q,
                evidence: &self.evidence,
                verified: &self.verified,
                core: CoreBodyDigests {
                    request: &observed.request_sha256,
                    response: response.as_ref(),
                },
            },
        ) {
            return None;
        }
        let digest = |bytes: &[u8]| -> [u8; 32] { Sha256::digest(bytes).into() };
        let protected = ProtectedRequest {
            network: q.network,
            deal: q.deal,
            request: observed.n,
            qualification_sha256: q.sha256()?,
            tee_profile_sha256: q.tee_profile_sha256,
            request_sha256: observed.request_sha256,
            response_sha256: response,
            receipt_sha256: digest(observed.native_receipt),
            provider_receipt_sha256: observed.provider_receipt.map(digest),
        };
        let signature = sign(&protected.sha256());
        Package {
            evidence: self.evidence.clone(),
            native_receipt: observed.native_receipt.to_vec(),
            protected,
            provider_receipt: observed.provider_receipt.map(<[u8]>::to_vec),
            qualification: q.clone(),
            qualification_signature: self.signature.clone(),
            signature,
        }
        .canonical_bounded(self.package_bytes)
    }

    /// X6: claims the native request `n` of this qualification's deal when
    /// `context` is its M G1 context; a second claim of `n` conflicts.
    pub fn claim(&self, n: u64, context: &[u8; 32]) -> bool {
        if g1_context(&self.qualification.deal, n) != *context {
            return false;
        }
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        match requests.entry(n) {
            std::collections::btree_map::Entry::Occupied(_) => false,
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(String::new());
                true
            }
        }
    }

    /// M P14: releases the claim of `n` that no core request holds yet, after
    /// a receipt-free refusal before admission.
    pub fn release(&self, n: u64) {
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        if requests.get(&n).is_some_and(String::is_empty) {
            requests.remove(&n);
        }
    }

    /// X6: records the core request id of the claimed request `n`.
    pub fn record(&self, n: u64, request_id: &str) {
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = requests.get_mut(&n) {
            *id = request_id.to_owned();
        }
    }

    /// The core request id of the native request `n`.
    pub fn request_id(&self, n: u64) -> Option<String> {
        let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        requests.get(&n).filter(|id| !id.is_empty()).cloned()
    }

    pub fn qualification(&self) -> &Qualification {
        &self.qualification
    }

    /// X6: the handle is destroyed, its connection closed or its credential
    /// generation gone; the route then ends. A handle in use is not ended.
    pub fn ended(&self) -> bool {
        let permitted = self.permits();
        let Ok(mut slot) = self.handle.try_lock() else {
            return !permitted;
        };
        if !permitted
            || slot.as_ref().is_some_and(|handle| {
                handle.connection.is_closed() || handle.session.strong_count() == 0
            })
        {
            *slot = None;
        }
        slot.is_none()
    }

    pub async fn invalidate(&self) {
        self.revoke();
        *self.handle.lock().await = None;
    }

    pub(crate) fn revoke(&self) {
        self.writes.revoke();
        self.revoked.send_replace(());
        self.discard_idle();
    }

    fn discard_idle(&self) {
        if let Ok(mut slot) = self.handle.try_lock() {
            *slot = None;
        }
    }

    pub(crate) fn admitted_in(&self, time: AppraisalTime) -> bool {
        self.authority.admitted_in(time, &self.verified)
    }

    fn permits(&self) -> bool {
        self.writes.permitted()
    }

    /// X6: keep this exact reserved handle through preparation and the first
    /// write.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare<'a>(
        &self,
        mut dispatch: QualifiedDispatch<'a>,
        plugin: &dyn ProviderPlugin,
        net: &Origins,
        profile: &Profile,
        session: &Arc<Session>,
        model: &ModelEntry,
        body: serde_json::Value,
        stream: bool,
        cache_long_s: u32,
        operation: OperationHandle,
    ) -> Result<(Prepared, QualifiedDispatch<'a>), PluginError> {
        let mut revoked = self.revoked.subscribe();
        let handle = dispatch.slot.as_mut().ok_or_else(unqualified)?;
        if !self.permits()
            || handle.connection.is_closed()
            || !handle.matches(Some(session), &model.provider_model)
            || model.canonical != model.provider_model
            || profile.id != self.qualification.provider
            || plugin.protected_release_id() != Some(handle.plugin_release_id)
        {
            return Err(unqualified());
        }
        let net = net.without_pool();
        let prepared = tokio::select! {
            biased;
            _ = revoked.changed() => Err(unqualified()),
            () = handle.connection.wait_closed() => Err(unqualified()),
            prepared = plugin.prepare_qualified(
                &net, profile, session, model,
                QualifiedPreparation {
                    state: handle.state.as_deref_mut(),
                    session_sha256: &handle.verified.session_sha256,
                    instance_sha256: &handle.verified.instance_sha256,
                    upstream_key: &handle.verified.upstream_key,
                },
                body, stream, cache_long_s, operation,
            ) => prepared,
        }?;
        if !self.permits() || handle.connection.is_closed() {
            return Err(unqualified());
        }
        Ok((prepared, dispatch))
    }

    pub(crate) async fn reserve(self: &Arc<Self>) -> QualifiedDispatch<'_> {
        QualifiedDispatch {
            route: self,
            slot: self.handle.lock().await,
            completed: false,
        }
    }

    /// Exercises the write gate with an already prepared test request.
    #[cfg(test)]
    pub async fn dispatch(
        self: &Arc<Self>,
        seller_connection_sha256: &[u8; 32],
        policy_current: bool,
        current: Option<&Arc<Session>>,
        model: &str,
        request: Request,
    ) -> Result<(Head, ProviderBody), PluginError> {
        if *seller_connection_sha256 != self.qualification.seller_connection_sha256
            || model != self.qualification.model
            || !policy_current
            || !self.permits()
        {
            return Err(unqualified());
        }
        let dispatch = self.reserve().await;
        dispatch.send(current, model, request, &mut None).await
    }
}

/// Keeps the prepared request on the same handle until the send resolves.
/// If preparation or send is interrupted, the handle cannot be reused.
pub(crate) struct QualifiedDispatch<'a> {
    route: &'a Arc<ProtectedRoute>,
    slot: MutexGuard<'a, Option<QualifiedHandle>>,
    completed: bool,
}

impl QualifiedDispatch<'_> {
    /// Sets `passed` to the SHA-256 of the body when the gate permits its
    /// write, and back to `None` on an error: the gate at the socket may still
    /// have refused, or the connection closed, and nobody knows how much left.
    pub(crate) async fn send(
        mut self,
        current: Option<&Arc<Session>>,
        model: &str,
        request: Request,
        passed: &mut Option<[u8; 32]>,
    ) -> Result<(Head, ProviderBody), PluginError> {
        let route = self.route;
        let request_sha256 = Sha256::digest(&request.body).into();
        let permitted = || {
            *passed = route.permits().then_some(request_sha256);
            passed.is_some()
        };
        let mut revoked = route.revoked.subscribe();
        if !route.permits() {
            return Err(unqualified());
        }
        let sent = tokio::select! {
            biased;
            _ = revoked.changed() => Err(unqualified()),
            sent = send_qualified_when(&mut self.slot, current, model, request, permitted) => sent,
        };
        if sent.is_err() {
            *passed = None;
        }
        let (head, body) = sent?;
        self.completed = true;
        drop(self);
        if !route.permits() {
            route.discard_idle();
            return Err(unqualified());
        }
        let route = route.clone();
        let body = body.map(move |chunk| match route.permits() {
            true => chunk,
            false => Err(unqualified()),
        });
        Ok((head, Box::pin(body)))
    }
}

impl Drop for QualifiedDispatch<'_> {
    fn drop(&mut self) {
        if !self.completed {
            *self.slot = None;
        }
    }
}

/// X6, C7.1: the protected routes by H(Qualification), with their tool.
pub type ProtectedRoutes = std::collections::BTreeMap<[u8; 32], (String, Arc<ProtectedRoute>)>;

/// C7.1: why a qualification was not made.
#[derive(Debug, PartialEq, Eq)]
pub enum QualifyError {
    /// The body is not the exact input.
    Malformed,
    /// The evidence or a required binding cannot be established.
    NotReady,
}

/// C7.1: the core's side of one qualification.
pub struct Qualify<'a> {
    pub plugin: &'a dyn ProviderPlugin,
    pub net: &'a Origins,
    pub profile: &'a Profile,
    /// The admitted evidence profile of the selected profile.
    pub admitted: &'a AdmittedProfile,
    pub(crate) authority: Authority,
    pub session: &'a Arc<Session>,
    pub model: &'a ModelEntry,
    /// The seller TLS SPKI digest of the calling tool's manifest binding.
    pub manifest_spki_sha256: Option<[u8; 32]>,
    /// Signs a digest with the registered miner key, while this miner may; lowercase hex.
    pub sign: &'a (dyn Fn(&[u8]) -> Option<String> + Sync),
}

fn hex_field<const N: usize>(
    value: &serde_json::Value,
    name: &str,
) -> Result<[u8; N], QualifyError> {
    let text = value
        .get(name)
        .and_then(|v| v.as_str())
        .ok_or(QualifyError::Malformed)?;
    if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(QualifyError::Malformed);
    }
    hex::decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(QualifyError::Malformed)
}

/// C7.1, X6: checks the seller's exact input
/// `{request, profile, network, seller_wallet, registration_sha256,
/// seller_tls_spki_sha256, seller_connection_sha256, tee_profile_sha256}`, runs the
/// plugin qualification, and returns the canonical
/// `{binding, signature, evidence}` body with the route kept for §10.6.
pub async fn qualify_route(
    q: Qualify<'_>,
    input: &serde_json::Value,
) -> Result<(Vec<u8>, Arc<ProtectedRoute>), QualifyError> {
    use QualifyError::{Malformed, NotReady};
    let names = [
        "network",
        "profile",
        "registration_sha256",
        "request",
        "seller_connection_sha256",
        "seller_tls_spki_sha256",
        "seller_wallet",
        "tee_profile_sha256",
    ];
    let object = input.as_object().ok_or(Malformed)?;
    let request = object
        .get("request")
        .and_then(|r| r.as_object())
        .ok_or(Malformed)?;
    if object.len() != names.len()
        || !names.iter().all(|name| object.contains_key(*name))
        || request.len() != 5
    {
        return Err(Malformed);
    }
    let request_value = &object["request"];
    let text = |name: &str| request.get(name).and_then(|v| v.as_str()).ok_or(Malformed);
    let tee_profile_sha256: [u8; 32] = hex_field(input, "tee_profile_sha256")?;
    let mut qualification = Qualification {
        network: hex_field(input, "network")?,
        deal: hex_field(request_value, "deal")?,
        book: hex_field(request_value, "book")?,
        seller_wallet: hex_field(input, "seller_wallet")?,
        provider: text("provider")?.to_owned(),
        model: text("model")?.to_owned(),
        registration_sha256: hex_field(input, "registration_sha256")?,
        seller_tls_spki_sha256: hex_field(input, "seller_tls_spki_sha256")?,
        seller_connection_sha256: hex_field(input, "seller_connection_sha256")?,
        tee_profile_sha256: q.admitted.profile.sha256(),
        upstream_session_sha256: [0; 32],
        evidence_sha256: [0; 32],
        challenge: hex_field(request_value, "challenge")?,
    };
    if object["profile"].as_str() != Some(q.profile.id.as_str())
        || qualification.provider != q.profile.id
        || qualification.model != q.model.canonical
        || qualification.canonical().is_none()
    {
        return Err(Malformed);
    }
    // X6.1: the seller's selected profile is the admitted measured one.
    if q.manifest_spki_sha256 != Some(qualification.seller_tls_spki_sha256)
        || !q.admitted.matches(
            &qualification.provider,
            &qualification.model,
            &tee_profile_sha256,
        )
    {
        return Err(NotReady);
    }
    let handle = qualify(
        q.plugin,
        q.net,
        q.profile,
        q.admitted,
        q.session,
        q.model,
        &qualification.challenge,
        q.authority.time,
    )
    .await
    .map_err(|_| NotReady)?;
    qualification.evidence_sha256 = Sha256::digest(handle.evidence()).into();
    qualification.upstream_session_sha256 = handle.verified.session_sha256;
    if !handle.current(&q.authority) {
        return Err(NotReady);
    }
    let binding = qualification.canonical().ok_or(Malformed)?;
    let signature = (q.sign)(&Sha256::digest(&binding)).ok_or(NotReady)?;
    let fixed = format!(r#"{{"binding":{binding},"evidence":"","signature":"{signature}"}}"#);
    if fixed.len() + 2 * handle.evidence().len() > q.admitted.package_bytes.min(PACKAGE_BOUND) {
        return Err(NotReady);
    }
    let body = format!(
        r#"{{"binding":{binding},"evidence":"{}","signature":"{signature}"}}"#,
        hex::encode(handle.evidence())
    );
    let route = Arc::new(ProtectedRoute::new(
        qualification,
        handle,
        q.admitted,
        signature,
        q.authority,
    ));
    Ok((body.into_bytes(), route))
}

#[cfg(test)]
pub(crate) fn fixture_profile(
    model: &str,
    evidence: sandbox_records::protected::EvidenceCheck,
    receipt: Option<ReceiptCheck>,
) -> AdmittedProfile {
    use sandbox_records::protected::{EvidenceProfile, ProfileOpenings};
    let openings = ProfileOpenings {
        evidence_schema: b"test evidence",
        receipt_schema: if receipt.is_some() {
            b"test receipt"
        } else {
            b"none"
        },
        policy: b"test policy",
        trust_roots: b"test roots",
        protected_stages: b"test stages",
        model_scope: b"test model scope",
        connection_binding: b"test exporter",
    };
    let digest = |opening: &[u8]| Sha256::digest(opening).into();
    AdmittedProfile {
        profile: EvidenceProfile {
            provider: "dummy".to_owned(),
            model: model.to_owned(),
            plugin_release_id: [3; 32],
            evidence_schema_sha256: digest(openings.evidence_schema),
            receipt_schema_sha256: digest(openings.receipt_schema),
            policy_sha256: digest(openings.policy),
            trust_roots_sha256: digest(openings.trust_roots),
            protected_stages_sha256: digest(openings.protected_stages),
            model_scope_sha256: digest(openings.model_scope),
            connection_binding_sha256: digest(openings.connection_binding),
        },
        openings,
        evidence,
        receipt,
        package_bytes: PACKAGE_BOUND,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use http::Method;
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::{
        collections::BTreeMap,
        net::SocketAddr,
        sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Mutex,
        },
    };
    use tee_miner_provider_api::{
        KeyOrigin, OperationHandle, Prepared, Qualified, Spend, StreamFormat,
    };
    use zeroize::Zeroizing;

    /// The test-only channel binding label of the dummy profile.
    const LABEL: &[u8] = b"EXPORTER-test-qualification";

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Evidence {
        challenge: [u8; 32],
        exporter: [u8; 32],
        instance: [u8; 32],
        key: [u8; 32],
        model: String,
        origin: String,
        session: [u8; 32],
        valid_until: u64,
    }

    fn fixture_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0x61; 32])
    }

    fn signed_proof(proof: &Evidence) -> Vec<u8> {
        use ed25519_dalek::Signer as _;
        let body = serde_json::to_vec(proof).unwrap();
        [fixture_key().sign(&body).to_bytes().as_slice(), &body].concat()
    }

    fn admitted() -> AdmittedProfile {
        use sandbox_records::protected::AppraisalError;
        fixture_profile(
            "dummy-model",
            |a| {
                let EvidenceBinding::Live {
                    challenge,
                    peer_origin,
                    peer_certificate,
                    exporter,
                    session_descriptor,
                } = a.binding
                else {
                    return Err(AppraisalError::Evidence);
                };
                let (sig, body) = a
                    .evidence
                    .split_at_checked(64)
                    .ok_or(AppraisalError::Evidence)?;
                let sig = ed25519_dalek::Signature::from_slice(sig)
                    .map_err(|_| AppraisalError::Evidence)?;
                fixture_key()
                    .verifying_key()
                    .verify_strict(body, &sig)
                    .map_err(|_| AppraisalError::Evidence)?;
                let proof: Evidence =
                    serde_json::from_slice(body).map_err(|_| AppraisalError::Evidence)?;
                if serde_json::to_vec(&proof).map_err(|_| AppraisalError::Evidence)? != body {
                    return Err(AppraisalError::Evidence);
                }
                if proof.origin != peer_origin {
                    return Err(AppraisalError::Endpoint);
                }
                if proof.model != a.profile.model {
                    return Err(AppraisalError::Model);
                }
                if proof.key != <[u8; 32]>::from(Sha256::digest(peer_certificate)) {
                    return Err(AppraisalError::Key);
                }
                if proof.instance != [1; 32] {
                    return Err(AppraisalError::Instance);
                }
                if proof.session != <[u8; 32]>::from(Sha256::digest(session_descriptor))
                    || proof.exporter != *exporter
                {
                    return Err(AppraisalError::Session);
                }
                if proof.challenge != *challenge {
                    return Err(AppraisalError::Challenge);
                }
                Ok(VerifiedEvidence {
                    session_sha256: proof.session,
                    instance_sha256: proof.instance,
                    upstream_key: proof.key.to_vec(),
                    receipt_key: Some(vec![2; 32]),
                    valid_until: proof.valid_until,
                })
            },
            Some(|receipt, c| {
                receipt
                    == Sha256::new()
                        .chain_update(c.core.request)
                        .chain_update(c.core.response.map_or(&[][..], |v| v.as_slice()))
                        .finalize()
                        .as_slice()
            }),
        )
    }

    fn authority() -> Authority {
        let time = AppraisalTime {
            chain_time: 1,
            policy_selection: [0; 32],
            policy_effective_at: 0,
            release_id: [1; 32],
            measurements_sha256: [2; 32],
        };
        Authority {
            time,
            current: Arc::new(move || Some(time)),
        }
    }

    struct Upstream {
        address: SocketAddr,
        certificate: Vec<u8>,
        connections: Arc<AtomicUsize>,
        requests: Arc<Mutex<Vec<(Method, String)>>>,
        held: Arc<Held>,
    }

    /// The body of a request to `/held`: its first part is read, the rest after a permit.
    #[derive(Default)]
    struct Held {
        begun: tokio::sync::Notify,
        rest: tokio::sync::Notify,
        read: AtomicUsize,
    }

    /// Tells the end of a held request, also when the connection ended it.
    struct Ended(Arc<Held>);

    impl Drop for Ended {
        fn drop(&mut self) {
            self.0.begun.notify_one();
        }
    }

    /// A dummy TLS upstream: `/evidence/<model>/<hex challenge>` answers the
    /// evidence of its connection, `/close` answers and closes, others `ok`.
    async fn upstream() -> Upstream {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = key.cert.der().to_vec();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.key_pair.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let held = Arc::new(Held::default());
        let slow = held.clone();
        let (counted, recorded) = (connections.clone(), requests.clone());
        let leaf: [u8; 32] = Sha256::digest(&certificate).into();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let (acceptor, recorded, slow) = (acceptor.clone(), recorded.clone(), slow.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut exporter = [0; 32];
                    tls.get_ref()
                        .1
                        .export_keying_material(&mut exporter, LABEL, None)
                        .unwrap();
                    let service = service_fn(move |request: http::Request<Incoming>| {
                        let (recorded, slow) = (recorded.clone(), slow.clone());
                        async move {
                            let path = request.uri().path().to_owned();
                            recorded
                                .lock()
                                .unwrap()
                                .push((request.method().clone(), path.clone()));
                            let mut response = http::Response::builder();
                            let body = match path.split('/').collect::<Vec<_>>()[..] {
                                ["", "evidence", model, challenge] => {
                                    hex::encode(signed_proof(&Evidence {
                                        challenge: hex::decode(challenge)
                                            .unwrap()
                                            .try_into()
                                            .unwrap(),
                                        exporter,
                                        instance: [1; 32],
                                        key: leaf,
                                        model: model.to_owned(),
                                        origin: format!("https://localhost:{}", address.port()),
                                        session: Sha256::digest(b"dummy").into(),
                                        valid_until: u64::MAX,
                                    }))
                                }
                                ["", "hangup"] => {
                                    return Err(std::io::Error::other("no response"));
                                }
                                ["", "redirect", port] => {
                                    let to = format!("https://localhost:{port}/infer");
                                    response = response.status(307).header("location", to);
                                    "redirect".to_owned()
                                }
                                ["", "held"] => {
                                    let _ended = Ended(slow.clone());
                                    let mut parts = axum::body::Body::new(request.into_body())
                                        .into_data_stream();
                                    let mut first = true;
                                    while let Some(Ok(part)) = parts.next().await {
                                        slow.read.fetch_add(part.len(), Ordering::SeqCst);
                                        if std::mem::take(&mut first) {
                                            slow.begun.notify_one();
                                            slow.rest.notified().await;
                                        }
                                    }
                                    "held".to_owned()
                                }
                                ["", "close"] => {
                                    response = response.header("connection", "close");
                                    "closed".to_owned()
                                }
                                _ => "ok".to_owned(),
                            };
                            Ok(response.body(body).unwrap())
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        Upstream {
            address,
            certificate,
            connections,
            requests,
            held,
        }
    }

    fn profile(upstream: &Upstream) -> Profile {
        Profile {
            id: "dummy".to_owned(),
            origins: BTreeMap::from([(
                "api".to_owned(),
                format!("https://localhost:{}", upstream.address.port()),
            )]),
            params: serde_json::json!({}),
            region: None,
            data_policy: None,
            request_overrides: None,
        }
    }

    fn origins(upstream: &Upstream) -> Origins {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(upstream.certificate.clone().into()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Origins::with_client(&profile(upstream), [7; 32], reqwest::Client::new())
            .unwrap()
            .with_live_tls(Arc::new(tls), upstream.address)
    }

    fn session() -> Arc<Session> {
        Arc::new(Session {
            key_origin: KeyOrigin::Operator,
            key_id: None,
            state: Box::new(()),
        })
    }

    fn model() -> ModelEntry {
        ModelEntry {
            canonical: "dummy-model".to_owned(),
            provider_model: "dummy-model".to_owned(),
        }
    }

    fn request(path: &str) -> Request {
        Request {
            origin: "api".to_owned(),
            subdomain: None,
            method: Method::POST,
            path: path.to_owned(),
            headers: vec![],
            body: b"private".to_vec(),
        }
    }

    /// How the dummy plugin answers `qualify`.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Mode {
        Honest,
        /// The evidence of one connection with another connection to the
        /// same origin, the same certificate and SPKI.
        Replayed,
        Missing,
        Invalid,
        WrongEndpoint,
        WrongModel,
        WrongKey,
        WrongInstance,
        WrongSession,
        WrongChallenge,
        Expired,
        /// Valid evidence with the finite cutoff `DEADLINE`.
        Deadline,
    }

    const DEADLINE: u64 = 100;

    /// The test-only measured plugin of the dummy profile.
    struct Dummy(Mode);

    async fn fetch_evidence(
        connection: &mut LiveConnection,
        model: &ModelEntry,
        challenge: &[u8; 32],
    ) -> Vec<u8> {
        let mut request = request(&format!(
            "/evidence/{}/{}",
            model.provider_model,
            hex::encode(challenge)
        ));
        request.method = Method::GET;
        request.body = vec![];
        let (_, mut body) = connection.send_qualified(request).await.unwrap();
        let mut hex_body = Vec::new();
        while let Some(chunk) = body.next().await {
            hex_body.extend_from_slice(&chunk.unwrap());
        }
        hex::decode(hex_body).unwrap()
    }

    #[async_trait]
    impl ProviderPlugin for Dummy {
        fn name(&self) -> &'static str {
            "dummy"
        }
        fn protected_release_id(&self) -> Option<[u8; 32]> {
            Some([3; 32])
        }
        fn stream_format(&self) -> StreamFormat {
            StreamFormat::OpenAiChatCompletions
        }
        fn check_profile(&self, _: &Profile) -> Result<(), String> {
            Ok(())
        }
        async fn activate(
            &self,
            _: &Origins,
            _: &Profile,
            _: Zeroizing<Vec<u8>>,
        ) -> Result<Session, PluginError> {
            Err(PluginError::Timeout)
        }
        async fn prepare(
            &self,
            _: &Origins,
            _: &Profile,
            _: &Session,
            _: &ModelEntry,
            _: serde_json::Value,
            _: bool,
            _: u32,
            _: OperationHandle,
        ) -> Result<Prepared, PluginError> {
            Err(PluginError::Timeout)
        }
        async fn spend(
            &self,
            _: &Origins,
            _: &Profile,
            _: &Session,
        ) -> Result<Option<Spend>, PluginError> {
            Ok(None)
        }
        async fn qualify(
            &self,
            net: &Origins,
            _: &Profile,
            _: &Session,
            model: &ModelEntry,
            challenge: &[u8; 32],
        ) -> Result<Qualified, PluginError> {
            let mut connection = net.connect_live("api", None, LABEL).await?;
            let mut evidence = fetch_evidence(&mut connection, model, challenge).await;
            if self.0 == Mode::Replayed {
                connection = net.connect_live("api", None, LABEL).await?;
            }
            match self.0 {
                Mode::Honest | Mode::Replayed => {}
                Mode::Missing => evidence.clear(),
                Mode::Invalid => evidence[0] ^= 1,
                mode => {
                    let mut proof: Evidence = serde_json::from_slice(&evidence[64..]).unwrap();
                    match mode {
                        Mode::WrongEndpoint => proof.origin = "https://other.invalid".to_owned(),
                        Mode::WrongModel => proof.model = "other-model".to_owned(),
                        Mode::WrongKey => proof.key = [2; 32],
                        Mode::WrongInstance => proof.instance = [2; 32],
                        Mode::WrongSession => proof.session = [2; 32],
                        Mode::WrongChallenge => proof.challenge = [2; 32],
                        Mode::Expired => proof.valid_until = 1,
                        Mode::Deadline => proof.valid_until = DEADLINE,
                        _ => unreachable!(),
                    }
                    evidence = signed_proof(&proof);
                }
            }
            Ok(Qualified {
                connection,
                evidence,
                session_descriptor: b"dummy".to_vec(),
            })
        }
    }

    async fn qualified(
        upstream: &Upstream,
        mode: Mode,
        session: &Arc<Session>,
    ) -> Result<QualifiedHandle, PluginError> {
        let net = origins(upstream);
        qualify(
            &Dummy(mode),
            &net,
            &profile(upstream),
            &admitted(),
            session,
            &model(),
            &[5; 32],
            authority().time,
        )
        .await
    }

    fn private_writes(upstream: &Upstream) -> usize {
        let requests = upstream.requests.lock().unwrap();
        requests
            .iter()
            .filter(|(method, _)| method == Method::POST)
            .count()
    }

    /// X6: a qualified handle writes only on its own verified connection.
    #[tokio::test]
    async fn x6_a_qualified_handle_sends_only_on_its_own_connection() {
        let upstream = upstream().await;
        let session = session();
        let mut slot = Some(qualified(&upstream, Mode::Honest, &session).await.unwrap());
        for _ in 0..2 {
            let (head, _) =
                send_qualified(&mut slot, Some(&session), "dummy-model", request("/infer"))
                    .await
                    .unwrap();
            assert_eq!(
                head.peer_certificate.as_ref(),
                upstream.certificate.as_slice()
            );
        }
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
        assert_eq!(private_writes(&upstream), 2);
    }

    /// X6: a closed connection gives an error and destroys the handle; it
    /// never reconnects.
    #[tokio::test]
    async fn x6_a_dropped_connection_is_an_error_never_a_reconnect() {
        let upstream = upstream().await;
        let session = session();
        let mut slot = Some(qualified(&upstream, Mode::Honest, &session).await.unwrap());
        let (_, mut body) =
            send_qualified(&mut slot, Some(&session), "dummy-model", request("/close"))
                .await
                .unwrap();
        while body.next().await.is_some() {}
        let sent =
            send_qualified(&mut slot, Some(&session), "dummy-model", request("/infer")).await;
        assert!(sent.is_err());
        assert!(slot.is_none(), "the handle is destroyed");
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
        assert_eq!(private_writes(&upstream), 1);
    }

    /// X6: the evidence of one connection does not qualify another one with
    /// an identical SPKI; it needs its own qualification.
    #[tokio::test]
    async fn x6_another_connection_with_an_identical_spki_needs_a_new_qualification() {
        let upstream = upstream().await;
        let session = session();
        assert!(qualified(&upstream, Mode::Replayed, &session)
            .await
            .is_err());
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 2);
        assert_eq!(private_writes(&upstream), 0);
    }

    /// X6: a new credential generation, or another model, destroys the
    /// handle before any write.
    #[tokio::test]
    async fn x6_a_credential_generation_change_destroys_the_handle() {
        let upstream = upstream().await;
        let session = session();
        let mut slot = Some(qualified(&upstream, Mode::Honest, &session).await.unwrap());
        let replaced = super::tests::session();
        assert!(
            send_qualified(&mut slot, Some(&replaced), "dummy-model", request("/infer"))
                .await
                .is_err()
        );
        assert!(slot.is_none());
        let mut slot = Some(qualified(&upstream, Mode::Honest, &session).await.unwrap());
        assert!(
            send_qualified(&mut slot, None, "dummy-model", request("/infer"))
                .await
                .is_err()
        );
        assert!(slot.is_none());
        let mut slot = Some(qualified(&upstream, Mode::Honest, &session).await.unwrap());
        assert!(
            send_qualified(&mut slot, Some(&session), "other-model", request("/infer"))
                .await
                .is_err()
        );
        assert!(slot.is_none());
        assert_eq!(private_writes(&upstream), 0);
    }

    /// X6: wrong or missing evidence refuses before any private byte.
    #[tokio::test]
    async fn x6_wrong_or_missing_evidence_refuses_before_any_private_byte() {
        let upstream = upstream().await;
        let session = session();
        assert!(qualified(&upstream, Mode::Missing, &session).await.is_err());
        let net = origins(&upstream);
        let mut other = model();
        other.canonical = "other-model".to_owned();
        let wrong = qualify(
            &Dummy(Mode::Honest),
            &net,
            &profile(&upstream),
            &admitted(),
            &session,
            &other,
            &[5; 32],
            authority().time,
        )
        .await;
        assert!(wrong.is_err(), "evidence of another model");
        assert_eq!(private_writes(&upstream), 0);
    }

    #[tokio::test]
    async fn x6_invalid_upstream_claims_never_produce_a_private_handle() {
        let upstream = upstream().await;
        let session = session();
        for mode in [
            Mode::Missing,
            Mode::Invalid,
            Mode::WrongEndpoint,
            Mode::WrongModel,
            Mode::WrongKey,
            Mode::WrongInstance,
            Mode::WrongSession,
            Mode::WrongChallenge,
            Mode::Expired,
            Mode::Replayed,
        ] {
            assert!(
                qualified(&upstream, mode, &session).await.is_err(),
                "{mode:?}"
            );
        }
        assert_eq!(private_writes(&upstream), 0);
    }

    /// X6: the receipt must be exactly the one the admitted profile
    /// requires, bound to this request and response.
    #[test]
    fn x6_a_wrong_receipt_binding_refuses_signing() {
        let request = Sha256::digest(b"request").into();
        let response = Sha256::digest(b"response").into();
        let wrong_response = Sha256::digest(b"other").into();
        let bound = Sha256::new()
            .chain_update(request)
            .chain_update(response)
            .finalize()
            .to_vec();
        let evidence = b"original";
        let mut qualification = qualification_record([7; 32]);
        qualification.evidence_sha256 = Sha256::digest(evidence).into();
        let facts = VerifiedEvidence {
            session_sha256: qualification.upstream_session_sha256,
            instance_sha256: [4; 32],
            upstream_key: vec![5; 32],
            receipt_key: Some(vec![2; 32]),
            valid_until: u64::MAX,
        };
        let ctx = ReceiptContext {
            qualification: &qualification,
            evidence,
            verified: &facts,
            core: CoreBodyDigests {
                request: &request,
                response: Some(&response),
            },
        };
        let receipt = admitted().receipt;
        assert!(receipt_accepted(receipt, Some(&bound), &ctx));
        assert!(!receipt_accepted(
            receipt,
            Some(&bound),
            &ReceiptContext {
                core: CoreBodyDigests {
                    request: &request,
                    response: Some(&wrong_response)
                },
                ..ctx
            }
        ));
        assert!(!receipt_accepted(
            receipt,
            Some(&bound),
            &ReceiptContext {
                evidence: b"another qualification's evidence",
                ..ctx
            }
        ));
        let other = VerifiedEvidence {
            session_sha256: [9; 32],
            ..facts.clone()
        };
        assert!(!receipt_accepted(
            receipt,
            Some(&bound),
            &ReceiptContext {
                verified: &other,
                ..ctx
            }
        ));
        assert!(!receipt_accepted(receipt, None, &ctx));
        assert!(receipt_accepted(None, None, &ctx));
        assert!(!receipt_accepted(None, Some(&bound), &ctx));
    }

    /// X6: an ordinary provider supports no qualification.
    #[tokio::test]
    async fn x6_an_ordinary_provider_is_not_qualified() {
        struct Ordinary;
        #[async_trait]
        impl ProviderPlugin for Ordinary {
            fn name(&self) -> &'static str {
                "ordinary"
            }
            fn stream_format(&self) -> StreamFormat {
                StreamFormat::OpenAiChatCompletions
            }
            fn check_profile(&self, _: &Profile) -> Result<(), String> {
                Ok(())
            }
            async fn activate(
                &self,
                _: &Origins,
                _: &Profile,
                _: Zeroizing<Vec<u8>>,
            ) -> Result<Session, PluginError> {
                Err(PluginError::Timeout)
            }
            async fn prepare(
                &self,
                _: &Origins,
                _: &Profile,
                _: &Session,
                _: &ModelEntry,
                _: serde_json::Value,
                _: bool,
                _: u32,
                _: OperationHandle,
            ) -> Result<Prepared, PluginError> {
                Err(PluginError::Timeout)
            }
            async fn spend(
                &self,
                _: &Origins,
                _: &Profile,
                _: &Session,
            ) -> Result<Option<Spend>, PluginError> {
                Ok(None)
            }
        }
        let upstream = upstream().await;
        let net = origins(&upstream);
        let result = qualify(
            &Ordinary,
            &net,
            &profile(&upstream),
            &admitted(),
            &session(),
            &model(),
            &[5; 32],
            authority().time,
        )
        .await;
        assert!(matches!(result, Err(PluginError::BadRequest(_))));
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 0);
    }

    fn qualification_record(binding: [u8; 32]) -> Qualification {
        Qualification {
            network: [1; 32],
            deal: [2; 64],
            book: [4; 64],
            seller_wallet: [6; 64],
            provider: "dummy".to_owned(),
            model: "dummy-model".to_owned(),
            registration_sha256: [8; 32],
            seller_tls_spki_sha256: [9; 32],
            seller_connection_sha256: binding,
            tee_profile_sha256: admitted().profile.sha256(),
            upstream_session_sha256: [10; 32],
            evidence_sha256: [11; 32],
            challenge: [5; 32],
        }
    }

    async fn route(upstream: &Upstream, session: &Arc<Session>) -> Arc<ProtectedRoute> {
        let handle = qualified(upstream, Mode::Honest, session).await.unwrap();
        let binding = seller_connection_sha256(&[12; 32]);
        Arc::new(ProtectedRoute::new(
            qualification_record(binding),
            handle,
            &admitted(),
            "qualification-signature".to_owned(),
            authority(),
        ))
    }

    /// X6: the Qualification is signed over H(canonical bytes) by the miner key.
    #[test]
    fn x6_the_qualification_is_signed_over_its_canonical_hash() {
        let record = qualification_record([7; 32]);
        let canonical = record.canonical().unwrap();
        assert!(canonical.starts_with(r#"{"book":""#));
        assert!(canonical.contains(r#""domain":"gosh-sandbox/inference-qualification""#));
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let signature = record.sign(&key).unwrap();
        let hash: [u8; 32] = Sha256::digest(canonical).into();
        assert!(key.verifying_key().verify_strict(&hash, &signature).is_ok());
        let mut bad = record;
        bad.model = "a\"b".to_owned();
        assert!(bad.canonical().is_none());
    }

    /// X6: another actual buyer-seller connection, even with an equal SPKI,
    /// has another binding and is refused before any private byte.
    #[tokio::test]
    async fn x6_a_binding_of_another_connection_is_refused() {
        let upstream = upstream().await;
        let session = session();
        let route = route(&upstream, &session).await;
        let other = seller_connection_sha256(&[13; 32]);
        let sent = route
            .dispatch(
                &other,
                true,
                Some(&session),
                "dummy-model",
                request("/infer"),
            )
            .await;
        assert!(sent.is_err());
        let own = seller_connection_sha256(&[12; 32]);
        assert!(route
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .is_ok());
        assert_eq!(private_writes(&upstream), 1);
    }

    /// X6, P13: without an applicable current release and policy view the
    /// route sends no private byte; there is no per-pair admission or
    /// revision to check.
    #[tokio::test]
    async fn x6_a_stale_policy_view_sends_no_private_byte() {
        let upstream = upstream().await;
        let session = session();
        let route = route(&upstream, &session).await;
        let own = seller_connection_sha256(&[12; 32]);
        assert!(route
            .dispatch(
                &own,
                false,
                Some(&session),
                "dummy-model",
                request("/infer")
            )
            .await
            .is_err());
        assert_eq!(private_writes(&upstream), 0);
        assert!(route
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .is_ok());
        assert_eq!(private_writes(&upstream), 1);
    }

    /// X6, P13: a retained qualification is refused at its evidence cutoff;
    /// one second before it the same route still writes.
    #[tokio::test]
    async fn x6_a_retained_qualification_ends_at_its_evidence_cutoff() {
        let upstream = upstream().await;
        let session = session();
        let handle = qualified(&upstream, Mode::Deadline, &session)
            .await
            .unwrap();
        let base = authority().time;
        let now = Arc::new(AtomicU64::new(DEADLINE - 1));
        let clock = now.clone();
        let current = Authority {
            time: base,
            current: Arc::new(move || {
                Some(AppraisalTime {
                    chain_time: clock.load(Ordering::SeqCst),
                    ..base
                })
            }),
        };
        let route = Arc::new(ProtectedRoute::new(
            qualification_record(seller_connection_sha256(&[12; 32])),
            handle,
            &admitted(),
            "qualification-signature".to_owned(),
            current,
        ));
        let own = seller_connection_sha256(&[12; 32]);
        assert!(route
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .is_ok());
        assert_eq!(private_writes(&upstream), 1);
        now.store(DEADLINE, Ordering::SeqCst);
        assert!(route
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .is_err());
        assert_eq!(private_writes(&upstream), 1);
    }

    /// X6: a refusal at the start of the dispatch, at its write or at the
    /// socket leaves neither a byte nor the digest of a passed body, and a
    /// connection that ends without a response leaves no digest.
    #[tokio::test]
    async fn x6_a_refused_write_passes_no_body() {
        const ALWAYS: usize = usize::MAX;
        for (permits, path, sent, writes) in [
            (0, "/infer", false, 0),
            (1, "/infer", false, 0),
            (2, "/infer", false, 0),
            (ALWAYS, "/hangup", false, 1),
            (ALWAYS, "/infer", true, 1),
        ] {
            let upstream = upstream().await;
            let session = session();
            let handle = qualified(&upstream, Mode::Honest, &session).await.unwrap();
            let base = authority().time;
            let left = Arc::new(AtomicUsize::new(0));
            let gate = left.clone();
            let current = Authority {
                time: base,
                current: Arc::new(move || {
                    let left = |left: usize| left.checked_sub(1);
                    let permitted = gate.fetch_update(Ordering::SeqCst, Ordering::SeqCst, left);
                    permitted.is_ok().then_some(base)
                }),
            };
            let route = Arc::new(ProtectedRoute::new(
                qualification_record(seller_connection_sha256(&[12; 32])),
                handle,
                &admitted(),
                "qualification-signature".to_owned(),
                current,
            ));
            left.store(permits, Ordering::SeqCst);
            let request = request(path);
            let digest = Sha256::digest(&request.body).into();
            let mut passed = None;
            let answer = route
                .reserve()
                .await
                .send(Some(&session), "dummy-model", request, &mut passed)
                .await;
            assert_eq!(answer.is_ok(), sent, "{permits} {path}");
            assert_eq!(passed, sent.then_some(digest), "{permits} {path}");
            assert_eq!(private_writes(&upstream), writes, "{permits} {path}");
        }
    }

    /// X6: the core follows no redirect of a protected request, to its own origin or another one:
    /// the private request goes out once and only on the qualified connection.
    #[tokio::test]
    async fn x6_a_redirect_of_a_protected_request_is_not_followed() {
        let (upstream, other) = (upstream().await, upstream().await);
        let session = session();
        let own = seller_connection_sha256(&[12; 32]);
        let route = route(&upstream, &session).await;
        for (n, target) in [&upstream, &other].into_iter().enumerate() {
            let path = format!("/redirect/{}", target.address.port());
            let sent = route.dispatch(&own, true, Some(&session), "dummy-model", request(&path));
            let (head, _) = sent.await.unwrap();
            assert_eq!(head.status, 307);
            assert_eq!(private_writes(&upstream), n + 1);
        }
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
        assert_eq!(other.connections.load(Ordering::SeqCst), 0);
    }

    /// X6: the cutoff of the evidence also ends a request that is under way: nothing of an answer
    /// comes out from that second on, without any notice of an invalidation.
    #[tokio::test]
    async fn x6_the_evidence_cutoff_suppresses_the_answer_of_a_request_under_way() {
        for (end, passes) in [(DEADLINE - 1, true), (DEADLINE, false)] {
            let upstream = upstream().await;
            let session = session();
            let handle = qualified(&upstream, Mode::Deadline, &session);
            let handle = handle.await.unwrap();
            let base = authority().time;
            let now = Arc::new(AtomicU64::new(DEADLINE - 1));
            let clock = now.clone();
            let current = move || {
                let chain_time = clock.load(Ordering::SeqCst);
                Some(AppraisalTime { chain_time, ..base })
            };
            let own = seller_connection_sha256(&[12; 32]);
            let route = Arc::new(ProtectedRoute::new(
                qualification_record(own),
                handle,
                &admitted(),
                "qualification-signature".to_owned(),
                Authority {
                    time: base,
                    current: Arc::new(current),
                },
            ));
            let request = request("/infer");
            let sent = route.dispatch(&own, true, Some(&session), "dummy-model", request);
            let (_, mut body) = sent.await.unwrap();
            now.store(end, Ordering::SeqCst);
            assert_eq!(body.next().await.unwrap().is_ok(), passes);
        }
    }

    /// X6: the cutoff of the evidence also falls between two parts of a request body: from that second
    /// on no further private byte is written, without any notice, and the request ends with an error.
    #[tokio::test]
    async fn x6_the_evidence_cutoff_stops_the_rest_of_a_request_body() {
        // More than the buffers of a connection hold.
        const BODY: usize = 64 << 20;
        for (end, passes) in [(DEADLINE - 1, true), (DEADLINE, false)] {
            let upstream = upstream().await;
            let session = session();
            let handle = qualified(&upstream, Mode::Deadline, &session);
            let handle = handle.await.unwrap();
            let base = authority().time;
            let now = Arc::new(AtomicU64::new(DEADLINE - 1));
            let clock = now.clone();
            let current = move || {
                let chain_time = clock.load(Ordering::SeqCst);
                Some(AppraisalTime { chain_time, ..base })
            };
            let own = seller_connection_sha256(&[12; 32]);
            let route = Arc::new(ProtectedRoute::new(
                qualification_record(own),
                handle,
                &admitted(),
                "qualification-signature".to_owned(),
                Authority {
                    time: base,
                    current: Arc::new(current),
                },
            ));
            let mut private = request("/held");
            private.body = vec![b'x'; BODY];
            let sent = route.dispatch(&own, true, Some(&session), "dummy-model", private);
            let cut = async {
                upstream.held.begun.notified().await;
                now.store(end, Ordering::SeqCst);
                upstream.held.rest.notify_one();
                upstream.held.begun.notified().await;
            };
            let (sent, ()) = tokio::join!(sent, cut);
            assert_eq!(sent.is_ok(), passes);
            let read = upstream.held.read.load(Ordering::SeqCst);
            assert_eq!(read == BODY, passes, "{read}");
        }
    }

    /// X6.2: an invalidation observed during a dispatch cancels its late
    /// response and every later private write.
    #[tokio::test]
    async fn x6_an_invalidation_mid_dispatch_cancels_later_private_bytes() {
        let upstream = upstream().await;
        let session = session();
        let route = route(&upstream, &session).await;
        let own = seller_connection_sha256(&[12; 32]);
        let (_, mut body) = route
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .unwrap();
        route.invalidate().await;
        assert!(matches!(body.next().await, Some(Err(_))), "late response");
        assert!(route
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .is_err());
        assert_eq!(private_writes(&upstream), 1);
    }

    fn qualify_input(spki: [u8; 32], tee_profile: [u8; 32]) -> serde_json::Value {
        serde_json::json!({
            "request": {
                "deal": hex::encode([2u8; 64]),
                "book": hex::encode([4u8; 64]),
                "provider": "dummy",
                "model": "dummy-model",
                "challenge": hex::encode([5u8; 32]),
            },
            "profile": "dummy",
            "network": hex::encode([1u8; 32]),
            "seller_wallet": hex::encode([6u8; 64]),
            "registration_sha256": hex::encode([8u8; 32]),
            "seller_tls_spki_sha256": hex::encode(spki),
            "seller_connection_sha256": hex::encode([12u8; 32]),
            "tee_profile_sha256": hex::encode(tee_profile),
        })
    }

    async fn qualify_with(
        upstream: &Upstream,
        session: &Arc<Session>,
        input: &serde_json::Value,
        manifest: [u8; 32],
    ) -> Result<(Vec<u8>, Arc<ProtectedRoute>), QualifyError> {
        qualify_under(upstream, session, input, manifest, admitted(), authority()).await
    }

    async fn qualify_under(
        upstream: &Upstream,
        session: &Arc<Session>,
        input: &serde_json::Value,
        manifest: [u8; 32],
        admitted: AdmittedProfile,
        authority: Authority,
    ) -> Result<(Vec<u8>, Arc<ProtectedRoute>), QualifyError> {
        let net = origins(upstream);
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let sign = move |digest: &[u8]| {
            use ed25519_dalek::Signer;
            Some(hex::encode(key.sign(digest).to_bytes()))
        };
        let profile = profile(upstream);
        let model = model();
        let q = Qualify {
            plugin: &Dummy(Mode::Honest),
            net: &net,
            profile: &profile,
            admitted: &admitted,
            authority,
            session,
            model: &model,
            manifest_spki_sha256: Some(manifest),
            sign: &sign,
        };
        qualify_route(q, input).await
    }

    /// C7.1, X6: the core qualifies on the seller's exact input and returns
    /// the canonical signed binding with the exact evidence.
    #[tokio::test]
    async fn c7_1_the_core_returns_the_signed_canonical_qualification() {
        let upstream = upstream().await;
        let session = session();
        let input = qualify_input([9; 32], admitted().profile.sha256());
        let (body, route) = qualify_with(&upstream, &session, &input, [9; 32])
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let binding = route.qualification().canonical().unwrap();
        assert_eq!(
            String::from_utf8(body.clone()).unwrap(),
            format!(
                r#"{{"binding":{binding},"evidence":"{}","signature":"{}"}}"#,
                value["evidence"].as_str().unwrap(),
                value["signature"].as_str().unwrap()
            )
        );
        let evidence = hex::decode(value["evidence"].as_str().unwrap()).unwrap();
        let q = route.qualification();
        assert_eq!(
            q.evidence_sha256,
            <[u8; 32]>::from(Sha256::digest(&evidence))
        );
        assert_eq!(
            q.upstream_session_sha256,
            <[u8; 32]>::from(Sha256::digest(b"dummy"))
        );
        assert_eq!(q.tee_profile_sha256, admitted().profile.sha256());
        assert_eq!(q.seller_connection_sha256, [12; 32]);
        let signature: [u8; 64] = hex::decode(value["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key();
        assert!(key
            .verify_strict(
                &Sha256::digest(&binding),
                &ed25519_dalek::Signature::from_bytes(&signature)
            )
            .is_ok());
    }

    /// C7.1, X6.1: another seller SPKI than the tool's manifest binding, or
    /// another profile than the admitted measured one, makes no
    /// qualification; an inexact body, including the retired `admission`
    /// member, is malformed.
    #[tokio::test]
    async fn c7_1_a_wrong_binding_profile_or_body_makes_no_qualification() {
        let upstream = upstream().await;
        let session = session();
        let input = qualify_input([9; 32], admitted().profile.sha256());
        let refused = qualify_with(&upstream, &session, &input, [8; 32]).await;
        assert_eq!(refused.err(), Some(QualifyError::NotReady));
        let other = qualify_input([9; 32], [4; 32]);
        let refused = qualify_with(&upstream, &session, &other, [9; 32]).await;
        assert_eq!(refused.err(), Some(QualifyError::NotReady));
        let mut extra = input.clone();
        extra["more"] = serde_json::json!(1);
        let refused = qualify_with(&upstream, &session, &extra, [9; 32]).await;
        assert_eq!(refused.err(), Some(QualifyError::Malformed));
        let mut retired = input.clone();
        retired
            .as_object_mut()
            .unwrap()
            .remove("tee_profile_sha256");
        retired["admission"] = serde_json::json!({});
        let refused = qualify_with(&upstream, &session, &retired, [9; 32]).await;
        assert_eq!(refused.err(), Some(QualifyError::Malformed));
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 0);
    }

    /// C7.1, P13: authority that ends while the evidence is read makes no
    /// qualification.
    #[tokio::test]
    async fn c7_1_authority_that_ended_during_the_qualification_refuses_it() {
        let upstream = upstream().await;
        let session = session();
        let input = qualify_input([9; 32], admitted().profile.sha256());
        let ended = Authority {
            current: Arc::new(|| None),
            ..authority()
        };
        let refused = qualify_under(&upstream, &session, &input, [9; 32], admitted(), ended).await;
        assert_eq!(refused.err(), Some(QualifyError::NotReady));
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
    }

    /// X6, SSSC-06: a profile that promises a provider receipt has a package exactly with the
    /// genuine receipt of the exchange; without one, with one of another answer or with an altered
    /// one none is made. The package holds the receipt whole.
    #[tokio::test]
    async fn x6_a_package_is_made_only_with_the_genuine_promised_receipt() {
        let upstream = upstream().await;
        let session = session();
        let input = qualify_input([9; 32], admitted().profile.sha256());
        let (_, route) = qualify_with(&upstream, &session, &input, [9; 32])
            .await
            .unwrap();
        let package = |receipt: Option<&[u8]>, response| {
            let observed = Observed {
                n: 7,
                native_receipt: b"native",
                request_sha256: [1; 32],
                response_sha256: Some(response),
                provider_receipt: receipt,
            };
            route.package(&observed, &|_: &[u8]| "signature".to_owned())
        };
        let genuine = Sha256::digest([[1; 32], [2; 32]].concat());
        let made = package(Some(&genuine), [2; 32]).unwrap();
        let made: serde_json::Value = serde_json::from_slice(&made).unwrap();
        assert_eq!(made["provider_receipt"], hex::encode(genuine));
        assert_eq!(
            made["protected"]["provider_receipt_sha256"],
            hex::encode(Sha256::digest(genuine))
        );
        let mut altered = genuine;
        altered[31] ^= 1;
        for (receipt, response) in [
            (None, [2; 32]),
            (Some(&genuine[..]), [3; 32]),
            (Some(&altered[..]), [2; 32]),
            (Some(&genuine[..31]), [2; 32]),
        ] {
            assert!(package(receipt, response).is_none());
        }
    }
    /// X6.2: the complete answer and the complete package fit in the profile's
    /// package limit, or they are not made.
    #[tokio::test]
    async fn x6_2_an_answer_or_package_above_the_profile_limit_is_not_made() {
        let upstream = upstream().await;
        let session = session();
        let input = qualify_input([9; 32], admitted().profile.sha256());
        let (_, mut route) = qualify_with(&upstream, &session, &input, [9; 32])
            .await
            .unwrap();
        // The evidence alone fits; with the binding around it, it does not.
        let mut small = admitted();
        small.package_bytes = 2 * route.evidence.len() + 400;
        let refused = qualify_under(&upstream, &session, &input, [9; 32], small, authority()).await;
        assert_eq!(refused.err(), Some(QualifyError::NotReady));

        let receipt = Sha256::digest([[1; 32], [2; 32]].concat());
        let observed = Observed {
            n: 7,
            native_receipt: b"native",
            request_sha256: [1; 32],
            response_sha256: Some([2; 32]),
            provider_receipt: Some(&receipt),
        };
        let sign = |_: &[u8]| "signature".to_owned();
        let length = route.package(&observed, &sign).unwrap().len();
        for (limit, made) in [(length, true), (length - 1, false)] {
            Arc::get_mut(&mut route).unwrap().package_bytes = limit;
            assert_eq!(route.package(&observed, &sign).is_some(), made);
        }
    }

    /// P13, X6.2: a route sends nothing more under another policy, release or
    /// measurement, or at an earlier chain time.
    #[tokio::test]
    async fn x6_another_authority_or_an_earlier_time_ends_the_route() {
        let upstream = upstream().await;
        let session = session();
        let own = seller_connection_sha256(&[12; 32]);
        let edits: [fn(&mut AppraisalTime); 5] = [
            |time| time.policy_selection = [9; 32],
            |time| time.policy_effective_at = 1,
            |time| time.release_id = [9; 32],
            |time| time.measurements_sha256 = [9; 32],
            |time| time.chain_time = 0,
        ];
        for (sent, edit) in edits.into_iter().enumerate() {
            let time = authority().time;
            let view = Arc::new(Mutex::new(time));
            let current = view.clone();
            let route = Arc::new(ProtectedRoute::new(
                qualification_record(own),
                qualified(&upstream, Mode::Honest, &session).await.unwrap(),
                &admitted(),
                "qualification-signature".to_owned(),
                Authority {
                    time,
                    current: Arc::new(move || Some(*current.lock().unwrap())),
                },
            ));
            let send =
                || route.dispatch(&own, true, Some(&session), "dummy-model", request("/infer"));
            assert!(send().await.is_ok());
            edit(&mut view.lock().unwrap());
            assert!(send().await.is_err());
            assert_eq!(private_writes(&upstream), sent + 1);
        }
    }

    /// X6: a route ends when its connection closes, never reconnecting.
    #[tokio::test]
    async fn x6_a_closed_connection_ends_the_route() {
        let upstream = upstream().await;
        let session = session();
        let route = route(&upstream, &session).await;
        assert!(!route.ended());
        let binding = seller_connection_sha256(&[12; 32]);
        let (_, mut body) = route
            .dispatch(
                &binding,
                true,
                Some(&session),
                "dummy-model",
                request("/close"),
            )
            .await
            .unwrap();
        while body.next().await.is_some() {}
        while !route.ended() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
    }

    /// X6.1: a profile of another model, endpoint or adapter, one that does not
    /// commit its openings and a model with two names are refused before the
    /// connection, whichever caller selected them.
    #[tokio::test]
    async fn x6_only_the_profile_of_this_model_endpoint_and_adapter_is_qualified() {
        let upstream = upstream().await;
        let changes: [fn(&mut AdmittedProfile, &mut ModelEntry); 5] = [
            |a, _| a.profile.model = "other-model".to_owned(),
            |a, _| a.profile.provider = "other".to_owned(),
            |a, _| a.profile.plugin_release_id = [4; 32],
            |a, _| a.openings.policy = b"other",
            |_, m| m.canonical = "other-model".to_owned(),
        ];
        for change in changes {
            let (mut admitted, mut model) = (admitted(), model());
            change(&mut admitted, &mut model);
            let refused = qualify(
                &Dummy(Mode::Honest),
                &origins(&upstream),
                &profile(&upstream),
                &admitted,
                &session(),
                &model,
                &[5; 32],
                authority().time,
            )
            .await;
            assert!(refused.is_err());
            assert_eq!(upstream.connections.load(Ordering::SeqCst), 0);
        }
    }

    /// C7.1: a qualification for another model than the selected one is
    /// malformed.
    #[tokio::test]
    async fn c7_1_a_qualification_for_another_model_is_malformed() {
        let upstream = upstream().await;
        let mut input = qualify_input([9; 32], admitted().profile.sha256());
        input["request"]["model"] = "other-model".into();
        let refused = qualify_with(&upstream, &session(), &input, [9; 32]).await;
        assert_eq!(refused.err(), Some(QualifyError::Malformed));
    }

    /// X6.1: only the endpoint, the model under one name, the session and the
    /// adapter of the qualification reach a preparation, which may send
    /// private bytes.
    #[tokio::test]
    async fn x6_only_the_qualified_pair_and_adapter_prepare_a_request() {
        let upstream = upstream().await;
        let own = session();
        let (dummy, standard) = (
            Dummy(Mode::Honest),
            tee_miner_provider_openai::OpenAiCompatible,
        );
        let (right, mut moved) = (profile(&upstream), profile(&upstream));
        moved.id = "other".to_owned();
        let mut renamed = model();
        renamed.canonical = "other-model".to_owned();
        type Case<'a> = (
            &'a dyn ProviderPlugin,
            &'a Profile,
            ModelEntry,
            Arc<Session>,
            &'a str,
        );
        let cases: [Case<'_>; 5] = [
            // The preparation of the test adapter answers.
            (
                &dummy,
                &right,
                model(),
                own.clone(),
                "protected preparation unsupported",
            ),
            (&standard, &right, model(), own.clone(), "unqualified"),
            (&dummy, &moved, model(), own.clone(), "unqualified"),
            (&dummy, &right, renamed, own.clone(), "unqualified"),
            (&dummy, &right, model(), session(), "unqualified"),
        ];
        for (plugin, profile, model, session, answer) in cases {
            let route = route(&upstream, &own).await;
            let operation = OperationHandle::new(
                [2; 32],
                tee_miner_provider_api::SessionRef {
                    key_origin: KeyOrigin::Operator,
                    key_id: None,
                },
            );
            let net = origins(&upstream);
            let body = serde_json::json!({});
            let dispatch = route.reserve().await;
            let prepared = route
                .prepare(
                    dispatch, plugin, &net, profile, &session, &model, body, false, 0, operation,
                )
                .await;
            assert!(
                matches!(prepared.err(), Some(PluginError::BadRequest(text)) if text == answer)
            );
        }
    }

    /// M P14: a refusal frees only a number that no core request holds yet.
    #[tokio::test]
    async fn x6_a_recorded_request_keeps_its_number() {
        let upstream = upstream().await;
        let session = session();
        let route = route(&upstream, &session).await;
        let context = g1_context(&[2; 64], 7);
        assert!(route.claim(7, &context));
        route.release(7);
        assert!(route.claim(7, &context));
        route.record(7, "id");
        route.release(7);
        assert!(!route.claim(7, &context));
    }

    /// X6: a protected request is admitted only with the M G1 context of the
    /// qualification's deal and its `n`, once.
    #[tokio::test]
    async fn x6_the_native_request_matches_the_g1_context_once() {
        let upstream = upstream().await;
        let session = session();
        let route = route(&upstream, &session).await;
        assert!(!route.claim(7, &g1_context(&[3; 64], 7)), "another deal");
        assert!(!route.claim(7, &g1_context(&[2; 64], 8)), "another n");
        assert!(route.claim(7, &g1_context(&[2; 64], 7)));
        route.record(7, "id");
        assert_eq!(route.request_id(7).as_deref(), Some("id"));
        assert!(!route.claim(7, &g1_context(&[2; 64], 7)), "a conflict");
    }

    /// X6.2, T §10.13: an observed invalidation of an endpoint or of one of
    /// its models destroys the protected routes of that endpoint or model
    /// only.
    #[tokio::test]
    async fn x6_2_an_observed_invalidation_destroys_its_routes() {
        let upstream = upstream().await;
        let session = session();
        let profiles = serde_json::json!({"v":1,"profiles":{"dummy":{
            "plugin":"dummy","origins":{"api":format!("https://localhost:{}", upstream.address.port())},
            "params":{},"max_concurrent":1,"data_policy":"unspecified",
            "models":{"dummy-model":{"provider_model":"dummy-model","reported":["dummy-model"]}}}}});
        struct NoAttestor;
        #[async_trait]
        impl crate::Attestor for NoAttestor {
            async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
                Err("none".to_owned())
            }
        }
        let miner = crate::Miner::new_for_test(
            &serde_json::to_vec(&profiles).unwrap(),
            vec!["seller".to_owned()],
            vec![Box::new(Dummy(Mode::Honest))],
            Arc::new(NoAttestor),
            reqwest::Client::new(),
        )
        .unwrap();
        let kept = route(&upstream, &session).await;
        let mut other = qualification_record([1; 32]);
        other.model = "other-model".to_owned();
        let handle = qualified(&upstream, Mode::Honest, &session).await.unwrap();
        let dropped = Arc::new(ProtectedRoute::new(
            other,
            handle,
            &admitted(),
            String::new(),
            authority(),
        ));
        {
            let mut protected = miner.protected.lock().unwrap();
            protected.insert([1; 32], ("seller".to_owned(), kept.clone()));
            protected.insert([2; 32], ("seller".to_owned(), dropped.clone()));
        }
        miner
            .invalidate_protected("dummy", Some("other-model"))
            .await;
        assert_eq!(miner.protected.lock().unwrap().len(), 1);
        let own = seller_connection_sha256(&[12; 32]);
        let mut binding = [0; 32];
        binding.copy_from_slice(&dropped.qualification().seller_connection_sha256);
        assert!(dropped
            .dispatch(
                &binding,
                true,
                Some(&session),
                "other-model",
                request("/infer")
            )
            .await
            .is_err());
        assert!(kept
            .dispatch(&own, true, Some(&session), "dummy-model", request("/infer"))
            .await
            .is_ok());
        miner.invalidate_protected("dummy", None).await;
        assert!(miner.protected.lock().unwrap().is_empty());
        assert_eq!(private_writes(&upstream), 1);
    }
}

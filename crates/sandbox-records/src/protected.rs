//! Extensions X6, X6.2: the canonical records of protected inference that
//! the measured core signs and the buyer verifies: the Qualification, the
//! ProtectedRequest and the complete receipt package, with the exact digests
//! of the evidence-read signature and the connection binding.

use crate::canon;
use crate::crypto::{sha256, verify_strict};
use crate::{Error, Record};
use alloc::{string::String, vec::Vec};

/// X6.2: the bound of a complete canonical evidence body, 2 MiB.
pub const PACKAGE_BOUND: usize = 2 * 1024 * 1024;
/// X6.2 and T §12: the bound of the original encoded receipt envelope.
pub const NATIVE_RECEIPT_BOUND: usize = 64 * 1024;

/// X6.1: the TLS exporter label of `seller_connection_sha256`.
pub const SELLER_CONNECTION_LABEL: &[u8] = b"EXPORTER-gosh-sandbox-qualification";

/// X6: the TLS exporter label of an evidence read.
pub const EVIDENCE_READ_LABEL: &[u8] = b"EXPORTER-gosh-sandbox-evidence-read";

/// X6.1: `seller_connection_sha256` of the actual buyer-seller TLS connection,
/// SHA-256 of its `TLS-Exporter("EXPORTER-gosh-sandbox-qualification", deal,
/// 32)` value.
pub fn seller_connection_sha256(exporter: &[u8; 32]) -> [u8; 32] {
    sha256(exporter)
}

/// X6: the digest that `Tee-Evidence-Sig` signs.
pub fn evidence_read_digest(
    deal: &[u8; 64],
    spki_sha256: &[u8; 32],
    path: &str,
    body_hash: &[u8; 32],
    exporter: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(200);
    preimage.extend_from_slice(b"tee-market/v1/evidence-read\0");
    preimage.extend_from_slice(deal);
    preimage.extend_from_slice(spki_sha256);
    preimage.extend_from_slice(b"POST");
    preimage.push(path.len() as u8);
    preimage.extend_from_slice(path.as_bytes());
    preimage.extend_from_slice(body_hash);
    preimage.extend_from_slice(exporter);
    sha256(&preimage)
}

/// M G1: the context of request `n` of the deal (stream) `deal`.
pub fn g1_context(deal: &[u8; 64], n: u64) -> [u8; 32] {
    let mut preimage = b"tee-market/v1/context\0".to_vec();
    preimage.extend_from_slice(deal);
    preimage.extend_from_slice(&n.to_be_bytes());
    sha256(&preimage)
}

/// X6: the signed Qualification record (Interfaces §1 canonical JSON).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Qualification {
    pub network: [u8; 32],
    pub deal: [u8; 64],
    pub book: [u8; 64],
    pub seller_wallet: [u8; 64],
    pub provider: String,
    pub model: String,
    pub registration_sha256: [u8; 32],
    pub seller_tls_spki_sha256: [u8; 32],
    pub seller_connection_sha256: [u8; 32],
    pub tee_profile_sha256: [u8; 32],
    pub upstream_session_sha256: [u8; 32],
    pub evidence_sha256: [u8; 32],
    pub challenge: [u8; 32],
}

/// An ASCII identifier that needs no JSON escape.
fn ascii(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

/// X6.1: the exact profile committed by an admitted measured release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceProfile {
    pub provider: String,
    pub model: String,
    pub plugin_release_id: [u8; 32],
    pub evidence_schema_sha256: [u8; 32],
    pub receipt_schema_sha256: [u8; 32],
    pub policy_sha256: [u8; 32],
    pub trust_roots_sha256: [u8; 32],
    pub protected_stages_sha256: [u8; 32],
    pub model_scope_sha256: [u8; 32],
    pub connection_binding_sha256: [u8; 32],
}

impl Record for EvidenceProfile {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut w = canon::obj(out);
        canon::hex(
            w.key("connection_binding_sha256"),
            &self.connection_binding_sha256,
        );
        canon::hex(
            w.key("evidence_schema_sha256"),
            &self.evidence_schema_sha256,
        );
        canon::string(w.key("model"), &self.model);
        canon::hex(w.key("model_scope_sha256"), &self.model_scope_sha256);
        canon::hex(w.key("plugin_release_id"), &self.plugin_release_id);
        canon::hex(w.key("policy_sha256"), &self.policy_sha256);
        canon::hex(
            w.key("protected_stages_sha256"),
            &self.protected_stages_sha256,
        );
        canon::string(w.key("provider"), &self.provider);
        canon::hex(w.key("receipt_schema_sha256"), &self.receipt_schema_sha256);
        canon::hex(w.key("trust_roots_sha256"), &self.trust_roots_sha256);
        w.end();
    }

    fn decode(r: &mut canon::Reader<'_>) -> Result<Self, Error> {
        let mut o = r.obj()?;
        let v = Self {
            connection_binding_sha256: o.key("connection_binding_sha256")?.hex()?,
            evidence_schema_sha256: o.key("evidence_schema_sha256")?.hex()?,
            model: o.key("model")?.string()?,
            model_scope_sha256: o.key("model_scope_sha256")?.hex()?,
            plugin_release_id: o.key("plugin_release_id")?.hex()?,
            policy_sha256: o.key("policy_sha256")?.hex()?,
            protected_stages_sha256: o.key("protected_stages_sha256")?.hex()?,
            provider: o.key("provider")?.string()?,
            receipt_schema_sha256: o.key("receipt_schema_sha256")?.hex()?,
            trust_roots_sha256: o.key("trust_roots_sha256")?.hex()?,
        };
        o.end()?;
        if !ascii(&v.provider) || !ascii(&v.model) {
            return Err(Error::Malformed);
        }
        Ok(v)
    }
}

/// Exact public inputs from the approved release. Collateral accompanying a provider's
/// evidence is opened by its evidence schema, against these roots and current policy.
#[derive(Clone, Copy)]
pub struct ProfileOpenings {
    pub evidence_schema: &'static [u8],
    pub receipt_schema: &'static [u8],
    pub policy: &'static [u8],
    pub trust_roots: &'static [u8],
    pub protected_stages: &'static [u8],
    pub model_scope: &'static [u8],
    pub connection_binding: &'static [u8],
}

impl ProfileOpenings {
    pub fn matches(&self, profile: &EvidenceProfile) -> bool {
        [
            (self.evidence_schema, profile.evidence_schema_sha256),
            (self.receipt_schema, profile.receipt_schema_sha256),
            (self.policy, profile.policy_sha256),
            (self.trust_roots, profile.trust_roots_sha256),
            (self.protected_stages, profile.protected_stages_sha256),
            (self.model_scope, profile.model_scope_sha256),
            (self.connection_binding, profile.connection_binding_sha256),
        ]
        .into_iter()
        .all(|(opening, digest)| sha256(opening) == digest)
    }
}

/// Evaluation time and verifier selection from the caller's authenticated native view.
#[derive(Clone, Copy)]
pub struct AppraisalTime {
    pub chain_time: u64,
    pub policy_selection: [u8; 32],
    pub policy_effective_at: u64,
    pub release_id: [u8; 32],
    pub measurements_sha256: [u8; 32],
}

impl AppraisalTime {
    pub fn same_authority(self, other: Self) -> bool {
        self.policy_selection == other.policy_selection
            && self.policy_effective_at == other.policy_effective_at
            && self.release_id == other.release_id
            && self.measurements_sha256 == other.measurements_sha256
    }
}

/// Which binding to verify (X6, X6.1).
#[derive(Clone, Copy)]
pub enum EvidenceBinding<'a> {
    /// The transferable original listing evidence with its own original binding.
    /// It is never a live connection.
    Listing,
    /// The core's actual upstream connection that it pins for private writes.
    Live {
        challenge: &'a [u8; 32],
        peer_origin: &'a str,
        peer_certificate: &'a [u8],
        exporter: &'a [u8; 32],
        session_descriptor: &'a [u8],
    },
    /// Fresh evidence of a qualification: the caller's own one-use challenge and the session
    /// digest that the core signed. It is never a live connection of the caller.
    Qualification {
        challenge: &'a [u8; 32],
        session_sha256: &'a [u8; 32],
    },
}

pub struct Appraisal<'a> {
    pub time: AppraisalTime,
    pub profile: &'a EvidenceProfile,
    pub openings: &'a ProfileOpenings,
    /// The exact upstream evidence and any collateral carried in its native format.
    pub evidence: &'a [u8],
    pub binding: EvidenceBinding<'a>,
}

impl Appraisal<'_> {
    /// X6.1: a live binding is the actual connection to the profile's exact endpoint origin.
    /// Listing and Qualification carry no live connection facts.
    pub fn live_origin(&self) -> Result<(), AppraisalError> {
        let EvidenceBinding::Live { peer_origin, .. } = self.binding else {
            return Ok(());
        };
        let endpoint = self.profile.provider.as_str();
        let authority = endpoint
            .strip_prefix("https://")
            .ok_or(AppraisalError::Endpoint)?;
        let origin_len = "https://".len() + authority.split('/').next().unwrap_or_default().len();
        if peer_origin != &endpoint[..origin_len] {
            return Err(AppraisalError::Endpoint);
        }
        Ok(())
    }
}

/// Public facts established by cryptographic appraisal of the original evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedEvidence {
    pub session_sha256: [u8; 32],
    pub instance_sha256: [u8; 32],
    pub upstream_key: Vec<u8>,
    pub receipt_key: Option<Vec<u8>>,
    /// Exclusive evidence validity cutoff in chain seconds.
    pub valid_until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppraisalError {
    Profile,
    Evidence,
    Endpoint,
    Model,
    Key,
    Instance,
    Session,
    Challenge,
    Collateral,
    Certificate,
    Measurement,
    RouteProof,
}

pub type EvidenceCheck = fn(&Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError>;

/// Host-side bridge for the provider appraisers. The release supplies the appraiser and its
/// trust opener together. The crate identifier resolves in the host's dependency graph.
#[macro_export]
macro_rules! x6_provider_appraise {
    ($verifier:ident, $appraiser:ident, $appraisal:expr, $open_trust:expr) => {{
        use $crate::protected::{AppraisalError, EvidenceBinding, VerifiedEvidence};
        let appraisal = $appraisal;
        appraisal.live_origin()?;
        let binding = match appraisal.binding {
            EvidenceBinding::Listing => $verifier::Binding::Listing,
            EvidenceBinding::Qualification {
                challenge,
                session_sha256,
            } => $verifier::Binding::Qualification {
                challenge,
                session_sha256,
            },
            EvidenceBinding::Live {
                challenge,
                peer_certificate,
                exporter,
                session_descriptor,
                ..
            } => $verifier::Binding::Live {
                challenge,
                peer_certificate,
                exporter,
                session_descriptor,
            },
        };
        let trust = ($open_trust)(appraisal)?;
        let facts = $verifier::$appraiser(
            &$verifier::Appraisal {
                evidence: appraisal.evidence,
                endpoint: &appraisal.profile.provider,
                model: &appraisal.profile.model,
                binding,
                now_seconds: appraisal.time.chain_time,
            },
            &trust,
        )
        .map_err(|error| {
            use $verifier::Reject::*;
            match error {
                Endpoint => AppraisalError::Endpoint,
                Model => AppraisalError::Model,
                Key => AppraisalError::Key,
                Instance => AppraisalError::Instance,
                Challenge => AppraisalError::Challenge,
                Certificate => AppraisalError::Certificate,
                Measurement => AppraisalError::Measurement,
                MissingRedpillSession | MissingQualificationSession => AppraisalError::Session,
                MissingListingChallenge => AppraisalError::Challenge,
                MissingPrivatemodeCrl => AppraisalError::Collateral,
                MissingTrust | UnknownRoot | Policy | RedpillCompose => AppraisalError::Profile,
                MissingLaunchConfigBinding
                | MissingTinfoilRouteProof
                | MissingChutesRouteProof
                | MissingPpqEnclaveConnection
                | MissingPpqRouteProof
                | MissingRedpillRouteProof
                | MissingNearRouteProof
                | MissingHardwareQuote
                | MissingVeniceProtocol
                | MissingPhalaProtocol
                | MissingPrivatemodeProtocol
                | MissingPrivatemodeStages
                | MissingGpu => AppraisalError::RouteProof,
                _ => AppraisalError::Evidence,
            }
        })?;
        if facts.model != appraisal.profile.model {
            Err(AppraisalError::Model)
        } else if facts.instance.is_empty() {
            Err(AppraisalError::Instance)
        } else {
            Ok(VerifiedEvidence {
                session_sha256: facts.session_sha256,
                instance_sha256: $crate::crypto::sha256(facts.instance.as_bytes()),
                upstream_key: facts
                    .workload_key
                    .unwrap_or_else(|| facts.peer_spki_sha256.to_vec()),
                receipt_key: facts.receipt_key.map(|key| key.to_vec()),
                valid_until: facts.valid_until_seconds,
            })
        }
    }};
}

/// Measured appraisal code and exact openings of a release profile.
#[derive(Clone)]
pub struct AdmittedProfile {
    pub profile: EvidenceProfile,
    pub openings: ProfileOpenings,
    /// The approved K3 source snapshot for the buyer's opening of this profile.
    pub source_snapshot: Option<[u8; 32]>,
    pub evidence: EvidenceCheck,
    pub receipt: Option<ReceiptCheck>,
    pub package_bytes: usize,
}

/// Exact X6.1 openings compiled with the release's appraisers. No profile is approved yet.
pub const RELEASE_PROFILES: &[AdmittedProfile] = &[];

pub fn release_profile(provider: &str, model: &str) -> Option<&'static AdmittedProfile> {
    let mut matched = RELEASE_PROFILES.iter().filter(|candidate| {
        let profile = &candidate.profile;
        profile.provider == provider
            && profile.model == model
            && candidate.openings.matches(profile)
    });
    let profile = matched.next()?;
    matched.next().is_none().then_some(profile)
}

impl AdmittedProfile {
    pub fn matches(&self, provider: &str, model: &str, digest: &[u8; 32]) -> bool {
        self.profile.provider == provider
            && self.profile.model == model
            && self.profile.sha256() == *digest
            && self.openings.matches(&self.profile)
    }

    pub fn appraise(
        &self,
        time: AppraisalTime,
        evidence: &[u8],
        binding: EvidenceBinding<'_>,
    ) -> Result<VerifiedEvidence, AppraisalError> {
        if !self.openings.matches(&self.profile) {
            return Err(AppraisalError::Profile);
        }
        if evidence.is_empty() || evidence.len() > self.package_bytes.min(PACKAGE_BOUND) / 2 {
            return Err(AppraisalError::Evidence);
        }
        let verified = (self.evidence)(&Appraisal {
            time,
            profile: &self.profile,
            openings: &self.openings,
            evidence,
            binding,
        })?;
        if verified.valid_until <= time.chain_time {
            return Err(AppraisalError::Collateral);
        }
        if verified.upstream_key.is_empty()
            || self.receipt.is_some() && verified.receipt_key.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(AppraisalError::Key);
        }
        let expected = match binding {
            EvidenceBinding::Listing => None,
            EvidenceBinding::Live {
                session_descriptor, ..
            } => Some(sha256(session_descriptor)),
            EvidenceBinding::Qualification { session_sha256, .. } => Some(*session_sha256),
        };
        if expected.is_some_and(|session| session != verified.session_sha256) {
            return Err(AppraisalError::Session);
        }
        Ok(verified)
    }
}

impl Qualification {
    pub const DOMAIN: &'static str = "gosh-sandbox/inference-qualification";

    /// The exact canonical bytes; `None` for a provider or model that is
    /// not an ASCII identifier.
    pub fn canonical(&self) -> Option<String> {
        if !ascii(&self.provider) || !ascii(&self.model) {
            return None;
        }
        let mut o = Vec::new();
        let mut w = canon::obj(&mut o);
        canon::hex(w.key("book"), &self.book);
        canon::hex(w.key("challenge"), &self.challenge);
        canon::hex(w.key("deal"), &self.deal);
        canon::string(w.key("domain"), Self::DOMAIN);
        canon::hex(w.key("evidence_sha256"), &self.evidence_sha256);
        canon::string(w.key("model"), &self.model);
        canon::hex(w.key("network"), &self.network);
        canon::string(w.key("provider"), &self.provider);
        canon::hex(w.key("registration_sha256"), &self.registration_sha256);
        canon::hex(
            w.key("seller_connection_sha256"),
            &self.seller_connection_sha256,
        );
        canon::hex(
            w.key("seller_tls_spki_sha256"),
            &self.seller_tls_spki_sha256,
        );
        canon::hex(w.key("seller_wallet"), &self.seller_wallet);
        canon::hex(w.key("tee_profile_sha256"), &self.tee_profile_sha256);
        canon::hex(
            w.key("upstream_session_sha256"),
            &self.upstream_session_sha256,
        );
        w.end();
        String::from_utf8(o).ok()
    }

    /// H(Qualification): SHA-256 of the canonical bytes.
    pub fn sha256(&self) -> Option<[u8; 32]> {
        Some(sha256(self.canonical()?.as_bytes()))
    }

    /// The miner's strict Ed25519 signature over H(Qualification).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, key: &ed25519_dalek::SigningKey) -> Option<ed25519_dalek::Signature> {
        use ed25519_dalek::Signer;
        Some(key.sign(&self.sha256()?))
    }

    /// Strict Ed25519 `signature` of `key` over H(Qualification).
    pub fn signed_by(&self, key: &[u8; 32], signature: &[u8; 64]) -> bool {
        self.sha256()
            .is_some_and(|hash| verify_strict(key, &hash, signature))
    }

    fn decode(r: &mut canon::Reader<'_>) -> Result<Self, Error> {
        let mut o = r.obj()?;
        let book = o.key("book")?.hex()?;
        let challenge = o.key("challenge")?.hex()?;
        let deal = o.key("deal")?.hex()?;
        if o.key("domain")?.string()? != Self::DOMAIN {
            return Err(Error::Malformed);
        }
        let qualification = Self {
            book,
            challenge,
            deal,
            evidence_sha256: o.key("evidence_sha256")?.hex()?,
            model: o.key("model")?.string()?,
            network: o.key("network")?.hex()?,
            provider: o.key("provider")?.string()?,
            registration_sha256: o.key("registration_sha256")?.hex()?,
            seller_connection_sha256: o.key("seller_connection_sha256")?.hex()?,
            seller_tls_spki_sha256: o.key("seller_tls_spki_sha256")?.hex()?,
            seller_wallet: o.key("seller_wallet")?.hex()?,
            tee_profile_sha256: o.key("tee_profile_sha256")?.hex()?,
            upstream_session_sha256: o.key("upstream_session_sha256")?.hex()?,
        };
        o.end()?;
        if !ascii(&qualification.provider) || !ascii(&qualification.model) {
            return Err(Error::Malformed);
        }
        Ok(qualification)
    }
}

/// The original bounded X6 response to a qualification request.
pub struct QualificationAnswer {
    pub binding: Qualification,
    pub evidence: Vec<u8>,
    pub signature: [u8; 64],
}

impl QualificationAnswer {
    pub fn open(bytes: &[u8], limit: usize) -> Result<Self, Error> {
        if bytes.len() > limit.min(PACKAGE_BOUND) {
            return Err(Error::Malformed);
        }
        let mut r = canon::Reader::new(bytes)?;
        let mut o = r.obj()?;
        let answer = Self {
            binding: Qualification::decode(o.key("binding")?)?,
            evidence: o.key("evidence")?.hex_var()?,
            signature: o.key("signature")?.hex()?,
        };
        o.end()?;
        r.finish()?;
        Ok(answer)
    }

    pub fn authenticated_by(&self, miner: &[u8; 32]) -> bool {
        self.binding.evidence_sha256 == sha256(&self.evidence)
            && self.binding.signed_by(miner, &self.signature)
    }

    /// X6: appraise the exact upstream evidence against the expected fresh challenge
    /// and the original signed session commitment.
    pub fn appraise(
        &self,
        profile: &AdmittedProfile,
        time: AppraisalTime,
        challenge: &[u8; 32],
    ) -> Result<VerifiedEvidence, AppraisalError> {
        if self.binding.challenge != *challenge {
            return Err(AppraisalError::Challenge);
        }
        if !profile.matches(
            &self.binding.provider,
            &self.binding.model,
            &self.binding.tee_profile_sha256,
        ) {
            return Err(AppraisalError::Profile);
        }
        if self.binding.evidence_sha256 != sha256(&self.evidence) {
            return Err(AppraisalError::Evidence);
        }
        profile.appraise(
            time,
            &self.evidence,
            EvidenceBinding::Qualification {
                challenge,
                session_sha256: &self.binding.upstream_session_sha256,
            },
        )
    }
}

/// X6: the signed ProtectedRecord of one accepted protected request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedRequest {
    pub network: [u8; 32],
    pub deal: [u8; 64],
    pub request: u64,
    pub qualification_sha256: [u8; 32],
    pub tee_profile_sha256: [u8; 32],
    pub request_sha256: [u8; 32],
    pub response_sha256: Option<[u8; 32]>,
    pub receipt_sha256: [u8; 32],
    pub provider_receipt_sha256: Option<[u8; 32]>,
}

fn nullable(o: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        Some(bytes) => canon::hex(o, bytes),
        None => o.extend_from_slice(b"null"),
    }
}

impl ProtectedRequest {
    pub const DOMAIN: &'static str = "gosh-sandbox/protected-request";

    /// The exact canonical bytes.
    pub fn canonical(&self) -> Vec<u8> {
        let mut o = Vec::new();
        let mut w = canon::obj(&mut o);
        canon::hex(w.key("deal"), &self.deal);
        canon::string(w.key("domain"), Self::DOMAIN);
        canon::hex(w.key("network"), &self.network);
        nullable(
            w.key("provider_receipt_sha256"),
            self.provider_receipt_sha256.as_ref().map(|h| &h[..]),
        );
        canon::hex(w.key("qualification_sha256"), &self.qualification_sha256);
        canon::hex(w.key("receipt_sha256"), &self.receipt_sha256);
        canon::dec(w.key("request"), self.request);
        canon::hex(w.key("request_sha256"), &self.request_sha256);
        nullable(
            w.key("response_sha256"),
            self.response_sha256.as_ref().map(|h| &h[..]),
        );
        canon::hex(w.key("tee_profile_sha256"), &self.tee_profile_sha256);
        w.end();
        o
    }

    /// H(ProtectedRequest).
    pub fn sha256(&self) -> [u8; 32] {
        sha256(&self.canonical())
    }
}

/// X6: the complete original receipt package of one protected request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub evidence: Vec<u8>,
    /// The exact original T §12 envelope bytes.
    pub native_receipt: Vec<u8>,
    pub protected: ProtectedRequest,
    pub provider_receipt: Option<Vec<u8>>,
    pub qualification: Qualification,
    /// Lowercase hex of the strict Ed25519 signatures over H(Qualification)
    /// and H(ProtectedRequest).
    pub qualification_signature: String,
    pub signature: String,
}

impl Package {
    /// Enforces the envelope and full canonical package bounds before hex expansion.
    pub fn canonical_bounded(&self, limit: usize) -> Option<Vec<u8>> {
        if self.native_receipt.len() > NATIVE_RECEIPT_BOUND {
            return None;
        }
        let raw_len = self
            .evidence
            .len()
            .checked_add(self.native_receipt.len())?
            .checked_add(self.provider_receipt.as_ref().map_or(0, Vec::len))?;
        let fixed = self.encode(&[], &[], self.provider_receipt.as_ref().map(|_| &[][..]))?;
        let len = fixed.len().checked_add(raw_len.checked_mul(2)?)?;
        if len > limit.min(PACKAGE_BOUND) {
            return None;
        }
        self.canonical()
    }

    /// The exact canonical bytes; `None` for a Qualification without them.
    pub fn canonical(&self) -> Option<Vec<u8>> {
        self.encode(
            &self.evidence,
            &self.native_receipt,
            self.provider_receipt.as_deref(),
        )
    }

    fn encode(
        &self,
        evidence: &[u8],
        native_receipt: &[u8],
        provider_receipt: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let qualification = self.qualification.canonical()?;
        let mut o = Vec::new();
        let mut w = canon::obj(&mut o);
        canon::hex(w.key("evidence"), evidence);
        canon::hex(w.key("native_receipt"), native_receipt);
        w.key("protected")
            .extend_from_slice(&self.protected.canonical());
        nullable(w.key("provider_receipt"), provider_receipt);
        w.key("qualification")
            .extend_from_slice(qualification.as_bytes());
        canon::string(
            w.key("qualification_signature"),
            &self.qualification_signature,
        );
        canon::string(w.key("signature"), &self.signature);
        w.end();
        Some(o)
    }

    /// X6: the package's own bindings under the registered miner key `miner`:
    /// both strict signatures, the evidence, native receipt and provider
    /// receipt digests and the request's deal, network, profile and
    /// qualification. The caller checks the native receipt envelope itself
    /// and which qualification and request it expects.
    pub fn bound(&self, miner: &[u8; 32]) -> bool {
        let (q, p) = (&self.qualification, &self.protected);
        let signature = |text: &str| -> Option<[u8; 64]> {
            if text.len() != 128 || text.bytes().any(|b| b.is_ascii_uppercase()) {
                return None;
            }
            let mut out = [0; 64];
            for (at, pair) in text.as_bytes().chunks(2).enumerate() {
                let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
                out[at] = (digit(pair[0])? << 4) | digit(pair[1])?;
            }
            Some(out)
        };
        let (Some(qs), Some(ps)) = (
            signature(&self.qualification_signature),
            signature(&self.signature),
        ) else {
            return false;
        };
        q.sha256() == Some(p.qualification_sha256)
            && q.signed_by(miner, &qs)
            && verify_strict(miner, &p.sha256(), &ps)
            && sha256(&self.evidence) == q.evidence_sha256
            && sha256(&self.native_receipt) == p.receipt_sha256
            && self.provider_receipt.as_deref().map(sha256) == p.provider_receipt_sha256
            && p.deal == q.deal
            && p.network == q.network
            && p.tee_profile_sha256 == q.tee_profile_sha256
    }
}

/// X6: these hashes cover the exact ordered body bytes observed by the core.
/// A provider receipt over a different wire transcript requires a verifiable relation.
#[derive(Clone, Copy)]
pub struct CoreBodyDigests<'a> {
    pub request: &'a [u8; 32],
    pub response: Option<&'a [u8; 32]>,
}

pub struct ReceiptContext<'a> {
    pub qualification: &'a Qualification,
    pub evidence: &'a [u8],
    pub verified: &'a VerifiedEvidence,
    pub core: CoreBodyDigests<'a>,
}

/// The provider-specific check of the raw receipt under its original appraisal.
pub type ReceiptCheck = fn(receipt: &[u8], context: &ReceiptContext<'_>) -> bool;

/// X6: a receipt is exactly what the profile requires: none when it
/// promises none, else one that its check binds to the request and response.
pub fn receipt_accepted(
    check: Option<ReceiptCheck>,
    receipt: Option<&[u8]>,
    context: &ReceiptContext<'_>,
) -> bool {
    if context.qualification.upstream_session_sha256 != context.verified.session_sha256
        || context.qualification.evidence_sha256 != sha256(context.evidence)
    {
        return false;
    }
    match (check, receipt) {
        (None, None) => true,
        (Some(check), Some(receipt)) => {
            context
                .verified
                .receipt_key
                .as_ref()
                .is_some_and(|key| !key.is_empty())
                && check(receipt, context)
        }
        _ => false,
    }
}

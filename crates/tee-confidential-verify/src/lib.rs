//! Pure appraisals of upstream confidential inference evidence under X6.
//! The caller supplies authenticated P13 time, the binding to check and the
//! measured release's exact profile openings. This crate makes no network requests.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::{
    der::{Decode, Encode},
    Certificate,
};

mod chutes;
mod dstack;
mod gpu;
mod near;
mod ppq;
mod privatemode;
mod redpill;
mod release;
mod sigstore;
mod sigstore_rekor;
mod sigstore_sct;
mod snp;
mod tdx;
mod tinfoil;
mod tinfoil_config;
mod tinfoil_router;

pub use chutes::{
    appraise_chutes, chutes_gpu_nonce, encode_chutes_capture, ChutesCapture, ChutesPolicy,
};
pub use dstack::{appraise_phala, appraise_venice};
pub use near::{appraise_near_ai, NearPolicy};
pub use ppq::{appraise_ppq_private, encode_ppq_capture, PpqPolicy};
pub use privatemode::{appraise_privatemode, PrivatemodePolicy};
pub use redpill::{
    appraise_redpill_aci, verify_redpill_aci_receipt, RedpillPolicy, RedpillReceipt,
};
pub use release::{release_plugin, release_profile, TINFOIL_PLUGIN_RELEASE_ID};
pub use tdx::{parse_dcap_collateral, TdxPlatformFeatures, TdxPolicy};
pub use tinfoil::{TinfoilHardware, TinfoilRelease};
pub use tinfoil_router::{
    appraise_tinfoil, encode_tinfoil_capture, reduce_tinfoil_answers, tinfoil_session_descriptor,
    TinfoilPolicy, TINFOIL_ATTESTATION_PATH, TINFOIL_PROXY_PATH,
};

// The release bridge names this crate by its own identifier.
extern crate self as tee_confidential_verify;

/// X6.2: an absolute raw-input bound. The caller also checks the stricter
/// complete canonical public qualification/receipt size including hex.
pub const MAX_EVIDENCE_BYTES: usize = 2 * 1024 * 1024;

pub struct Appraisal<'a> {
    pub evidence: &'a [u8],
    pub endpoint: &'a str,
    pub model: &'a str,
    pub binding: Binding<'a>,
    pub now_seconds: u64,
}

/// What the evidence is appraised for. Only `Live` carries facts of an
/// actual upstream connection; the caller checks its exact origin.
#[derive(Clone, Copy)]
pub enum Binding<'a> {
    /// The transferable original evidence alone, bound to the challenge it
    /// carries. It never stands for a live connection.
    Listing,
    /// The issued challenge and the core-signed session digest.
    Qualification {
        challenge: &'a [u8; 32],
        session_sha256: &'a [u8; 32],
    },
    Live {
        challenge: &'a [u8; 32],
        peer_certificate: &'a [u8],
        exporter: &'a [u8; 32],
        session_descriptor: &'a [u8],
    },
}

impl Appraisal<'_> {
    /// The challenge carried in the evidence as lowercase hex. Qualification
    /// and Live require the issued challenge; Listing keeps the carried one.
    fn challenge(&self, carried: &str) -> Result<[u8; 32]> {
        let bytes: [u8; 32] = hex::decode(carried)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Reject::Challenge)?;
        match self.binding {
            Binding::Listing => {}
            Binding::Qualification { challenge, .. } | Binding::Live { challenge, .. }
                if *challenge == bytes => {}
            _ => return Err(Reject::Challenge),
        }
        if hex::encode(bytes) != carried {
            return Err(Reject::Challenge);
        }
        Ok(bytes)
    }

    /// The actual upstream certificate, present only for a live connection.
    fn peer_certificate(&self) -> Option<&[u8]> {
        match self.binding {
            Binding::Live {
                peer_certificate, ..
            } => Some(peer_certificate),
            _ => None,
        }
    }

    /// The refusal after every check the evidence supports. No provider
    /// evidence carries the core-signed qualification session digest.
    fn unproved(&self, route: Reject) -> Reject {
        match self.binding {
            Binding::Qualification { .. } => Reject::MissingQualificationSession,
            _ => route,
        }
    }
}

/// All trust comes from the authenticated, immutable profile opening.
pub enum Trust<'a> {
    Tinfoil(&'a TinfoilPolicy<'a>),
    Chutes(&'a ChutesPolicy<'a>),
    PpqPrivate(&'a PpqPolicy<'a>),
    NearAi(&'a NearPolicy<'a>),
    RedpillAci(&'a RedpillPolicy<'a>),
    Privatemode(&'a PrivatemodePolicy<'a>),
}

/// Capture metadata identifies the route to appraise. Its labels only
/// establish consistency with expectations; they cannot authorize a route.
#[derive(Clone, Copy)]
pub struct CaptureRoute<'a> {
    pub endpoint: &'a str,
    pub model: &'a str,
    pub evidence_endpoint: &'a str,
    pub route_id: &'a str,
    pub policy_digest: &'a str,
}

impl CaptureRoute<'_> {
    fn check_capture(
        &self,
        model: &str,
        evidence_endpoint: &str,
        route_id: &str,
        policy_digest: &str,
    ) -> Result<()> {
        if self.model != model {
            return Err(Reject::Model);
        }
        if self.evidence_endpoint != evidence_endpoint || self.route_id != route_id {
            return Err(Reject::Endpoint);
        }
        if self.policy_digest != policy_digest {
            return Err(Reject::Policy);
        }
        Ok(())
    }
}

/// A full X6 appraisal. Component verifiers never construct this type.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Verified {
    pub model: String,
    pub session_sha256: [u8; 32],
    pub instance: String,
    pub peer_spki_sha256: [u8; 32],
    pub workload_key: Option<Vec<u8>>,
    pub measurements: Vec<Vec<u8>>,
    pub receipt_key: Option<[u8; 32]>,
    pub valid_until_seconds: u64,
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum Reject {
    #[error("evidence exceeds its size bound")]
    TooLarge,
    #[error("evidence is malformed or has noncanonical framing")]
    Malformed,
    #[error("missing or incorrect profile trust opening")]
    MissingTrust,
    #[error("the evidence schema is unsupported")]
    Schema,
    #[error("hardware attestation signature, certificate or collateral verification failed")]
    Backend,
    #[error("hardware or workload policy refused the evidence")]
    Policy,
    #[error("the authenticated hardware measurement does not match the admitted measurement")]
    Measurement,
    #[error("the evidence certificate does not match the required certificate or validity")]
    Certificate,
    #[error("the hardware root is absent or not admitted")]
    UnknownRoot,
    #[error("the evidence does not bind the required challenge")]
    Challenge,
    #[error("the evidence does not bind the required public key")]
    Key,
    #[error("required detached GPU evidence is absent")]
    MissingGpu,
    #[error("the requested model does not match the exact admitted model")]
    Model,
    #[error("the endpoint does not match the exact admitted HTTPS endpoint")]
    Endpoint,
    #[error("the capture does not identify the expected instance")]
    Instance,
    #[error("signed release verification failed: {0}")]
    Release(String),
    #[error("GPU attestation failed: {0}")]
    Gpu(String),
    #[error("Tinfoil measured release lacks a proved launch configuration binding")]
    MissingLaunchConfigBinding,
    #[error("Tinfoil lacks authenticated exact model/backend and plaintext stage evidence")]
    MissingTinfoilRouteProof,
    #[error("Chutes lacks authenticated exact endpoint, model, instance and CPU/GPU processing stage evidence")]
    MissingChutesRouteProof,
    #[error("PPQ EHBP needs independently authenticated live enclave certificate and session possession")]
    MissingPpqEnclaveConnection,
    #[error("PPQ EHBP lacks qualified exact model, processing stages and live session proof")]
    MissingPpqRouteProof,
    #[error("RedPill ACI session is absent, invalid or outside its P13 validity window")]
    MissingRedpillSession,
    #[error("RedPill ACI compose permits an unmeasured runtime or host access")]
    RedpillCompose,
    #[error(
        "provider receipt failed original request, response, session or signature verification"
    )]
    Receipt,
    #[error(
        "RedPill ACI lacks qualified compose, CPU/GPU placement and complete session evidence"
    )]
    MissingRedpillRouteProof,
    #[error("NEAR AI lacks a qualified direct endpoint and exact model/instance processing path")]
    MissingNearRouteProof,
    #[error("normalized dstack claims carry no authenticated native hardware quote")]
    MissingHardwareQuote,
    #[error("Venice lacks its documented E2EE and hardware-backed workload proof")]
    MissingVeniceProtocol,
    #[error("Phala lacks hardware-backed measured workload, model and channel evidence")]
    MissingPhalaProtocol,
    #[error("Privatemode coordinator evidence lacks its AMD issuer-scoped revocation list")]
    MissingPrivatemodeCrl,
    #[error("Privatemode coordinator evidence omits policies of active processing stages")]
    MissingPrivatemodeStages,
    #[error("Privatemode lacks measured Rust transport, mesh workload and exact model path proof")]
    MissingPrivatemodeProtocol,
    #[error("the provider evidence does not bind the core-signed qualification session digest")]
    MissingQualificationSession,
    #[error("the listed evidence does not carry the challenge that its report binds")]
    MissingListingChallenge,
}

fn check_evidence(raw: &[u8]) -> Result<(), Reject> {
    if raw.len() > MAX_EVIDENCE_BYTES {
        return Err(Reject::TooLarge);
    }
    Ok(())
}

fn parse_capture<T: DeserializeOwned + Serialize>(raw: &[u8]) -> Result<T, Reject> {
    check_evidence(raw)?;
    let value = serde_json::from_slice(raw).map_err(|_| Reject::Malformed)?;
    if serde_json::to_vec(&value).map_err(|_| Reject::Malformed)? != raw {
        return Err(Reject::Malformed);
    }
    Ok(value)
}

fn check_route(input: &Appraisal<'_>, route: &CaptureRoute<'_>) -> Result<(), Reject> {
    check_evidence(input.evidence)?;
    if input.endpoint != route.endpoint
        || !tee_market_api::canonical_endpoint(input.endpoint.as_bytes())
        || !tee_market_api::canonical_endpoint(route.evidence_endpoint.as_bytes())
    {
        return Err(Reject::Endpoint);
    }
    if input.model != route.model
        || !(1..=128).contains(&input.model.len())
        || !input.model.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(Reject::Model);
    }
    Ok(())
}

/// Base64 wire fields have one RFC 4648 standard alphabet, with padding
/// where required. The base64 engine refuses nonzero trailing bits.
fn base64(value: &str) -> Result<Vec<u8>, Reject> {
    STANDARD.decode(value).map_err(|_| Reject::Malformed)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn certificate_spki(der: &[u8], now_seconds: u64) -> Result<[u8; 32], Reject> {
    if der.len() > tee_miner_verifier::MAX_CERT_BYTES {
        return Err(Reject::Certificate);
    }
    let certificate = Certificate::from_der(der).map_err(|_| Reject::Certificate)?;
    let tbs = certificate.tbs_certificate();
    let validity = tbs.validity();
    if now_seconds < validity.not_before.to_unix_duration().as_secs()
        || now_seconds >= validity.not_after.to_unix_duration().as_secs()
    {
        return Err(Reject::Certificate);
    }
    spki_digest(&certificate)
}

fn spki_digest(certificate: &Certificate) -> Result<[u8; 32]> {
    let spki = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| Reject::Certificate)?;
    Ok(sha256(&spki))
}

type Result<T, E = Reject> = std::result::Result<T, E>;

#[cfg(test)]
mod tests;

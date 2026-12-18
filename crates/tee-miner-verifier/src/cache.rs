//! Authenticated collateral snapshots selected by an authorized contract caller.
//! Hash equality is a binding to caller state, not proof of origin on its own.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(feature = "snp")]
use crate::snp;
#[cfg(feature = "tdx")]
use crate::tdx;
#[cfg(any(feature = "snp", feature = "tdx"))]
use crate::{appraisal::AuthenticatedPlatform, finish_attestation};
use crate::{
    bounds, evidence, wire, CachedVerificationCall, Collateral, CollateralPreparationCall,
    EvidenceEnvelope, Platform, PreparedCollateral, ProviderPolicy, ReleaseLookup, ReleaseResolver,
    VerificationContext, VerificationPolicy, VerifiedTee, VerifyError, MAX_CACHE_BYTES,
    MAX_WIRE_BYTES,
};

const POLICY_DOMAIN: &[u8] = b"TEE_MINER_VERIFIER_POLICY_V1\0";
const COLLATERAL_DOMAIN: &[u8] = b"TEE_MINER_VERIFIER_COLLATERAL_INPUT_V1\0";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheEnvelope {
    v: u32,
    #[serde(with = "wire::hex32")]
    policy_hash: [u8; 32],
    #[serde(with = "wire::hex32")]
    collateral_hash: [u8; 32],
    verified_at: u64,
    expires_at: u64,
    backend: CachedBackend,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedBackend {
    platform: Platform,
    #[serde(with = "wire::base64_data")]
    data: Vec<u8>,
}

fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

fn typed_digest<T: Serialize>(domain: &[u8], value: &T) -> Result<[u8; 32], VerifyError> {
    let bytes = serde_json::to_vec(value).map_err(|_| VerifyError::MalformedInput)?;
    Ok(digest(domain, &bytes))
}

/// `TEE_Market.md` V4: `policy_hash` covers the policy fixed in the verifier
/// contract's code, with no admitted release (`releases` and `snp.uki` empty).
pub fn policy_hash(policy: &VerificationPolicy) -> Result<[u8; 32], VerifyError> {
    let mut fixed = policy.clone();
    fixed.releases.clear();
    fixed.snp.uki.clear();
    typed_digest(POLICY_DOMAIN, &fixed)
}

/// `TEE_Market.md` V4: the entry's key, `SHA-256(policy_hash || collateral_hash)`.
fn cache_key(envelope: &CacheEnvelope) -> [u8; 32] {
    Sha256::new()
        .chain_update(envelope.policy_hash)
        .chain_update(envelope.collateral_hash)
        .finalize()
        .into()
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn evidence_error(platform: Platform) -> VerifyError {
    match platform {
        Platform::Tdx => VerifyError::InvalidTdxEvidence,
        Platform::Snp => VerifyError::InvalidSnpEvidence,
        Platform::Nitro => VerifyError::InvalidNitroEvidence,
    }
}

/// Authenticate manufacturer material only. The carrier quote/report, miner
/// binding, release and provider are not admitted by this preparation result.
pub fn prepare_collateral(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    now_seconds: u64,
) -> Result<PreparedCollateral, VerifyError> {
    if evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::evidence_bounds(evidence)?;
    bounds::collateral_bounds(collateral)?;
    bounds::policy_bounds(policy)?;
    // `nitro` evidence has one full verification entry point and no cache.
    if let Collateral::Nitro(_) = collateral {
        return Err(VerifyError::UnsupportedEvidence);
    }
    prepare_dstack(evidence, collateral, policy, now_seconds)
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn prepare_dstack(
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    now_seconds: u64,
) -> Result<PreparedCollateral, VerifyError> {
    let decoded = evidence::decode_attestation(&evidence.attestation)?;
    let (platform, data, expires_at) = match (&decoded.platform, collateral) {
        #[cfg(feature = "tdx")]
        (evidence::DstackPlatform::Tdx { quote, .. }, Collateral::Tdx(material)) => {
            // V4: the entry keeps one machine's PCK, so its chain must be in
            // the hashed collateral to give that machine its own key.
            if material.pck_certificate_chain.is_none() {
                return Err(VerifyError::InvalidTdxEvidence);
            }
            let prepared = tdx::prepare_collateral(quote, material, &policy.tdx, now_seconds)?;
            (
                Platform::Tdx,
                tdx::encode_collateral_snapshot(&prepared)?,
                prepared.expires_at(),
            )
        }
        #[cfg(feature = "snp")]
        (evidence::DstackPlatform::Snp { .. }, Collateral::Snp(material)) => {
            let prepared = snp::prepare_collateral(material, &policy.snp, now_seconds)?;
            (
                Platform::Snp,
                snp::encode_collateral_snapshot(&prepared)?,
                prepared.expires_at(),
            )
        }
        _ => return Err(VerifyError::UnsupportedEvidence),
    };
    if now_seconds >= expires_at {
        return Err(evidence_error(platform));
    }
    bounds::at_most(data.len(), MAX_CACHE_BYTES)?;
    let envelope = CacheEnvelope {
        v: 1,
        policy_hash: policy_hash(policy)?,
        collateral_hash: typed_digest(COLLATERAL_DOMAIN, collateral)?,
        verified_at: now_seconds,
        expires_at,
        backend: CachedBackend { platform, data },
    };
    let cache = serde_json::to_vec(&envelope).map_err(|_| VerifyError::MalformedInput)?;
    bounds::at_most(cache.len(), MAX_CACHE_BYTES)?;
    Ok(PreparedCollateral {
        v: 1,
        cache_hash: cache_key(&envelope),
        cache,
        collateral_expires_at: expires_at,
    })
}

/// See `verify_dstack` in the crate root: the envelope is decoded first.
#[cfg(not(any(feature = "snp", feature = "tdx")))]
fn prepare_dstack(
    evidence: &EvidenceEnvelope,
    _: &Collateral,
    _: &VerificationPolicy,
    _: u64,
) -> Result<PreparedCollateral, VerifyError> {
    evidence::decode_attestation(&evidence.attestation)?;
    Err(VerifyError::UnsupportedEvidence)
}

/// Verify fresh evidence using an active cache entry and its key from
/// authenticated caller state. The caller separately authenticates policy,
/// chain and one-use nonce.
pub fn verify_attestation_cached(
    evidence: &EvidenceEnvelope,
    cache: &[u8],
    expected_cache_hash: &[u8; 32],
    policy: &VerificationPolicy,
    context: &VerificationContext,
) -> Result<VerifiedTee, VerifyError> {
    verify_attestation_cached_with_csp_id(evidence, cache, expected_cache_hash, policy, context)
        .map(|(verified, _)| verified)
}

/// `verify_attestation_cached` that also returns the authenticated `CSP_ID`
/// of a VLEK-signed SNP report, as `verify_attestation_with_csp_id` does.
pub fn verify_attestation_cached_with_csp_id(
    evidence: &EvidenceEnvelope,
    cache: &[u8],
    expected_cache_hash: &[u8; 32],
    policy: &VerificationPolicy,
    context: &VerificationContext,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    verify_cached_with_lookup(evidence, cache, expected_cache_hash, policy, context, None)
}

/// Cached verification with release entries resolved after authenticating the
/// report. The cache key and all other policy checks use the fixed policy.
pub fn verify_attestation_cached_with_release_lookup(
    evidence: &EvidenceEnvelope,
    cache: &[u8],
    expected_cache_hash: &[u8; 32],
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: &mut dyn FnMut(ReleaseLookup) -> Result<VerificationPolicy, VerifyError>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    verify_cached_with_lookup(
        evidence,
        cache,
        expected_cache_hash,
        policy,
        context,
        Some(lookup),
    )
}

fn verify_cached_with_lookup(
    evidence: &EvidenceEnvelope,
    cache: &[u8],
    expected_cache_hash: &[u8; 32],
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    if evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::at_most(cache.len(), MAX_CACHE_BYTES)?;
    bounds::evidence_bounds(evidence)?;
    bounds::policy_bounds(policy)?;
    let envelope: CacheEnvelope =
        serde_json::from_slice(cache).map_err(|_| VerifyError::MalformedInput)?;
    if envelope.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    // V4: the key does not hash these bytes; the caller stores them under it
    // from its own preparation. The entry must hold the key's preimage and
    // the hash of the current policy.
    if cache_key(&envelope) != *expected_cache_hash || envelope.policy_hash != policy_hash(policy)?
    {
        return Err(VerifyError::InvalidContext);
    }
    if matches!(
        policy.provider,
        ProviderPolicy::UnsupportedC | ProviderPolicy::UnsupportedDcea
    ) {
        return Err(VerifyError::UnsupportedEvidence);
    }
    if envelope.backend.platform == Platform::Nitro {
        return Err(VerifyError::UnsupportedEvidence);
    }
    verify_dstack_cached(evidence, &envelope, policy, context, lookup)
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn verify_dstack_cached(
    evidence: &EvidenceEnvelope,
    envelope: &CacheEnvelope,
    policy: &VerificationPolicy,
    context: &VerificationContext,
    lookup: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    let decoded = evidence::decode_attestation(&evidence.attestation)?;
    let compatible = matches!(
        (&decoded.platform, envelope.backend.platform),
        (evidence::DstackPlatform::Tdx { .. }, Platform::Tdx)
            | (evidence::DstackPlatform::Snp { .. }, Platform::Snp)
    );
    if !compatible {
        return Err(VerifyError::UnsupportedEvidence);
    }
    let platform_error = evidence_error(envelope.backend.platform);
    if context.now_seconds < envelope.verified_at || context.now_seconds >= envelope.expires_at {
        return Err(platform_error);
    }
    bounds::at_most(envelope.backend.data.len(), MAX_CACHE_BYTES)?;
    let authenticated = match &decoded.platform {
        #[cfg(feature = "tdx")]
        evidence::DstackPlatform::Tdx { quote, .. } => {
            let prepared = tdx::restore_collateral_snapshot(
                &envelope.backend.data,
                &policy.tdx,
                context.now_seconds,
            )?;
            if prepared.verified_at() != envelope.verified_at
                || prepared.expires_at() != envelope.expires_at
            {
                return Err(platform_error);
            }
            AuthenticatedPlatform::Tdx(tdx::verify_quote_cached(
                quote,
                &prepared,
                &policy.tdx,
                &policy.tcb,
                context.now_seconds,
            )?)
        }
        #[cfg(feature = "snp")]
        evidence::DstackPlatform::Snp { report, .. } => {
            let prepared = snp::restore_collateral_snapshot(
                &envelope.backend.data,
                &policy.snp,
                context.now_seconds,
            )?;
            if prepared.verified_at() != envelope.verified_at
                || prepared.expires_at() != envelope.expires_at
            {
                return Err(platform_error);
            }
            AuthenticatedPlatform::Snp(snp::verify_quote_cached(
                report,
                &prepared,
                &policy.snp,
                context.now_seconds,
                !decoded.uki,
            )?)
        }
        #[cfg(not(all(feature = "snp", feature = "tdx")))]
        _ => return Err(VerifyError::UnsupportedEvidence),
    };
    finish_attestation(evidence, &decoded, &authenticated, policy, context, lookup)
}

/// See `verify_dstack` in the crate root: the envelope is decoded first.
#[cfg(not(any(feature = "snp", feature = "tdx")))]
fn verify_dstack_cached(
    evidence: &EvidenceEnvelope,
    _: &CacheEnvelope,
    _: &VerificationPolicy,
    _: &VerificationContext,
    _: Option<&mut ReleaseResolver<'_>>,
) -> Result<(VerifiedTee, Option<String>), VerifyError> {
    evidence::decode_attestation(&evidence.attestation)?;
    Err(VerifyError::UnsupportedEvidence)
}

pub fn decode_preparation_call(bytes: &[u8]) -> Result<CollateralPreparationCall, VerifyError> {
    bounds::at_most(bytes.len(), MAX_WIRE_BYTES)?;
    let call: CollateralPreparationCall =
        serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedInput)?;
    if call.v != 1 || call.submission.v != 1 || call.submission.evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::evidence_bounds(&call.submission.evidence)?;
    bounds::collateral_bounds(&call.submission.collateral)?;
    bounds::policy_bounds(&call.policy)?;
    Ok(call)
}

pub fn prepare_call(
    call: &CollateralPreparationCall,
    now_seconds: u64,
) -> Result<PreparedCollateral, VerifyError> {
    if call.v != 1 || call.submission.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    prepare_collateral(
        &call.submission.evidence,
        &call.submission.collateral,
        &call.policy,
        now_seconds,
    )
}

pub fn decode_cached_call(bytes: &[u8]) -> Result<CachedVerificationCall, VerifyError> {
    bounds::at_most(bytes.len(), MAX_WIRE_BYTES)?;
    let call: CachedVerificationCall =
        serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedInput)?;
    if call.v != 1 || call.evidence.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    bounds::at_most(call.cache.len(), MAX_CACHE_BYTES)?;
    bounds::evidence_bounds(&call.evidence)?;
    bounds::policy_bounds(&call.policy)?;
    Ok(call)
}

pub fn verify_cached_call(
    call: &CachedVerificationCall,
    now_seconds: u64,
) -> Result<VerifiedTee, VerifyError> {
    if call.v != 1 {
        return Err(VerifyError::UnsupportedEvidence);
    }
    verify_attestation_cached(
        &call.evidence,
        &call.cache,
        &call.expected_cache_hash,
        &call.policy,
        &VerificationContext {
            now_seconds,
            expected_nonce: call.expected_nonce,
        },
    )
}

pub fn encode_preparation_result(result: Result<PreparedCollateral, VerifyError>) -> Vec<u8> {
    #[derive(Serialize)]
    struct Success {
        v: u8,
        ok: bool,
        prepared: PreparedCollateral,
    }
    #[derive(Serialize)]
    struct Failure {
        v: u8,
        ok: bool,
        error: VerifyError,
    }
    let result = result.and_then(|prepared| {
        if prepared.v != 1 {
            return Err(VerifyError::UnsupportedEvidence);
        }
        bounds::at_most(prepared.cache.len(), MAX_CACHE_BYTES)?;
        Ok(prepared)
    });
    match result {
        Ok(prepared) => serde_json::to_vec(&Success {
            v: 1,
            ok: true,
            prepared,
        }),
        Err(error) => serde_json::to_vec(&Failure {
            v: 1,
            ok: false,
            error,
        }),
    }
    .expect("bounded verifier result serializes")
}

//! X6.1: the exact evidence profiles that this measured release admits, with
//! their immutable openings and the appraiser that each opening configures.

use crate::{TinfoilPolicy, Trust};
use sandbox_records::protected::{
    AdmittedProfile, Appraisal, AppraisalError, EvidenceProfile, ProfileOpenings, VerifiedEvidence,
    PACKAGE_BOUND,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use tee_miner_verifier::VerificationPolicy;

/// SHA-256 of ASCII `tee-miner/provider/tinfoil-router/v1`: the measured
/// Tinfoil router adapter of this release.
pub const TINFOIL_PLUGIN_RELEASE_ID: [u8; 32] = [
    0x20, 0x20, 0xa1, 0xd0, 0xbc, 0x6d, 0xd7, 0xee, 0x92, 0xc5, 0x08, 0xf6, 0x38, 0x06, 0xbf, 0xde,
    0x68, 0x71, 0x90, 0xdf, 0x98, 0xbe, 0x84, 0x9e, 0x4d, 0x0f, 0x9b, 0xca, 0xde, 0x25, 0x8b, 0x9c,
];

const TINFOIL_ENDPOINT: &str = "https://inference.tinfoil.sh/v1";
const TINFOIL_MODEL: &str = "gpt-oss-120b";

const TINFOIL: ProfileOpenings = ProfileOpenings {
    evidence_schema: include_bytes!("../profiles/tinfoil/evidence_schema.txt"),
    receipt_schema: include_bytes!("../profiles/tinfoil/receipt_schema.txt"),
    policy: include_bytes!("../profiles/tinfoil/policy.json"),
    trust_roots: include_bytes!("../profiles/tinfoil/sigstore_trusted_root.json"),
    protected_stages: include_bytes!("../profiles/tinfoil/protected_stages.txt"),
    model_scope: include_bytes!("../profiles/tinfoil/model_scope.txt"),
    connection_binding: include_bytes!("../profiles/tinfoil/connection_binding.txt"),
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TinfoilOpening {
    repository: String,
    artifact_sha256: String,
    model_project: String,
    snp: VerificationPolicy,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn profile(provider: &str, model: &str, release: [u8; 32], o: &ProfileOpenings) -> EvidenceProfile {
    EvidenceProfile {
        provider: provider.to_owned(),
        model: model.to_owned(),
        plugin_release_id: release,
        evidence_schema_sha256: digest(o.evidence_schema),
        receipt_schema_sha256: digest(o.receipt_schema),
        policy_sha256: digest(o.policy),
        trust_roots_sha256: digest(o.trust_roots),
        protected_stages_sha256: digest(o.protected_stages),
        model_scope_sha256: digest(o.model_scope),
        connection_binding_sha256: digest(o.connection_binding),
    }
}

/// Opens the trust of an authenticated Tinfoil profile and appraises.
pub(crate) fn appraise_tinfoil_profile(
    appraisal: &Appraisal<'_>,
) -> Result<VerifiedEvidence, AppraisalError> {
    let opening: TinfoilOpening =
        serde_json::from_slice(appraisal.openings.policy).map_err(|_| AppraisalError::Profile)?;
    let roots: Value = serde_json::from_slice(appraisal.openings.trust_roots)
        .map_err(|_| AppraisalError::Profile)?;
    let artifact: [u8; 32] = hex::decode(&opening.artifact_sha256)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(AppraisalError::Profile)?;
    let policy = TinfoilPolicy {
        endpoint: &appraisal.profile.provider,
        model: &appraisal.profile.model,
        model_project: &opening.model_project,
        snp: &opening.snp,
        repository: &opening.repository,
        artifact_sha256: &artifact,
        sigstore_roots: &roots,
    };
    sandbox_records::x6_provider_appraise!(
        tee_confidential_verify,
        appraise_tinfoil,
        appraisal,
        |_: &Appraisal<'_>| Ok::<_, AppraisalError>(Trust::Tinfoil(&policy))
    )
}

/// Exact X6.1 openings compiled with the release's appraisers.
pub static RELEASE_PROFILES: LazyLock<Vec<AdmittedProfile>> = LazyLock::new(|| {
    vec![AdmittedProfile {
        profile: profile(
            TINFOIL_ENDPOINT,
            TINFOIL_MODEL,
            TINFOIL_PLUGIN_RELEASE_ID,
            &TINFOIL,
        ),
        openings: TINFOIL,
        source_snapshot: None,
        evidence: appraise_tinfoil_profile,
        receipt: None,
        package_bytes: PACKAGE_BOUND,
    }]
});

/// The one admitted profile of the exact endpoint and model, if any.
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

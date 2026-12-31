//! X6.1: the evidence profile that this measured release admits for a whole
//! domain, with its immutable openings and the appraiser that they configure.
//! The exact profile of a model is the domain's with the model filled in, so
//! seller, core and buyer compute the same digest without a list of models.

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
/// Tinfoil router adapter of this release. The profile digest names the code
/// by nothing else, so a corrected check or route takes a new name, or K3
/// retires the older releases.
pub const TINFOIL_PLUGIN_RELEASE_ID: [u8; 32] = [
    0x20, 0x20, 0xa1, 0xd0, 0xbc, 0x6d, 0xd7, 0xee, 0x92, 0xc5, 0x08, 0xf6, 0x38, 0x06, 0xbf, 0xde,
    0x68, 0x71, 0x90, 0xdf, 0x98, 0xbe, 0x84, 0x9e, 0x4d, 0x0f, 0x9b, 0xca, 0xde, 0x25, 0x8b, 0x9c,
];

/// The measured router of the domain, for every model that it serves.
const TINFOIL_ENDPOINT: &str = "https://inference.tinfoil.sh/v1";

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
    snp: VerificationPolicy,
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Opens the trust of an authenticated Tinfoil profile and appraises.
pub(crate) fn appraise_tinfoil_profile(
    appraisal: &Appraisal<'_>,
) -> Result<VerifiedEvidence, AppraisalError> {
    let opening: TinfoilOpening =
        serde_json::from_slice(appraisal.openings.policy).map_err(|_| AppraisalError::Profile)?;
    let roots: Value = serde_json::from_slice(appraisal.openings.trust_roots)
        .map_err(|_| AppraisalError::Profile)?;
    let policy = TinfoilPolicy {
        endpoint: &appraisal.profile.provider,
        model: &appraisal.profile.model,
        snp: &opening.snp,
        repository: &opening.repository,
        sigstore_roots: &roots,
    };
    sandbox_records::x6_provider_appraise!(
        tee_confidential_verify,
        appraise_tinfoil,
        appraisal,
        |_: &Appraisal<'_>| Ok::<_, AppraisalError>(Trust::Tinfoil(&policy))
    )
}

/// The domain's profile, without a model.
static TINFOIL_PROFILE: LazyLock<AdmittedProfile> = LazyLock::new(|| AdmittedProfile {
    profile: EvidenceProfile {
        provider: TINFOIL_ENDPOINT.to_owned(),
        model: String::new(),
        plugin_release_id: TINFOIL_PLUGIN_RELEASE_ID,
        evidence_schema_sha256: digest(TINFOIL.evidence_schema),
        receipt_schema_sha256: digest(TINFOIL.receipt_schema),
        policy_sha256: digest(TINFOIL.policy),
        trust_roots_sha256: digest(TINFOIL.trust_roots),
        protected_stages_sha256: digest(TINFOIL.protected_stages),
        model_scope_sha256: digest(TINFOIL.model_scope),
        connection_binding_sha256: digest(TINFOIL.connection_binding),
    },
    openings: TINFOIL,
    evidence: appraise_tinfoil_profile,
    receipt: None,
    package_bytes: PACKAGE_BOUND,
});

/// The exact profile of `model` on the exact endpoint of an admitted domain.
/// Only the evidence says whether the domain serves the model in an enclave.
pub fn release_profile(provider: &str, model: &str) -> Option<AdmittedProfile> {
    (provider == TINFOIL_ENDPOINT).then(|| {
        let mut admitted = TINFOIL_PROFILE.clone();
        admitted.profile.model = model.to_owned();
        admitted
    })
}

/// The measured adapter that serves the exact endpoint of an admitted domain.
pub fn release_plugin(provider: &str) -> Option<[u8; 32]> {
    (provider == TINFOIL_ENDPOINT).then_some(TINFOIL_PLUGIN_RELEASE_ID)
}

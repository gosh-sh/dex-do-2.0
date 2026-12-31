//! X6, X6.1: the release's admitted Tinfoil router profile appraises the
//! genuine router capture through the release bridge for each binding.

use sandbox_records::protected::{
    AppraisalError, AppraisalTime, EvidenceBinding, Qualification, QualificationAnswer,
};
use sandbox_records::Record as _;
use sha2::{Digest, Sha256};

const FIXTURES: &str = "../tee-confidential-verify/tests/fixtures/tinfoil-router-v3/";
pub(super) const ENDPOINT: &str = "https://inference.tinfoil.sh/v1";
pub(super) const MODEL: &str = "gpt-oss-120b";
/// The recorded challenge and capture time of the genuine fixture.
const NONCE: &str = "3391921916b7d120235c4e80c9be294eef9acbf0a6c9141be5e815f48194862c";
pub(super) const CAPTURED_AT: u64 = 1_797_883_081;

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join(name);
    std::fs::read(path).unwrap()
}

fn challenge() -> [u8; 32] {
    hex::decode(NONCE).unwrap().try_into().unwrap()
}

pub(super) fn evidence() -> Vec<u8> {
    tee_confidential_verify::encode_tinfoil_capture(
        &challenge(),
        &fixture("leaf.der"),
        &fixture("attestation.json"),
        &fixture("proxy.json"),
    )
    .unwrap()
}

fn at(chain_time: u64) -> AppraisalTime {
    AppraisalTime {
        chain_time,
        policy_selection: [0x27; 32],
        policy_effective_at: 20,
        release_id: [0x55; 32],
        measurements_sha256: [0x56; 32],
    }
}

fn session() -> [u8; 32] {
    let descriptor = tee_confidential_verify::tinfoil_session_descriptor(&evidence()).unwrap();
    Sha256::digest(descriptor).into()
}

/// X6, X6.1: the release certifies the domain. The profile of a model is the
/// domain's with the model filled in, also for a model that no text of this
/// release names, and every other endpoint has none.
#[test]
fn the_release_admits_the_tinfoil_router_for_every_model() {
    use tee_confidential_verify::{release_plugin, release_profile, TINFOIL_PLUGIN_RELEASE_ID};

    assert_eq!(release_plugin(ENDPOINT), Some(TINFOIL_PLUGIN_RELEASE_ID));
    let known = release_profile(ENDPOINT, MODEL).unwrap();
    assert_eq!(known.profile.plugin_release_id, TINFOIL_PLUGIN_RELEASE_ID);
    assert!(known.receipt.is_none());
    let new = release_profile(ENDPOINT, "a-model-of-tomorrow").unwrap();
    assert!(new.openings.matches(&new.profile));
    assert_ne!(new.profile.sha256(), known.profile.sha256());
    let mut renamed = new.profile.clone();
    renamed.model = MODEL.to_owned();
    assert_eq!(renamed, known.profile);
    for other in [
        "https://inference.tinfoil.sh",
        "https://inference.tinfoil.sh/v1/",
        "https://inference-gateway.tinfoil.sh/v1",
    ] {
        assert!(release_profile(other, MODEL).is_none());
        assert_eq!(release_plugin(other), None);
    }
}

/// The listing appraisal of the buyer and seller verifies the original evidence.
#[test]
fn listing_binding_verifies_the_genuine_capture() {
    let profile = tee_confidential_verify::release_profile(ENDPOINT, MODEL).unwrap();
    let verified = profile
        .appraise(at(CAPTURED_AT), &evidence(), EvidenceBinding::Listing)
        .unwrap();
    assert_eq!(verified.session_sha256, session());
    // X6: the upstream live key is the TLS key of the pinned connection.
    let der = fixture("leaf.der");
    let (_, leaf) = x509_parser::parse_x509_certificate(&der).unwrap();
    let spki = Sha256::digest(leaf.public_key().raw);
    assert_eq!(verified.upstream_key, spki.to_vec());
}

/// The buyer's qualification appraisal checks its own challenge and the
/// core-signed session digest.
#[test]
fn qualification_binding_checks_challenge_and_session() {
    let profile = tee_confidential_verify::release_profile(ENDPOINT, MODEL).unwrap();
    let evidence = evidence();
    let answer = |session: [u8; 32], challenge: [u8; 32]| QualificationAnswer {
        binding: Qualification {
            network: [1; 32],
            deal: [2; 64],
            book: [4; 64],
            seller_wallet: [6; 64],
            provider: ENDPOINT.to_owned(),
            model: MODEL.to_owned(),
            registration_sha256: [7; 32],
            seller_tls_spki_sha256: [8; 32],
            seller_connection_sha256: [9; 32],
            tee_profile_sha256: profile.profile.sha256(),
            upstream_session_sha256: session,
            evidence_sha256: Sha256::digest(&evidence).into(),
            challenge,
        },
        evidence: evidence.clone(),
        signature: [0; 64],
    };
    let challenge = challenge();
    assert!(answer(session(), challenge)
        .appraise(&profile, at(CAPTURED_AT), &challenge)
        .is_ok());
    assert_eq!(
        answer([5; 32], challenge).appraise(&profile, at(CAPTURED_AT), &challenge),
        Err(AppraisalError::Session)
    );
    assert_eq!(
        answer(session(), [3; 32]).appraise(&profile, at(CAPTURED_AT), &[3; 32]),
        Err(AppraisalError::Challenge)
    );
}

/// The core's live binding is the actual peer at the profile's exact origin.
#[test]
fn live_binding_checks_the_actual_origin_and_peer() {
    let profile = tee_confidential_verify::release_profile(ENDPOINT, MODEL).unwrap();
    let evidence = evidence();
    let leaf = fixture("leaf.der");
    let challenge = challenge();
    let descriptor = tee_confidential_verify::tinfoil_session_descriptor(&evidence).unwrap();
    let live = |peer_origin, peer_certificate, session_descriptor| EvidenceBinding::Live {
        challenge: &challenge,
        peer_origin,
        peer_certificate,
        exporter: &[7; 32],
        session_descriptor,
    };
    let time = at(CAPTURED_AT);
    let origin = "https://inference.tinfoil.sh";
    assert!(profile
        .appraise(time, &evidence, live(origin, &leaf, &descriptor))
        .is_ok());
    assert_eq!(
        profile.appraise(
            time,
            &evidence,
            live("https://other.example", &leaf, &descriptor)
        ),
        Err(AppraisalError::Endpoint)
    );
    assert_eq!(
        profile.appraise(time, &evidence, live(origin, b"other", &descriptor)),
        Err(AppraisalError::Certificate)
    );
    assert_eq!(
        profile.appraise(time, &evidence, live(origin, &leaf, b"other session")),
        Err(AppraisalError::Session)
    );
}

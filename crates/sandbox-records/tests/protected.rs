//! X6, X6.1: what every admitted profile checks besides its own evidence check, for any adapter.

use sandbox_records::{
    crypto::sha256,
    protected::{
        AdmittedProfile, Appraisal, AppraisalError, AppraisalTime, EvidenceBinding,
        EvidenceProfile, ProfileOpenings, Qualification, QualificationAnswer, VerifiedEvidence,
    },
    Record,
};

const NOW: u64 = 100;
const OPENINGS: ProfileOpenings = ProfileOpenings {
    evidence_schema: b"evidence schema",
    receipt_schema: b"receipt schema",
    policy: b"policy",
    trust_roots: b"trust roots",
    protected_stages: b"protected stages",
    model_scope: b"model scope",
    connection_binding: b"connection binding",
};

/// Stands for the check of an adapter: the evidence says what is wrong with its facts.
fn check(appraisal: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
    let mut facts = VerifiedEvidence {
        session_sha256: sha256(b"session"),
        instance_sha256: [2; 32],
        upstream_key: vec![3; 32],
        receipt_key: Some(vec![4; 32]),
        valid_until: NOW + 1,
    };
    match appraisal.evidence {
        b"ended" => facts.valid_until = NOW,
        b"no key" => facts.upstream_key.clear(),
        b"no receipt key" => facts.receipt_key = None,
        b"empty receipt key" => facts.receipt_key = Some(Vec::new()),
        _ => {}
    }
    Ok(facts)
}

fn admitted() -> AdmittedProfile {
    AdmittedProfile {
        profile: EvidenceProfile {
            provider: "https://provider.example/v1".into(),
            model: "model".into(),
            plugin_release_id: [7; 32],
            evidence_schema_sha256: sha256(OPENINGS.evidence_schema),
            receipt_schema_sha256: sha256(OPENINGS.receipt_schema),
            policy_sha256: sha256(OPENINGS.policy),
            trust_roots_sha256: sha256(OPENINGS.trust_roots),
            protected_stages_sha256: sha256(OPENINGS.protected_stages),
            model_scope_sha256: sha256(OPENINGS.model_scope),
            connection_binding_sha256: sha256(OPENINGS.connection_binding),
        },
        openings: OPENINGS,
        evidence: check,
        receipt: Some(|_, _| true),
        package_bytes: 64,
    }
}

const TIME: AppraisalTime = AppraisalTime {
    chain_time: NOW,
    policy_selection: [1; 32],
    policy_effective_at: 1,
    release_id: [2; 32],
    measurements_sha256: [3; 32],
};

fn appraised(
    admitted: &AdmittedProfile,
    evidence: &[u8],
    binding: EvidenceBinding<'_>,
) -> Result<u64, AppraisalError> {
    admitted
        .appraise(TIME, evidence, binding)
        .map(|facts| facts.valid_until)
}

#[test]
fn only_the_facts_of_the_profile_and_the_session_are_accepted() {
    let live = |session_descriptor| EvidenceBinding::Live {
        challenge: &[5; 32],
        peer_origin: "https://provider.example",
        peer_certificate: &[6],
        exporter: &[7; 32],
        session_descriptor,
    };
    let qualification = |session_sha256| EvidenceBinding::Qualification {
        challenge: &[5; 32],
        session_sha256,
    };
    let (own, session) = (admitted(), sha256(b"session"));
    for binding in [
        EvidenceBinding::Listing,
        live(b"session"),
        qualification(&session),
    ] {
        assert_eq!(appraised(&own, b"genuine", binding), Ok(NOW + 1));
    }
    for binding in [live(b"other"), qualification(&[8; 32])] {
        assert_eq!(
            appraised(&own, b"genuine", binding),
            Err(AppraisalError::Session)
        );
    }

    // Half of the package is the limit of the evidence.
    assert!(appraised(&own, &[1; 32], EvidenceBinding::Listing).is_ok());
    let cases: [(&[u8], AppraisalError); 6] = [
        (b"", AppraisalError::Evidence),
        (&[1; 33], AppraisalError::Evidence),
        (b"ended", AppraisalError::Collateral),
        (b"no key", AppraisalError::Key),
        (b"no receipt key", AppraisalError::Key),
        (b"empty receipt key", AppraisalError::Key),
    ];
    for (evidence, refused) in cases {
        assert_eq!(
            appraised(&own, evidence, EvidenceBinding::Listing),
            Err(refused)
        );
    }
    let mut unpromised = admitted();
    unpromised.receipt = None;
    assert!(appraised(&unpromised, b"no receipt key", EvidenceBinding::Listing).is_ok());
}

#[test]
fn a_changed_opening_is_neither_matched_nor_appraised() {
    let changes: [fn(&mut ProfileOpenings); 7] = [
        |openings| openings.evidence_schema = b"other",
        |openings| openings.receipt_schema = b"other",
        |openings| openings.policy = b"other",
        |openings| openings.trust_roots = b"other",
        |openings| openings.protected_stages = b"other",
        |openings| openings.model_scope = b"other",
        |openings| openings.connection_binding = b"other",
    ];
    let own = admitted();
    let digest = own.profile.sha256();
    let matches =
        |one: &AdmittedProfile, digest| one.matches("https://provider.example/v1", "model", digest);
    assert!(matches(&own, &digest));
    assert!(!matches(&own, &[9; 32]));
    for (at, change) in changes.into_iter().enumerate() {
        let mut changed = own.clone();
        change(&mut changed.openings);
        assert!(!matches(&changed, &digest), "{at}");
        let refused = appraised(&changed, b"genuine", EvidenceBinding::Listing);
        assert_eq!(refused, Err(AppraisalError::Profile), "{at}");
    }
}

/// A profile matches only its own names and digest, and an answer is appraised only under the
/// profile, the challenge and the evidence that its signed binding names.
#[test]
fn an_answer_is_appraised_only_under_its_own_names_and_hashes() {
    let own = admitted();
    let digest = own.profile.sha256();
    assert!(!own.matches("https://other.example/v1", "model", &digest));
    assert!(!own.matches("https://provider.example/v1", "other", &digest));
    let answer = |change: fn(&mut Qualification)| {
        let mut binding = Qualification {
            network: [1; 32],
            deal: [2; 64],
            book: [3; 64],
            seller_wallet: [4; 64],
            provider: own.profile.provider.clone(),
            model: own.profile.model.clone(),
            registration_sha256: [5; 32],
            seller_tls_spki_sha256: [6; 32],
            seller_connection_sha256: [7; 32],
            tee_profile_sha256: digest,
            upstream_session_sha256: sha256(b"session"),
            evidence_sha256: sha256(b"genuine"),
            challenge: [5; 32],
        };
        change(&mut binding);
        let answer = QualificationAnswer {
            binding,
            evidence: b"genuine".to_vec(),
            signature: [0; 64],
        };
        answer
            .appraise(&own, TIME, &[5; 32])
            .map(|facts| facts.valid_until)
    };
    assert_eq!(answer(|_| ()), Ok(NOW + 1));
    type Change = fn(&mut Qualification);
    let cases: [(Change, AppraisalError); 6] = [
        (
            |q| q.provider = "https://other.example/v1".into(),
            AppraisalError::Profile,
        ),
        (|q| q.model = "other".into(), AppraisalError::Profile),
        (|q| q.tee_profile_sha256 = [9; 32], AppraisalError::Profile),
        (|q| q.challenge = [9; 32], AppraisalError::Challenge),
        (|q| q.evidence_sha256 = [9; 32], AppraisalError::Evidence),
        (
            |q| q.upstream_session_sha256 = [9; 32],
            AppraisalError::Session,
        ),
    ];
    for (change, refused) in cases {
        assert_eq!(answer(change), Err(refused));
    }
}

//! X6, X6.1: the release bridge drives the actual reusable provider appraiser for each binding.
//! The genuine Tinfoil router capture is a real signed negative: its signed SNP measurement
//! differs from the signed Sigstore release, so no binding yields verified evidence.

use sandbox_records::protected::{
    AdmittedProfile, Appraisal, AppraisalError, AppraisalTime, EvidenceBinding, EvidenceProfile,
    ProfileOpenings, Qualification, QualificationAnswer, VerifiedEvidence, PACKAGE_BOUND,
};
use sandbox_records::Record as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use tee_confidential_verify::{
    CaptureRoute, TinfoilHardware, TinfoilPolicy, TinfoilRelease, Trust,
};
use tee_miner_verifier::{
    ProviderPolicy, SnpCollateral, SnpKeyType, SnpPlatformPolicy, SnpPolicy, SnpProduct, SnpTcb,
    TcbPolicy, TdxPolicy, VerificationPolicy,
};

const FIXTURES: &str = "../tee-confidential-verify/tests/fixtures/";
const ENDPOINT: &str = "https://inference.tinfoil.sh";
/// The genuine capture's time and a time inside the supplied AMD CRL's validity.
const CAPTURED_AT: u64 = 1_792_500_345;
const CRL_APPRAISED_AT: u64 = 1_796_083_200;
/// The approved release artifact of the genuine Sigstore bundle.
const ARTIFACT: &str = "adc71cdb94b8762993777156f3290463f3a8ee2ea42665289a83d502cdf69d76";
/// The SNP measurement signed in the genuine router report.
const REPORT_MEASUREMENT: &str = "ee157fe3d1732da3089c4fafc09e556bc28bd8d6f2a5a499ff39971f619b9c339fcccfab1989513c42f2cb0b5a8d2ff3";
const CAPTURE_FIELDS: [&str; 10] = [
    "schema",
    "provider",
    "route_id",
    "evidence_family",
    "requested_model",
    "policy_digest",
    "evidence_endpoint",
    "live_tls_spki_sha256",
    "live_tls_leaf_certificate_der_base64",
    "raw_attestation_body_base64",
];

fn fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join(name);
    std::fs::read(path).unwrap()
}

fn json(name: &str) -> &'static Value {
    Box::leak(Box::new(serde_json::from_slice(&fixture(name)).unwrap()))
}

fn leak(text: &str) -> &'static str {
    Box::leak(text.to_owned().into_boxed_str())
}

fn capture() -> &'static Value {
    static CAPTURE: OnceLock<&'static Value> = OnceLock::new();
    CAPTURE.get_or_init(|| json("tinfoil-live-capture.json"))
}

/// The capture's exact canonical compact bytes in the appraiser's field order.
fn evidence() -> Vec<u8> {
    let capture = capture();
    assert_eq!(capture.as_object().unwrap().len(), CAPTURE_FIELDS.len());
    let fields: Vec<String> = CAPTURE_FIELDS
        .iter()
        .map(|key| format!("{}:{}", Value::from(*key), capture[*key]))
        .collect();
    format!("{{{}}}", fields.join(",")).into_bytes()
}

fn leaf() -> Vec<u8> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD
        .decode(
            capture()["live_tls_leaf_certificate_der_base64"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
}

fn platform(ark: &[u8]) -> VerificationPolicy {
    let floor = SnpTcb {
        fmc: None,
        bootloader: 10,
        tee: 0,
        snp: 0x17,
        microcode: 0x54,
    };
    VerificationPolicy {
        releases: Vec::new(),
        tdx: TdxPolicy {
            root_ca_der: Vec::new(),
            modules: Vec::new(),
            xfam: Vec::new(),
            mr_config_ids: Vec::new(),
            mr_owners: Vec::new(),
            mr_owner_configs: Vec::new(),
            min_tcb_evaluation_data_number: 0,
        },
        snp: SnpPolicy {
            platforms: vec![SnpPlatformPolicy {
                product: SnpProduct::Genoa,
                stepping: Some(1),
                key_type: SnpKeyType::Vcek,
                ark_sha256: Sha256::digest(ark).into(),
                allowed_report_versions: vec![3],
                vmpl: 0,
                min_reported_tcb: floor,
                up_to_date_tcb: Some(floor),
                required_current_mit_vector: 0,
                required_launch_mit_vector: 0,
                required_platform_info: 0x27,
                guest_policy: Some(0x0003_0000),
            }],
            uki: Vec::new(),
        },
        tcb: TcbPolicy { rules: Vec::new() },
        provider: ProviderPolicy::A,
        nitro: None,
    }
}

/// The trust a release would open from its admitted profile: genuine AMD Genoa roots and CRL,
/// the report's own measurement and the genuine signed Sigstore release with its roots.
fn tinfoil_policy() -> &'static TinfoilPolicy<'static> {
    static POLICY: OnceLock<TinfoilPolicy<'static>> = OnceLock::new();
    POLICY.get_or_init(|| {
        let collateral = SnpCollateral {
            ark_der: fixture("genoa-ark.der"),
            intermediate_der: fixture("genoa-ask.der"),
            vek_der: fixture("tinfoil-vcek.der"),
            crls_der: vec![fixture("genoa-crl.der")],
        };
        let measurement: [u8; 48] = hex::decode(REPORT_MEASUREMENT).unwrap().try_into().unwrap();
        let artifact: [u8; 32] = hex::decode(ARTIFACT).unwrap().try_into().unwrap();
        let capture = capture();
        let field = |key: &str| leak(capture[key].as_str().unwrap());
        TinfoilPolicy {
            route: CaptureRoute {
                endpoint: ENDPOINT,
                model: field("requested_model"),
                evidence_endpoint: field("evidence_endpoint"),
                route_id: field("route_id"),
                policy_digest: field("policy_digest"),
            },
            hardware: TinfoilHardware::GenoaSnp {
                policy: Box::leak(Box::new(platform(&collateral.ark_der))),
                collateral: Box::leak(Box::new(collateral)),
                measurement: Box::leak(Box::new(measurement)),
            },
            release: TinfoilRelease {
                repository: "tinfoilsh/confidential-model-router",
                artifact_sha256: Box::leak(Box::new(artifact)),
                sigstore_bundle: json("sigstore_bundle_fixture.json"),
                sigstore_roots: json("sigstore_trusted_root.json"),
            },
        }
    })
}

fn appraise_tinfoil(a: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
    sandbox_records::x6_provider_appraise!(
        tee_confidential_verify,
        appraise_tinfoil,
        a,
        |_: &Appraisal<'_>| Ok::<_, AppraisalError>(Trust::Tinfoil(tinfoil_policy()))
    )
}

fn admitted() -> AdmittedProfile {
    let opening = b"tinfoil fixture";
    let digest: [u8; 32] = Sha256::digest(opening).into();
    AdmittedProfile {
        profile: EvidenceProfile {
            provider: ENDPOINT.to_owned(),
            model: capture()["requested_model"].as_str().unwrap().to_owned(),
            plugin_release_id: [0x41; 32],
            evidence_schema_sha256: digest,
            receipt_schema_sha256: digest,
            policy_sha256: digest,
            trust_roots_sha256: digest,
            protected_stages_sha256: digest,
            model_scope_sha256: digest,
            connection_binding_sha256: digest,
        },
        openings: ProfileOpenings {
            evidence_schema: opening,
            receipt_schema: opening,
            policy: opening,
            trust_roots: opening,
            protected_stages: opening,
            model_scope: opening,
            connection_binding: opening,
        },
        source_snapshot: None,
        evidence: appraise_tinfoil,
        receipt: None,
        package_bytes: PACKAGE_BOUND,
    }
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

/// The buyer's and seller's listing appraisal reaches the actual appraiser: the genuine report's
/// hardware collateral is checked at the P13 time, then its signed measurement is refused.
#[test]
fn listing_binding_reaches_the_actual_appraiser() {
    let profile = admitted();
    let evidence = evidence();
    assert_eq!(
        profile.appraise(at(CRL_APPRAISED_AT), &evidence, EvidenceBinding::Listing),
        Err(AppraisalError::Measurement)
    );
    // The supplied AMD CRL is not yet valid at the capture time.
    assert_eq!(
        profile.appraise(at(CAPTURED_AT), &evidence, EvidenceBinding::Listing),
        Err(AppraisalError::Evidence)
    );
}

/// The buyer's qualification appraisal reaches the actual appraiser with its own challenge and
/// the core-signed session digest, never as a live connection.
#[test]
fn qualification_binding_reaches_the_actual_appraiser() {
    let profile = admitted();
    let evidence = evidence();
    let challenge = [3; 32];
    let answer = QualificationAnswer {
        binding: Qualification {
            network: [1; 32],
            deal: [2; 64],
            book: [4; 64],
            seller_wallet: [6; 64],
            provider: profile.profile.provider.clone(),
            model: profile.profile.model.clone(),
            registration_sha256: [7; 32],
            seller_tls_spki_sha256: [8; 32],
            seller_connection_sha256: [9; 32],
            tee_profile_sha256: profile.profile.sha256(),
            upstream_session_sha256: [5; 32],
            evidence_sha256: Sha256::digest(&evidence).into(),
            challenge,
        },
        evidence,
        signature: [0; 64],
    };
    assert_eq!(
        answer.appraise(&profile, at(CRL_APPRAISED_AT), &challenge),
        Err(AppraisalError::Measurement)
    );
    assert_eq!(
        answer.appraise(&profile, at(CAPTURED_AT), &challenge),
        Err(AppraisalError::Evidence)
    );
}

/// The core's live binding is the actual peer at the profile's exact origin.
#[test]
fn live_binding_checks_the_actual_origin_and_peer() {
    let profile = admitted();
    let evidence = evidence();
    let leaf = leaf();
    let live = |peer_origin, peer_certificate| EvidenceBinding::Live {
        challenge: &[3; 32],
        peer_origin,
        peer_certificate,
        exporter: &[7; 32],
        session_descriptor: b"session",
    };
    let time = at(CRL_APPRAISED_AT);
    assert_eq!(
        profile.appraise(time, &evidence, live(ENDPOINT, &leaf)),
        Err(AppraisalError::Measurement)
    );
    assert_eq!(
        profile.appraise(time, &evidence, live("https://other.example", &leaf)),
        Err(AppraisalError::Endpoint)
    );
    assert_eq!(
        profile.appraise(time, &evidence, live(ENDPOINT, b"other")),
        Err(AppraisalError::Certificate)
    );
}

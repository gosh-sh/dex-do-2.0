use crate::{tdx, Reject, TdxPlatformFeatures};

mod protected_sizes;

const PADDED_QUOTE: &[u8] = include_bytes!("../tests/fixtures/tdx_quote.bin");
const COLLATERAL: &[u8] = include_bytes!("../tests/fixtures/tdx_quote_collateral.json");
const TD15EX_QUOTE: &[u8] = include_bytes!("../tests/fixtures/tdx_quote_td15ex.bin");
const TD15EX_COLLATERAL: &[u8] =
    include_bytes!("../tests/fixtures/tdx_quote_td15ex_collateral.json");
fn quote_v4() -> &'static [u8] {
    // The pinned sample file includes 70 zero bytes after its declared quote.
    // Test the exact native frame while retaining the sample file verbatim.
    let (quote, padding) = PADDED_QUOTE.split_at(4936);
    assert_eq!(padding, [0; 70]);
    quote
}

const NOW: u64 = 1_750_377_600; // 2025-06-20T00:00:00Z.
const TD15EX_NOW: u64 = 1_794_008_710; // 2026-11-06T23:45:10Z.
const ALLOWED_FIXTURE_PCK: TdxPlatformFeatures = TdxPlatformFeatures {
    dynamic_platform: true,
    cached_keys: true,
    smt: true,
};

#[test]
fn signed_intel_quote_components_verify_at_recorded_time() {
    for (quote, collateral, time) in [
        (quote_v4(), COLLATERAL, NOW),
        (TD15EX_QUOTE, TD15EX_COLLATERAL, TD15EX_NOW),
    ] {
        let collateral = tdx::parse_dcap_collateral(collateral).unwrap();
        let facts = tdx::verify(
            quote,
            &collateral,
            include_bytes!("../../../vendor/dcap-qvl-0.7.0/src/TrustedRootCA.der"),
            time,
            ALLOWED_FIXTURE_PCK,
        )
        .unwrap();
        assert_ne!(facts.mr_td, [0; 48]);
    }
}

#[test]
fn bad_intel_signature_root_and_expiry_are_rejected() {
    let collateral = tdx::parse_dcap_collateral(COLLATERAL).unwrap();
    let root = include_bytes!("../../../vendor/dcap-qvl-0.7.0/src/TrustedRootCA.der");
    assert!(tdx::verify(
        quote_v4(),
        &collateral,
        root,
        NOW,
        TdxPlatformFeatures::default()
    )
    .is_err());
    let mut bad = quote_v4().to_vec();
    bad[48 + 520] ^= 1;
    assert_eq!(
        tdx::verify(&bad, &collateral, root, NOW, ALLOWED_FIXTURE_PCK),
        Err(Reject::Backend)
    );
    assert_eq!(
        tdx::verify(PADDED_QUOTE, &collateral, root, NOW, ALLOWED_FIXTURE_PCK),
        Err(Reject::Malformed)
    );
    assert!(tdx::verify(
        quote_v4(),
        &collateral,
        b"wrong root",
        NOW,
        ALLOWED_FIXTURE_PCK
    )
    .is_err());
    assert!(tdx::verify(
        quote_v4(),
        &collateral,
        root,
        NOW + 60 * 86400,
        ALLOWED_FIXTURE_PCK
    )
    .is_err());
}

use crate::{
    appraise_tinfoil, certificate_spki, chutes, gpu, parse_capture, sha256, sigstore, snp, tinfoil,
    Appraisal, Binding, CaptureRoute, TinfoilHardware, TinfoilPolicy, TinfoilRelease, Trust,
    MAX_EVIDENCE_BYTES,
};

#[test]
fn bindings_check_only_what_they_carry() {
    let input = |binding| Appraisal {
        evidence: &[],
        endpoint: "",
        model: "",
        binding,
        now_seconds: 0,
    };
    let carried = hex::encode([3; 32]);
    let listing = input(Binding::Listing);
    assert_eq!(listing.challenge(&carried), Ok([3; 32]));
    assert_eq!(
        listing.challenge(&hex::encode_upper([0xab; 32])),
        Err(Reject::Challenge)
    );
    assert_eq!(listing.challenge("03"), Err(Reject::Challenge));
    assert!(listing.peer_certificate().is_none());
    assert_eq!(
        listing.unproved(Reject::MissingNearRouteProof),
        Reject::MissingNearRouteProof
    );
    let qualification = input(Binding::Qualification {
        challenge: &[3; 32],
        session_sha256: &[5; 32],
    });
    assert_eq!(qualification.challenge(&carried), Ok([3; 32]));
    assert_eq!(
        qualification.challenge(&hex::encode([4; 32])),
        Err(Reject::Challenge)
    );
    assert!(qualification.peer_certificate().is_none());
    assert_eq!(
        qualification.unproved(Reject::MissingNearRouteProof),
        Reject::MissingQualificationSession
    );
    let live = input(Binding::Live {
        challenge: &[3; 32],
        peer_certificate: b"leaf",
        exporter: &[7; 32],
        session_descriptor: b"{}",
    });
    assert_eq!(live.challenge(&carried), Ok([3; 32]));
    assert_eq!(
        live.challenge(&hex::encode([4; 32])),
        Err(Reject::Challenge)
    );
    assert_eq!(live.peer_certificate(), Some(&b"leaf"[..]));
    assert_eq!(
        live.unproved(Reject::MissingNearRouteProof),
        Reject::MissingNearRouteProof
    );
}
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tee_miner_verifier::{
    ProviderPolicy, SnpCollateral, SnpKeyType, SnpPlatformPolicy, SnpPolicy, SnpProduct, SnpTcb,
    TcbPolicy, TdxPolicy, VerificationPolicy,
};

const CAPTURE: &[u8] = include_bytes!("../tests/fixtures/tinfoil-live-capture.json");
const SNP_CAPTURED_AT: u64 = 1_792_500_345;
const CRL_APPRAISED_AT: u64 = 1_796_083_200;
const CRL_NEXT_UPDATE: u64 = 1_799_456_400;
const DIGEST: &str = "adc71cdb94b8762993777156f3290463f3a8ee2ea42665289a83d502cdf69d76";
const REPOSITORY: &str = "tinfoilsh/confidential-model-router";
const SIGSTORE_TIME: u64 = 1_793_201_575;
const TINFOIL_ENDPOINT: &str = "https://inference.tinfoil.sh";

fn tinfoil_capture() -> (tinfoil::Capture, Vec<u8>, Vec<u8>) {
    let capture: tinfoil::Capture = serde_json::from_slice(CAPTURE).unwrap();
    let leaf = STANDARD
        .decode(&capture.live_tls_leaf_certificate_der_base64)
        .unwrap();
    let doc = STANDARD
        .decode(&capture.raw_attestation_body_base64)
        .unwrap();
    let (format, quote) = tinfoil::decode_attestation(&doc).unwrap();
    assert_eq!(format, tinfoil::SNP_FORMAT);
    (capture, leaf, quote)
}

fn snp_inputs() -> (VerificationPolicy, SnpCollateral) {
    let collateral = SnpCollateral {
        ark_der: include_bytes!("../tests/fixtures/genoa-ark.der").to_vec(),
        intermediate_der: include_bytes!("../tests/fixtures/genoa-ask.der").to_vec(),
        vek_der: include_bytes!("../tests/fixtures/tinfoil-vcek.der").to_vec(),
        crls_der: vec![include_bytes!("../tests/fixtures/genoa-crl.der").to_vec()],
    };
    let floor = SnpTcb {
        fmc: None,
        bootloader: 10,
        tee: 0,
        snp: 0x17,
        microcode: 0x54,
    };
    let policy = VerificationPolicy {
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
                ark_sha256: sha256(&collateral.ark_der),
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
    };
    (policy, collateral)
}

#[test]
fn tinfoil_genuine_report_binds_spki_at_capture_time_and_checks_crl_separately() {
    let (capture, leaf, quote) = tinfoil_capture();
    let (policy, collateral) = snp_inputs();
    let report = snp::signed_report(&quote, &collateral.vek_der).unwrap();
    let spki = certificate_spki(&leaf, SNP_CAPTURED_AT).unwrap();
    assert_eq!(hex::encode(spki), capture.live_tls_spki_sha256);
    assert_eq!(report.report_data[..32], spki);
    assert_eq!(report.host_data, [0; 32]);
    assert_eq!(
        snp::appraise(&quote, &collateral, &policy, SNP_CAPTURED_AT),
        Err(Reject::Backend)
    );
    let authenticated = snp::appraise(&quote, &collateral, &policy, CRL_APPRAISED_AT).unwrap();
    assert_eq!(authenticated.measurement, report.measurement);
    assert_eq!(authenticated.report_data, report.report_data);
    assert_eq!(
        snp::appraise(&quote, &collateral, &policy, CRL_NEXT_UPDATE),
        Err(Reject::Backend)
    );

    let mut bad = quote.clone();
    bad[672] ^= 1;
    assert_eq!(
        snp::appraise(&bad, &collateral, &policy, CRL_APPRAISED_AT),
        Err(Reject::Backend)
    );

    let mut refused = policy.clone();
    refused.snp.platforms[0].ark_sha256[0] ^= 1;
    assert_eq!(
        snp::appraise(&quote, &collateral, &refused, CRL_APPRAISED_AT),
        Err(Reject::UnknownRoot)
    );
    refused = policy.clone();
    refused.snp.platforms[0].required_platform_info |= 0x80;
    assert_eq!(
        snp::appraise(&quote, &collateral, &refused, CRL_APPRAISED_AT),
        Err(Reject::Policy)
    );

    let mut tampered = collateral;
    let last = tampered.crls_der[0].len() - 1;
    tampered.crls_der[0][last] ^= 1;
    assert_eq!(
        snp::appraise(&quote, &tampered, &policy, CRL_APPRAISED_AT),
        Err(Reject::Backend)
    );
}

fn sigstore_inputs() -> (Value, Value) {
    (
        serde_json::from_str(include_str!(
            "../tests/fixtures/sigstore_bundle_fixture.json"
        ))
        .unwrap(),
        serde_json::from_str(include_str!("../tests/fixtures/sigstore_trusted_root.json")).unwrap(),
    )
}

#[test]
fn captured_sigstore_release_and_negative_transparency_vectors() {
    let (bundle, roots) = sigstore_inputs();
    let release = sigstore::verify_tinfoil_sigstore_release(
        &bundle,
        REPOSITORY,
        DIGEST,
        &roots,
        SIGSTORE_TIME,
    )
    .unwrap();
    assert_eq!(
        release.snp_measurement,
        "e716274321b31eaf1301d3eddfbe477da1a69c6a8afeea9f8cd36b6546d94728ffb88b4eb11f0a4cc76e40e3b294b8a7"
    );
    assert_eq!(
        release.config_sha256,
        "47f8fc8130e2c1c4f770eb9b1665a4f3784bb14d0e6c5e72f64b1d23c7f50ef7"
    );
    let ppq: Value = serde_json::from_str(include_str!(
        "../tests/fixtures/sigstore_ppq_bundle_fixture.json"
    ))
    .unwrap();
    assert_eq!(
        release,
        sigstore::verify_tinfoil_sigstore_release(&ppq, REPOSITORY, DIGEST, &roots, SIGSTORE_TIME)
            .unwrap()
    );

    let verify = |bundle: &Value, repo, digest, roots: &Value, now| {
        sigstore::verify_tinfoil_sigstore_release(bundle, repo, digest, roots, now)
    };
    assert!(verify(&bundle, REPOSITORY, DIGEST, &roots, SIGSTORE_TIME - 1).is_err());
    assert!(verify(&bundle, REPOSITORY, DIGEST, &json!({}), SIGSTORE_TIME).is_err());
    assert!(verify(&bundle, "different/router", DIGEST, &roots, SIGSTORE_TIME).is_err());
    let wrong_digest = "00".repeat(32);
    assert!(verify(&bundle, REPOSITORY, &wrong_digest, &roots, SIGSTORE_TIME).is_err());

    // A Rekor key validity end keeps its fractional seconds.
    let mut ends = roots.clone();
    let end = &mut ends["tlogs"][0]["publicKey"]["validFor"]["end"];
    *end = json!("2026-10-28T15:32:55.5Z");
    assert!(verify(&bundle, REPOSITORY, DIGEST, &ends, SIGSTORE_TIME).is_ok());
    ends["tlogs"][0]["publicKey"]["validFor"]["end"] = json!("2026-10-28T15:32:54.999Z");
    assert!(verify(&bundle, REPOSITORY, DIGEST, &ends, SIGSTORE_TIME).is_err());

    let mut bad = bundle;
    bad["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][0] =
        json!(STANDARD.encode([0; 32]));
    assert!(verify(&bad, REPOSITORY, DIGEST, &roots, SIGSTORE_TIME).is_err());
}

#[test]
fn tinfoil_route_and_genuine_independent_release_cannot_authorize() {
    let (mut capture, leaf, quote) = tinfoil_capture();
    let (platform, collateral) = snp_inputs();
    let (bundle, roots) = sigstore_inputs();
    let measurement = snp::signed_report(&quote, &collateral.vek_der)
        .unwrap()
        .measurement;
    let digest: [u8; 32] = hex::decode(DIGEST).unwrap().try_into().unwrap();
    let model = capture.requested_model.clone();
    let route_id = capture.route_id.clone();
    let evidence_endpoint = capture.evidence_endpoint.clone();
    let policy_digest = capture.policy_digest.clone();
    let release = TinfoilRelease {
        artifact_sha256: &digest,
        repository: REPOSITORY,
        sigstore_bundle: &bundle,
        sigstore_roots: &roots,
    };
    let policy = TinfoilPolicy {
        route: CaptureRoute {
            endpoint: TINFOIL_ENDPOINT,
            model: &model,
            evidence_endpoint: &evidence_endpoint,
            route_id: &route_id,
            policy_digest: &policy_digest,
        },
        hardware: TinfoilHardware::GenoaSnp {
            policy: &platform,
            collateral: &collateral,
            measurement: &measurement,
        },
        release,
    };
    let wire = serde_json::to_vec(&capture).unwrap();
    let request = |evidence, endpoint, model, peer_certificate| Appraisal {
        evidence,
        endpoint,
        model,
        binding: Binding::Live {
            challenge: &[3; 32],
            peer_certificate,
            exporter: &[7; 32],
            session_descriptor: &[],
        },
        now_seconds: CRL_APPRAISED_AT,
    };
    capture.nonce = Some(hex::encode([4; 32]));
    let nonce = serde_json::to_vec(&capture).unwrap();
    let mut trailing = wire.clone();
    trailing.push(b'\n');
    let expected_error = |evidence, endpoint, model, peer_certificate| {
        appraise_tinfoil(
            &request(evidence, endpoint, model, peer_certificate),
            &Trust::Tinfoil(&policy),
        )
    };
    assert_eq!(
        expected_error(&wire, TINFOIL_ENDPOINT, &model, &leaf),
        Err(Reject::Measurement)
    );
    assert_eq!(
        expected_error(&wire, "https://wrong.example", &model, &leaf),
        Err(Reject::Endpoint)
    );
    assert_eq!(
        expected_error(&wire, TINFOIL_ENDPOINT, "other-model", &leaf),
        Err(Reject::Model)
    );
    assert_eq!(
        expected_error(&wire, TINFOIL_ENDPOINT, &model, &[]),
        Err(Reject::Certificate)
    );
    assert_eq!(
        expected_error(&nonce, TINFOIL_ENDPOINT, &model, &leaf),
        Err(Reject::Challenge)
    );
    assert_eq!(
        expected_error(&trailing, TINFOIL_ENDPOINT, &model, &leaf),
        Err(Reject::Malformed)
    );
    let transferable = |evidence, binding| {
        appraise_tinfoil(
            &Appraisal {
                evidence,
                endpoint: TINFOIL_ENDPOINT,
                model: &model,
                binding,
                now_seconds: CRL_APPRAISED_AT,
            },
            &Trust::Tinfoil(&policy),
        )
    };
    let qualification = Binding::Qualification {
        challenge: &[3; 32],
        session_sha256: &[5; 32],
    };
    // The genuine signed router report still fails its signed release
    // without a live peer; Listing keeps the carried nonce.
    assert_eq!(
        transferable(&wire, Binding::Listing),
        Err(Reject::Measurement)
    );
    assert_eq!(transferable(&wire, qualification), Err(Reject::Measurement));
    assert_eq!(
        transferable(&nonce, Binding::Listing),
        Err(Reject::Measurement)
    );
    assert_eq!(transferable(&nonce, qualification), Err(Reject::Challenge));
}

#[test]
fn intact_nvidia_detached_tokens_verify_for_both_real_gpu_families() {
    let cases = [
        (
            include_str!("../tests/fixtures/detached-eat.json"),
            include_str!("../tests/fixtures/jwks.json"),
            "0d97a70c8571e9a3e827b3cb2e2af1f874151da9080aab1d70f773665a3e5406",
            1_792_253_354,
            "GB100",
        ),
        (
            include_str!("../tests/fixtures/detached-eat-hopper.json"),
            include_str!("../tests/fixtures/jwks-hopper.json"),
            "0743ac688f804c801c43ddab256a50c1855ebb8492586c062a14ef107025492b",
            1_796_240_025,
            "GH100",
        ),
    ];
    for (eat, jwks, nonce, now, model) in cases {
        let eat: Value = serde_json::from_str(eat).unwrap();
        let root: Value = serde_json::from_str(jwks).unwrap();
        let token = eat[0][1].as_str().unwrap();
        let mut detached: BTreeMap<String, String> =
            serde_json::from_value(eat[1].clone()).unwrap();
        let gpus = gpu::appraise(token, &detached, &root, nonce, now).unwrap();
        assert_eq!(gpus.len(), 8);
        assert!(gpus
            .iter()
            .all(|gpu| gpu.hardware_model.as_deref() == Some(model)));
        assert!(gpu::appraise(token, &detached, &root, &"ab".repeat(32), now).is_err());
        assert!(gpu::appraise(token, &detached, &root, nonce, now + 7200).is_err());
        assert!(gpu::appraise(token, &detached, &json!({"keys":[]}), nonce, now).is_err());
        let mut bad_signature = token.as_bytes().to_vec();
        let first = token.rfind('.').unwrap() + 1;
        bad_signature[first] = if bad_signature[first] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let bad_signature = std::str::from_utf8(&bad_signature).unwrap();
        assert!(gpu::appraise(bad_signature, &detached, &root, nonce, now).is_err());
        let replacement = detached["GPU-6"].clone();
        detached.insert("GPU-7".to_owned(), replacement);
        assert!(gpu::appraise(token, &detached, &root, nonce, now).is_err());
        detached.remove("GPU-7");
        assert!(gpu::appraise(token, &detached, &root, nonce, now).is_err());
    }
}

#[test]
fn chutes_wire_nonce_key_and_certificate_differential() {
    let challenge = [0xab; 32];
    let key = STANDARD.encode(vec![0x42; 1184]);
    let expected = chutes::chutes_gpu_nonce(&challenge, &key).unwrap();
    assert_eq!(
        hex::encode(expected),
        "98b7adfc23277163249326af3171a63b6066092a47a5142f946f55aef0377dda"
    );
    let spki = [0x5a; 32];
    let mut data = [0; 64];
    data[..32].copy_from_slice(&expected);
    data[32..].copy_from_slice(&spki);
    assert_eq!(chutes::bind_report(&data, &expected, &spki), Ok(()));
    let wrong = chutes::chutes_gpu_nonce(&[0xac; 32], &key).unwrap();
    assert_eq!(chutes::bind_report(&data, &wrong, &spki), Err(Reject::Key));
    let wrong = chutes::chutes_gpu_nonce(&challenge, &STANDARD.encode(vec![0x41; 1184])).unwrap();
    assert_eq!(chutes::bind_report(&data, &wrong, &spki), Err(Reject::Key));
    assert_eq!(
        chutes::bind_report(&data, &expected, &[0; 32]),
        Err(Reject::Certificate)
    );
}

#[test]
fn strict_complete_capture_and_exact_raw_bound() {
    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Frame {
        value: String,
    }

    let size = MAX_EVIDENCE_BYTES - b"{\"value\":\"\"}".len();
    let frame = Frame {
        value: "x".repeat(size),
    };
    let mut wire = serde_json::to_vec(&frame).unwrap();
    assert_eq!(wire.len(), MAX_EVIDENCE_BYTES);
    assert_eq!(parse_capture::<Frame>(&wire), Ok(frame));
    wire.push(b' ');
    assert_eq!(parse_capture::<Frame>(&wire), Err(Reject::TooLarge));
    for raw in [
        br#"{"value":"x","value":"x"}"#.as_slice(),
        br#"{"value":"x","surplus":"x"}"#.as_slice(),
        br#"{ "value":"x"}"#.as_slice(),
        br#"{"value":"x"}{}"#.as_slice(),
        br#"{"value":"x"#.as_slice(),
    ] {
        assert_eq!(parse_capture::<Frame>(raw), Err(Reject::Malformed));
    }
}

#[test]
fn td_features_refuse_debug_and_unadmitted_vector_bits() {
    assert_eq!(tdx::verify_td_features(&[0; 8], &[0; 8]), Ok(()));
    assert_eq!(
        tdx::verify_td_features(&[1, 0, 0, 0, 0, 0, 0, 0], &[0; 8]),
        Err(Reject::Policy)
    );
    assert_eq!(
        tdx::verify_td_features(&[0; 8], &[0xff; 8]),
        Err(Reject::Policy)
    );
}

#[test]
fn ppq_genuine_enclave_quote_binds_the_tls_and_hpke_keys() {
    use crate::{appraise_ppq_private, ppq, PpqPolicy};

    let raw = include_bytes!("../tests/fixtures/ppq_test_bundle.json");
    let parsed = ppq::parse_bundle(raw, "inference.tinfoil.sh").unwrap();
    let (platform, mut collateral) = snp_inputs();
    collateral.vek_der.clone_from(&parsed.vcek);
    let facts = snp::appraise(&parsed.quote, &collateral, &platform, CRL_APPRAISED_AT).unwrap();
    let spki = certificate_spki(&parsed.certificate, CRL_APPRAISED_AT).unwrap();
    assert_eq!(
        hex::encode(spki),
        "6af2bd2e98f9289039dc34b344e358198377c38b12471f651978df378112c672"
    );
    assert_eq!(
        ppq::check_report_data(&facts.report_data, &spki, &parsed.hpke_key),
        Ok(())
    );
    assert_eq!(
        ppq::check_report_data(&facts.report_data, &spki, &[0; 32]),
        Err(Reject::Key)
    );
    assert_eq!(
        ppq::parse_bundle(raw, "wrong.example").err(),
        Some(Reject::Endpoint)
    );
    let mut invalid: Value = serde_json::from_slice(raw).unwrap();
    invalid["enclaveAttestationReport"]["body"] = json!("AA==");
    assert_eq!(
        ppq::parse_bundle(
            &serde_json::to_vec(&invalid).unwrap(),
            "inference.tinfoil.sh"
        )
        .err(),
        Some(Reject::Key)
    );

    let (bundle, roots) = sigstore_inputs();
    let release_hash = hex::decode(DIGEST).unwrap().try_into().unwrap();
    let route = CaptureRoute {
        endpoint: "https://private.example/v1",
        model: "model",
        evidence_endpoint: "https://private.example/attest",
        route_id: "ppq",
        policy_digest: "measured",
    };
    let (evidence, capture_key) =
        ppq::encode_ppq_capture(&route, "inference.tinfoil.sh", &parsed.certificate, raw).unwrap();
    assert_eq!(capture_key, parsed.hpke_key);
    let public: ppq::Capture = serde_json::from_slice(&evidence).unwrap();
    assert_eq!(STANDARD.decode(public.raw_bundle_base64).unwrap(), raw);
    let input = |binding| Appraisal {
        evidence: &evidence,
        endpoint: route.endpoint,
        model: route.model,
        binding,
        now_seconds: CRL_APPRAISED_AT,
    };
    let policy = PpqPolicy {
        route,
        enclave_domain: "inference.tinfoil.sh",
        hardware: TinfoilHardware::GenoaSnp {
            policy: &platform,
            collateral: &collateral,
            measurement: &facts.measurement,
        },
        release: TinfoilRelease {
            repository: REPOSITORY,
            artifact_sha256: &release_hash,
            sigstore_bundle: &bundle,
            sigstore_roots: &roots,
        },
    };
    // The genuine enclave chain and release reach the same launch gap in
    // every mode; the transferable modes carry no live enclave certificate.
    for binding in [
        Binding::Live {
            challenge: &[3; 32],
            peer_certificate: &parsed.certificate,
            exporter: &[7; 32],
            session_descriptor: &[],
        },
        Binding::Listing,
        Binding::Qualification {
            challenge: &[3; 32],
            session_sha256: &[5; 32],
        },
    ] {
        assert_eq!(
            appraise_ppq_private(&input(binding), &Trust::PpqPrivate(&policy)),
            Err(Reject::MissingLaunchConfigBinding)
        );
    }
    // The genuine release passes; only the admitted measurement refuses.
    let unknown = [9; 48];
    let policy = PpqPolicy {
        hardware: TinfoilHardware::GenoaSnp {
            policy: &platform,
            collateral: &collateral,
            measurement: &unknown,
        },
        ..policy
    };
    assert_eq!(
        appraise_ppq_private(&input(Binding::Listing), &Trust::PpqPrivate(&policy)),
        Err(Reject::Measurement)
    );
}

#[test]
fn privatemode_genuine_coordinator_verifies_its_original_nonce_and_inline_crl() {
    use crate::{privatemode, PrivatemodePolicy};

    let raw = include_bytes!("../tests/fixtures/attestation-document.json");
    let request: Value =
        serde_json::from_slice(include_bytes!("../tests/fixtures/attest-request.json")).unwrap();
    let nonce: [u8; 32] = STANDARD
        .decode(request["Nonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let (mut amd, _) = snp_inputs();
    let row = &mut amd.snp.platforms[0];
    row.guest_policy = Some(0x0252_013a);
    row.min_reported_tcb = SnpTcb {
        fmc: None,
        bootloader: 12,
        tee: 0,
        snp: 0x1c,
        microcode: 0x58,
    };
    row.up_to_date_tcb = Some(row.min_reported_tcb);
    row.required_platform_info = 0x24;
    row.required_launch_mit_vector = 0xf;
    row.required_current_mit_vector = 0xf;
    row.allowed_report_versions = vec![5];
    let manifest = hex::decode("f53011576c782d61912c884158a781ae5b55f3a49948e577c6292befc2535ab7")
        .unwrap()
        .try_into()
        .unwrap();
    let measurement = hex::decode("ea6a66550b8b0117ba8dd0a88b6f409e669b5ac80a5cf340647ac956353dfd3c9c740898cb9119c329da8c8641ecd47a")
        .unwrap().try_into().unwrap();
    let policy = PrivatemodePolicy {
        route: CaptureRoute {
            endpoint: "https://private.example/v1",
            model: "test-model",
            evidence_endpoint: "https://private.example/privatemode/v1/attest",
            route_id: "contrast",
            policy_digest: "measured",
        },
        version: "v1.24.0",
        amd: &amd,
        manifest_sha256: &manifest,
        measurement: &measurement,
    };
    let at = 1_789_717_200;
    let coverage = privatemode::appraise_coordinator(raw, Some(&nonce), at, &policy).unwrap();
    assert_eq!(coverage.active, 9);
    assert_eq!(coverage.served, 1);
    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 1;
    assert_eq!(
        privatemode::appraise_coordinator(raw, Some(&wrong_nonce), at, &policy),
        Err(Reject::Challenge)
    );
    // A listing carries no challenge for the coordinator's report data.
    assert_eq!(
        privatemode::appraise_coordinator(raw, None, at, &policy),
        Err(Reject::MissingListingChallenge)
    );
    assert_eq!(
        privatemode::appraise_coordinator(raw, Some(&nonce), 1_791_072_000, &policy),
        Err(Reject::Backend)
    );
    let wrong = [1; 32];
    let changed = PrivatemodePolicy {
        manifest_sha256: &wrong,
        ..policy
    };
    assert_eq!(
        privatemode::appraise_coordinator(raw, Some(&nonce), at, &changed),
        Err(Reject::Measurement)
    );
}

#[test]
fn near_live_binding_vector_rejects_other_peer_key_and_nonce() {
    use crate::near;
    let signing_address = [0x11; 20];
    let spki = [0x22; 32];
    let nonce = [0x33; 32];
    let mut report_data = [0; 64];
    report_data[..32].copy_from_slice(
        &hex::decode("69a0ca60dbba7f43b685361479329b5d772a082288bd9e9275129960033b29ee").unwrap(),
    );
    report_data[32..].copy_from_slice(&nonce);
    assert_eq!(
        near::check_binding(&report_data, &signing_address, &spki, &nonce),
        Ok(())
    );
    assert_eq!(
        near::check_binding(&report_data, &[0; 20], &spki, &nonce),
        Err(Reject::Key)
    );
    assert_eq!(
        near::check_binding(&report_data, &signing_address, &[0; 32], &nonce),
        Err(Reject::Key)
    );
    assert_eq!(
        near::check_binding(&report_data, &signing_address, &spki, &[0; 32]),
        Err(Reject::Challenge)
    );
}

#[test]
fn normalized_dstack_fixture_refuses_hardware_and_private_model_claims() {
    use crate::{appraise_phala, appraise_venice, NearPolicy};
    let raw = include_bytes!("../tests/fixtures/venice-dstack-valid.json");
    let test = Appraisal {
        evidence: raw,
        endpoint: "https://test-provider.example/v1",
        model: "gpt-oss-120b",
        binding: Binding::Listing,
        now_seconds: NOW,
    };
    let collateral = tdx::parse_dcap_collateral(COLLATERAL).unwrap();
    let policy = NearPolicy {
        route: CaptureRoute {
            endpoint: test.endpoint,
            model: test.model,
            evidence_endpoint: "https://test-provider.example/attestation/report",
            route_id: "test",
            policy_digest: "test",
        },
        quote: crate::TdxPolicy {
            collateral: &collateral,
            root_der: &[],
            mr_td: &[0; 48],
            mr_config_id: &[0; 48],
            rtmrs: &[[0; 48]; 4],
            allowed_platform_features: TdxPlatformFeatures::default(),
        },
        nras_jwks: &json!({}),
        gpu_count: 0,
        gpu_model: "",
    };
    let trust = Trust::NearAi(&policy);
    assert_eq!(
        appraise_venice(&test, &trust),
        Err(Reject::MissingHardwareQuote)
    );
    assert_eq!(
        appraise_phala(&test, &trust),
        Err(Reject::MissingHardwareQuote)
    );
}

#[test]
fn redpill_compose_rejects_host_root_access_and_mutated_launch_identity() {
    use crate::redpill;
    use sha2::{Digest, Sha384};

    let clean = json!({
        "docker_compose_file": format!("services:\n  inference:\n    image: repo/model@sha256:{}\n", "aa".repeat(32)),
        "allowed_envs": ["APP_SETTING: runtime"]
    });
    let wire = clean.to_string();
    let compose = sha256(wire.as_bytes());
    let key_provider = b"some measured KMS public key";
    let quoted = |name: &str, data: &[u8]| {
        let hash: [u8; 48] = Sha384::new()
            .chain_update(0x0800_0001u32.to_le_bytes())
            .chain_update(b":")
            .chain_update(name.as_bytes())
            .chain_update(b":")
            .chain_update(data)
            .finalize()
            .into();
        (
            hash,
            json!({
                "imr":3,"event_type":0x0800_0001u32,"event":name,
                "event_payload":hex::encode(data),"digest":hex::encode(hash)
            }),
        )
    };
    let (first, one) = quoted("compose-hash", &compose);
    let (second, two) = quoted("key-provider", key_provider);
    let first_extend: [u8; 48] = Sha384::new()
        .chain_update([0; 48])
        .chain_update(first)
        .finalize()
        .into();
    let replay: [u8; 48] = Sha384::new()
        .chain_update(first_extend)
        .chain_update(second)
        .finalize()
        .into();
    let events = json!([one, two]).to_string();
    assert_eq!(
        redpill::check_compose(&events, &wire, &replay, &[0; 48], key_provider),
        Ok(())
    );
    assert_eq!(
        redpill::check_compose(&events, &wire, &replay, &[0; 48], b"new KMS key"),
        Err(Reject::Measurement)
    );

    let mut unsafe_compose = clean;
    unsafe_compose["allowed_envs"] = json!(["DSTACK_SSH_AUTHORIZED_KEYS: list"]);
    assert_eq!(
        redpill::compose_policy(&unsafe_compose.to_string()),
        Err(Reject::RedpillCompose)
    );
    unsafe_compose["allowed_envs"] = json!([]);
    unsafe_compose["init_script"] = json!("cat /dstack/user_config > /root/.ssh/authorized_keys");
    assert_eq!(
        redpill::compose_policy(&unsafe_compose.to_string()),
        Err(Reject::RedpillCompose)
    );
}

#[test]
fn redpill_original_receipt_checks_signature_session_and_ordered_terminal_bytes() {
    use crate::{verify_redpill_aci_receipt, RedpillReceipt};
    use ed25519_dalek::{Signer, SigningKey};

    let key = SigningKey::from_bytes(&[0x21; 32]);
    let pubkey = key.verifying_key().to_bytes();
    let request = br#"{"model":"exact","stream":true}"#;
    let response = b"data: {\"id\":\"1\"}\n\ndata: [DONE]\n\n";
    let hash = |bytes| format!("sha256:{}", hex::encode(sha256(bytes)));
    let unsigned = json!({
        "api_version":"aci/1","receipt_id":"receipt","key_id":"key",
        "served_at":100,"workload_keyset_digest":"sha256:keyset",
        "event_log":[
            {"type":"request.received","body_hash":hash(request)},
            {"type":"upstream.verified","session_id":"session","result":"verified","required":true},
            {"type":"response.returned","body_hash":hash(response)}
        ]
    });
    let signed = |mut receipt: Value| {
        let canonical = serde_json_canonicalizer::to_vec(&receipt).unwrap();
        receipt["signature"] = json!(hex::encode(key.sign(&canonical).to_bytes()));
        serde_json::to_vec(&receipt).unwrap()
    };
    let receipt = signed(unsigned.clone());
    let mut expected = RedpillReceipt {
        id: "receipt",
        model: "exact",
        session_id: "session",
        key_id: "key",
        receipt_key: &pubkey,
        keyset_digest: "sha256:keyset",
        established_at: 90,
        expires_at: 101,
        now_seconds: 100,
        request,
        response,
        stream: true,
    };
    assert_eq!(verify_redpill_aci_receipt(&receipt, &expected), Ok(()));
    expected.session_id = "another-session";
    assert_eq!(
        verify_redpill_aci_receipt(&receipt, &expected),
        Err(Reject::Receipt)
    );
    expected.session_id = "session";
    let mut missing = unsigned.clone();
    missing["event_log"].as_array_mut().unwrap().remove(1);
    assert_eq!(
        verify_redpill_aci_receipt(&signed(missing), &expected),
        Err(Reject::Receipt)
    );
    let mut changed = unsigned;
    let unterminated = b"data: {\"id\":\"1\"}\n\n";
    changed["event_log"][2]["body_hash"] = json!(hash(unterminated));
    expected.response = unterminated;
    assert_eq!(
        verify_redpill_aci_receipt(&signed(changed), &expected),
        Err(Reject::Receipt)
    );
}

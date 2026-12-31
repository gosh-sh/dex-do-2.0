//! Interfaces §§3, 4.2 and GOSH Sandbox §4: the seller's stage-0 Boot appraisal before assignment
//! over the shared core, with synthetic test-root evidence only.

use super::*;
use sandbox_records::sbc3::STAGE_SESSION;
use sandbox_records::{Artifacts, ProfileEntry, ServiceBinding, Source};
use tee_miner_verifier as verifier;

mod daughter_collateral_tests;

#[path = "../../../tests/sandbox/synthetic_daughter.rs"]
pub(crate) mod synthetic;

const RELEASE: [u8; 32] = [0x71; 32];
const NETWORK: [u8; 32] = [1; 32];
const SPKI: [u8; 32] = [13; 32];
const CHALLENGE: [u8; 32] = [0x52; 32];

fn profile() -> Profile {
    Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 20480,
    }
}

fn placement(csp_id: &[u8]) -> Placement {
    Placement::Vlek {
        hosting_profile_sha256: [0x9d; 32],
        csp_id: csp_id.to_vec(),
        allocation_id: b"vm-1".to_vec(),
    }
}

fn origin() -> Origin {
    Origin::parse("https://203.0.113.7:8700").unwrap()
}

fn boot(placement: Placement) -> Boot {
    Boot {
        network: NETWORK,
        placement,
        daughter_release: RELEASE,
        profile: profile(),
        tls_spki_sha256: SPKI,
        endpoint: origin(),
        nonce: [0x6e; 32],
        key: BootKey::AssignmentPubkey(
            ed25519_dalek::SigningKey::from_bytes(&[0x41; 32])
                .verifying_key()
                .to_bytes(),
        ),
    }
}

fn manifest(vlek: bool) -> DaughterManifest {
    DaughterManifest {
        network_release_sha256: [2; 32],
        release_id: RELEASE,
        launch: Launch::Uki {
            image_sha256: RELEASE,
            measurements: synthetic::measurements(RELEASE),
            vlek_miner_release: vlek.then_some([0x33; 32]),
        },
        service_binding: ServiceBinding {
            service_package: [3; 32],
            order_package: [4; 32],
        },
        source: Source {
            snapshot_hash: [5; 32],
            build_inputs_sha256: [6; 32],
        },
        build_evidence_sha256: [7; 32],
        hosting_profiles: vec![sandbox_records::HostingProfile {
            provider_id: "vpsbg".into(),
            route: sandbox_records::Route::Module,
            platform: "snp".into(),
            launch: "uki".into(),
            adapter_release_id: [0x41; 32],
            artifact_release_ids: vec![RELEASE],
            api_manifest_sha256: [0x42; 32],
        }],
        profiles: vec![ProfileEntry {
            profile: profile(),
            artifacts: Artifacts {
                rootfs_sha256: [9; 32],
                runsc_sha256: [10; 32],
                enforcement_sha256: [11; 32],
            },
        }],
    }
}

fn appraiser() -> DaughterAppraiser {
    DaughterAppraiser::new(
        &synthetic::trust(),
        &manifest(true),
        vec![synthetic::CSP_ID.to_owned()],
        synthetic::NOW,
    )
    .unwrap()
}

/// The daughter's `/v1/sandbox/attest` response for `record`, attested at `stage` for `challenge`.
fn response<T: Record>(
    record: &T,
    stage: u8,
    challenge: &[u8; 32],
    collateral: &[Vec<u8>],
) -> Vec<u8> {
    let data = report_data(stage, challenge, &record.sha256());
    let mut o = Vec::new();
    let mut w = obj(&mut o);
    canon::hex(w.key("challenge"), challenge);
    canon::array(w.key("collateral"), collateral, |o, c| canon::hex(o, c));
    canon::hex(w.key("evidence"), &synthetic::attestation(&data));
    record.encode(w.key("record"));
    w.end();
    o
}

fn scope(placement: &Placement, spki: &[u8; 32]) -> BootScope {
    BootScope {
        network: NETWORK,
        placement: placement.clone(),
        release: RELEASE,
        profile: profile(),
        endpoint: origin(),
        spki_sha256: *spki,
    }
}

#[test]
fn the_boot_of_the_expected_scope_is_appraised_before_assignment() {
    let p = placement(synthetic::CSP_ID.as_bytes());
    let good = response(
        &boot(p.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    let opening = check_boot(&good, &CHALLENGE, &scope(&p, &SPKI), &appraiser(), None).unwrap();
    assert_eq!(opening.record, boot(p.clone()));
    assert_eq!(opening.challenge, CHALLENGE);
    assert_eq!(
        boot_request(&CHALLENGE),
        [
            &br#"{"challenge":""#[..],
            "52".repeat(32).as_bytes(),
            br#"","stage":"boot"}"#
        ]
        .concat()
    );
}

#[test]
fn a_boot_for_another_connection_challenge_or_stage_is_refused() {
    let p = placement(synthetic::CSP_ID.as_bytes());
    let a = appraiser();
    let good = response(
        &boot(p.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    // Another actual connection key.
    assert!(check_boot(&good, &CHALLENGE, &scope(&p, &[14; 32]), &a, None).is_none());
    // Not this requester's challenge.
    assert!(check_boot(&good, &[0x53; 32], &scope(&p, &SPKI), &a, None).is_none());
    // A Session-stage report of the same record.
    let session = response(
        &boot(p.clone()),
        STAGE_SESSION,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    assert!(check_boot(&session, &CHALLENGE, &scope(&p, &SPKI), &a, None).is_none());
    // Not exactly the core's one collateral object.
    let two = response(
        &boot(p.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral(), synthetic::collateral()],
    );
    assert!(check_boot(&two, &CHALLENGE, &scope(&p, &SPKI), &a, None).is_none());
    // Another placement than the authenticated allocation.
    let other = placement(b"other-csp");
    let foreign = response(
        &boot(other.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    assert!(check_boot(&foreign, &CHALLENGE, &scope(&p, &SPKI), &a, None).is_none());
    // A placement naming a CSP other than the authenticated VLEK's.
    assert!(check_boot(&foreign, &CHALLENGE, &scope(&other, &SPKI), &a, None).is_none());
    // A Boot attested for another network, release, profile or Origin than the scope's, or a
    // direct Boot that carries a machine id instead of its assignment key (Interfaces §2).
    type Change = Box<dyn Fn(&mut Boot)>;
    let changes: Vec<(&str, Change)> = vec![
        ("network", Box::new(|b| b.network = [2; 32])),
        ("release", Box::new(|b| b.daughter_release = [0x72; 32])),
        ("profile", Box::new(|b| b.profile.vcpu = 4)),
        (
            "endpoint",
            Box::new(|b| b.endpoint = Origin::parse("https://203.0.113.8:8700").unwrap()),
        ),
        // Interfaces §2: the port is the one that the parent chose.
        (
            "port",
            Box::new(|b| b.endpoint = Origin::parse("https://203.0.113.7:8701").unwrap()),
        ),
        (
            "key",
            Box::new(|b| b.key = BootKey::MachineIdSha256([0x44; 32])),
        ),
    ];
    for (what, change) in changes {
        let mut record = boot(p.clone());
        change(&mut record);
        let changed = response(&record, STAGE_BOOT, &CHALLENGE, &[synthetic::collateral()]);
        assert!(
            check_boot(&changed, &CHALLENGE, &scope(&p, &SPKI), &a, None).is_none(),
            "{what}"
        );
    }
    // A collateral element that is not the core's object.
    let garbled = response(&boot(p.clone()), STAGE_BOOT, &CHALLENGE, &[b"{}".to_vec()]);
    assert!(check_boot(&garbled, &CHALLENGE, &scope(&p, &SPKI), &a, None).is_none());
}

/// Security Protocol S7 "reject wrong/duplicate/extra fields": a genuine Intel collateral is the
/// core's object, and with one more member it is not.
#[test]
fn a_tdx_collateral_with_an_unknown_member_is_refused() {
    for genuine in [
        include_str!("../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"),
        include_str!(
            "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_collateral.json"
        ),
    ] {
        let data: serde_json::Value = serde_json::from_str(genuine).unwrap();
        let mut object = serde_json::json!({"kind": "tdx", "data": data});
        let read = |object: &serde_json::Value| read_collateral(object.to_string().as_bytes());
        assert!(matches!(read(&object), Some(Collateral::Tdx(_))));
        object["data"]["unknown"] = 1.into();
        assert!(read(&object).is_none());
    }
}

/// Extensions X14, Security Protocol S7 "reject wrong/duplicate/extra fields": a genuine Intel
/// collateral that names one of its members twice is no collateral, with the same value too. Only
/// the PCK chain may be absent.
#[test]
fn a_tdx_collateral_with_a_repeated_member_is_refused() {
    let genuine = include_str!(
        "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_td15ex_collateral.json"
    );
    let data: serde_json::Value = serde_json::from_str(genuine).unwrap();
    let object = serde_json::json!({"kind": "tdx", "data": data});
    let raw = object.to_string();
    assert!(matches!(
        read_collateral(raw.as_bytes()),
        Some(Collateral::Tdx(_))
    ));
    let members = object["data"].as_object().unwrap();
    assert_eq!(members.len(), 10);
    for (name, value) in members {
        let member = format!("{:?}:{value}", name);
        assert_eq!(raw.matches(&member).count(), 1);
        let twice = raw.replace(&member, &format!("{member},{member}"));
        assert!(read_collateral(twice.as_bytes()).is_none(), "{name}");
        let mut without = object.clone();
        without["data"].as_object_mut().unwrap().remove(name);
        let read = read_collateral(without.to_string().as_bytes());
        assert_eq!(read.is_some(), name == "pck_certificate_chain", "{name}");
    }
}

/// Extensions X12.2: the response is exactly the AttestationOpening of the requester's challenge.
#[test]
fn an_attest_response_with_another_shape_is_refused() {
    let p = placement(synthetic::CSP_ID.as_bytes());
    let good = response(
        &boot(p.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    assert!(attest_response::<Boot>(&good, &CHALLENGE).is_some());
    let text = String::from_utf8(good).unwrap();
    let extra = text.replacen("{\"challenge\"", "{\"a\":0,\"challenge\"", 1);
    let missing = {
        let start = text.find(",\"evidence\"").unwrap();
        let end = text.find(",\"record\"").unwrap();
        format!("{}{}", &text[..start], &text[end..])
    };
    let trailing = format!("{text} ");
    let other = text.replacen(&hex::encode(CHALLENGE), &hex::encode([0xcc; 32]), 1);
    for bad in [extra, missing, trailing, other] {
        assert!(
            attest_response::<Boot>(bad.as_bytes(), &CHALLENGE).is_none(),
            "{bad}"
        );
    }
}

/// GOSH Sandbox S3: the end that an appraisal names is exclusive: the same report is appraised one
/// second before it and refused at it.
#[test]
fn an_appraisal_names_the_exclusive_end_of_its_collateral() {
    let p = placement(synthetic::CSP_ID.as_bytes());
    let response = response(
        &boot(p.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    let opening = attest_response::<Boot>(&response, &CHALLENGE).unwrap();
    let at = |now| {
        let csp_ids = vec![synthetic::CSP_ID.to_owned()];
        let a = DaughterAppraiser::new(&synthetic::trust(), &manifest(true), csp_ids, now);
        appraised(&a.unwrap(), &opening, STAGE_BOOT, &RELEASE, &p)
    };
    let end = at(synthetic::NOW).unwrap().collateral_expires_at;
    assert!(end > synthetic::NOW);
    assert!(at(end - 1).is_some());
    assert!(at(end).is_none());
}

#[test]
fn only_an_admitted_csp_of_a_vlek_capable_release_is_appraised() {
    let p = placement(synthetic::CSP_ID.as_bytes());
    let good = response(
        &boot(p.clone()),
        STAGE_BOOT,
        &CHALLENGE,
        &[synthetic::collateral()],
    );
    let not_admitted = DaughterAppraiser::new(
        &synthetic::trust(),
        &manifest(true),
        vec!["other".into()],
        synthetic::NOW,
    )
    .unwrap();
    assert!(check_boot(&good, &CHALLENGE, &scope(&p, &SPKI), &not_admitted, None).is_none());
    let no_vlek = DaughterAppraiser::new(
        &synthetic::trust(),
        &manifest(false),
        vec![],
        synthetic::NOW,
    )
    .unwrap();
    assert!(check_boot(&good, &CHALLENGE, &scope(&p, &SPKI), &no_vlek, None).is_none());
    assert!(DaughterAppraiser::new(
        &synthetic::trust(),
        &manifest(false),
        vec![synthetic::CSP_ID.into()],
        synthetic::NOW
    )
    .is_none());
    // A VLEK-signed report is never a module-route appraisal (GOSH Sandbox §3 table).
    let module = Placement::Module {
        hosting_profile_sha256: [0x9d; 32],
        module_operator: [8; 32],
        order: 1,
        ordering_wallet: [9; 64],
        provider: 1,
    };
    let opening = attest_response::<Boot>(&good, &CHALLENGE).unwrap();
    assert!(appraised(&appraiser(), &opening, STAGE_BOOT, &RELEASE, &p).is_some());
    assert!(appraised(&appraiser(), &opening, STAGE_BOOT, &RELEASE, &module).is_none());
    assert!(appraised(&appraiser(), &opening, STAGE_BOOT, &[0x72; 32], &p).is_none());
}

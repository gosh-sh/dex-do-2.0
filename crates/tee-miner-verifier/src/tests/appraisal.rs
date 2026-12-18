//! F4 algorithmic appraisal units, NEVER complete hardware/miner positives.
//! The report body comes from a retained capture; its matching DCAP collateral
//! is absent. Legacy records below are synthetic matching-policy specimens,
//! not approved full-image/ACPI provenance artifacts.
use crate::{
    appraisal::{appraise_release, AuthenticatedPlatform},
    evidence::{decode_attestation, DstackEvidence, DstackPlatform},
    *,
};
use dcap_qvl::{
    quote::{Quote, Report, TDReport10},
    QuoteClaims,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};

fn fixed<const N: usize>(value: &str) -> [u8; N] {
    hex::decode(value).unwrap().try_into().unwrap()
}
fn reference() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/dstack/appraisal_reference.json"
    ))
    .unwrap()
}

fn specimen(legacy: bool) -> (DstackEvidence, AuthenticatedPlatform, VerificationPolicy) {
    let mut evidence = match decode_attestation(include_bytes!(
        "../../../../tests/tee-verifier/fixtures/dstack/tdx_lite_v1.msgpack"
    )) {
        Ok(v) => v,
        Err(e) => panic!("fixture decode:{}", e as u16),
    };
    let DstackPlatform::Tdx { quote, .. } = &evidence.platform else {
        panic!("TDX expected")
    };
    let parsed = Quote::parse(quote).unwrap();
    let mut claims: QuoteClaims = serde_json::from_str(include_str!(
        "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_claims.json"
    ))
    .unwrap();
    claims.header = parsed.header;
    claims.report = parsed.report;
    let reference = reference();
    let os_hash = fixed(reference["os_image_hash"].as_str().unwrap());
    let os = if legacy {
        evidence.config = reference["legacy_unit_only"]["config"]
            .as_str()
            .unwrap()
            .into();
        OsImagePolicy::TdxLegacy {
            os_image_hash: os_hash,
            machines: vec![serde_json::from_value(
                reference["legacy_unit_only"]["machine"].clone(),
            )
            .unwrap()],
        }
    } else {
        OsImagePolicy::TdxLite {
            os_image_hash: os_hash,
        }
    };
    let policy = VerificationPolicy {
        releases: vec![ReleasePolicy {
            release_id: fixed(reference["release_id"].as_str().unwrap()),
            os_images: vec![os],
        }],
        tdx: serde_json::from_str(include_str!(
            "../../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_policy.json"
        ))
        .unwrap(),
        snp: SnpPolicy {
            platforms: vec![],
            uki: Vec::new(),
        },
        tcb: TcbPolicy { rules: vec![] },
        provider: ProviderPolicy::A,
        nitro: None,
    };
    (evidence, AuthenticatedPlatform::Tdx(claims), policy)
}

fn td(platform: &mut AuthenticatedPlatform) -> &mut TDReport10 {
    #[cfg(feature = "snp")]
    let AuthenticatedPlatform::Tdx(claims) = platform
    else {
        panic!("TDX expected")
    };
    #[cfg(not(feature = "snp"))]
    let AuthenticatedPlatform::Tdx(claims) = platform;
    match &mut claims.report {
        Report::TD10(v) => v,
        Report::TD15(v) => &mut v.base,
        Report::TD15Ex(v) => &mut v.base.base,
        _ => panic!("TDX body expected"),
    }
}
fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(e) => e as u16,
        Ok(_) => panic!("unverified measurements/release accepted"),
    }
}
fn refresh_rtmr3(evidence: &DstackEvidence, platform: &mut AuthenticatedPlatform) {
    let mut value = [0_u8; 48];
    for event in &evidence.runtime_events {
        let mut digest = Sha384::new();
        digest.update(value);
        digest.update(event.sha384_digest());
        value = digest.finalize().into();
    }
    td(platform).rt_mr3 = value;
}

#[test]
fn pinned_lite_measurements_and_legacy_matching_units_return_exact_release_and_os() {
    let reference = reference();
    for legacy in [false, true] {
        let (evidence, platform, policy) = specimen(legacy);
        let result = match appraise_release(&evidence, &platform, &policy) {
            Ok(v) => v,
            Err(e) => panic!("F4 appraisal rejected:{}", e as u16),
        };
        assert_eq!(
            result.release_id,
            fixed::<32>(reference["release_id"].as_str().unwrap())
        );
        assert_eq!(
            result.os_image_hash,
            fixed::<32>(reference["os_image_hash"].as_str().unwrap())
        );
    }
}

#[test]
fn unapproved_release_os_and_declared_variant_do_not_admit() {
    for changed in 0..4 {
        let (evidence, platform, mut policy) = specimen(false);
        match changed {
            0 => policy.releases.clear(),
            1 => policy.releases[0].release_id[0] ^= 1,
            2 => {
                policy.releases[0].os_images = vec![OsImagePolicy::TdxLite {
                    os_image_hash: [0; 32],
                }]
            }
            3 => {
                policy.releases[0].os_images = vec![OsImagePolicy::Snp {
                    os_image_hash: fixed(reference()["os_image_hash"].as_str().unwrap()),
                }]
            }
            _ => unreachable!(),
        }
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 11);
    }
    let (mut evidence, platform, policy) = specimen(false);
    let mut config: Value = serde_json::from_str(&evidence.config).unwrap();
    config["tdx_attestation_variant"] = json!("legacy");
    evidence.config = config.to_string();
    assert_eq!(
        code(appraise_release(&evidence, &platform, &policy)),
        11,
        "Legacy must not fall back to attached Lite material"
    );
}

#[test]
fn every_authenticated_tdx_measurement_and_stack_report_data_are_checked() {
    for legacy in [false, true] {
        for register in 0..5 {
            let (evidence, mut platform, policy) = specimen(legacy);
            let td = td(&mut platform);
            match register {
                0 => td.mr_td[0] ^= 1,
                1 => td.rt_mr0[0] ^= 1,
                2 => td.rt_mr1[0] ^= 1,
                3 => td.rt_mr2[0] ^= 1,
                4 => td.rt_mr3[0] ^= 1,
                _ => unreachable!(),
            }
            assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
        }
        let (mut evidence, platform, policy) = specimen(legacy);
        evidence.report_data[0] ^= 1;
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    }
}

#[test]
fn legacy_config_shape_complete_tuple_and_all_acpi_digests_are_inseparable() {
    for changed in 0..10 {
        let (mut evidence, platform, mut policy) = specimen(true);
        let OsImagePolicy::TdxLegacy { machines, .. } = &mut policy.releases[0].os_images[0] else {
            unreachable!()
        };
        match changed {
            0 => machines.clear(),
            1 => machines[0].vm_config_sha256[0] ^= 1,
            2 => machines[0].mrtd[0] ^= 1,
            3 => machines[0].rtmr0[0] ^= 1,
            4 => machines[0].rtmr1[0] ^= 1,
            5 => machines[0].rtmr2[0] ^= 1,
            6 => machines[0].acpi.loader[0] ^= 1,
            7 => machines[0].acpi.rsdp[0] ^= 1,
            8 => machines[0].acpi.tables[0] ^= 1,
            9 => {
                let mut config: Value = serde_json::from_str(&evidence.config).unwrap();
                config["cpu_count"] = json!(3);
                evidence.config = config.to_string();
            }
            _ => unreachable!(),
        }
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    }
    for (legacy, name) in [false, true]
        .into_iter()
        .flat_map(|legacy| ["acpi-loader", "acpi-rsdp", "acpi-tables"].map(|name| (legacy, name)))
    {
        let (mut evidence, platform, policy) = specimen(legacy);
        let DstackPlatform::Tdx { event_log, .. } = &mut evidence.platform else {
            unreachable!()
        };
        event_log
            .iter_mut()
            .find(|event| event.event == name)
            .unwrap()
            .digest[0] ^= 1;
        assert_eq!(
            code(appraise_release(&evidence, &platform, &policy)),
            10,
            "{name}"
        );
    }
}

#[test]
fn lite_checksum_material_ovmf_and_vm_shape_cannot_be_replaced() {
    for changed in 0..5 {
        let (mut evidence, platform, policy) = specimen(false);
        let mut config: Value = serde_json::from_str(&evidence.config).unwrap();
        match changed {
            0 => config["cpu_count"] = json!(3),
            1 => config["memory_size"] = json!(4_294_967_296_u64),
            2 => config["tdx_measurement"]["measurement"] = json!("AA=="),
            3 => config["tdx_measurement"]["checksum_file"] = json!("AA=="),
            4 => config["ovmf_variant"] = json!("post202505"),
            _ => unreachable!(),
        }
        evidence.config = config.to_string();
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    }
}

#[test]
fn runtime_event_bytes_and_first_pre_ready_compose_binding_are_checked() {
    let (mut evidence, platform, policy) = specimen(false);
    evidence
        .runtime_events
        .iter_mut()
        .find(|event| event.event == "compose-hash")
        .unwrap()
        .payload[0] ^= 1;
    assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    let (mut evidence, mut platform, policy) = specimen(false);
    let index = evidence
        .runtime_events
        .iter()
        .position(|event| event.event == "compose-hash")
        .unwrap();
    let compose = evidence.runtime_events.remove(index);
    evidence.runtime_events.push(compose);
    refresh_rtmr3(&evidence, &mut platform);
    assert_eq!(
        code(appraise_release(&evidence, &platform, &policy)),
        10,
        "compose-hash after system-ready is not release authority"
    );
}

#[test]
fn valid_v2_replay_requires_each_exact_preimage_digest_and_public_field() {
    let setup = || {
        let (mut evidence, mut platform, policy) = specimen(false);
        for event in &mut evidence.runtime_events {
            event.version = cc_eventlog::EventLogVersion::V2;
        }
        let DstackPlatform::Tdx { event_log, .. } = &mut evidence.platform else {
            unreachable!()
        };
        event_log.retain(|event| !event.is_runtime_event());
        for event in &evidence.runtime_events {
            let mut value: cc_eventlog::TdxEvent = event.clone().into();
            value.fill_preimage();
            event_log.push(value);
        }
        refresh_rtmr3(&evidence, &mut platform);
        (evidence, platform, policy)
    };
    let (evidence, platform, policy) = setup();
    assert!(appraise_release(&evidence, &platform, &policy).is_ok());
    for changed in 0..5 {
        let (mut evidence, platform, policy) = setup();
        let DstackPlatform::Tdx { event_log, .. } = &mut evidence.platform else {
            unreachable!()
        };
        let event = event_log
            .iter_mut()
            .find(|event| event.is_runtime_event())
            .unwrap();
        match changed {
            0 => event.preimage = None,
            1 => event.preimage = Some("zz".into()),
            2 => event.digest[0] ^= 1,
            3 => event.event.push('x'),
            4 => event.event_payload.push(1),
            _ => unreachable!(),
        }
        assert_eq!(code(appraise_release(&evidence, &platform, &policy)), 10);
    }
}

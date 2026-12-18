//! Reference application bounds, not AVM consensus limits or memory benchmarks.
//! Specimens are structural wire inputs; their byte contents are not crypto positives.
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use tee_miner_verifier::*;

fn call() -> Value {
    json!({"v":1,"submission":{"v":1,
        "evidence":{"v":1,"nonce":"00".repeat(32),"key_manifest":"e30=","attestation":""},
        "collateral":{"kind":"snp","data":{"ark_der":"","intermediate_der":"","vek_der":"","crls_der":[]}}
    },"expected_nonce":"00".repeat(32),"policy":{
        "releases":[],"tdx":{"root_ca_der":"","modules":[],"xfam":[],"mr_config_ids":[],"mr_owners":[],"mr_owner_configs":[]},
        "snp":{"platforms":[]},"tcb":{"rules":[]},"provider":{"level":"a"}
    }})
}

fn code<T>(result: Result<T, VerifyError>) -> u16 {
    match result {
        Err(error) => error as u16,
        Ok(_) => panic!("oversized input was accepted"),
    }
}

fn reject_size(raw: &[u8]) {
    // Placement may be in decoding or the shared verifier, but an invalid
    // crypto specimen must never mask the agreed InputTooLarge rejection.
    let result = decode_call(raw).and_then(|call| verify_call(&call, 1_800_000_000));
    assert_eq!(code(result), 2);
}

fn bound_field(pointer: &str, at: Value, over: Value) {
    let mut encoded = call();
    *encoded.pointer_mut(pointer).unwrap() = at;
    let raw = serde_json::to_vec(&encoded).unwrap();
    let decoded = decode_call(&raw).expect("at-bound structural input rejected");
    assert_ne!(
        code(verify_call(&decoded, 1_800_000_000)),
        2,
        "at-bound {pointer}"
    );
    *encoded.pointer_mut(pointer).unwrap() = over;
    reject_size(&serde_json::to_vec(&encoded).unwrap());
}

fn repeated(value: Value, count: usize) -> Value {
    Value::Array(vec![value; count])
}

fn legacy_machine() -> Value {
    json!({"vm_config_sha256":"00".repeat(32),"mrtd":"00".repeat(48),
        "rtmr0":"00".repeat(48),"rtmr1":"00".repeat(48),"rtmr2":"00".repeat(48),
        "acpi":{"loader":"00".repeat(48),"rsdp":"00".repeat(48),"tables":"00".repeat(48)}})
}

#[test]
fn frozen_v1_reference_profile_constants_are_exact() {
    assert_eq!(
        [
            MAX_WIRE_BYTES,
            MAX_ATTESTATION_BYTES,
            MAX_MANIFEST_BYTES,
            MAX_CONFIG_BYTES,
            MAX_QUOTE_BYTES,
            MAX_CERT_BYTES,
            MAX_CRL_BYTES,
            MAX_CRLS,
            MAX_EVENTS,
            MAX_EVENT_PAYLOAD_BYTES,
            MAX_RELEASES,
            MAX_OS_IMAGES,
            MAX_LEGACY_MACHINES,
            MAX_TDX_POLICY_VALUES,
            MAX_SNP_PLATFORMS,
            MAX_REPORT_VERSIONS,
            MAX_TCB_RULES,
            MAX_ADVISORIES,
            MAX_ADVISORY_BYTES,
            MAX_PROVIDER_IDS,
        ],
        [
            1_048_576, 262_144, 16_384, 131_072, 65_536, 16_384, 262_144, 4, 1_024, 16_384, 32, 8,
            32, 64, 6, 8, 5, 64, 64, 1_024
        ]
    );
}

#[test]
fn total_wire_limit_precedes_json_decoding_and_accepts_its_boundary() {
    let mut valid = serde_json::to_vec(&call()).unwrap();
    valid.resize(MAX_WIRE_BYTES, b' ');
    assert!(decode_call(&valid).is_ok());
    valid.push(b' ');
    assert_eq!(code(decode_call(&valid)), 2);
    assert_eq!(code(decode_call(&vec![b'!'; MAX_WIRE_BYTES + 1])), 2);
}

#[test]
fn decoded_byte_bounds_are_enforced_before_crypto() {
    bound_field(
        "/submission/evidence/attestation",
        json!("00".repeat(MAX_ATTESTATION_BYTES)),
        json!("00".repeat(MAX_ATTESTATION_BYTES + 1)),
    );
    let manifest = |n| STANDARD.encode(format!("{{}}{}", " ".repeat(n - 2)));
    bound_field(
        "/submission/evidence/key_manifest",
        json!(manifest(MAX_MANIFEST_BYTES)),
        json!(manifest(MAX_MANIFEST_BYTES + 1)),
    );
    for pointer in [
        "/submission/collateral/data/ark_der",
        "/submission/collateral/data/intermediate_der",
        "/submission/collateral/data/vek_der",
        "/policy/tdx/root_ca_der",
    ] {
        bound_field(
            pointer,
            json!(STANDARD.encode(vec![0; MAX_CERT_BYTES])),
            json!(STANDARD.encode(vec![0; MAX_CERT_BYTES + 1])),
        );
    }
    bound_field(
        "/submission/collateral/data/crls_der",
        json!([STANDARD.encode(vec![0; MAX_CRL_BYTES])]),
        json!([STANDARD.encode(vec![0; MAX_CRL_BYTES + 1])]),
    );
    bound_field(
        "/submission/collateral/data/crls_der",
        repeated(json!(""), MAX_CRLS),
        repeated(json!(""), MAX_CRLS + 1),
    );
}

#[test]
fn governed_collection_bounds_have_boundary_and_one_over_cases() {
    let release = json!({"release_id":"11".repeat(32),"os_images":[]});
    bound_field(
        "/policy/releases",
        repeated(release.clone(), MAX_RELEASES),
        repeated(release, MAX_RELEASES + 1),
    );
    for (field, item) in [
        (
            "modules",
            json!({"mr_seam":"00".repeat(48),"tee_tcb_svn":"00".repeat(16)}),
        ),
        ("xfam", json!(0)),
        ("mr_config_ids", json!("00".repeat(48))),
        ("mr_owners", json!("00".repeat(48))),
        ("mr_owner_configs", json!("00".repeat(48))),
    ] {
        bound_field(
            &format!("/policy/tdx/{field}"),
            repeated(item.clone(), MAX_TDX_POLICY_VALUES),
            repeated(item, MAX_TDX_POLICY_VALUES + 1),
        );
    }
    let platform = json!({"product":"milan","key_type":"vcek","ark_sha256":"00".repeat(32),"allowed_report_versions":[2],"vmpl":0,
        "min_reported_tcb":{"bootloader":0,"tee":0,"snp":0,"microcode":0,"fmc":null},
        "up_to_date_tcb":{"bootloader":0,"tee":0,"snp":0,"microcode":0,"fmc":null}});
    bound_field(
        "/policy/snp/platforms",
        repeated(platform.clone(), MAX_SNP_PLATFORMS),
        repeated(platform.clone(), MAX_SNP_PLATFORMS + 1),
    );
    let mut at = platform.clone();
    at["allowed_report_versions"] = repeated(json!(2), MAX_REPORT_VERSIONS);
    let mut over = platform;
    over["allowed_report_versions"] = repeated(json!(2), MAX_REPORT_VERSIONS + 1);
    bound_field("/policy/snp/platforms", json!([at]), json!([over]));
    let rule =
        json!({"status":"SWHardeningNeeded","allowed_advisory_ids":[],"valid_until_seconds":null});
    bound_field(
        "/policy/tcb/rules",
        repeated(rule.clone(), MAX_TCB_RULES),
        repeated(rule.clone(), MAX_TCB_RULES + 1),
    );
    let mut at = rule.clone();
    at["allowed_advisory_ids"] = repeated(json!("INTEL-SA-00001"), MAX_ADVISORIES);
    let mut over = rule.clone();
    over["allowed_advisory_ids"] = repeated(json!("INTEL-SA-00001"), MAX_ADVISORIES + 1);
    bound_field("/policy/tcb/rules", json!([at]), json!([over]));
    let mut at = rule.clone();
    at["allowed_advisory_ids"] = json!(["A".repeat(MAX_ADVISORY_BYTES)]);
    let mut over = rule;
    over["allowed_advisory_ids"] = json!(["A".repeat(MAX_ADVISORY_BYTES + 1)]);
    bound_field("/policy/tcb/rules", json!([at]), json!([over]));
}

#[test]
fn nested_release_machine_and_provider_identity_counts_are_bounded() {
    let os = json!({"kind":"snp","os_image_hash":"22".repeat(32)});
    let release = |images| json!([{"release_id":"11".repeat(32),"os_images":images}]);
    bound_field(
        "/policy/releases",
        release(repeated(os.clone(), MAX_OS_IMAGES)),
        release(repeated(os, MAX_OS_IMAGES + 1)),
    );
    let machines = |count| {
        release(
            json!([{"kind":"tdx_legacy","os_image_hash":"22".repeat(32),"machines":repeated(legacy_machine(), count)}]),
        )
    };
    bound_field(
        "/policy/releases",
        machines(MAX_LEGACY_MACHINES),
        machines(MAX_LEGACY_MACHINES + 1),
    );
    for (field, width) in [("tdx_ppid_sha256", 32), ("snp_chip_ids", 64)] {
        let provider = |count| {
            let mut value = json!({"level":"b","tdx_ppid_sha256":[],"snp_chip_ids":[]});
            value[field] = repeated(json!("00".repeat(width)), count);
            value
        };
        bound_field(
            "/policy/provider",
            provider(MAX_PROVIDER_IDS),
            provider(MAX_PROVIDER_IDS + 1),
        );
    }
}

#[test]
fn hostile_json_nesting_is_rejected_without_a_verification_result() {
    let raw = format!("{}0{}", "[".repeat(129), "]".repeat(129));
    assert_eq!(code(decode_call(raw.as_bytes())), 1);
}

#[test]
fn prescribed_tdx_collateral_text_and_crl_bounds_are_not_bypassed() {
    let collateral: Value = serde_json::from_str(include_str!(
        "../../../tests/tee-verifier/fixtures/dcap07/tdx_quote_collateral.json"
    ))
    .unwrap();
    let check = |field: &str, at: Value, over: Value| {
        let mut encoded = call();
        encoded["submission"]["collateral"] = json!({"kind":"tdx","data":collateral});
        encoded["submission"]["collateral"]["data"][field] = at;
        let decoded = decode_call(&serde_json::to_vec(&encoded).unwrap()).unwrap_or_else(|error| {
            panic!("at-bound vendor field {field} rejected: {}", error as u16)
        });
        assert_ne!(code(verify_call(&decoded, 1_800_000_000)), 2);
        encoded["submission"]["collateral"]["data"][field] = over;
        reject_size(&serde_json::to_vec(&encoded).unwrap());
    };
    for field in [
        "pck_crl_issuer_chain",
        "tcb_info_issuer_chain",
        "tcb_info",
        "qe_identity_issuer_chain",
        "qe_identity",
        "pck_certificate_chain",
    ] {
        check(
            field,
            json!(" ".repeat(MAX_CONFIG_BYTES)),
            json!(" ".repeat(MAX_CONFIG_BYTES + 1)),
        );
    }
    for field in ["root_ca_crl", "pck_crl"] {
        let mut at: dcap_qvl::QuoteCollateralV3 =
            serde_json::from_value(collateral.clone()).unwrap();
        let mut over = at.clone();
        match field {
            "root_ca_crl" => {
                at.root_ca_crl = vec![0; MAX_CRL_BYTES];
                over.root_ca_crl = vec![0; MAX_CRL_BYTES + 1];
            }
            "pck_crl" => {
                at.pck_crl = vec![0; MAX_CRL_BYTES];
                over.pck_crl = vec![0; MAX_CRL_BYTES + 1];
            }
            _ => unreachable!(),
        }
        // Preserve the prescribed vendor's human-byte representation.
        check(
            field,
            serde_json::to_value(at).unwrap()[field].clone(),
            serde_json::to_value(over).unwrap()[field].clone(),
        );
    }
}

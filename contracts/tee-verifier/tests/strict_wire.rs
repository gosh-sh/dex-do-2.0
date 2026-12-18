//! V10 rejects malformed nested forms before any verification or state effect.
mod support;
use serde_json::{json, Value};
use support::*;

fn verification() -> Value {
    #[cfg(feature = "snp")]
    {
        snp_verify([0x55; 32], synthetic::ReportCase::Good)
    }
    #[cfg(not(feature = "snp"))]
    {
        nitro_fixture([0x55; 32], WALLET)["verify"].clone()
    }
}

#[test]
fn v10_verify_all_nested_objects_are_required_unique_known_and_object_only() {
    let mut f = Fixture::new();
    let good = verification();
    for path in [
        vec![],
        vec!["evidence"],
        vec!["collateral"],
        vec!["collateral", "data"],
        vec!["binding"],
        vec!["binding", "owner_contract"],
    ] {
        let mut selected = &good;
        for name in &path {
            selected = &selected[*name];
        }
        for raw in malformed_objects(selected) {
            refused(
                &f.raw(
                    WALLET,
                    "tee.verify",
                    &abi(&replace_nested(&good, &path, &raw)),
                ),
                1002,
            );
        }
    }
    let mut both = good.clone();
    both["cache_key"] = json!("55".repeat(32));
    refused(&f.call(WALLET, "tee.verify", &both), 1002);
    let mut neither = good.clone();
    neither.as_object_mut().unwrap().remove("collateral");
    refused(&f.call(WALLET, "tee.verify", &neither), 1002);
    for key in [
        "cache",
        "policy",
        "context",
        "expected_nonce",
        "now_seconds",
        "verified",
        "signature_valid",
    ] {
        let mut bad = good.clone();
        bad[key] = json!(true);
        refused(&f.call(WALLET, "tee.verify", &bad), 1002);
    }
    for (path, width) in [
        (vec!["evidence", "nonce"], 32),
        (vec!["binding", "network"], 32),
        (vec!["binding", "owner_pubkey"], 32),
        (vec!["binding", "miner_pubkey"], 32),
        (vec!["binding", "nonce"], 32),
        (vec!["binding", "binding_hash"], 32),
        (vec!["binding", "owner_sig"], 64),
        (vec!["binding", "miner_sig"], 64),
        (vec!["binding", "owner_contract", "dapp_id"], 32),
        (vec!["binding", "owner_contract", "account_id"], 32),
    ] {
        for value in [
            json!("AB".repeat(width)),
            json!("aa".repeat(width - 1)),
            json!("gg".repeat(width)),
            json!(vec![1; width]),
            json!(null),
        ] {
            let mut bad = good.clone();
            let mut field = &mut bad;
            for name in &path {
                field = &mut field[*name];
            }
            *field = value;
            refused(&f.call(WALLET, "tee.verify", &bad), 1002);
        }
    }
    for path in [vec!["binding", "v"], vec!["evidence", "v"]] {
        for raw in [b"1.0".as_slice(), b"1e0", b"-1", b"256", b"\"1\"", b"null"] {
            refused(
                &f.raw(
                    WALLET,
                    "tee.verify",
                    &abi(&replace_nested(&good, &path, raw)),
                ),
                1002,
            );
        }
    }
    for value in [json!("%%%"), json!([0, 1]), json!(null)] {
        let mut bad = good.clone();
        bad["evidence"]["key_manifest"] = value;
        refused(&f.call(WALLET, "tee.verify", &bad), 1002);
    }
    for value in [
        json!("AABB"),
        json!("abc"),
        json!("0x00"),
        json!([0]),
        json!(null),
    ] {
        let mut bad = good.clone();
        bad["evidence"]["attestation"] = value;
        refused(&f.call(WALLET, "tee.verify", &bad), 1002);
    }
}

#[test]
fn v10_admission_measurement_objects_and_csp_platform_scope_are_exact() {
    let mut f = Fixture::new();
    let good = json!({"release_id":hex::encode(RELEASE),"measurements":measurements(),"csp_ids":[],"module":false});
    for path in [vec![], vec!["measurements"]] {
        let mut selected = &good;
        for name in &path {
            selected = &selected[*name];
        }
        for raw in malformed_objects(selected) {
            refused(
                &f.raw(
                    store(),
                    "tee.admit",
                    &abi(&replace_nested(&good, &path, &raw)),
                ),
                1002,
            );
        }
    }
    for value in [
        json!("AB".repeat(32)),
        json!("ab".repeat(31)),
        json!("g0".repeat(32)),
        json!(vec![0; 32]),
        json!(null),
    ] {
        let mut bad = good.clone();
        bad["release_id"] = value;
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
    for value in [json!([1]), json!("csp"), json!(null)] {
        let mut bad = good.clone();
        bad["csp_ids"] = value;
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
    for value in [json!(0), json!("false"), json!(null), json!({})] {
        let mut bad = good.clone();
        bad["module"] = value;
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
    if !cfg!(feature = "snp") {
        let mut bad = good.clone();
        bad["csp_ids"] = json!(["foreign"]);
        refused(&f.call(store(), "tee.admit", &bad), 1002);
    }
    let valid = if cfg!(feature = "tdx") {
        "tdx_lite"
    } else {
        "snp"
    };
    if !cfg!(feature = "nitro") {
        let entry = json!({"kind":valid,"os_image_hash":"11".repeat(32)});
        let mut body = good.clone();
        body["measurements"]["os_images"] = json!([entry]);
        for raw in malformed_objects(&body["measurements"]["os_images"][0]) {
            let mut array = b"[".to_vec();
            array.extend_from_slice(&raw);
            array.push(b']');
            refused(
                &f.raw(
                    store(),
                    "tee.admit",
                    &abi(&replace_nested(
                        &body,
                        &["measurements", "os_images"],
                        &array,
                    )),
                ),
                1002,
            );
        }
        let mut foreign = body.clone();
        foreign["measurements"]["os_images"][0]["kind"] = json!(if cfg!(feature = "snp") {
            "tdx_lite"
        } else {
            "snp"
        });
        refused(&f.call(store(), "tee.admit", &foreign), 1002);
    }
    assert_eq!(f.call(store(), "tee.admit", &good).status_code, 0);
}

#[cfg(feature = "snp")]
#[test]
fn v10_snp_uki_nested_integer_and_collateral_encodings_are_exact() {
    let mut f = Fixture::new();
    let good = json!({"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),"csp_ids":[],"module":false});
    for raw in malformed_objects(&good["measurements"]["uki"][0]) {
        let mut array = b"[".to_vec();
        array.extend_from_slice(&raw);
        array.push(b']');
        refused(
            &f.raw(
                store(),
                "tee.admit",
                &abi(&replace_nested(&good, &["measurements", "uki"], &array)),
            ),
            1002,
        );
    }
    for field in ["guest_policy", "vcpus", "guest_features"] {
        for value in [json!(-1), json!(1.0), json!("1"), json!(null)] {
            let mut bad = good.clone();
            bad["measurements"]["uki"][0][field] = value;
            refused(&f.call(store(), "tee.admit", &bad), 1002);
        }
    }
    let mut bad = good.clone();
    bad["measurements"]["uki"][0]["vcpus"] = json!(4294967296u64);
    refused(&f.call(store(), "tee.admit", &bad), 1002);
    let source = verification();
    let prepared = json!({"evidence":source["evidence"],"collateral":source["collateral"]});
    for path in [
        vec![],
        vec!["evidence"],
        vec!["collateral"],
        vec!["collateral", "data"],
    ] {
        let mut selected = &prepared;
        for name in &path {
            selected = &selected[*name];
        }
        for raw in malformed_objects(selected) {
            refused(
                &f.raw(
                    WALLET,
                    "tee.prepare_collateral",
                    &abi(&replace_nested(&prepared, &path, &raw)),
                ),
                1002,
            );
        }
    }
    for field in ["ark_der", "intermediate_der", "vek_der", "crls_der"] {
        let mut bad = prepared.clone();
        bad["collateral"]["data"][field] = json!("not-base64%");
        refused(&f.call(WALLET, "tee.prepare_collateral", &bad), 1002);
    }
}

#[test]
fn v10_u32_lifetime_json_exponent_and_overflow_are_malformed() {
    let mut f = Fixture::new();
    let good = json!({"challenge_s":1,"registration_s":1});
    for field in ["challenge_s", "registration_s"] {
        for raw in [
            b"1e0".as_slice(),
            b"1.0",
            b"0",
            b"4294967296",
            b"18446744073709551616",
            b"-0",
            b"-1",
        ] {
            refused(
                &f.raw(
                    OWNER,
                    "tee.set_times",
                    &abi(&replace_nested(&good, &[field], raw)),
                ),
                1002,
            );
        }
    }
}

#[cfg(feature = "tdx")]
#[test]
fn v10_tdx_collateral_and_legacy_machine_acpi_objects_are_strict_at_every_depth() {
    let mut f = Fixture::new();
    let prepared = tdx_preparation(0);
    for path in [
        vec![],
        vec!["evidence"],
        vec!["collateral"],
        vec!["collateral", "data"],
    ] {
        let mut selected = &prepared;
        for name in &path {
            selected = &selected[*name];
        }
        for raw in malformed_objects(selected) {
            // V4 explicitly assigns missing PCK chain to the core's invalid_tdx_evidence.
            let parsed = serde_json::from_slice::<Value>(&raw).unwrap_or(Value::Null);
            if path == vec!["collateral", "data"]
                && parsed.is_object()
                && parsed.as_object().unwrap().len() + 1 == selected.as_object().unwrap().len()
                && parsed.get("pck_certificate_chain").is_none()
            {
                continue;
            }
            refused(
                &f.raw(
                    WALLET,
                    "tee.prepare_collateral",
                    &abi(&replace_nested(&prepared, &path, &raw)),
                ),
                1002,
            );
        }
    }
    for field in [
        "root_ca_crl",
        "pck_crl",
        "tcb_info_signature",
        "qe_identity_signature",
    ] {
        for value in [
            json!("AABB"),
            json!("abc"),
            json!("0x00"),
            json!([0]),
            json!(null),
        ] {
            let mut bad = prepared.clone();
            bad["collateral"]["data"][field] = value;
            refused(&f.call(WALLET, "tee.prepare_collateral", &bad), 1002);
        }
    }
    let machine = json!({"vm_config_sha256":"11".repeat(32),"mrtd":"22".repeat(48),"rtmr0":"33".repeat(48),"rtmr1":"44".repeat(48),
        "rtmr2":"55".repeat(48),"acpi":{"loader":"66".repeat(48),"rsdp":"77".repeat(48),"tables":"88".repeat(48)}});
    let image = json!({"kind":"tdx_legacy","os_image_hash":"99".repeat(32),"machines":[machine]});
    let body = json!({"release_id":hex::encode(RELEASE),"measurements":{"os_images":[image]},"csp_ids":[],"module":false});
    for (path, selected) in [
        (
            vec!["measurements", "os_images", "0"],
            &body["measurements"]["os_images"][0],
        ),
        (
            vec!["measurements", "os_images", "0", "machines", "0"],
            &body["measurements"]["os_images"][0]["machines"][0],
        ),
        (
            vec!["measurements", "os_images", "0", "machines", "0", "acpi"],
            &body["measurements"]["os_images"][0]["machines"][0]["acpi"],
        ),
    ] {
        for raw in malformed_objects(selected) {
            refused(
                &f.raw(
                    store(),
                    "tee.admit",
                    &abi(&replace_nested(&body, &path, &raw)),
                ),
                1002,
            );
        }
        for field in selected.as_object().unwrap().keys().filter(|key| {
            key.as_str() != "acpi" && key.as_str() != "machines" && key.as_str() != "kind"
        }) {
            let mut target = path.clone();
            target.push(field.as_str());
            for raw in [br#""AABB""#.as_slice(), br#""aa""#, br#"[0]"#, b"null"] {
                refused(
                    &f.raw(
                        store(),
                        "tee.admit",
                        &abi(&replace_nested(&body, &target, raw)),
                    ),
                    1002,
                );
            }
        }
    }
}

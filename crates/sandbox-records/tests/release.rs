//! The release producer `examples/release.rs` over the files of a finished build.
#[allow(dead_code)]
#[path = "../examples/release.rs"]
mod release;

use sandbox_records::{
    crypto::{blake3, sha256},
    DaughterManifest, NetworkRelease, Record,
};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

/// A new directory of this test process, removed when dropped.
struct Files(PathBuf);

impl Files {
    fn new(name: &str) -> Self {
        let name = format!("sandbox-release-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn put(&self, name: &str, data: &[u8]) -> String {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path.to_str().unwrap().into()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn network(files: &Files) -> Result<NetworkRelease, String> {
    for name in ["order", "service"] {
        files.put(&format!("{name}/contract.wasm"), name.as_bytes());
        files.put(&format!("{name}/contract.descriptor"), b"descriptor");
    }
    let facts = json!({"gosh": "11".repeat(32), "packages": "22".repeat(352)});
    release::network(
        &facts,
        &files.0.join("order"),
        &files.0.join("service"),
        None,
    )
}

/// The inputs of a finished build and the bytes of its image.
fn inputs(files: &Files) -> Value {
    let release = network(files).unwrap();
    let image = b"measured image";
    let id = hex(&sha256(image));
    files.put("daughter/tee-miner.efi", image);
    let record = json!({"release_id": id, "daughter": {"artifacts": {
        "rootfs_sha256": "01".repeat(32), "runsc_sha256": "02".repeat(32),
        "enforcement_sha256": "03".repeat(32)}}});
    files.put("daughter/release.json", record.to_string().as_bytes());
    let policy = json!({"snp": {"uki": [{"release_id": id, "measurement": "04".repeat(48),
        "vcpus": 4, "vcpu_type": "EPYC-Genoa", "firmware_sha256": "05".repeat(32),
        "guest_policy": 196608, "guest_features": 1}], "platforms": []}});
    json!({
        "network_release": files.put("network-release.json", &release.to_canonical()),
        "daughter": files.0.join("daughter"),
        "policy": files.put("policy.json", policy.to_string().as_bytes()),
        "profiles": [{"vcpu": 4, "ram_mib": 8192, "disk_mib": 20480},
                     {"vcpu": 4, "ram_mib": 4096, "disk_mib": 20480}],
        "snapshot_hash": "06".repeat(32),
        "build_inputs": files.put("inputs", b"build inputs"),
        "build_evidence": files.put("evidence", b"build evidence"),
        "provider": "vpsbg-sandbox",
        "adapter": files.put("adapter", b"adapter"),
        "api_manifest": files.put("api", b"api manifest"),
        "vlek_miner_release": "07".repeat(32),
    })
}

/// K3 `add_daughter` reads each nested record from its canonical bytes and compares the digests:
/// the admission body carries exactly the records that the producer wrote.
#[test]
fn the_manifest_commits_the_build_and_its_admission_opens_it() {
    let files = Files::new("manifest");
    let inputs = inputs(&files);
    let (manifest, admission) = release::manifest(&inputs).unwrap();
    let network = network(&files).unwrap();
    let canonical = manifest.to_canonical();
    assert_eq!(
        DaughterManifest::from_canonical(&canonical).as_ref(),
        Ok(&manifest)
    );
    assert_eq!(manifest.network_release_sha256, network.sha256());
    assert_eq!(manifest.release_id, sha256(b"measured image"));
    assert_eq!(manifest.source.build_inputs_sha256, sha256(b"build inputs"));
    assert_eq!(manifest.build_evidence_sha256, sha256(b"build evidence"));
    let hosting = &manifest.hosting_profiles[0];
    assert_eq!(hosting.adapter_release_id, sha256(b"adapter"));
    assert_eq!(hosting.api_manifest_sha256, sha256(b"api manifest"));
    assert_eq!(manifest.profiles.len(), 2);

    let body = &admission["add_daughter"];
    assert_eq!(body["release_id"], hex(&manifest.release_id));
    assert_eq!(body["manifest_sha256"], hex(&sha256(&canonical)));
    assert_eq!(body["vlek_miner_release"], "07".repeat(32));
    // serde_json writes sorted keys without whitespace, the canonical form of these records.
    assert_eq!(body["manifest"].to_string().as_bytes(), canonical);
    assert_eq!(
        body["network_release"].to_string().as_bytes(),
        network.to_canonical()
    );
    assert_eq!(
        admission["hosting_profile_sha256"],
        hex(&manifest.hosting_profiles[0].sha256())
    );
    assert_eq!(
        admission["service_binding_sha256"],
        hex(&sha256(&network.service_binding().to_canonical()))
    );
}

#[test]
fn a_manifest_of_other_files_is_refused() {
    let files = Files::new("refused");
    let good = inputs(&files);
    let refused = |name: &str, value: Value| {
        let mut inputs = good.clone();
        inputs[name] = value;
        release::manifest(&inputs).unwrap_err()
    };
    assert!(refused("test_build", json!(true)).contains("test_build"));
    let profile = json!([{"vcpu": 2, "ram_mib": 4096, "disk_mib": 20480}]);
    assert!(refused("profiles", profile).contains("vCPU count"));
    assert!(refused("profiles", json!([])).contains("no valid manifest"));
    assert!(refused("provider", json!("")).contains("no valid manifest"));
    assert!(refused("snapshot_hash", json!("06")).contains("snapshot_hash"));
    let mut policy: Value =
        serde_json::from_slice(&fs::read(files.0.join("policy.json")).unwrap()).unwrap();
    policy["snp"]["uki"][0]["release_id"] = json!("07".repeat(32));
    let policy = files.put("another-policy.json", policy.to_string().as_bytes());
    assert!(refused("policy", json!(policy)).contains("another image"));
    files.put("daughter/tee-miner.efi", b"another image");
    let error = release::manifest(&good).unwrap_err();
    assert!(error.contains("not the image"), "{error}");
}

/// K2: the identities follow from the published bytes; a build that differs from the published
/// list is refused.
#[test]
fn the_network_release_names_the_published_code() {
    let files = Files::new("network");
    let release = network(&files).unwrap();
    let package = |wasm: &[u8]| blake3(&[&b"AVM_CODE_PACKAGE"[..], &blake3(wasm)].concat());
    assert_eq!(release.order_package, package(b"order"));
    assert_eq!(release.service_package, package(b"service"));
    assert_eq!(release.order_code_hash, blake3(b"order"));
    assert_eq!(release.order_descriptor_hash, blake3(b"descriptor"));
    let canonical = release.to_canonical();
    assert_eq!(NetworkRelease::from_canonical(&canonical), Ok(release));

    let facts = json!({"gosh": "11".repeat(32), "packages": "22".repeat(352)});
    let anchored = format!(
        "{}524f4f54{}",
        facts["packages"].as_str().unwrap(),
        "45".repeat(32)
    );
    let retained = json!({"gosh": facts["gosh"], "packages": anchored});
    let kept = release::network(
        &retained,
        &files.0.join("order"),
        &files.0.join("service"),
        None,
    )
    .unwrap();
    assert_eq!(hex(&kept.market_package_vector), anchored);
    assert_eq!(
        NetworkRelease::from_canonical(&kept.to_canonical()),
        Ok(kept)
    );
    assert_ne!(
        kept.seller_wallet(&[1; 32]),
        release.seller_wallet(&[1; 32])
    );
    for suffix in [
        "524f4f54".to_string() + &"00".repeat(32),
        "524f4f55".to_string() + &"45".repeat(32),
        "524f4f54".to_string() + &"45".repeat(31),
    ] {
        let invalid = json!({"gosh":facts["gosh"], "packages": "22".repeat(352) + &suffix});
        assert!(release::network(
            &invalid,
            &files.0.join("order"),
            &files.0.join("service"),
            None
        )
        .is_err());
    }
    let published = json!({"contracts": [{"name": "sandbox-order",
        "package_id": "33".repeat(32), "selected_code_id": "44".repeat(32)}]});
    let (order, service) = (files.0.join("order"), files.0.join("service"));
    let error = release::network(&facts, &order, &service, Some(&published)).unwrap_err();
    assert!(error.contains("not the published code"), "{error}");
    let selection = |id: u8, wasm: &[u8]| {
        let selected =
            tee_market_api::k1::selected_code(&[id; 32], &blake3(wasm), &blake3(b"descriptor"));
        hex(&selected.selected_code_id)
    };
    let upgraded = json!({"contracts": [
        {"name":"sandbox-order","package_id":"33".repeat(32),"selected_code_id":selection(0x33,b"order")},
        {"name":"sandbox-service","package_id":"55".repeat(32),"selected_code_id":selection(0x55,b"service")}
    ]});
    let upgraded = release::network(&facts, &order, &service, Some(&upgraded)).unwrap();
    assert_eq!(upgraded.order_package, [0x33; 32]);
    assert_eq!(upgraded.service_package, [0x55; 32]);
    assert_eq!(upgraded.order_code_hash, release.order_code_hash);
    files.put("order/NOT-FOR-DEPLOYMENT", b"");
    let error = release::network(&facts, &order, &service, None).unwrap_err();
    assert!(error.contains("test build"), "{error}");
}

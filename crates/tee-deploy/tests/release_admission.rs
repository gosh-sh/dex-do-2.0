//! The daughter release that the release producer constructs from the files of a finished build is
//! the one that the contract with the published code (K3) admits.
#[allow(dead_code)]
#[path = "../../sandbox-records/examples/release.rs"]
mod release;

use avm_contract_sdk::{Caller, MessageOutput};
use code_store::{CodeStore, CODE_STORE_ADD_DAUGHTER, CODE_STORE_ALLOW_DAUGHTER_ORDER};
use common::testing::{self as contract, Call};
use sandbox_records::{crypto::sha256, Record};
use serde_json::{json, Value};
use std::fs;
use tee_market_api::{k1, method, platform, AddArgs, Encode, MinerRelease, Release};

const NOW: u32 = 1_800_000_000;
const MODULE: [u8; 32] = [0x40; 32];
const MINER: [u8; 32] = [0x07; 32];

/// The answer of K3 in `state` to a call of the GOSH multisig.
fn call(state: &[u8], method: u64, body: Vec<u8>) -> MessageOutput {
    let from = Caller::Internal(contract::multisig());
    let mut call = Call::new(contract::code_store(), from, method, body, NOW);
    // K3 pays its messages to every verifier contract from its own money.
    call.balance = vec![(
        tee_market_api::SHELL_CURRENCY_ID,
        10 * tee_market_api::CODE_STORE_VERIFIER_ADMIN_FUEL,
    )];
    contract::call::<CodeStore>(state, call)
}

/// The call with `body` as the canonical text, whose members are sorted.
fn json_call(state: &[u8], method: u64, body: &Value) -> MessageOutput {
    let sorted: std::collections::BTreeMap<_, _> = body.as_object().unwrap().iter().collect();
    let body = serde_json::to_string(&sorted).unwrap();
    call(state, method, k1::abi_bytes(body.as_bytes()))
}

/// K3 with one publication: a module that carries `adapter` and one SNP miner release.
fn published(adapter: &[u8]) -> Vec<u8> {
    let shared = contract::shared();
    let package = shared.ids.packages.code_store;
    let init = k1::shared_init(&shared);
    let deploy = contract::envelope(package, contract::DAPP, k1::CODE_STORE_SALT, &init);
    let from = Caller::Internal(contract::multisig());
    let deploy = Call::new(contract::code_store(), from, 1, deploy, NOW);
    let state = contract::state(&contract::init::<CodeStore>(deploy));
    let add = AddArgs {
        snapshot_hash: MODULE,
        module: Release {
            release_id: MODULE,
            measurements: br#"{"pcr0":[]}"#.to_vec(),
        },
        miner_releases: vec![MinerRelease {
            platform: platform::SNP,
            release: Release {
                release_id: MINER,
                measurements: b"{}".to_vec(),
            },
        }],
        csp_ids: b"[]".to_vec(),
        adapter_digests: vec![sha256(adapter)],
    };
    contract::state(&call(&state, method::CODE_STORE_ADD, add.to_body()))
}

/// The files of a finished build of `image` in `root` and the producer's inputs for them.
fn inputs(root: &std::path::Path, image: &[u8]) -> Value {
    let put = |name: &str, data: &[u8]| {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path.to_str().unwrap().to_owned()
    };
    for name in ["order", "service"] {
        put(&format!("{name}/contract.wasm"), name.as_bytes());
        put(&format!("{name}/contract.descriptor"), b"descriptor");
    }
    let facts = json!({"gosh": hex::encode(contract::shared().gosh),
        "packages": hex::encode(contract::ids().to_bytes())});
    let (order, service) = (root.join("order"), root.join("service"));
    let network = release::network(&facts, &order, &service, None).unwrap();
    let id = hex::encode(sha256(image));
    let record = json!({"release_id": id, "daughter": {"artifacts": {
        "rootfs_sha256": "01".repeat(32), "runsc_sha256": "02".repeat(32),
        "enforcement_sha256": "03".repeat(32)}}});
    let policy = json!({"snp": {"uki": [{"release_id": id, "measurement": "04".repeat(48),
        "vcpus": 4, "vcpu_type": "EPYC-Genoa", "firmware_sha256": "05".repeat(32),
        "guest_policy": 196608, "guest_features": 1}], "platforms": []}});
    put("daughter/tee-miner.efi", image);
    put("daughter/release.json", record.to_string().as_bytes());
    json!({
        "network_release": put("network-release.json", &network.to_canonical()),
        "daughter": root.join("daughter"),
        "policy": put("policy.json", policy.to_string().as_bytes()),
        "profiles": [{"vcpu": 4, "ram_mib": 4096, "disk_mib": 20480}],
        "snapshot_hash": "06".repeat(32),
        "build_inputs": put("inputs", b"build inputs"),
        "build_evidence": put("evidence", b"build evidence"),
        "provider": "vpsbg-sandbox",
        "adapter": put("adapter", b"adapter"),
        "api_manifest": put("api", b"api manifest"),
    })
}

/// SSSC-08: for every release that the producer constructs, with and without a VLEK miner release,
/// K3 admits exactly the constructed evidence and associates an operator by the constructed facts;
/// a release whose adapter or miner is not published is constructed all the same and refused.
#[test]
fn k3_accepts_exactly_the_constructed_release_evidence() {
    let files = tempfile::tempdir().unwrap();
    let good = inputs(files.path(), b"measured image");
    let state = published(b"adapter");
    let id = hex::encode(sha256(b"measured image"));
    for vlek in [None, Some(hex::encode(MINER))] {
        let mut inputs = good.clone();
        inputs["vlek_miner_release"] = json!(vlek);
        let (manifest, admission) = release::manifest(&inputs).unwrap();
        let body = &admission["add_daughter"];
        let admitted = json_call(&state, CODE_STORE_ADD_DAUGHTER, body);
        assert_eq!(admitted.status_code, 0, "{vlek:?}");
        let fields = contract::fields(&admitted.event_intents[0]);
        let field = |name: &str| fields.iter().find(|(n, _)| n == name).map(|(_, v)| v);
        let digest = manifest.sha256().to_vec();
        assert_eq!(field("manifest_sha256"), Some(&digest));
        assert_eq!(field("release_id"), Some(&manifest.release_id.to_vec()));
        let designated = vlek.map(|_| MINER.to_vec());
        assert_eq!(field("vlek_miner_release"), designated.as_ref());

        // The evidence is the whole admission: another build evidence is another manifest.
        let mut other = body.clone();
        other["manifest"]["build_evidence_sha256"] = json!("08".repeat(32));
        let refused = json_call(&state, CODE_STORE_ADD_DAUGHTER, &other);
        assert_ne!(refused.status_code, 0);
        assert!(refused.event_intents.is_empty());

        let association = json!({
            "release_id": id,
            "operator": "0e".repeat(32),
            "service_binding_sha256": admission["service_binding_sha256"],
            "hosting_profile_sha256": admission["hosting_profile_sha256"],
            "module_release_id": hex::encode(MODULE),
            "module_generation": 1,
        });
        let associate = |state: &[u8]| {
            json_call(state, CODE_STORE_ALLOW_DAUGHTER_ORDER, &association).status_code
        };
        assert_eq!(associate(&contract::applied(&state, &admitted)), 0);
        // The same release at a module that carries another adapter.
        let foreign = published(b"another adapter");
        let admitted = json_call(&foreign, CODE_STORE_ADD_DAUGHTER, body);
        assert_eq!(admitted.status_code, 0);
        assert_ne!(associate(&contract::applied(&foreign, &admitted)), 0);
    }
    let mut unpublished = good.clone();
    unpublished["vlek_miner_release"] = json!("09".repeat(32));
    let (_, admission) = release::manifest(&unpublished).unwrap();
    let refused = json_call(&state, CODE_STORE_ADD_DAUGHTER, &admission["add_daughter"]);
    assert_ne!(refused.status_code, 0);
}

/// SSSC-08: an image of a platform or machine size without a measurement is an unsupported case; a
/// supported image whose build material is missing is a failed construction. The two errors differ,
/// and only the second one names the missing file.
#[test]
fn an_unsupported_case_differs_from_a_failed_construction() {
    let files = tempfile::tempdir().unwrap();
    let good = inputs(files.path(), b"measured image");
    assert!(release::manifest(&good).is_ok());
    let failed = |name: &str, value: Value| {
        let mut inputs = good.clone();
        inputs[name] = value;
        release::manifest(&inputs).unwrap_err()
    };
    let tdx = files.path().join("tdx.json");
    fs::write(&tdx, json!({"tdx": {"os_images": []}}).to_string()).unwrap();
    let size = json!([{"vcpu": 2, "ram_mib": 4096, "disk_mib": 20480}]);
    for unsupported in [failed("policy", json!(tdx)), failed("profiles", size)] {
        assert!(unsupported.starts_with("policy: no "), "{unsupported}");
    }
    for material in ["build_inputs", "build_evidence", "adapter", "api_manifest"] {
        let missing = files.path().join("missing").join(material);
        let error = failed(material, json!(missing));
        let path = missing.to_str().unwrap();
        assert!(error.starts_with(path), "{error}");
        assert!(!error.contains("policy: no "), "{error}");
    }
}

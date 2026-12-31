//! Owner-contract upgrades on the pinned stand with unchanged executable bytes.

use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs::OpenOptions,
    io::{Read, Seek, SeekFrom, Write},
    process::Stdio,
};
use tee_market_api::SHELL_CURRENCY_ID;

// Public synthetic seeds for this fresh local test fixture only.
const PUBLIC_TEST_SEEDS: [[u8; 32]; 3] = [[0x31; 32], [0x32; 32], [0x33; 32]];

fn fixture_sha256(path: &std::path::Path) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(std::fs::read(path).unwrap()))
}

fn initialize_public_fixture(stand: &Stand) {
    let bundle = stand.profile.parent().unwrap().parent().unwrap();
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(bundle.join("BUILD-MANIFEST.json")).unwrap())
            .unwrap();
    let pin: Value =
        serde_json::from_str(include_str!("../../../../contracts/avm-sdk.json")).unwrap();
    for name in ["bundle_version", "sdk_commit", "ackinacki_commit"] {
        assert_eq!(manifest[name], pin[name]);
    }
    let files = &pin["files_sha256"];
    assert_eq!(
        fixture_sha256(&bundle.join("bin/avm-local-stand")),
        files["bin/avm-local-stand"]
    );
    let profile_hash = fixture_sha256(&stand.profile);
    assert_eq!(profile_hash, files["profiles/wasmtime-release-profile.v1"]);

    let mut lease_name = stand.state.file_name().unwrap().to_os_string();
    lease_name.push(".lock");
    let lease = stand.state.with_file_name(lease_name);
    for path in [&stand.state, &lease] {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => panic!("fixture state and lease must be new and absent"),
        }
    }
    // The SDK's init draws the stand's own DApp id, which no deploy uses (K1).
    let args: [String; 0] = [];
    let mut commands = OpenOptions::new()
        .create(true)
        .append(true)
        .open("stand-commands.jsonl")
        .unwrap();
    writeln!(
        commands,
        "{}",
        json!({"binary":stand.binary,"command":"init","state":stand.state,
            "profile":stand.profile,"args":args,"stdout_discarded":true})
    )
    .unwrap();
    let output = Command::new(&stand.binary)
        .args(["init", "--state"])
        .arg(&stand.state)
        .arg("--wasmtime-profile")
        .arg(&stand.profile)
        .args(["--avm-version", "1.2"])
        .args(&args)
        .stdout(Stdio::null())
        .output()
        .unwrap();
    let mut results = OpenOptions::new()
        .create(true)
        .append(true)
        .open("stand-command-results.jsonl")
        .unwrap();
    writeln!(
        results,
        "{}",
        json!({"command":"init","success":output.status.success(),"stdout_discarded":true})
    )
    .unwrap();
    assert!(output.status.success(), "fresh SDK init failed");
    assert!(output.stdout.is_empty());

    let metadata = std::fs::symlink_metadata(&stand.state).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
    assert_eq!(
        metadata.len(),
        404,
        "only pristine SDK state v9 is accepted"
    );
    let permissions = metadata.permissions();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stand.state)
        .unwrap();
    // SDK v9 has a 76-byte public prefix and a 232-byte nonseed suffix.
    // Positional reads never consume the 96-byte seed span in between.
    let read_nonseed = |file: &mut std::fs::File| {
        let mut prefix = [0; 76];
        let mut suffix = [0; 232];
        file.seek(SeekFrom::Start(0)).unwrap();
        file.read_exact(&mut prefix).unwrap();
        file.seek(SeekFrom::Start(172)).unwrap();
        file.read_exact(&mut suffix).unwrap();
        (prefix, suffix)
    };
    let (prefix, suffix) = read_nonseed(&mut file);
    assert_eq!(&prefix[..8], b"AVMLSF01");
    assert_eq!(&prefix[8..10], &9_u16.to_le_bytes());
    assert_eq!(&prefix[10..12], &[0; 2]);
    let dapp_id: [u8; 32] = prefix[44..76].try_into().unwrap();
    assert_ne!(dapp_id, [0; 32]);
    assert_eq!(&suffix[64..72], &0_u64.to_le_bytes());
    assert_eq!(&suffix[72..80], &1_u64.to_le_bytes());
    assert!(suffix[80..136].iter().all(|byte| *byte == 0));
    for count in suffix[136..188].as_chunks::<4>().0 {
        assert_eq!(count, &0_u32.to_le_bytes());
    }
    // v9: the one initialized DApp, the stand's own, then the control journal.
    assert_eq!(&suffix[188..192], &1_u32.to_le_bytes());
    assert_eq!(&suffix[192..224], &dapp_id);
    assert_eq!(&suffix[224..226], &2_u16.to_le_bytes());
    assert_eq!(&suffix[226..232], &[0; 6]);

    file.seek(SeekFrom::Start(76)).unwrap();
    file.write_all(&PUBLIC_TEST_SEEDS.concat()).unwrap();
    assert_eq!(file.stream_position().unwrap(), 172);
    file.flush().unwrap();
    file.sync_all().unwrap();
    assert_eq!(read_nonseed(&mut file), (prefix, suffix));
    assert_eq!(file.metadata().unwrap().len(), 404);
    assert_eq!(file.metadata().unwrap().permissions(), permissions);
    drop(file);
    assert_eq!(fixture_sha256(&stand.profile), profile_hash);

    let public_keys =
        PUBLIC_TEST_SEEDS.map(|seed| SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    assert!(public_keys.iter().all(|key| key != &[0; 32]));
    assert!(
        public_keys[0] != public_keys[1]
            && public_keys[0] != public_keys[2]
            && public_keys[1] != public_keys[2]
    );
    let snapshot = stand.ok("inspect", &[]);
    assert_eq!(snapshot["state_version"], 9);
    assert_eq!(snapshot["config_hash"], hex::encode(&prefix[12..44]));
    assert_eq!(snapshot["dapp_id"], hex::encode(dapp_id));
    assert_eq!(snapshot["registry_root"], hex::encode(&suffix[..32]));
    for (role, key) in ["developer", "package_owner", "user"]
        .into_iter()
        .zip(public_keys)
    {
        assert_eq!(snapshot["identities"][role], hex::encode(key));
    }
    for collection in [
        "registry_entries",
        "code_blobs",
        "abi_blobs",
        "funding",
        "accounts",
        "receipts",
        "prepared_selection_ids",
    ] {
        assert!(snapshot[collection].as_array().unwrap().is_empty());
    }
    assert_eq!(snapshot["height"], 0);
    assert_eq!(snapshot["accepted_input_count"], 0);
    assert_eq!(snapshot["init_event_count"], 0);
    assert_eq!(snapshot["cumulative_fee_shells"], "0");
    assert_eq!(snapshot["queue"]["message_count"], 0);
    assert_eq!(snapshot["queue"]["byte_count"], 0);
    assert!(snapshot["counters"]
        .as_object()
        .unwrap()
        .values()
        .all(|value| value.as_u64() == Some(0)));
}

fn package(artifacts: &std::path::Path) -> String {
    let hash = blake3::hash(&std::fs::read(artifacts.join("contract.wasm")).unwrap());
    blake3::hash(&[b"AVM_CODE_PACKAGE".as_slice(), hash.as_bytes()].concat())
        .to_hex()
        .to_string()
}

fn inspect(stand: &Stand, address: &str) -> Value {
    stand.ok("inspect", &["--account".into(), address.into()])
}

struct UpgradeAccount {
    inspected: Value,
    metadata: Value,
    image: Vec<u8>,
    balances: BTreeMap<u32, u128>,
}

impl UpgradeAccount {
    fn read(stand: &Stand, address: &str, native: &Value) -> Self {
        let inspected = inspect(stand, address);
        let metadata = native["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|account| account["address"] == address)
            .expect("upgrade destination in native account list")
            .clone();
        let image = stand.canonical_account(address);
        assert_eq!(metadata["canonical_byte_length"], image.len());
        assert_eq!(metadata["account_hash"], inspected["account_hash"]);
        assert_eq!(
            inspected["account_hash"],
            blake3::hash(&image).to_hex().as_str(),
            "stand account hash commits the canonical image"
        );
        let balances = account_currencies(&image).collect();
        Self {
            inspected,
            metadata,
            image,
            balances,
        }
    }

    fn evidence(&self) -> Value {
        let balances: BTreeMap<_, _> = self
            .balances
            .iter()
            .map(|(currency, amount)| (currency, amount.to_string()))
            .collect();
        json!({"account":self.inspected,"metadata":self.metadata,"currency_balances":balances})
    }
}

fn charged_shells(receipt: &Value) -> u128 {
    receipt["charged_shells"].as_str().unwrap().parse().unwrap()
}

fn refused_upgrade(
    stand: &Stand,
    address: &str,
    attempt: &str,
    relay: Option<&str>,
    submit: impl FnOnce() -> Value,
) -> Value {
    let native_before = stand.ok("inspect", &[]);
    let before = UpgradeAccount::read(stand, address, &native_before);
    let events = stand.ok("events", &[]);
    let relay_balance = relay.map(|sender| stand.shells(sender));
    let result = submit();
    let native_after = stand.ok("inspect", &[]);
    let after = UpgradeAccount::read(stand, address, &native_after);
    for key in ["address", "selected_code_id", "raw_state"] {
        assert_eq!(
            after.inspected[key], before.inspected[key],
            "{attempt} preserves {key}"
        );
    }
    assert_eq!(
        stand.ok("events", &[]),
        events,
        "{attempt} commits no events"
    );
    assert_eq!(
        native_after["registry_root"], native_before["registry_root"],
        "{attempt} commits no code library changes"
    );
    let receipts_before = native_before["receipts"].as_array().unwrap();
    let receipts_after = native_after["receipts"].as_array().unwrap();
    let (previous, receipts) = receipts_after.split_at(receipts_before.len());
    assert_eq!(
        previous, receipts_before,
        "native receipt history is append-only"
    );

    let (charge, rent, fee) = if let Some(sender) = relay {
        assert_eq!(
            native_before["queue"],
            json!({"message_count":0,"byte_count":0})
        );
        assert_eq!(native_after["queue"], native_before["queue"]);
        // The owner double sends one zero-value upgrade. Its failed delivery
        // produces the stand's automatic no-handler refund back to the sender.
        let [relay_receipt, destination_receipt, refund_receipt] = receipts else {
            panic!("{attempt} must retain the relay, destination and automatic refund receipts");
        };
        assert_eq!(relay_receipt, &result["receipt"]);
        assert_eq!(charged_shells(refund_receipt), 0);
        assert_eq!(
            native_after["counters"]["message_executor_calls"]
                .as_u64()
                .unwrap(),
            native_before["counters"]["message_executor_calls"]
                .as_u64()
                .unwrap()
                + 2,
            "only the relay and destination execute guest code"
        );
        assert_eq!(
            relay_balance
                .unwrap()
                .checked_sub(charged_shells(relay_receipt)),
            Some(stand.shells(sender)),
            "the zero-value refund leaves the sender with just its relay charge"
        );
        let unrelated_accounts = |native: &Value| {
            native["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|account| account["address"] != address && account["address"] != sender)
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            unrelated_accounts(&native_after),
            unrelated_accounts(&native_before)
        );
        let charge = charged_shells(destination_receipt);
        let block_time = u64::from(stand.time.get());
        let elapsed = block_time
            .checked_sub(before.metadata["storage_last_paid"].as_u64().unwrap())
            .unwrap();
        let price: u128 = native_before["local_config"]["storage_price_per_byte_second"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let rent = before.image.len() as u128 * u128::from(elapsed) * price;
        let fee = charge
            .checked_sub(rent)
            .expect("destination receipt covers its accrued rent");
        for account in [&before, &after] {
            assert_eq!(account.metadata["storage_due_payment"], "0");
            assert_eq!(account.metadata["storage_unpaid_tx_count"], 0);
        }
        assert_eq!(after.metadata["storage_last_paid"], block_time);
        assert!(
            after.metadata["transaction_lt"].as_u64().unwrap()
                > before.metadata["transaction_lt"].as_u64().unwrap()
        );
        let mut balances = before.balances.clone();
        let shells = balances
            .get_mut(&SHELL_CURRENCY_ID)
            .expect("funded destination");
        *shells = shells
            .checked_sub(charge)
            .expect("destination covers native charge");
        assert_eq!(
            after.balances, balances,
            "{attempt} debits only the destination receipt charge"
        );
        // The fully funded fixture has no debt or delayed payment to encode in
        // its canonical rent section. Its funded currency entries stay present.
        let end_of_balances = 35 + 20 * balances.len();
        assert_eq!(&after.image[..35], &before.image[..35]);
        assert_eq!(
            &after.image[end_of_balances..],
            &before.image[end_of_balances..]
        );
        (charge, rent, fee)
    } else {
        assert_eq!(result["error"], "upgrade rejected canonical operation: local external ingress rejection: AccountKeyNotAllowed");
        assert_eq!(
            native_after, native_before,
            "{attempt} admits no native transaction"
        );
        assert_eq!(
            after.inspected, before.inspected,
            "{attempt} preserves full account inspection"
        );
        assert_eq!(
            after.image, before.image,
            "{attempt} preserves the canonical account image"
        );
        (0, 0, 0)
    };
    json!({"attempt":attempt,"before":before.evidence(),"after":after.evidence(),
        "charged_shells":charge.to_string(),"storage_rent_shells":rent.to_string(),
        "execution_fee_shells":fee.to_string(),"native_receipts":receipts})
}

fn upgrade_artifacts(stand: &Stand, config: &Value) -> BTreeMap<&'static str, PathBuf> {
    let mut artifacts = BTreeMap::from([("order", stand.order_artifacts.clone())]);
    for platform in ["snp", "tdx", "nitro"] {
        if let Some(path) = configured_artifacts(config, platform) {
            artifacts.insert(platform, PathBuf::from(path));
        }
    }
    artifacts
}

fn request(stand: &Stand, owner: &str, address: &str, target: &str, code_hash: &str) -> Value {
    stand.call(
        owner,
        "stand.upgrade",
        &json!({
            "destination":address,"target_selected_code_id":target,"expected_code_hash":code_hash
        }),
    )
}

fn publish_schema_selection(
    stand: &Stand,
    artifacts: &std::path::Path,
    name: &str,
    initial: &Value,
    owner_id: &str,
    owner: &str,
) -> (String, String) {
    let output = PathBuf::from(format!("upgrade-target-{name}"));
    std::fs::create_dir(&output).unwrap();
    for file in ["contract.wasm", "contract.acab", "contract.descriptor"] {
        std::fs::copy(artifacts.join(file), output.join(file)).unwrap();
    }
    let mut descriptor = std::fs::read(output.join("contract.descriptor")).unwrap();
    // Canonical descriptor: execution_mode:u8, state_schema_id:[u8;32].
    // The payload is deliberately identical: this qualifies selection migration,
    // not semantic compatibility with a different verifier policy or program.
    assert!(descriptor.len() >= 33);
    descriptor[1] ^= 1;
    std::fs::write(output.join("contract.descriptor"), &descriptor).unwrap();
    // Canonical ACAB has a 54-byte header with state_schema_id at bytes 8..40.
    let mut acab = std::fs::read(output.join("contract.acab")).unwrap();
    assert!(acab.len() >= 54);
    assert_eq!(&acab[..4], b"ACAB");
    assert_eq!(&acab[4..8], &[0; 4]);
    assert_eq!(&acab[52..54], &[0; 2]);
    acab[8..40].copy_from_slice(&descriptor[1..33]);
    std::fs::write(output.join("contract.acab"), &acab).unwrap();
    publish_committed_selection(
        stand,
        &output,
        &package(artifacts),
        &format!("upgrade-schema-{name}"),
        initial,
        owner_id,
        owner,
    )
}

fn publish_committed_selection(
    stand: &Stand,
    artifacts: &std::path::Path,
    package: &str,
    salt: &str,
    initial: &Value,
    owner_id: &str,
    owner: &str,
) -> (String, String) {
    let wasm = std::fs::read(artifacts.join("contract.wasm")).unwrap();
    let acab = std::fs::read(artifacts.join("contract.acab")).unwrap();
    let descriptor = std::fs::read(artifacts.join("contract.descriptor")).unwrap();
    let package_id: [u8; 32] = hex::decode(package).unwrap().try_into().unwrap();
    let owner_id: [u8; 32] = hex::decode(owner_id).unwrap().try_into().unwrap();
    let code_hash = blake3::hash(&wasm);
    let descriptor_hash = blake3::hash(&descriptor);
    let abi_hash = blake3::hash(&[b"AVM_ABI".as_slice(), acab.as_slice()].concat());
    let selected_code_id = blake3::hash(
        &[
            b"AVM_CODE_SELECTION".as_slice(),
            package_id.as_slice(),
            code_hash.as_bytes(),
            descriptor_hash.as_bytes(),
        ]
        .concat(),
    );
    let init_data = hex::decode(initial.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap();
    let init_hash = blake3::hash(&init_data);
    let salt_length = u16::try_from(salt.len()).unwrap().to_le_bytes();
    let account_id = blake3::hash(
        &[
            b"AVM_ACCOUNT_ID".as_slice(),
            0_u16.to_le_bytes().as_slice(),
            package_id.as_slice(),
            owner_id.as_slice(),
            salt_length.as_slice(),
            salt.as_bytes(),
            init_hash.as_bytes(),
        ]
        .concat(),
    );
    let destination = format!(
        "{}:{}",
        owner.split_once(':').unwrap().0,
        account_id.to_hex()
    );

    // Canonical 288-byte ACDP header; existing package, new selection, no code.
    let mut body = vec![0; 288];
    body[..4].copy_from_slice(b"ACDP");
    body[4..6].copy_from_slice(&0x0002_u16.to_le_bytes());
    body[8..40].copy_from_slice(selected_code_id.as_bytes());
    body[40..72].copy_from_slice(&package_id);
    body[72..104].copy_from_slice(code_hash.as_bytes());
    body[104..136].copy_from_slice(descriptor_hash.as_bytes());
    body[136..168].copy_from_slice(&owner_id);
    body[168..200].copy_from_slice(init_hash.as_bytes());
    body[232..264].copy_from_slice(abi_hash.as_bytes());
    body[266..268].copy_from_slice(&salt_length);
    body[268..272].copy_from_slice(&u32::try_from(init_data.len()).unwrap().to_le_bytes());
    body[272..276].copy_from_slice(&0_u32.to_le_bytes());
    body[276..280].copy_from_slice(&u32::try_from(descriptor.len()).unwrap().to_le_bytes());
    body[280..284].copy_from_slice(&u32::try_from(acab.len()).unwrap().to_le_bytes());
    body[286..288].copy_from_slice(&0_u16.to_le_bytes());
    body.extend_from_slice(salt.as_bytes());
    body.extend_from_slice(&init_data);
    body.extend_from_slice(&descriptor);
    body.extend_from_slice(&acab);
    let digest = blake3::hash(&[b"AVM_DEPLOY_OWNER_AUTH".as_slice(), body.as_slice()].concat());
    let signature = SigningKey::from_bytes(&PUBLIC_TEST_SEEDS[1]).sign(digest.as_bytes());
    body[4..6].copy_from_slice(&0x0022_u16.to_le_bytes());
    body.extend_from_slice(&signature.to_bytes());
    assert!(body.len() <= 65_536);

    stand.fund(&destination, DEPLOY_FUNDING);
    stand.call(
        owner,
        "stand.deploy",
        &json!({"destination":destination,"body":hex::encode(body)}),
    );
    let published = inspect(stand, &destination);
    let selection = published["selected_code_id"].as_str().unwrap().to_owned();
    assert_eq!(selection, selected_code_id.to_hex().as_str());
    (selection, code_hash.to_hex().to_string())
}

fn publish_selection(
    stand: &Stand,
    artifacts: &std::path::Path,
    package: &str,
    salt: &str,
    initial: &Value,
    owner_id: &str,
) -> (String, String) {
    let mut args = vec![
        "--wasm".into(),
        artifacts.join("contract.wasm").display().to_string(),
        "--acab".into(),
        artifacts.join("contract.acab").display().to_string(),
        "--descriptor".into(),
        artifacts.join("contract.descriptor").display().to_string(),
        "--package-id".into(),
        package.into(),
        "--salt-hex".into(),
        hex::encode(salt),
        "--init-json".into(),
        initial.to_string(),
        "--owner-id".into(),
        owner_id.into(),
    ];
    args.extend(stand.timestamps());
    // The SDK publishes a selection through a separately initialized account.
    // It is not the account whose existing state is upgraded below.
    let (accepted, required) = stand.command("publish-version", &args);
    assert!(
        !accepted,
        "unfunded version deployment unexpectedly succeeded"
    );
    assert_eq!(required["error"], "funding_required", "{required}");
    let address = required["address"].as_str().expect("publication address");
    stand.fund(address, DEPLOY_FUNDING);
    stand.ok("publish-version", &args);
    let result = inspect(stand, address);
    let selection = result["selected_code_id"]
        .as_str()
        .expect("published selection")
        .to_owned();
    let code_hash = blake3::hash(&std::fs::read(artifacts.join("contract.wasm")).unwrap())
        .to_hex()
        .to_string();
    (selection, code_hash)
}

#[test]
#[ignore = "requires the pinned SDK and all platform stand artifacts; run tests/stand/run.py"]
fn real_owner_contract_upgrade_keeps_k1_state_and_rejects_unauthorized() {
    check_owner_upgrades(false);
}

#[test]
#[ignore = "requires the pinned SDK and all platform stand artifacts; run tests/stand/run.py"]
fn owner_contract_upgrades_for_configured_contracts() {
    check_owner_upgrades(true);
}

fn check_owner_upgrades(allow_subset: bool) {
    let config: Value = serde_json::from_slice(&std::fs::read("stand-e2e.json").unwrap()).unwrap();
    let stand = Stand::configured();
    initialize_public_fixture(&stand);
    let owner_artifacts = PathBuf::from(
        config["owner_artifacts"]
            .as_str()
            .expect("owner contract artifacts"),
    );
    // K1: the owner double is the GOSH multisig, the first contract of the GOSH DApp; the other owner
    // and every contract it deploys share that DApp.
    let owner = stand.deploy(&owner_artifacts, "upgrade-owner", &json!("0x"), None);
    let user = stand.ok("inspect", &[])["identities"]["user"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = stand.deploy_internal(&owner, &owner_artifacts, "other-owner", &json!("0x"), &user);
    let artifacts = upgrade_artifacts(&stand, &config);
    // Per-contract capture uses independent stand states. The full gate covers
    // all configured artifacts even when the runner supplies a subset filter.
    let checked: Vec<&str> = match (allow_subset, config["upgrade_contracts"].as_array()) {
        (true, Some(names)) => names.iter().map(|name| name.as_str().unwrap()).collect(),
        _ => artifacts.keys().copied().collect(),
    };
    assert!(!checked.is_empty() && checked.iter().all(|name| artifacts.contains_key(name)));
    let initial = json!(format!("0x{}", hex::encode(stand.package_ids())));
    let owner_id = owner.split_once(':').unwrap().1;
    let mut receipts = Vec::new();
    for (name, artifact) in artifacts.iter().filter(|(name, _)| checked.contains(name)) {
        let salt = if *name == "order" {
            "miner.order".to_owned()
        } else {
            format!("tee.verifier.{name}")
        };
        let address = stand.deploy_internal(&owner, artifact, &salt, &initial, owner_id);
        let normal_method = if *name == "order" {
            "miner.order.set_hosting"
        } else {
            "tee.set_times"
        };
        let mut normal_body = if *name == "order" {
            json!({"hosting":[{"number":7,"name":"dummy","price":100}]})
        } else {
            json!({"challenge_s":600,"registration_s":86400})
        };
        normal_body.sort_all_objects();
        stand.relay(&owner, &address, normal_method, &normal_body, 0);
        if *name != "order" {
            stand.fund_verifier_calls(&other, 1);
            stand.relay(&other, &address, "tee.challenge", &json!({}), 0);
        }
        let before = inspect(&stand, &address);
        let (target, code_hash) =
            publish_schema_selection(&stand, artifact, name, &initial, owner_id, &owner);
        assert_ne!(
            before["selected_code_id"], target,
            "distinct same-package selection"
        );
        let mut refusals = vec![refused_upgrade(
            &stand,
            &address,
            "unauthorized internal upgrade",
            Some(&other),
            || request(&stand, &other, &address, &target, &code_hash),
        )];
        for identity in ["user", "developer", "package-owner"] {
            let mut args = vec![
                "--address".into(),
                address.clone(),
                "--selected-code-id".into(),
                target.clone(),
                "--migration-payload-hex".into(),
                String::new(),
                "--identity".into(),
                identity.into(),
            ];
            refusals.push(refused_upgrade(
                &stand,
                &address,
                &format!("external {identity}"),
                None,
                || {
                    args.extend(stand.timestamps());
                    let (accepted, result) = stand.command("upgrade", &args);
                    assert!(
                        !accepted,
                        "external identity must not authorize owner-contract upgrade: {result}"
                    );
                    result
                },
            ));
        }
        refusals.push(refused_upgrade(
            &stand,
            &address,
            "wrong target hash",
            Some(&owner),
            || request(&stand, &owner, &address, &target, &"00".repeat(32)),
        ));
        request(&stand, &owner, &address, &target, &code_hash);
        let after = inspect(&stand, &address);
        assert_eq!(
            after["address"], before["address"],
            "K1 address stays fixed"
        );
        assert_eq!(
            after["selected_code_id"], target,
            "internal owner upgrade commits new selection"
        );
        assert_eq!(
            after["raw_state"], before["raw_state"],
            "complete application state survives migration"
        );
        assert_ne!(
            after["account_hash"], before["account_hash"],
            "selection is part of account commitment"
        );
        stand.relay(&owner, &address, normal_method, &normal_body, 0);
        assert_eq!(
            inspect(&stand, &address)["selected_code_id"],
            target,
            "normal call runs after upgrade"
        );
        if *name != "order" {
            let policy_b_artifacts = PathBuf::from(
                config[format!("{name}_policy_b_artifacts")]
                    .as_str()
                    .expect("successor immutable-policy verifier artifacts"),
            );
            let policy_b = config["test_policy_b_sha256"]
                .as_str()
                .expect("successor policy digest");
            let (policy_target, policy_code_hash) = publish_selection(
                &stand,
                &policy_b_artifacts,
                &package(artifact),
                &format!("upgrade-policy-b-{name}"),
                &initial,
                owner_id,
            );
            assert_ne!(
                code_hash, policy_code_hash,
                "actual B policy is embedded in different executable bytes"
            );
            let before_policy = inspect(&stand, &address);
            let upgrade = json!({"destination":address,"target_selected_code_id":policy_target,
                "expected_code_hash":policy_code_hash});
            refusals.push(refused_upgrade(
                &stand,
                &address,
                "unauthorized policy upgrade",
                Some(&other),
                || stand.call(&other, "stand.upgrade", &upgrade),
            ));
            // The state holds no policy, so a migration payload is refused.
            let mut migration = upgrade.clone();
            migration["migration_policy_sha256"] = json!(policy_b);
            refusals.push(refused_upgrade(
                &stand,
                &address,
                "unsupported policy migration payload",
                Some(&owner),
                || stand.call(&owner, "stand.upgrade", &migration),
            ));
            stand.call(&owner, "stand.upgrade", &upgrade);
            let migrated = inspect(&stand, &address);
            assert_eq!(migrated["address"], before_policy["address"]);
            assert_eq!(migrated["selected_code_id"], policy_target);
            assert_eq!(
                migrated["raw_state"], before_policy["raw_state"],
                "all maps, nonces and times survive the policy B code switch unchanged"
            );
            stand.fund_verifier_calls(&owner, 1);
            stand.relay(&owner, &address, "tee.challenge", &json!({}), 0);
            let live_b = inspect(&stand, &address);
            assert_ne!(
                live_b["raw_state"], migrated["raw_state"],
                "B-compiled code accepts A's state and commits a normal challenge"
            );
            assert_eq!(live_b["selected_code_id"], policy_target);
            receipts.push(json!({"contract":name,"policy_b_selected_code_id":policy_target,
                "policy_b_code_hash":policy_code_hash,"policy_b_sha256":policy_b,
                "before_policy":before_policy,"migrated":migrated,"live_b":live_b,
                "scope":"policy B code switch with unchanged state and normal challenge; no positive attestation across upgrade"}));
        }
        receipts.push(
            json!({"contract":name,"address":address,"before":before,"after":after,
            "target_selected_code_id":target,"expected_code_hash":code_hash,
                "refusals":refusals,
            "scope":"same executable and policy bytes; descriptor schema migration only"}),
        );
    }
    std::fs::write(
        "owner-upgrade-result.json",
        serde_json::to_vec_pretty(&receipts).unwrap(),
    )
    .unwrap();
}

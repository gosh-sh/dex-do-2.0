//! Real SDK stand execution with local-only console and receiver doubles.
//! Run the ignored test through tests/stand/run.py; no provider is contacted.

use super::*;
#[cfg(feature = "test-certificates")]
#[path = "market_run.rs"]
mod market_run;
#[path = "../../tests/stand/upgrade_flow.rs"]
mod upgrade_flow;
#[path = "../../tests/stand/verifier_flow.rs"]
mod verifier_flow;
use crate::{
    local_stand::LocalStandChain,
    orders::{ChainInputs, PackageIds},
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io::Write,
    path::PathBuf,
    process::Command,
};
use tee_miner::Attestor;

struct Stand {
    binary: PathBuf,
    profile: PathBuf,
    state: PathBuf,
    order_artifacts: PathBuf,
    receiver_artifacts: PathBuf,
    time: Cell<u32>,
    selections: RefCell<BTreeMap<PathBuf, (String, String)>>,
}

impl Stand {
    fn configured() -> Self {
        let config: Value =
            serde_json::from_slice(&std::fs::read("stand-e2e.json").unwrap()).unwrap();
        let path = |key: &str| PathBuf::from(config[key].as_str().unwrap());
        Self {
            binary: path("binary"),
            profile: path("profile"),
            state: path("state"),
            order_artifacts: path("order_artifacts"),
            receiver_artifacts: path("receiver_artifacts"),
            time: Cell::new(1_800_000_000),
            selections: RefCell::new(BTreeMap::new()),
        }
    }

    fn command(&self, command: &str, args: &[String]) -> (bool, Value) {
        let command_receipt = json!({"binary":self.binary,"command":command,"state":self.state,
            "profile":self.profile,"args":args});
        let mut commands = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("stand-commands.jsonl")
            .unwrap();
        writeln!(&mut commands, "{command_receipt}").unwrap();
        let output = Command::new(&self.binary)
            .args([command, "--state"])
            .arg(&self.state)
            .arg("--wasmtime-profile")
            .arg(&self.profile)
            .args(args)
            .output()
            .unwrap();
        let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "stand returned invalid JSON: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        if matches!(command, "deploy" | "call" | "events") {
            let mut results = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("stand-command-results.jsonl")
                .unwrap();
            writeln!(
                &mut results,
                "{}",
                json!({"command":command,"success":output.status.success(),"result":value})
            )
            .unwrap();
        }
        (output.status.success(), value)
    }

    fn ok(&self, command: &str, args: &[String]) -> Value {
        let (success, value) = self.command(command, args);
        assert!(success, "stand {command} failed: {value}");
        value
    }

    fn timestamps(&self) -> Vec<String> {
        let time = self.time.get() + 1;
        self.time.set(time);
        vec![
            "--block-time".into(),
            time.to_string(),
            "--created-at".into(),
            time.to_string(),
            "--expire-at".into(),
            (time + 3600).to_string(),
            "--fuel-fee-shells".into(),
            "1000".into(),
        ]
    }

    fn fund(&self, address: &str, shells: u64) {
        self.ok(
            "fund-user",
            &[
                "--address".into(),
                address.into(),
                "--shells".into(),
                shells.to_string(),
            ],
        );
    }

    fn fund_verifier_calls(&self, address: &str, calls: u64) {
        let fee = u64::try_from(tee_market_api::CALL_FEE).unwrap();
        self.fund(address, calls.checked_mul(fee).unwrap());
    }

    fn deploy(
        &self,
        artifacts: &std::path::Path,
        salt: &str,
        init: &Value,
        owner: Option<&str>,
    ) -> String {
        let cached = self.selections.borrow().get(artifacts).cloned();
        let previous = self.ok("inspect", &[])["prepared_selection_ids"]
            .as_array()
            .unwrap()
            .clone();
        let mut args = if let Some((package, selection)) = &cached {
            vec![
                "--package-id".into(),
                package.clone(),
                "--selected-code-id".into(),
                selection.clone(),
            ]
        } else {
            vec![
                "--wasm".into(),
                artifacts.join("contract.wasm").display().to_string(),
                "--acab".into(),
                artifacts.join("contract.acab").display().to_string(),
                "--descriptor".into(),
                artifacts.join("contract.descriptor").display().to_string(),
            ]
        };
        args.extend([
            "--check-memory".into(),
            "--salt-hex".into(),
            hex::encode(salt),
            "--init-json".into(),
            init.to_string(),
        ]);
        if let Some(owner) = owner {
            args.extend(["--owner-id".into(), owner.into()]);
        }
        args.extend(self.timestamps());
        let (ok, required) = self.command("deploy", &args);
        assert!(!ok, "unfunded deployment unexpectedly succeeded");
        assert_eq!(required["error"], "funding_required", "{required}");
        let address = required["address"].as_str().unwrap().to_owned();
        self.fund(&address, 10_000_000);
        self.ok("deploy", &args);
        if cached.is_none() {
            let code = blake3::hash(&std::fs::read(artifacts.join("contract.wasm")).unwrap());
            let package = blake3::hash(&[b"AVM_CODE_PACKAGE".as_slice(), code.as_bytes()].concat())
                .to_hex()
                .to_string();
            let inspected = self.ok("inspect", &[]);
            let added: Vec<_> = inspected["prepared_selection_ids"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|id| !previous.contains(id))
                .collect();
            assert_eq!(added.len(), 1);
            self.selections.borrow_mut().insert(
                artifacts.to_path_buf(),
                (package, added[0].as_str().unwrap().to_owned()),
            );
        }
        address
    }

    fn call(&self, address: &str, method: &str, body: &Value) -> Value {
        let (success, value) = self.call_as(address, method, body, "user", "");
        assert!(success, "stand call failed: {value}");
        value
    }

    fn call_as(
        &self,
        address: &str,
        method: &str,
        body: &Value,
        identity: &str,
        extra: &str,
    ) -> (bool, Value) {
        let mut args = vec![
            "--address".into(),
            address.into(),
            "--method".into(),
            method.into(),
            "--args-json".into(),
            json!(format!(
                "0x{}",
                hex::encode(serde_json::to_vec(body).unwrap())
            ))
            .to_string(),
            "--identity".into(),
            identity.into(),
            "--extra-currencies".into(),
            extra.into(),
        ];
        args.extend(self.timestamps());
        self.command("call", &args)
    }

    fn owner_ingress(&self, address: &str) {
        // This SDK's ACAB cannot expose the single-segment receive method.
        // Owner ingress reaches WASM; the internal wallet alone retains
        // application authorization for administrative methods.
        let (accepted, value) = self.call_as(
            address,
            "miner.order.set_hosting",
            &json!({"hosting":[]}),
            "user",
            "",
        );
        // SDK 0.6.8 reports a nonzero contract status like the node: an admitted, charged call that
        // failed. R1: WASM takes the call only from the operator's address, never from a key.
        assert!(!accepted, "owner ingress is granted nothing: {value}");
        assert_eq!(
            value["error"], "execution_failed",
            "owner ingress must reach WASM: {value}"
        );
        assert_eq!(value["state_committed"], true, "{value}");
        assert_eq!(
            value["status_code"], 1001,
            "owner ingress reaches WASM, which grants it nothing"
        );
    }

    fn relay(
        &self,
        wallet: &str,
        destination: &str,
        method: &str,
        body: &Value,
        shells: u64,
    ) -> Value {
        let mut bytes = serde_json::to_vec(body).unwrap();
        if method == "tee.deploy_answer" {
            // W4: the whole body, whose first 72 bytes the module's wallet writes over.
            bytes = [
                [0xff; 72].as_slice(),
                &(bytes.len() as u32).to_le_bytes(),
                &bytes,
            ]
            .concat();
        }
        self.relay_body(wallet, destination, method, &bytes, shells)
    }

    fn relay_body(
        &self,
        wallet: &str,
        destination: &str,
        method: &str,
        bytes: &[u8],
        shells: u64,
    ) -> Value {
        let mut body = relay_args(destination, method, bytes, shells);
        if wallet.split_once(':').unwrap().0 != destination.split_once(':').unwrap().0 {
            // G6: a message between DApps carries its FUEL reserve, paid by its sender.
            body["fuel"] = json!(self.cross_dapp_fuel());
        }
        let (accepted, value) = self.call_as(wallet, "stand.relay", &body, "user", "");
        if accepted {
            return value;
        }
        // Contract-owned K1 relay doubles retain the external deployer's test
        // ingress key. A rejected ingress charges nothing and reaches no WASM.
        assert!(
            value.to_string().contains("AccountKeyNotAllowed"),
            "relay ingress: {value}"
        );
        let (accepted, value) = self.call_as(wallet, "stand.relay", &body, "developer", "");
        assert!(accepted, "stand relay failed: {value}");
        value
    }

    /// The FUEL reserve, in SHELL, of the stand's largest execution, as the deployment module's answers carry it.
    fn cross_dapp_fuel(&self) -> u64 {
        let config = &self.ok("inspect", &[])["local_config"];
        let fuel = config["max_message_execution_fuel"].as_u64().unwrap();
        fuel.div_ceil(config["fuel_per_shell"].as_u64().unwrap())
    }

    /// K2: the code of `artifacts` is published once, by an external deploy of one unused copy, which
    /// creates its own new DApp; every later deploy names the published code.
    fn publish(
        &self,
        artifacts: &std::path::Path,
        init: &Value,
        owner: Option<&str>,
    ) -> (String, String) {
        if self.selections.borrow().get(artifacts).is_none() {
            self.deploy(artifacts, "unused-copy", init, owner);
        }
        self.selections.borrow()[artifacts].clone()
    }

    /// K1: the ten package ids, the init data; the receiver double is the code store and the wallet, and
    /// the stand has no book, Boosts, mining root and parameters contract.
    fn package_ids(&self) -> [u8; 320] {
        let config: Value =
            serde_json::from_slice(&std::fs::read("stand-e2e.json").unwrap()).unwrap();
        stand_package_ids(&config)
    }

    /// K1, K2: `deployer`, the first contract of its DApp, deploys the published code of `artifacts` by
    /// an internal message into its own DApp; returns the new address.
    fn deploy_internal(
        &self,
        deployer: &str,
        artifacts: &std::path::Path,
        salt: &str,
        init: &Value,
        owner_id: &str,
    ) -> String {
        let (package, selection) = self.publish(artifacts, init, Some(owner_id));
        let hash =
            |name: &str| *blake3::hash(&std::fs::read(artifacts.join(name)).unwrap()).as_bytes();
        let init_data = hex::decode(init.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap();
        let init_hash = *blake3::hash(&init_data).as_bytes();
        let package = hex::decode(package).unwrap();
        let owner = hex::decode(owner_id).unwrap();
        let salt_length = (salt.len() as u16).to_le_bytes();
        let account = blake3::hash(
            &[
                b"AVM_ACCOUNT_ID\0\0".as_slice(),
                &package,
                &owner,
                &salt_length,
                salt.as_bytes(),
                &init_hash,
            ]
            .concat(),
        );
        let address = format!(
            "{}:{}",
            deployer.split_once(':').unwrap().0,
            account.to_hex()
        );
        // Canonical 288-byte ACDP header over the published selection, without code.
        let mut envelope = vec![0; 288];
        envelope[..4].copy_from_slice(b"ACDP");
        envelope[8..40].copy_from_slice(&hex::decode(&selection).unwrap());
        envelope[40..72].copy_from_slice(&package);
        envelope[72..104].copy_from_slice(&hash("contract.wasm"));
        envelope[104..136].copy_from_slice(&hash("contract.descriptor"));
        envelope[136..168].copy_from_slice(&owner);
        envelope[168..200].copy_from_slice(&init_hash);
        envelope[266..268].copy_from_slice(&salt_length);
        envelope[268..272].copy_from_slice(&(init_data.len() as u32).to_le_bytes());
        envelope.extend_from_slice(salt.as_bytes());
        envelope.extend_from_slice(&init_data);
        self.fund(&address, 10_000_000);
        let body = json!({"destination":address,"body":hex::encode(envelope)});
        let (accepted, value) = self.call_as(deployer, "stand.deploy", &body, "user", "");
        if !accepted {
            assert!(
                value.to_string().contains("AccountKeyNotAllowed"),
                "internal deploy: {value}"
            );
            let (accepted, value) = self.call_as(deployer, "stand.deploy", &body, "developer", "");
            assert!(accepted, "internal deploy failed: {value}");
        }
        let deployed = self.ok("inspect", &["--account".into(), address.clone()]);
        assert_eq!(
            deployed["selected_code_id"], selection,
            "internal deploy of {salt}"
        );
        address
    }

    fn raw_state(&self, address: &str) -> Vec<u8> {
        let inspected = self.ok("inspect", &["--account".into(), address.into()]);
        hex::decode(inspected["raw_state"].as_str().expect("raw account state")).unwrap()
    }

    fn receipts(&self, address: &str) -> Vec<Value> {
        let bytes = self.raw_state(address);
        // Receiver state stores the persistent owner key before private JSON.
        serde_json::from_slice(&bytes[32..]).unwrap()
    }

    fn shells(&self, address: &str) -> u128 {
        account_currencies(&self.canonical_account(address))
            .find_map(|(id, amount)| (id == tee_market_api::SHELL_CURRENCY_ID).then_some(amount))
            .unwrap_or(0)
    }

    fn canonical_account(&self, address: &str) -> Vec<u8> {
        // Pinned SDK local-state v9 wraps canonical account codec v1 records.
        // Skip identity bytes without decoding or exposing them.
        let bytes = std::fs::read(&self.state).unwrap();
        assert_eq!(&bytes[..8], b"AVMLSF01");
        assert_eq!(u16::from_le_bytes(bytes[8..10].try_into().unwrap()), 9);
        struct Reader<'a> {
            bytes: &'a [u8],
            offset: usize,
        }
        impl<'a> Reader<'a> {
            fn take(&mut self, n: usize) -> &'a [u8] {
                let data = &self.bytes[self.offset..self.offset + n];
                self.offset += n;
                data
            }
            fn count(&mut self) -> usize {
                u32::from_le_bytes(self.take(4).try_into().unwrap()) as usize
            }
        }
        let mut reader = Reader {
            bytes: &bytes,
            offset: 308,
        };
        for key_bytes in [33, 32, 32] {
            for _ in 0..reader.count() {
                reader.take(key_bytes);
                let len = reader.count();
                reader.take(len);
            }
        }
        for _ in 0..reader.count() {
            reader.take(64 + 8);
            let currencies = reader.count();
            reader.take(currencies * 20);
        }
        let wanted = chain_address(address);
        for _ in 0..reader.count() {
            let key = reader.take(64);
            reader.take(32 + 8 + 4 + 16 + 1);
            let len = reader.count();
            let account = reader.take(len);
            if key == wanted {
                return account.to_vec();
            }
        }
        panic!("account missing from retained stand state");
    }

    fn result_payloads(&self, receiver: &str) -> Vec<usize> {
        let events = self.ok("events", &[]);
        events["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|encoded| {
                let bytes = hex::decode(
                    encoded
                        .as_str()
                        .expect("documented events JSON contains hex strings"),
                )
                .unwrap();
                let segments = [bytes.as_slice()];
                let reader = capnp::message::Reader::new(
                    capnp::message::SegmentArray::new(&segments),
                    capnp::message::ReaderOptions::new(),
                );
                let event = reader
                    .get_root::<crate::event_log_capnp::avm_event::Reader<'_>>()
                    .unwrap();
                let emitter = [
                    event.get_src_dapp().unwrap(),
                    event.get_src_account().unwrap(),
                ]
                .concat();
                if event.get_event_name().unwrap().to_str().unwrap() != "deploy.result"
                    || emitter != chain_address(receiver)
                {
                    return None;
                }
                let fields = event.get_fields().unwrap();
                assert_eq!(fields.len(), 11);
                let mut size = event.get_event_name().unwrap().len();
                for topic in event.get_topics().unwrap().iter() {
                    size += topic.unwrap().len();
                }
                for field in fields.iter() {
                    let name = field.get_name().unwrap().to_str().unwrap();
                    assert!(
                        !matches!(name, "answer" | "answer_sig"),
                        "full signed payload belongs in the wallet message"
                    );
                    size += name.len();
                    size += match field.get_value().unwrap().which().unwrap() {
                        crate::event_log_capnp::event_value::U64Value(_) => 8,
                        crate::event_log_capnp::event_value::DataValue(value) => {
                            value.unwrap().len()
                        }
                        _ => panic!("unexpected summary field type"),
                    };
                }
                Some(size)
            })
            .collect()
    }

    fn seller_successes(&self, verifier: &str) -> Vec<Value> {
        let events = self.ok("events", &[]);
        events["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|encoded| {
                let bytes = hex::decode(encoded.as_str().unwrap()).unwrap();
                let segments = [bytes.as_slice()];
                let reader = capnp::message::Reader::new(
                    capnp::message::SegmentArray::new(&segments),
                    capnp::message::ReaderOptions::new(),
                );
                let event = reader
                    .get_root::<crate::event_log_capnp::avm_event::Reader<'_>>()
                    .unwrap();
                if event.get_event_name().unwrap().to_str().unwrap() != "deploy.success"
                    || [
                        event.get_src_dapp().unwrap(),
                        event.get_src_account().unwrap(),
                    ]
                    .concat()
                        != chain_address(verifier)
                {
                    return None;
                }
                let fields = event.get_fields().unwrap();
                assert_eq!(fields.len(), 5);
                let mut result = serde_json::Map::new();
                let mut size = 64 + "deploy.success".len();
                let topics = event.get_topics().unwrap();
                assert_eq!(topics.len(), 1);
                assert_eq!(topics.get(0).unwrap(), chain_address(verifier));
                for field in fields.iter() {
                    let name = field.get_name().unwrap().to_str().unwrap();
                    size += name.len();
                    let value = match field.get_value().unwrap().which().unwrap() {
                        crate::event_log_capnp::event_value::U64Value(value) => {
                            size += 8;
                            json!(value)
                        }
                        crate::event_log_capnp::event_value::DataValue(value) => {
                            let value = value.unwrap();
                            size += value.len();
                            json!(hex::encode(value))
                        }
                        _ => panic!("unexpected seller success field type"),
                    };
                    assert!(result.insert(name.into(), value).is_none());
                }
                assert!(size <= 484);
                Some(Value::Object(result))
            })
            .collect()
    }

    fn next_rent(&self, address: &str) -> (u128, Value) {
        let inspected = self.ok("inspect", &[]);
        let account = inspected["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|account| account["address"] == address)
            .unwrap();
        let bytes = account["canonical_byte_length"].as_u64().unwrap();
        let data_bytes = self.raw_state(address).len();
        // Account codec v1: header33, currency count2, one SHELL entry20,
        // data length4, then exact state data.
        assert_eq!(bytes as usize, 33 + 2 + 20 + 4 + data_bytes);
        assert!(
            bytes <= 65536,
            "fixture uses one unchunked canonical account"
        );
        assert_eq!(account["storage_due_payment"], "0");
        let elapsed =
            u64::from(self.time.get() + 1) - account["storage_last_paid"].as_u64().unwrap();
        let price: u128 = inspected["local_config"]["storage_price_per_byte_second"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        (
            u128::from(bytes) * u128::from(elapsed) * price,
            json!({"canonical_account_bytes":bytes,"account_header_balance_prefix_bytes":59,
                "raw_data_bytes":data_bytes,"storage_last_paid":account["storage_last_paid"],
                "next_block_time":self.time.get()+1,"elapsed_seconds":elapsed,
                "price_per_byte_second":price.to_string(),"prior_due_payment":account["storage_due_payment"]}),
        )
    }

    fn fees(&self) -> u128 {
        let inspected = self.ok("inspect", &[]);
        inspected["cumulative_fee_shells"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }
}

fn account_currencies(account: &[u8]) -> impl Iterator<Item = (u32, u128)> + '_ {
    let count = u16::from_le_bytes(account[33..35].try_into().unwrap()) as usize;
    account[35..35 + count * 20]
        .as_chunks::<20>()
        .0
        .iter()
        .map(|extra| {
            (
                u32::from_le_bytes(extra[..4].try_into().unwrap()),
                u128::from_le_bytes(extra[4..].try_into().unwrap()),
            )
        })
}

/// An address as the two account identities of an owner binding.
fn chain_owner(address: &str) -> [[u8; 32]; 2] {
    let address = chain_address(address);
    [0, 32].map(|start| address[start..start + 32].try_into().unwrap())
}

fn chain_address(address: &str) -> [u8; 64] {
    hex::decode(address.replace(':', ""))
        .unwrap()
        .try_into()
        .unwrap()
}

/// The V12 `deploy_answer` input of a receipt: only its signed answer and signature.
fn signed_answer(receipt: &Value) -> Value {
    json!({"answer": receipt["answer"], "answer_sig": receipt["answer_sig"]})
}

fn checked_receipt(
    receipt: &Value,
    inputs: &ChainInputs,
    wallet: [u8; 64],
    number: u64,
) -> answer::Answer {
    let envelope = DeployAnswer {
        nitro_verifier: inputs.nitro_verifier,
        answer: hex::decode(receipt["answer"].as_str().unwrap()).unwrap(),
        answer_sig: hex::decode(receipt["answer_sig"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        relay: None,
    };
    let decoded = answer::decode(&envelope.answer).unwrap();
    assert_eq!(receipt["order"], decoded.order);
    assert_eq!(receipt["module_pubkey"], hex::encode(decoded.module_pubkey));
    assert_eq!(answer::encode(&decoded).unwrap(), envelope.answer);
    assert_eq!(decoded.order, number);
    assert_eq!(decoded.wallet, wallet);
    VerifyingKey::from_bytes(&decoded.module_pubkey)
        .unwrap()
        .verify_strict(
            &Sha256::digest(&envelope.answer),
            &Signature::from_bytes(&envelope.answer_sig),
        )
        .unwrap();
    decoded
}

#[tokio::test(start_paused = true)]
#[ignore = "requires pinned SDK artifacts; run tests/stand/run.py"]
async fn real_stand_order_failure_retry_success_receipt_and_refund() {
    let stand = Stand::configured();
    stand.ok("init", &[]);
    let wallet = stand.deploy(&stand.receiver_artifacts, "relay", &json!("0x"), None);
    let receiver = stand.deploy(
        &stand.receiver_artifacts,
        "nitro-double",
        &json!("0x"),
        None,
    );
    let package_ids = stand.package_ids();
    let constructor = json!(format!("0x{}", hex::encode(package_ids)));
    // K1: the relay double is the GOSH multisig, the first contract of the GOSH DApp; it deploys the
    // order contract by an internal message into that DApp.
    let order_address = stand.deploy_internal(
        &wallet,
        &stand.order_artifacts,
        "miner.order",
        &constructor,
        wallet.split_once(':').unwrap().1,
    );
    let owner_probe = stand.deploy(&stand.order_artifacts, "owner-probe", &constructor, None);
    stand.owner_ingress(&owner_probe);
    let probe_state = stand.raw_state(&owner_probe);
    let probe_balance = stand.shells(&owner_probe);
    let probe_fees = stand.fees();
    let (accepted, foreign) = stand.call_as(
        &owner_probe,
        "miner.order.set_hosting",
        &json!({"hosting":[]}),
        "developer",
        "",
    );
    assert!(!accepted, "foreign signing key must be rejected");
    assert!(
        foreign.to_string().contains("AccountKeyNotAllowed"),
        "{foreign}"
    );
    assert_eq!(stand.raw_state(&owner_probe), probe_state);
    assert_eq!(stand.shells(&owner_probe), probe_balance);
    assert_eq!(stand.fees(), probe_fees);
    let (accepted, value) = stand.call_as(
        &owner_probe,
        "miner.order.set_hosting",
        &json!({"hosting":[]}),
        "user",
        "2:1",
    );
    assert!(!accepted, "external calls cannot carry value");
    assert!(
        value.to_string().contains("ExternalValueNotAllowed"),
        "{value}"
    );
    assert_eq!(stand.raw_state(&owner_probe), probe_state);
    assert_eq!(stand.shells(&owner_probe), probe_balance);
    assert_eq!(stand.fees(), probe_fees);
    let order_owner_key = stand.raw_state(&order_address)[4..36].to_vec();
    stand.fund(&wallet, 1_000_000);
    let inputs = ChainInputs {
        nitro_verifier: chain_address(&receiver),
        code_store: chain_address(&wallet),
        package_ids: PackageIds::Legacy(package_ids),
    };
    let chain = LocalStandChain::new(
        stand.binary.clone(),
        stand.state.clone(),
        stand.profile.clone(),
        inputs.clone(),
        true,
    )
    .unwrap();
    let console = state(vec![
        Attempt::Fail(DeployStep::Upload, Some("123"), None),
        Attempt::Success,
    ]);
    let deployment = unbound(console.clone());
    let operator = chain_owner(&wallet);
    let binding = binding_request_to(&owner(), &deployment.status(), NETWORK, operator);
    deployment
        .core
        .bind_owner(serde_json::from_value(binding).unwrap())
        .unwrap();
    assert_eq!(
        inputs.order_contract(&operator[1]),
        chain_address(&order_address),
        "the module computes the order contract's address from its owner binding"
    );
    deployment.process_chain(&chain, &inputs).await.unwrap();
    let mut hosting: Vec<Value> = (0..8)
        .map(|number| json!({"number":number,"name":"1234567890123456","price":100}))
        .collect();
    hosting[7]["price"] = json!(1000);
    assert_eq!(serde_json::to_vec(&hosting).unwrap().len(), 410);
    stand.relay(
        &wallet,
        &order_address,
        "miner.order.set_hosting",
        &json!({"hosting":hosting}),
        0,
    );
    let accepted_state = stand.raw_state(&order_address);
    assert_eq!(&accepted_state[4..36], order_owner_key);
    let accepted: Value = serde_json::from_slice(&accepted_state[36..]).unwrap();
    assert_eq!(accepted["hosting"], json!(hosting));
    let accepted_events = stand.ok("events", &[]);
    hosting[7]["price"] = json!(10000);
    assert_eq!(serde_json::to_vec(&hosting).unwrap().len(), 411);
    stand.relay(
        &wallet,
        &order_address,
        "miner.order.set_hosting",
        &json!({"hosting":hosting}),
        0,
    );
    assert_eq!(
        stand.raw_state(&order_address),
        accepted_state,
        "411-byte hosting does not commit"
    );
    assert_eq!(
        stand.ok("events", &[]),
        accepted_events,
        "411-byte hosting emits nothing"
    );
    let hosting_proof = json!({"accepted_json_bytes":410,"rejected_json_bytes":411,
        "rejected_body":json!({"hosting":hosting}),
        "state_at_410":hex::encode(&accepted_state),"state_after_411":hex::encode(stand.raw_state(&order_address)),
        "events_at_410":accepted_events,"events_after_411":stand.ok("events",&[])});
    stand.relay(
        &wallet,
        &order_address,
        "miner.order.set_hosting",
        &json!({"hosting":[{"number":7,"name":"dummy","price":100}]}),
        0,
    );
    stand.relay(
        &wallet,
        &order_address,
        "miner.order.admit",
        &json!({"release_id":hex::encode(Sha256::digest(IMAGE))}),
        0,
    );
    stand.relay(
        &wallet,
        &order_address,
        "miner.order.order",
        &json!({"provider":7,"release_id":hex::encode(Sha256::digest(IMAGE))}),
        100,
    );
    let snapshot = chain.snapshot().await.unwrap();
    assert_eq!(snapshot.orders.len(), 1);
    assert_eq!(snapshot.orders[0].wallet, chain_address(&wallet));
    assert_eq!(
        snapshot.orders[0].order_contract,
        chain_address(&order_address)
    );
    assert_eq!(snapshot.orders[0].provider, "dummy");
    deployment.process_chain(&chain, &inputs).await.unwrap();
    let receipts = stand.receipts(&receiver);
    assert_eq!(receipts.len(), 1);
    let first = checked_receipt(&receipts[0], &inputs, chain_address(&wallet), 1);
    assert_eq!(first.attempt, 1);
    assert!(
        matches!(first.body,AnswerBody::Failure { ref code,step:Step::Upload,.. } if code=="provider_error")
    );
    assert!(
        stand.seller_successes(&receiver).is_empty(),
        "failed attempt has no certificate event"
    );
    assert_eq!(
        chain.snapshot().await.unwrap().results.len(),
        1,
        "actual failure event drives retry"
    );
    let foreign = stand.deploy(
        &stand.receiver_artifacts,
        "foreign-emitter",
        &json!("0x"),
        None,
    );
    stand.call(&foreign, "tee.deploy_answer", &signed_answer(&receipts[0]));
    assert_eq!(
        chain.snapshot().await.unwrap().results.len(),
        1,
        "a real foreign emitter with valid signed fields is ignored"
    );
    deployment.process_chain(&chain, &inputs).await.unwrap();
    tokio::time::advance(RETRY - Duration::from_secs(1)).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!(stand.receipts(&receiver).len(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    let receipts = stand.receipts(&receiver);
    assert_eq!(receipts.len(), 2);
    let second = checked_receipt(&receipts[1], &inputs, chain_address(&wallet), 1);
    assert_eq!(second.attempt, 2);
    assert!(
        matches!(second.body,AnswerBody::Success {ref machine_id,ref image_id,..} if machine_id=="123" && image_id=="456")
    );
    if let AnswerBody::Success {
        ref certificate,
        ref address,
        ..
    } = second.body
    {
        assert_eq!(hex::decode(&certificate.preimage).unwrap().len(), 156);
        assert_eq!(hex::decode(&certificate.sig).unwrap().len(), 64);
        assert_eq!(
            stand.seller_successes(&receiver),
            vec![json!({
                "order":1,
                "wallet":hex::encode(chain_address(&wallet)),
                "operator":hex::encode(operator[1]),
                "deploy_cert":format!("{}{}",certificate.preimage,certificate.sig),
                "address":hex::encode(address.as_bytes()),
            })],
            "seller obtains the exact DeployCert and endpoint from actual verifier events"
        );
    }
    assert_eq!(console.lock().unwrap().plans.len(), 2);
    assert_eq!(console.lock().unwrap().plans[1], json!({"server_id":123}));
    assert_eq!(
        console.lock().unwrap().labels,
        vec![crate::orders::order_label(&chain_address(&order_address), 1); 2]
    );
    let completed = chain.snapshot().await.unwrap();
    assert_eq!(
        completed.results.len(),
        2,
        "actual success event completes the order"
    );
    assert_eq!(completed.results[1].attempt, 2);
    assert_eq!(completed.results[1].kind, 0);
    for (result, receipt) in completed.results.iter().zip(&receipts) {
        assert_eq!(result.order, 1);
        assert_eq!(result.wallet, chain_address(&wallet));
        assert_eq!(result.operator, operator[1]);
        assert_eq!(
            result.answer_sha256.as_slice(),
            Sha256::digest(hex::decode(receipt["answer"].as_str().unwrap()).unwrap()).as_slice()
        );
    }
    assert_eq!(completed.results[0].code, "provider_error");
    assert_eq!(completed.results[0].step, Step::Upload);
    assert_eq!(completed.results[1].step, Step::Certify);
    assert!(completed.results[1].code.is_empty());
    assert_eq!(
        completed.results[1].machine_id_sha256.as_slice(),
        Sha256::digest(b"123").as_slice()
    );
    assert_eq!(
        completed.results[1].image_id_sha256.as_slice(),
        Sha256::digest(b"456").as_slice()
    );
    deployment.process_chain(&chain, &inputs).await.unwrap();
    tokio::time::advance(RETRY).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!(
        stand.receipts(&receiver).len(),
        2,
        "success prevents more attempts"
    );
    let events_before = stand.ok("events", &[]);
    assert_eq!(&stand.raw_state(&order_address)[4..36], order_owner_key);
    let wallet_before = stand.shells(&wallet);
    let order_before = stand.shells(&order_address);
    let fees_before = stand.fees();
    let (order_rent, rent_proof) = stand.next_rent(&order_address);
    let order_state_before = stand.raw_state(&order_address);
    stand.relay(
        &wallet,
        &order_address,
        "miner.order.order",
        &json!({"provider":7,"release_id":hex::encode(Sha256::digest(IMAGE))}),
        99,
    );
    assert_eq!(
        chain.snapshot().await.unwrap().orders.len(),
        1,
        "refused order emits no order"
    );
    assert_eq!(
        stand.ok("events", &[]),
        events_before,
        "refused order emits no event"
    );
    assert_eq!(
        stand.raw_state(&order_address),
        order_state_before,
        "refused order leaves state and order counter unchanged"
    );
    assert_eq!(
        stand.shells(&order_address) + order_rent,
        order_before,
        "refused payment does not stay at order contract; only exact accrued rent is charged"
    );
    assert_eq!(
        stand.shells(&wallet) + (stand.fees() - fees_before - order_rent),
        wallet_before,
        "all 99 SHELL return to ordering wallet, minus actual stand fees"
    );
    std::fs::write(
        "stand-e2e-receipts.json",
        serde_json::to_vec_pretty(&receipts).unwrap(),
    )
    .unwrap();
    // Aggregate event budget includes topic, name and every field name/value.
    let event_payload = 64
        + "deploy.result".len()
        + [
            "order",
            "wallet",
            "operator",
            "attempt",
            "kind",
            "step",
            "code",
            "machine_id_sha256",
            "image_id_sha256",
            "answer_sha256",
            "failed_ids",
        ]
        .iter()
        .map(|name| name.len())
        .sum::<usize>()
        + 8
        + 64
        + 32
        + 8
        + 8
        + 8
        + 32
        + 32
        + 32
        + 32;
    // Proposed M V10: `failed_ids` adds 4 bytes per deletion failure, at most 16.
    let worst_case_payload = event_payload + 16 * 4;
    assert_eq!(event_payload, 426);
    assert_eq!(worst_case_payload, 490);
    assert!(worst_case_payload <= 500);
    assert_eq!(stand.result_payloads(&receiver), vec![event_payload; 2]);
    let proof = json!({"hosting":hosting_proof,
        "refund":{"sent_shells":"99","wallet_before":wallet_before.to_string(),"wallet_after":stand.shells(&wallet).to_string(),
            "order_before":order_before.to_string(),"order_after":stand.shells(&order_address).to_string(),
            "fees_before":fees_before.to_string(),"fees_after":stand.fees().to_string(),"order_rent_shells":order_rent.to_string(),
            "rent":rent_proof,"order_state_before":hex::encode(&order_state_before),"order_state_after":hex::encode(stand.raw_state(&order_address))},
        "event_capacity":{"runtime_limit":500,"failure_payload_bytes":event_payload,
            "success_payload_bytes":event_payload,"worst_case_payload_bytes":worst_case_payload,
            "success_result_event_emitted":true,
            "scope":"compact failure and success events; full signed answers in receiver state; V12 is not implemented"}});
    std::fs::write(
        "stand-e2e-proof.json",
        serde_json::to_vec_pretty(&proof).unwrap(),
    )
    .unwrap();

    // Exercise the actual receiver and SDK encoder at both TDA1 bounds without
    // adding module attempts or changing the paid order's failure/success path.
    let mut maximum_receipts = Vec::new();
    for (index, original) in receipts.iter().enumerate() {
        let number = 100 + index as u64;
        let mut maximum =
            answer::decode(&hex::decode(original["answer"].as_str().unwrap()).unwrap()).unwrap();
        maximum.order = number;
        maximum.delete_failures = (0..16)
            .map(|entry| DeleteFailure {
                resource: Resource::Machine,
                resource_id: format!("{entry:02}{}", "d".repeat(253)),
            })
            .collect();
        match &mut maximum.body {
            AnswerBody::Success {
                machine_id,
                image_id,
                address,
                ..
            } => {
                *machine_id = "m".repeat(255);
                *image_id = "i".repeat(255);
                *address = "2606:4700:4700:1111:2222:3333:4444:5555".into();
            }
            AnswerBody::Failure {
                machine_id,
                image_id,
                code,
                ..
            } => {
                *machine_id = "m".repeat(255);
                *image_id = "i".repeat(255);
                *code = "c".repeat(32);
            }
        }
        let encoded = answer::encode(&maximum).unwrap();
        let mut call = original.clone();
        call["order"] = json!(number);
        call["answer"] = json!(hex::encode(&encoded));
        call["answer_sig"] = json!(deployment
            .core
            .sign_digest(&Sha256::digest(&encoded).into()));
        stand.call(&receiver, "tee.deploy_answer", &signed_answer(&call));
        let retained = stand.receipts(&receiver);
        assert_eq!(
            retained.last(),
            Some(&call),
            "full maximum answer retained byte-for-byte"
        );
        let checked = checked_receipt(
            retained.last().unwrap(),
            &inputs,
            chain_address(&wallet),
            number,
        );
        assert_eq!(checked.delete_failures.len(), 16);
        assert!(checked
            .delete_failures
            .iter()
            .all(|entry| entry.resource_id.len() == 255));
        let snapshot = chain.snapshot().await.unwrap();
        assert_eq!(snapshot.results.len(), 3 + index);
        let result = snapshot.results.last().unwrap();
        assert_eq!(result.order, number);
        assert_eq!(
            result.answer_sha256.as_slice(),
            Sha256::digest(&encoded).as_slice()
        );
        assert_eq!(
            result.machine_id_sha256.as_slice(),
            Sha256::digest("m".repeat(255)).as_slice()
        );
        assert_eq!(
            result.image_id_sha256.as_slice(),
            Sha256::digest("i".repeat(255)).as_slice()
        );
        assert_eq!(result.kind, if index == 0 { 1 } else { 0 });
        assert_eq!(
            result.failed_ids,
            checked
                .delete_failures
                .iter()
                .map(|entry| {
                    let digest = Sha256::digest(format!("machine\0{}", entry.resource_id));
                    [digest[0], digest[1], digest[2], digest[3]]
                })
                .collect::<Vec<_>>()
        );
        maximum_receipts.push(call);
    }
    assert_eq!(stand.receipts(&receiver).len(), 4);
    // The two earlier summaries name no deletion failure; the two maximum answers name 16 each.
    assert_eq!(
        stand.result_payloads(&receiver),
        vec![
            event_payload,
            event_payload,
            worst_case_payload,
            worst_case_payload
        ]
    );
    assert_eq!(console.lock().unwrap().plans.len(), 2);
    std::fs::write(
        "stand-e2e-maximum-receipts.json",
        serde_json::to_vec_pretty(&maximum_receipts).unwrap(),
    )
    .unwrap();

    // M D1: the module's event view over the events of the two contracts it follows.
    let is_fresh = || deployment.event_view.lock().unwrap().is_fresh();
    let times = json!({"name":"tee.verifier.times","challenge_s":300,"registration_s":86400});
    let release = |id: [u8; 32]| {
        json!({"name":"tee.release.added","module_release_id":hex::encode(id),
            "snapshot_hash":hex::encode([0x74; 32])})
    };
    stand.call(&foreign, "stand.event", &times);
    stand.call(&foreign, "stand.event", &release([0x73; 32]));
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert!(!is_fresh(), "a foreign emitter's events are ignored");
    stand.call(&receiver, "stand.event", &times);
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert!(is_fresh());
    tokio::time::advance(Duration::from_secs(301)).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert!(
        !is_fresh(),
        "a read that brings no newer block does not restart the lag"
    );
    stand.call(&wallet, "stand.event", &release([0x71; 32]));
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert!(is_fresh(), "the running release's block restarts the lag");
    stand.call(&wallet, "stand.event", &release([0x73; 32]));
    assert_eq!(
        deployment.process_chain(&chain, &inputs).await,
        Err(RELEASE_ADDED.to_owned())
    );
    assert_eq!(console.lock().unwrap().plans.len(), 2);
}

/// A `stand.relay` request whose ABI body has exactly `bytes` bytes and whose
/// forwarded JSON payload fills the rest. Returns the request and the payload.
fn sized_relay(destination: &str, bytes: usize) -> (Value, Vec<u8>) {
    // The bytes ABI prefixes the request JSON with its u32 length. The hex
    // payload grows in steps of two, so the shells digit count fixes parity.
    for shells in [0_u64, 10] {
        let request = |payload: &[u8]| {
            json!({"destination":destination,"method":"tee.verified",
                "body":hex::encode(payload),"shells":shells})
        };
        let rest = bytes - 4 - serde_json::to_vec(&request(b"")).unwrap().len();
        if rest.is_multiple_of(2) {
            let payload = serde_json::to_vec(&json!({"fill":"a".repeat(rest / 2 - 11)})).unwrap();
            let request = request(&payload);
            assert_eq!(4 + serde_json::to_vec(&request).unwrap().len(), bytes);
            return (request, payload);
        }
    }
    unreachable!()
}

fn relay_args(destination: &str, method: &str, bytes: &[u8], shells: u64) -> Value {
    // The relay attaches the method's fixed tariff once on top of `shells`.
    let tariff = tee_seller::tariff(tee_seller::method_id(method));
    let shells =
        u64::try_from(u128::from(shells) + tariff).expect("stand relay attachment fits u64");
    json!({"destination":destination,"method":method,
        "body":hex::encode(bytes),"shells":shells})
}

fn configured_artifacts<'a>(config: &'a Value, name: &str) -> Option<&'a str> {
    let key = format!("{name}_artifacts");
    match config.get(&key) {
        Some(Value::Null) if name == "tdx" => None,
        Some(Value::String(path)) => Some(path),
        _ => panic!("missing stand artifact directory: {key}"),
    }
}

fn stand_package_ids(config: &Value) -> [u8; 320] {
    let mut ids = [0; 320];
    for (package, name) in [
        (2, "receiver"),
        (3, "order"),
        (6, "nitro"),
        (7, "snp"),
        (8, "tdx"),
        (9, "module_wallet"),
    ] {
        let Some(artifacts) = configured_artifacts(config, name) else {
            continue;
        };
        let wasm = std::fs::read(PathBuf::from(artifacts).join("contract.wasm")).unwrap();
        let code = blake3::hash(&wasm);
        let id = blake3::hash(&[b"AVM_CODE_PACKAGE".as_slice(), code.as_bytes()].concat());
        ids[32 * package..32 * (package + 1)].copy_from_slice(id.as_bytes());
    }
    ids
}

#[test]
fn relay_fixture_uses_numeric_shells_and_adds_the_call_tariff_once() {
    let fee = u64::try_from(tee_market_api::CALL_FEE).unwrap();
    let above_binary64_precision = (1_u64 << 53) + 1;
    assert_eq!(
        relay_args(
            "destination",
            "tee.challenge",
            b"{}",
            above_binary64_precision
        )["shells"]
            .as_u64(),
        Some(above_binary64_precision + fee)
    );
    assert_eq!(
        relay_args("destination", "miner.order.set_hosting", b"{}", 0)["shells"].as_u64(),
        Some(0)
    );
}

#[test]
fn stand_k1_list_keeps_the_deferred_tdx_slot_without_an_artifact() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = json!({"tdx_artifacts": null});
    let mut expected = [0; 320];
    for (slot, name) in [
        (2, "receiver"),
        (3, "order"),
        (6, "nitro"),
        (7, "snp"),
        (9, "module_wallet"),
    ] {
        let artifacts = directory.path().join(name);
        std::fs::create_dir(&artifacts).unwrap();
        std::fs::write(artifacts.join("contract.wasm"), name.as_bytes()).unwrap();
        config[format!("{name}_artifacts")] = json!(artifacts);
        let code = blake3::hash(name.as_bytes());
        let package = blake3::hash(&[b"AVM_CODE_PACKAGE".as_slice(), code.as_bytes()].concat());
        expected[32 * slot..32 * (slot + 1)].copy_from_slice(package.as_bytes());
    }
    assert_eq!(stand_package_ids(&config), expected);
}

fn relay_request(stand: &Stand, sender: &str, request: &Value) -> (bool, Value) {
    let (accepted, value) = stand.call_as(sender, "stand.relay", request, "user", "");
    if accepted || !value.to_string().contains("AccountKeyNotAllowed") {
        return (accepted, value);
    }
    stand.call_as(sender, "stand.relay", request, "developer", "")
}

#[test]
#[ignore = "requires pinned SDK artifacts; run tests/stand/run.py"]
fn relay_doubles_forward_requests_at_the_message_body_limit() {
    let config: Value = serde_json::from_slice(&std::fs::read("stand-e2e.json").unwrap()).unwrap();
    let owner_artifacts = PathBuf::from(config["owner_artifacts"].as_str().unwrap());
    let stand = Stand::configured();
    stand.ok("init", &[]);
    let wallet = stand.deploy(&stand.receiver_artifacts, "relay", &json!("0x"), None);
    // K1: the relays and their receiver share the wallet's DApp, so every relay is a local message.
    let user = stand.ok("inspect", &[])["identities"]["user"]
        .as_str()
        .unwrap()
        .to_owned();
    let owner = stand.deploy_internal(
        &wallet,
        &owner_artifacts,
        "relay-owner",
        &json!("0x"),
        &user,
    );
    let receiver = stand.deploy_internal(
        &wallet,
        &stand.receiver_artifacts,
        "maximum-receiver",
        &json!("0x"),
        wallet.split_once(':').unwrap().1,
    );
    let (oversized, _) = sized_relay(&receiver, 65_537);
    let (accepted, value) = relay_request(&stand, &wallet, &oversized);
    assert!(
        !accepted,
        "a request above the body limit must be refused: {value}"
    );
    assert!(stand.receipts(&receiver).is_empty());
    // Each relay double forwards maximum requests repeatedly to one receiver.
    let mut failures = Vec::new();
    for (sender, name) in [
        (&wallet, "receiver"),
        (&wallet, "receiver"),
        (&wallet, "receiver"),
        (&owner, "owner"),
        (&owner, "owner"),
    ] {
        let before = stand.receipts(&receiver);
        let (request, payload) = sized_relay(&receiver, 65_536);
        let (accepted, value) = relay_request(&stand, sender, &request);
        let receipts = stand.receipts(&receiver);
        let expected = json!({"_method":"tee.verified","_sender":sender,
            "_body_bytes":payload.len(),"_body_sha256":hex::encode(Sha256::digest(&payload))});
        if !accepted {
            failures.push(format!("{name} relay refused: {value}"));
        } else if receipts.len() != before.len() + 1 {
            failures.push(format!("{name} relay was not received: {value}"));
        } else if receipts.last() != Some(&expected) {
            failures.push(format!(
                "{name} relay receipt differs: {} bytes",
                receipts.last().unwrap().to_string().len()
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(
        stand.raw_state(&receiver).len() < 4_096,
        "receipt state stays bounded"
    );
}

//! V12, G11 and market D5: the module finds a refused daughter notification with its production
//! chain reader, over TLS, and relays it. The Nitro verifier contract and the contract with the
//! deployer and miner code (K3) run their own code and emit their own events. The order contract's events and refusals are written here.

use super::*;
use crate::answer;
use crate::orders::{ChainInputs, DeployAnswer};
use crate::tests::daughter_chain::{self, fx, GENERATION, MODULE, RELEASE};
use crate::tests::orders::{module, state, State};
use crate::tests::support::OPERATOR;
use avm_contract_sdk::{
    decode_event_fields, AccountAddress, CallbackHeader, Caller, Contract, EventValue,
};
use code_store::CodeStore;
use common::testing::{self as contract, Call};
use ed25519_dalek::{Signer, SigningKey};
use std::collections::BTreeMap;
use tee_market_api::{k1, platform, AddArgs, Encode, MinerRelease, Release as Published};
use tee_seller::avm_events::{Event, EventField};
use tee_verifier_contract::TeeVerifier;

type Account = [u8; 64];

const NOW: u32 = 1_800_000_000;
const NETWORK: [u8; 32] = [0x33; 32];
/// The status `not_ready` of the refusals.
const NOT_READY: u32 = 1005;
const DELIVERED: &str = "miner.order.daughter_delivered";
const DISPOSED: &str = "miner.order.confirm_daughter_deletion";

fn at(account: &Account) -> AccountAddress {
    AccountAddress {
        dapp_id: account[..32].try_into().unwrap(),
        account_id: account[32..].try_into().unwrap(),
    }
}

fn joined(dapp: &[u8; 32], account: &[u8; 32]) -> Account {
    [*dapp, *account].concat().try_into().unwrap()
}

/// The call of a message.
#[derive(Clone, Default)]
struct Message {
    method_id: u64,
    body: Vec<u8>,
    /// The method of the requested callback (G11).
    handler: Option<u64>,
    /// The money that the message carries.
    value: Vec<(u32, u128)>,
    /// The refused message, its receiver and the status of a callback.
    callback: Option<([u8; 32], Account, u32)>,
}

/// A message that a contract sent.
#[derive(Clone)]
struct Sent {
    from: Account,
    to: Account,
    message: Message,
    hash: [u8; 32],
}

/// What the Block Manager serves.
#[derive(Default)]
struct Served {
    time: u32,
    rows: Vec<Value>,
    /// The event whose reads fail.
    failing: Option<&'static str>,
}

fn answered(served: &mut Served, request: &Observed) -> Reply {
    if request.target.starts_with("/v2/account?") {
        return funded_module(request);
    }
    match (request.method.as_str(), request.target.as_str()) {
        ("POST", "/v2/avm/messages") => {
            let id = native_message_id(&posted_message(request));
            return Reply::json(200, json!({"result": {"message_hash": id}}));
        }
        ("GET", target) if target.starts_with("/v2/avm/messages/") => {
            return Reply::json(200, json!({"result": {"status": "consumed"}}));
        }
        ("GET", _) => return Reply::json(404, json!({})),
        _ => {}
    }
    let body: Value = serde_json::from_slice(&request.body).unwrap();
    let (query, wanted) = (body["query"].as_str().unwrap(), &body["variables"]);
    let data = if query.contains("blocks(last: 1)") {
        json!({"blocks": {"edges": [{"node": {"chain_order": "9999", "height": 7, "gen_utime": served.time}}]}})
    } else if served
        .failing
        .is_some_and(|name| wanted["name"].is_null() || wanted["name"] == name)
    {
        return Reply::json(200, json!({"errors": [{"message": "Request timeout"}]}));
    } else {
        let from = query.split("time_from: ").nth(1).map_or(0, |rest| {
            let end = rest.find(')').unwrap();
            rest[..end].parse::<u64>().unwrap()
        });
        let is = |name: &str, value: &Value| wanted[name].is_null() || wanted[name] == *value;
        let edges: Vec<_> = served
            .rows
            .iter()
            .filter(|row| {
                is("dapp", &row["src_dapp_id"])
                    && is("account", &row["src_account"])
                    && is("name", &row["event_name"])
                    && row["time"].as_u64().unwrap() >= from
                    && wanted["after"]
                        .as_str()
                        .is_none_or(|after| row["chain_order"].as_str().unwrap() > after)
            })
            .map(|row| json!({"node": row}))
            .collect();
        let end = edges.last().map(|row| row["node"]["chain_order"].clone());
        json!({"avm_events": {"edges": edges, "pageInfo": {"endCursor": end, "hasNextPage": false}}})
    };
    Reply::json(200, json!({"data": {"blockchain": data}}))
}

/// The network of one module operator with one paid daughter order.
struct Net {
    served: Arc<Mutex<Served>>,
    states: BTreeMap<Account, Vec<u8>>,
    nitro: Account,
    k3: Account,
    order_contract: Account,
    lt: u64,
    /// The events of the open block.
    open: Vec<Event>,
    proof: Option<avm_contract_sdk::EventIntent>,
    generation: u64,
}

impl Net {
    fn new() -> Self {
        let release = daughter_chain::release();
        let shared =
            sandbox_records::sbc3::shared(&release.network, &release.market_package_vector);
        let shared = shared.unwrap();
        let (nitro, k3) = (
            k1::verifier(&shared, platform::NITRO).unwrap().0,
            k1::code_store(&shared).0,
        );
        let multisig = k1::multisig(&shared).0;
        let mut net = Self {
            served: Arc::default(),
            states: BTreeMap::new(),
            nitro,
            k3,
            order_contract: k1::order_of(&shared, &OPERATOR).0,
            lt: 0,
            open: Vec::new(),
            proof: None,
            generation: 1,
        };
        net.served.lock().unwrap().time = NOW;
        let packages = &release.market_package_vector;
        let init = k1::shared_init(&shared);
        let deploy = |package: usize, salt: &[u8]| {
            let package = packages[32 * package..32 * (package + 1)]
                .try_into()
                .unwrap();
            contract::envelope(package, shared.gosh, salt, &init)
        };
        let call =
            |to: &Account, body| Call::new(at(to), Caller::Internal(at(&multisig)), 1, body, NOW);
        let output = contract::init::<CodeStore>(call(&k3, deploy(2, k1::CODE_STORE_SALT)));
        net.states.insert(k3, contract::state(&output));
        let salt = k1::verifier_salt(platform::NITRO).unwrap();
        let output = contract::init::<TeeVerifier>(call(&nitro, deploy(6, &salt)));
        net.states.insert(nitro, contract::state(&output));

        // K3: the fourth published module release is the order's, and its daughter is admitted.
        for module in [[1; 32], [2; 32], [3; 32], MODULE] {
            let add = AddArgs {
                snapshot_hash: module,
                module: Published {
                    release_id: module,
                    measurements: br#"{"pcr0":[]}"#.to_vec(),
                },
                miner_releases: vec![MinerRelease {
                    platform: platform::SNP,
                    release: Published {
                        release_id: [module[0] | 0x80; 32],
                        measurements: b"{}".to_vec(),
                    },
                }],
                csp_ids: b"[]".to_vec(),
                adapter_digests: vec![[0x41; 32]],
            };
            net.publish(&multisig, "code_store.add", add.to_body());
        }
        let orders = daughter_chain::chain(3);
        let admission = orders.k3[0].joined("tee.daughter_release.body").unwrap();
        let admission = [&(admission.len() as u32).to_le_bytes()[..], &admission].concat();
        net.publish(&multisig, "code_store.add_daughter", admission);
        // R7 associates the release, R2 orders the daughter in one transaction.
        for event in orders.orders {
            let last = net.open.last();
            if last.is_some_and(|last| last.tx_hash != event.tx_hash) {
                net.seal();
            }
            net.open.push(event.clone());
            net.open.extend(event.parts);
        }
        net.seal();
        net
    }

    /// An event `name` of `account` in its own block.
    fn event(&mut self, account: Account, name: &str, fields: &[(&str, &str, String)]) {
        self.lt += 1;
        let fields = fields.iter().map(|(name, kind, value)| EventField {
            name: (*name).into(),
            kind: (*kind).into(),
            value: Some(value.clone()),
        });
        let class = tee_seller::method_id(name);
        self.emit(&account, name, class, fields.collect());
        self.seal();
    }

    /// The transaction of the newest message at `account` emits an event.
    fn emit(&mut self, account: &Account, name: &str, class: u64, fields: Vec<EventField>) {
        self.open.push(Event {
            block_id: String::new(),
            src_dapp_id: hex::encode(&account[..32]),
            src_account: hex::encode(&account[32..]),
            tx_hash: format!("{:064x}", self.lt),
            lt: self.lt.to_string(),
            time: 0,
            seq: self.open.len() as u32,
            kind: "EXTERNAL".into(),
            event_class: class.to_string(),
            event_name: name.into(),
            topics: vec![hex::encode(account)],
            fields,
            parts: Vec::new(),
        });
    }

    fn message(&mut self, from: &Account, to: &Account, message: Message) -> Sent {
        self.lt += 1;
        Sent {
            from: *from,
            to: *to,
            message,
            hash: blake3::hash(&self.lt.to_le_bytes()).into(),
        }
    }

    /// The Block Manager serves the open block.
    fn seal(&mut self) {
        let mut served = self.served.lock().unwrap();
        served.time += 1;
        let block = format!("{:064x}", served.time);
        for mut event in std::mem::take(&mut self.open) {
            (event.block_id, event.time) = (block.clone(), served.time.into());
            let mut row = crate::local_stand::tests::row(&event);
            row["chain_order"] = json!(format!("{:04}", served.rows.len()));
            served.rows.push(row);
        }
    }

    /// Runs `sent` at its contract in the open block and returns what the contract sent.
    fn run<C: Contract>(&mut self, sent: &Sent) -> Vec<Sent> {
        let Sent {
            from, to, message, ..
        } = sent;
        let time = self.served.lock().unwrap().time;
        let caller = Caller::Internal(at(from));
        let mut call = Call::new(
            at(to),
            caller,
            message.method_id,
            message.body.clone(),
            time,
        );
        call.balance = message.value.clone();
        call.value = message.value.clone();
        call.callback = message
            .callback
            .map(|(hash, cause, status_code)| CallbackHeader {
                cause_msg_hash: hash,
                cause_address: at(&cause),
                status_code,
            });
        let state = &self.states[to];
        let output = if message.method_id == tee_seller::method_id("tee.deploy_answer_v2") {
            contract::call_with_events::<C>(
                state,
                call,
                &[(tee_market_api::Address(*from), self.proof.clone().unwrap())],
            )
        } else {
            match message.handler {
                Some(handler) => contract::call_with_callback_request::<C>(state, call, handler),
                None => contract::call::<C>(state, call),
            }
        };
        let state = contract::applied(&self.states[to], &output);
        self.states.insert(*to, state);
        self.lt += 1;
        for intent in &output.event_intents {
            let fields = decode_event_fields(&intent.fields_binary).unwrap();
            let fields = fields.into_iter().map(|field| {
                let (kind, value) = match field.value {
                    EventValue::Data(value) => ("data", hex::encode(value)),
                    EventValue::U64(value) => ("u64", value.to_string()),
                    EventValue::U128(value) => ("u128", value.to_string()),
                    EventValue::Address(value) => {
                        let (dapp, account) = (value.dapp_id, value.account_id);
                        let text = format!("{}:{}", hex::encode(dapp), hex::encode(account));
                        ("address", text)
                    }
                    value => panic!("no event of these contracts has a field {value:?}"),
                };
                EventField {
                    name: field.name,
                    kind: kind.into(),
                    value: Some(value),
                }
            });
            self.emit(to, &intent.event_name, intent.event_class, fields.collect());
        }
        let mut outbound = Vec::new();
        for (index, intent) in (0..).zip(&output.outbound_intents) {
            let mut callbacks = output.callback_intents.iter();
            let callback = callbacks.find(|callback| callback.outbound_index == index);
            let message = Message {
                method_id: intent.method_id,
                body: intent.body.clone(),
                handler: callback.map(|callback| callback.handler_method_id),
                value: intent
                    .extra
                    .iter()
                    .map(|money| (money.currency_id, money.amount))
                    .collect(),
                ..Message::default()
            };
            let to = joined(&intent.destination.dapp_id, &intent.destination.account_id);
            let from = sent.to;
            outbound.push(self.message(&from, &to, message));
        }
        outbound
    }

    /// K3 accepts a call of the GOSH multisig; its messages to itself and to the Nitro verifier
    /// contract run too.
    fn publish(&mut self, multisig: &Account, method: &str, body: Vec<u8>) {
        let message = Message {
            method_id: tee_seller::method_id(method),
            body,
            ..Message::default()
        };
        let k3 = self.k3;
        let mut queue = vec![self.message(multisig, &k3, message)];
        while let Some(mut sent) = queue.pop() {
            if sent.to == self.k3 {
                // K3 pays its messages to every verifier contract from its own money.
                sent.message.value = vec![(
                    tee_market_api::SHELL_CURRENCY_ID,
                    10 * tee_market_api::CODE_STORE_VERIFIER_ADMIN_FUEL,
                )];
                queue.extend(self.run::<CodeStore>(&sent));
            } else if sent.to == self.nitro {
                queue.extend(self.run::<TeeVerifier>(&sent));
            } else {
                continue;
            }
            self.seal();
        }
    }

    /// The Nitro verifier contract accepts the call `fields` of the wallet of `key` under the
    /// registration of `operator` (W4).
    fn answer(&mut self, operator: &[u8; 32], key: &[u8; 32], fields: &str) -> Vec<Sent> {
        let mut body = [*operator, MODULE].concat();
        body.extend(0u64.to_le_bytes());
        let inputs = module_inputs();
        let id = inputs.module_id();
        body.extend(id);
        body.extend(self.generation.to_le_bytes());
        use avm_contract_sdk::{EventIntent, EventKind, EventValue as V};
        use tee_market_api::wallet_account as wa;
        let wallet = inputs.wallet_of(&id);
        self.proof = Some(EventIntent {
            input_index: 0,
            kind: EventKind::Internal,
            event_class: wa::OPERATIONAL_KEY_EVENT_CLASS,
            event_name: wa::OPERATIONAL_KEY_EVENT.into(),
            topics: vec![wallet.to_vec()],
            fields_binary: common::event_fields(&[
                ("deployment_nonce", V::Data(vec![0; 32])),
                ("generation", V::U64(self.generation)),
                ("migrate_boosts", V::U64(0)),
                ("operational_key", V::Data(key.to_vec())),
                ("owner", V::Address(at(&k1::multisig(&inputs.shared()).0))),
                ("version", V::U64(1)),
                ("wallet_id", V::Data(id.to_vec())),
            ]),
        });
        body.extend((fields.len() as u32).to_le_bytes());
        body.extend(fields.as_bytes());
        let message = Message {
            method_id: tee_seller::method_id("tee.deploy_answer_v2"),
            body,
            ..Message::default()
        };
        let nitro = self.nitro;
        let mut sent = self.message(&module_wallet(), &nitro, message);
        // G6: what the module's wallet attaches is the least that the contract accepts.
        let fields = value(fields);
        let relay = ["certify", "record", "dispose"];
        let funding = DeployAnswer {
            nitro_verifier: nitro,
            answer: hex::decode(fields["answer"].as_str().unwrap()).unwrap(),
            answer_sig: [0; 64],
            relay: relay
                .into_iter()
                .find(|mode| fields["relay"] == *mode)
                .map(|mode| (mode, [0; 32], [0; 64])),
        }
        .funding();
        let mut short = Call::new(
            at(&nitro),
            Caller::Internal(at(&sent.from)),
            sent.message.method_id,
            sent.message.body.clone(),
            self.served.lock().unwrap().time,
        );
        let shell = tee_market_api::SHELL_CURRENCY_ID;
        short.value = vec![(shell, funding - 1)];
        let refused = contract::call_with_events::<TeeVerifier>(
            &self.states[&nitro],
            short,
            &[(tee_market_api::Address(wallet), self.proof.clone().unwrap())],
        );
        assert_eq!(
            contract::status(&refused),
            tee_market_api::status::NOT_COVERED
        );
        sent.message.value = vec![(shell, funding)];
        self.run::<TeeVerifier>(&sent)
    }

    /// G11: the callback of the refused `sent` at the contract that sent it.
    fn refuse<C: Contract>(&mut self, sent: &Sent) {
        let message = Message {
            method_id: sent.message.handler.expect("a callback request"),
            callback: Some((sent.hash, sent.from, NOT_READY)),
            ..Message::default()
        };
        let callback = self.message(&sent.to, &sent.from, message);
        self.run::<C>(&callback);
    }

    /// R7: an event of the order contract about its order 1.
    fn order_event(&mut self, name: &str, field: &str, digest: [u8; 32], outcome: Option<u64>) {
        let hash = |name| (name, "data", hex::encode([0x9a; 32]));
        let module = [
            ("module_generation", "u64", GENERATION.to_string()),
            ("module_release_id", "data", hex::encode(MODULE)),
        ];
        let mut fields = vec![
            (field, "data", hex::encode(digest)),
            ("order", "u64", "1".to_owned()),
        ];
        fields.extend(outcome.map(|outcome| ("outcome", "u64", outcome.to_string())));
        if name == "deploy.daughter.recorded" {
            fields.extend(["image_id_sha256", "machine_id_sha256"].map(hash));
            fields.push(("submitting_release_id", "data", hex::encode(MODULE)));
        }
        if name != "deploy.delete.order" {
            fields.extend(module);
        }
        fields.sort_unstable();
        self.event(self.order_contract, name, &fields);
    }

    /// W3: The multisig rotates authority before each new registration.
    fn register(&mut self, key: &[u8; 32]) {
        self.generation += 1;
        let inputs = module_inputs();
        let wallet = inputs.wallet_of(&inputs.module_id());
        let mut active = active_event(&inputs, *key);
        for field in &mut active.fields {
            if field.name == "generation" {
                field.value = Some(self.generation.to_string());
            }
            if field.name == "release_id" {
                field.value = Some(hex::encode(MODULE));
            }
        }
        for event in [authority_event(&inputs, *key, self.generation), active] {
            self.lt += 1;
            self.emit(
                &wallet,
                &event.event_name,
                tee_seller::method_id(&event.event_name),
                event.fields,
            );
            self.seal();
        }
    }
}

fn module_inputs() -> ChainInputs {
    let release = daughter_chain::release();
    ChainInputs {
        code_store: [release.network; 2].concat().try_into().unwrap(),
        nitro_verifier: [0; 64],
        package_ids: release.market_package_vector,
    }
}

fn module_wallet() -> Account {
    let inputs = module_inputs();
    inputs.wallet_of(&inputs.module_id())
}

/// The notification `method` among `sent`.
fn notice(sent: &[Sent], method: &str) -> Sent {
    let id = tee_seller::method_id(method);
    sent.iter()
        .find(|sent| sent.message.method_id == id)
        .unwrap()
        .clone()
}

/// The first module key, that of an earlier start of the module.
fn first() -> SigningKey {
    SigningKey::from_bytes(&[0x92; 32])
}

/// The V12 fields of the original `answer` of the first module key.
fn receipt(answer: &[u8]) -> [u8; 32] {
    use tee_market_api::module_identity as identity;
    let inputs = module_inputs();
    Sha256::digest(identity::preimage(
        identity::ANSWER,
        &inputs.shared(),
        &inputs.module_id(),
        1,
        &Sha256::digest(answer).into(),
    ))
    .into()
}

fn original(answer: &[u8]) -> Value {
    let signature = first().sign(&receipt(answer)).to_bytes();
    json!({"answer": hex::encode(answer), "answer_sig": hex::encode(signature)})
}

/// The successful TDA2 of the first module key for the order 1 of `operator`'s order contract.
fn delivery(operator: [u8; 32], order_contract: Account) -> Vec<u8> {
    let key = first();
    let delivery = fx::ModuleDelivery {
        release: daughter_chain::release(),
        ordering_wallet_id: [0; 32],
        operator,
        nitro_epoch: 0,
        code_store: [0; 64],
        nitro: [0; 64],
        order_contract,
        ordering: SigningKey::from_bytes(&[5; 32]),
        ordering_wallet: daughter_chain::chain(3).ordering_wallet,
        module: key,
        order: 1,
        provider: 3,
        release_id: RELEASE,
        module_release_id: MODULE,
        generation: GENERATION,
        lease: [0; 64],
        seller_wallet_id: [0; 32],
        machine_id_sha256: [0x94; 32],
        hw_identity: [0x95; 32],
        deployed_at: NOW.into(),
    };
    delivery.tda2_at(0, [0; 32], [0x96; 32], &[0x62; 66])
}

/// The TDD1 of the first module key for the deletion of the undelivered order 1.
fn disposal(order_contract: Account) -> Vec<u8> {
    answer::encode_disposal(&answer::Disposal {
        module_pubkey: first().verifying_key().to_bytes(),
        module_release_id: MODULE,
        module_generation: GENERATION,
        order_contract,
        ordering_wallet: daughter_chain::chain(3).ordering_wallet,
        order: 1,
        provider: 3,
        daughter_release_id: RELEASE,
        delivery_answer_sha256: [0; 32],
        machine_id_sha256: [0; 32],
        image_id_sha256: [0; 32],
        outcome: 0,
    })
    .unwrap()
}

/// One start of the module with a new key, nothing kept of an earlier one, and its chain reader.
struct Start {
    module: Arc<Deployment>,
    chain: crate::network::NetworkDeploymentChain,
    inputs: ChainInputs,
    console: Arc<Mutex<State>>,
    peer: TlsPeer,
    _parent: FakeParent,
    _directory: SocketDirectory,
    /// The posted messages that `relays` has given.
    given: usize,
}

impl Start {
    async fn new(net: &mut Net) -> Self {
        let served = net.served.clone();
        let (config, root) = localhost_tls();
        let peer = TlsPeer::start(config, move |request| {
            answered(&mut served.lock().unwrap(), request)
        });
        let peer = peer.await;
        let parent = fake_parent(Some(peer.address)).await;
        let directory = socket_directory();
        let relays = Relays::for_test(directory.path().to_owned(), parent.address);
        let release = daughter_chain::release();
        let origin = format!("https://localhost:{}", peer.address.port());
        let mut network = network_inputs(&origin, &root);
        network["nodes"] = json!([origin]);
        network["network_id"] = json!(hex::encode(NETWORK));
        network["gosh"] = json!(hex::encode(release.network));
        network["packages"] = json!(hex::encode(release.market_package_vector));
        let console = state(vec![]);
        let mut module = module(console.clone());
        Arc::get_mut(&mut module).unwrap().module_release_id = MODULE;
        let bundle = network_bundle(Some(network));
        let (chain, inputs) =
            crate::runtime::network_chain(&bundle, module.clone(), &relays).unwrap();
        let chain = chain.with_daughters(vec![daughter_chain::packaged()]);
        assert_eq!(
            (inputs.nitro_verifier, inputs.code_store),
            (net.nitro, net.k3)
        );
        net.register(&module.core.signing_pubkey());
        Self {
            module,
            chain,
            inputs,
            console,
            peer,
            _parent: parent,
            _directory: directory,
            given: 0,
        }
    }

    fn key(&self) -> [u8; 32] {
        self.module.core.signing_pubkey()
    }

    /// One pass of the order worker: the messages that it posted to the network.
    async fn posted(&mut self) -> Vec<Vec<u8>> {
        self.module
            .process_chain(&self.chain, &self.inputs)
            .await
            .unwrap();
        let requests = self.peer.requests.lock().unwrap();
        let posts = requests
            .iter()
            .filter(|request| request.target == "/v2/avm/messages");
        let new: Vec<_> = posts.skip(self.given).map(posted_message).collect();
        self.given += new.len();
        new
    }

    /// `posted`: the V12 fields of each message.
    async fn sent(&mut self) -> Vec<String> {
        let posted = self.posted().await;
        posted.iter().map(|message| fields_of(message)).collect()
    }

    /// The V12 relay of `original` under this start's key.
    fn relay(&self, original: &Value, mode: &str) -> Value {
        let mut fields = original.clone();
        let id = receipt(&hex::decode(fields["answer"].as_str().unwrap()).unwrap());
        fields["receipt_id"] = json!(hex::encode(id));
        let answer = hex::decode(fields["answer"].as_str().unwrap()).unwrap();
        let signature = hex::decode(fields["answer_sig"].as_str().unwrap()).unwrap();
        let step = ["certify", "record", "dispose"]
            .iter()
            .position(|m| *m == mode)
            .unwrap() as u8;
        let context = [
            id.as_slice(),
            &[step],
            Sha256::digest(answer).as_slice(),
            &signature,
        ]
        .concat();
        fields["relay_sig"] = json!(hex::encode(self.module.module_signature(
            &self.inputs,
            tee_market_api::module_identity::RELAY,
            self.module.authorized_generation().unwrap(),
            &Sha256::digest(context).into()
        )));
        fields["relay"] = json!(mode);
        fields
    }
}

/// The V12 fields in a wallet call.
fn fields_of(message: &[u8]) -> String {
    let at = message
        .windows(9)
        .position(|w| w == b"{\"answer\"")
        .unwrap();
    let text = serde_json::Deserializer::from_slice(&message[at..]);
    let end = {
        let mut values = text.into_iter::<Value>();
        values.next().unwrap().unwrap();
        values.byte_offset()
    };
    String::from_utf8(message[at..at + end].to_vec()).unwrap()
}

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// D5, V12: after a restart the module, now with another key, relays the certification that K3
/// refused and then the recording that the order contract refused, each once and each accepted by
/// the contracts; once R7 recorded the delivery nothing is due.
#[tokio::test]
async fn a_refused_certification_and_then_its_refused_recording_are_relayed() {
    // The refusal is in a later block than the answer, or all of it is in one.
    for one_block in [false, true] {
        let mut net = Net::new();
        let answer = delivery(OPERATOR, net.order_contract);
        let fields = original(&answer);
        let key = first().verifying_key().to_bytes();
        let sent = net.answer(&OPERATOR, &key, &fields.to_string());
        if !one_block {
            net.seal();
        }
        net.refuse::<TeeVerifier>(&notice(&sent, DELIVERED));
        net.seal();

        let mut start = Start::new(&mut net).await;
        let relay = start.sent().await;
        assert_eq!(relay.len(), 1);
        assert_eq!(value(&relay[0]), start.relay(&fields, "certify"));
        // Silence never repeats it.
        assert!(start.sent().await.is_empty());

        // The contracts accept the relay: K3 certifies the delivery and notifies R7, which
        // refuses.
        let sent = net.answer(&OPERATOR, &start.key(), &relay[0]);
        net.seal();
        let certified = net.run::<CodeStore>(&notice(&sent, DELIVERED));
        let recording = notice(&certified, DELIVERED);
        assert_eq!(recording.to, net.order_contract);
        net.seal();
        assert!(start.sent().await.is_empty(), "K3 waits for R7");
        net.refuse::<CodeStore>(&recording);
        net.seal();
        let relay = start.sent().await;
        assert_eq!(relay.len(), 1);
        assert_eq!(value(&relay[0]), start.relay(&fields, "record"));
        assert!(start.sent().await.is_empty());

        let sent = net.answer(&OPERATOR, &start.key(), &relay[0]);
        let repeated = net.run::<CodeStore>(&notice(&sent, DELIVERED));
        assert_eq!(
            notice(&repeated, DELIVERED).to,
            net.order_contract,
            "K3 repeats the notification"
        );
        net.seal();
        let digest = Sha256::digest(&answer).into();
        net.order_event(
            "deploy.daughter.recorded",
            "delivery_answer_sha256",
            digest,
            None,
        );
        assert!(start.sent().await.is_empty());
        let mut restarted = Start::new(&mut net).await;
        assert!(
            restarted.sent().await.is_empty(),
            "the delivery is recorded"
        );
    }
}

/// D5, V12: after a restart the module relays the disposal that the order contract refused, the
/// original TDD1 of the frozen R7 request, and signs no new one; once R7 completed the deletion
/// nothing is due.
#[tokio::test]
async fn a_refused_disposal_is_relayed_until_the_deletion_completes() {
    for refused in [true, false] {
        let mut net = Net::new();
        net.order_event(
            "deploy.delete.order",
            "delivery_answer_sha256",
            [0; 32],
            None,
        );
        let tdd1 = disposal(net.order_contract);
        let fields = original(&tdd1);
        let key = first().verifying_key().to_bytes();
        let sent = net.answer(&OPERATOR, &key, &fields.to_string());
        net.seal();
        if !refused {
            let mut start = Start::new(&mut net).await;
            let sent = start.sent().await;
            assert!(sent.iter().all(|fields| value(fields)["relay"].is_null()));
            continue;
        }
        net.refuse::<TeeVerifier>(&notice(&sent, DISPOSED));
        net.seal();
        let mut start = Start::new(&mut net).await;
        let relay = start.sent().await;
        assert_eq!(relay.len(), 1);
        assert_eq!(value(&relay[0]), start.relay(&fields, "dispose"));
        assert!(start.sent().await.is_empty());
        let sent = net.answer(&OPERATOR, &start.key(), &relay[0]);
        assert_eq!(notice(&sent, DISPOSED).to, net.order_contract);
        net.seal();
        let digest = Sha256::digest(&tdd1).into();
        net.order_event("deploy.delete.completed", "answer_sha256", digest, Some(0));
        let mut restarted = Start::new(&mut net).await;
        assert!(
            restarted.sent().await.is_empty(),
            "R7 completed the deletion"
        );
    }
}

/// R3, D5: K3 authorizes no refund while a certification waits for R7, so its refused recording
/// stays required after the deletion; the disposal that completes the deletion goes first.
#[tokio::test]
async fn a_refused_disposal_goes_first_and_the_refused_recording_after_the_deletion() {
    let mut net = Net::new();
    let certified = delivery(OPERATOR, net.order_contract);
    let certified = original(&certified);
    let key = first().verifying_key().to_bytes();
    let sent = net.answer(&OPERATOR, &key, &certified.to_string());
    let sent = net.run::<CodeStore>(&notice(&sent, DELIVERED));
    net.seal();
    net.refuse::<CodeStore>(&notice(&sent, DELIVERED));
    net.seal();
    net.order_event(
        "deploy.delete.order",
        "delivery_answer_sha256",
        [0; 32],
        None,
    );
    let tdd1 = disposal(net.order_contract);
    let disposed = original(&tdd1);
    let sent = net.answer(&OPERATOR, &key, &disposed.to_string());
    net.seal();
    net.refuse::<TeeVerifier>(&notice(&sent, DISPOSED));
    net.seal();

    let mut start = Start::new(&mut net).await;
    let relay = start.sent().await;
    assert_eq!(relay.len(), 1);
    assert_eq!(value(&relay[0]), start.relay(&disposed, "dispose"));
    let digest = Sha256::digest(&tdd1).into();
    net.order_event("deploy.delete.completed", "answer_sha256", digest, Some(0));
    let relay = start.sent().await;
    assert_eq!(relay.len(), 1);
    assert_eq!(value(&relay[0]), start.relay(&certified, "record"));
    assert!(start.sent().await.is_empty());
}

/// D5: "Relay a refused ... notification ... while it is still required": R7 records no delivery
/// after a deletion request, so a refused certification is not due then; an accepted answer
/// without a proved refusal is never relayed.
#[tokio::test]
async fn a_notification_that_is_not_required_or_not_refused_is_not_relayed() {
    for case in ["recorded", "deletion requested", "no refusal"] {
        let mut net = Net::new();
        let answer = delivery(OPERATOR, net.order_contract);
        let key = first().verifying_key().to_bytes();
        let sent = net.answer(&OPERATOR, &key, &original(&answer).to_string());
        net.seal();
        if case != "no refusal" {
            net.refuse::<TeeVerifier>(&notice(&sent, DELIVERED));
            net.seal();
        }
        let field = "delivery_answer_sha256";
        match case {
            "recorded" => {
                let digest = Sha256::digest(&answer).into();
                net.order_event("deploy.daughter.recorded", field, digest, None);
            }
            "deletion requested" => net.order_event("deploy.delete.order", field, [0; 32], None),
            _ => {}
        }
        let mut start = Start::new(&mut net).await;
        let relays = start.sent().await;
        let relays = relays.iter().filter(|text| !value(text)["relay"].is_null());
        assert_eq!(relays.count(), 0, "{case}");
    }
}

/// A refused notification of another operator's order with the same number is not this module's.
#[tokio::test]
async fn a_refusal_of_another_operators_order_is_not_relayed() {
    let mut net = Net::new();
    let key = first().verifying_key().to_bytes();
    let own = delivery(OPERATOR, net.order_contract);
    net.answer(&OPERATOR, &key, &original(&own).to_string());
    net.seal();
    let other = [0x7b; 32];
    let release = daughter_chain::release();
    let (network, vector) = (&release.network, &release.market_package_vector);
    let order_contract = sandbox_records::sbc3::operator_order(network, vector, &other).unwrap();
    let answer = delivery(other, order_contract);
    let sent = net.answer(&other, &key, &original(&answer).to_string());
    net.seal();
    net.refuse::<TeeVerifier>(&notice(&sent, DELIVERED));
    net.seal();
    let mut start = Start::new(&mut net).await;
    // K3 has not certified the own delivery either, but its notification was not refused: the
    // ticket of the refusal names the other operator's answer.
    assert!(start.sent().await.is_empty());
}

/// D3, V12: after a restart a relay that the wallet of an earlier module key executed is not
/// repeated, for its outcome is that of the original effect; one that the Nitro verifier refused
/// goes again under the current key.
#[tokio::test]
async fn a_relay_of_an_earlier_wallet_is_repeated_only_after_its_own_refusal() {
    let mut net = Net::new();
    let answer = delivery(OPERATOR, net.order_contract);
    let fields = original(&answer);
    let key = first().verifying_key().to_bytes();
    let sent = net.answer(&OPERATOR, &key, &fields.to_string());
    net.seal();
    net.refuse::<TeeVerifier>(&notice(&sent, DELIVERED));
    net.seal();

    let mut earlier = Start::new(&mut net).await;
    let posted = earlier.posted().await;
    let wallet = module_wallet();
    // W1: the wallet's transaction of the posted external message.
    let nonce = u64::from_le_bytes(posted[0][32..40].try_into().unwrap()).to_string();
    let to = hex::encode(net.nitro);
    let to = format!("{}:{}", &to[..64], &to[64..]);
    let fields_sent = fields_of(&posted[0]);
    let length = (fields_sent.len() as u32).to_le_bytes();
    let body = [
        &[0; tee_market_api::MODULE_REGISTRATION_V2_LEN][..],
        &length,
        fields_sent.as_bytes(),
    ]
    .concat();
    let method = tee_seller::method_id("tee.deploy_answer_v2").to_string();
    let sent = [
        ("body_sha256", "data", hex::encode(Sha256::digest(body))),
        ("method", "u64", method),
        ("nonce", "u64", nonce.clone()),
        ("to", "address", to.clone()),
        ("value", "u128", "0".to_owned()),
    ];
    net.event(wallet, "tee.wallet.sent", &sent);
    let mut restarted = Start::new(&mut net).await;
    assert!(restarted.sent().await.is_empty(), "the relay was executed");

    let refused = [
        ("nonce", "u64", nonce),
        ("status", "u64", "1003".to_owned()),
        ("to", "address", to),
    ];
    net.event(wallet, "tee.call.failed", &refused);
    let relay = restarted.sent().await;
    assert_eq!(relay.len(), 1);
    assert_eq!(value(&relay[0]), restarted.relay(&fields, "certify"));
}

/// 3.1, D1: a pass that cannot read the refusal or the answer relays nothing and
/// loses nothing: the next pass finds the refusal again.
#[tokio::test]
async fn a_failed_read_does_not_lose_the_refusal() {
    for failing in ["deploy.result", "tee.call.failed", "tee.call.sent"] {
        let mut net = Net::new();
        let answer = delivery(OPERATOR, net.order_contract);
        let fields = original(&answer);
        let key = first().verifying_key().to_bytes();
        let sent = net.answer(&OPERATOR, &key, &fields.to_string());
        net.seal();
        let mut start = Start::new(&mut net).await;
        assert!(start.sent().await.is_empty());
        net.refuse::<TeeVerifier>(&notice(&sent, DELIVERED));
        net.seal();
        net.served.lock().unwrap().failing = Some(failing);
        let pass = start.module.process_chain(&start.chain, &start.inputs);
        assert!(pass.await.is_err());
        net.served.lock().unwrap().failing = None;
        let relay = start.sent().await;
        assert_eq!(relay.len(), 1);
        assert_eq!(value(&relay[0]), start.relay(&fields, "certify"));
    }
}

/// S6, T §22.6: a disposal covers "any resources identified by a Nitro answer that did not become
/// recorded delivery". After a restart the console's empty listing alone signs no TDD1: the module
/// first has the absence of what the accepted answer names confirmed by its ID. It reads the answer
/// once.
#[tokio::test]
async fn a_disposal_deletes_what_an_answer_without_a_recorded_delivery_names() {
    let mut net = Net::new();
    let answer = delivery(OPERATOR, net.order_contract);
    let key = first().verifying_key().to_bytes();
    net.answer(&OPERATOR, &key, &original(&answer).to_string());
    net.seal();
    let field = "delivery_answer_sha256";
    net.order_event("deploy.delete.order", field, [0; 32], None);
    let mut start = Start::new(&mut net).await;
    let provider = &start.module.providers["dummy"];
    let session = provider.session.read().unwrap().clone().unwrap();
    *provider.tenant.write().unwrap() = Some((session, daughter_chain::TENANT));

    let sent = start.sent().await;
    assert_eq!(sent.len(), 1);
    let tdd1 = hex::decode(value(&sent[0])["answer"].as_str().unwrap()).unwrap();
    assert_eq!(answer::decode_disposal(&tdd1).unwrap().outcome, 0);
    let calls = start.console.lock().unwrap().calls.clone();
    let deleted: Vec<_> = calls.iter().filter(|c| c.starts_with("delete-")).collect();
    let named = ["machine:machine-1", "machine:42", "image:image-1"];
    assert_eq!(deleted, named.map(|id| format!("delete-{id}")).each_ref());

    assert!(start.sent().await.is_empty());
    let requests = start.peer.requests.lock().unwrap();
    let answers = requests.iter().filter(|request| {
        let query = String::from_utf8_lossy(&request.body);
        query.contains("time_from") && query.contains("deploy.result")
    });
    assert_eq!(answers.count(), 1);
}

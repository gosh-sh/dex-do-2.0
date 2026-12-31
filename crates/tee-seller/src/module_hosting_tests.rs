//! GOSH Sandbox §§3, 5, Security Protocol S8.2 and S8.3: the module route over event doubles
//! of the contracts. Every rental uses the seller's initialized mining wallet.

use super::*;
use crate::daughter_chain::tests::fx;
use crate::daughter_chain::MODULE_ACTIVE;
use sandbox_records::crypto::sha256;
use sandbox_records::{HostingProfile, Launch, Profile, Route, Source, Terms};

mod module_order_tests;

const DAUGHTER: [u8; 32] = [0x71; 32];
const MODULE_RELEASE: [u8; 32] = [0x22; 32];
const OPERATOR: [u8; 32] = [0x81; 32];
const TENANT: [u8; 32] = [0x9c; 32];
const PRICE: u128 = 5_000;
/// M G6: the FUEL reserve and the delivery of the external message and of the wallet's own, and the callback.
const CALL_COST: u128 = tee_market_api::WALLET_CALL_COST - tee_market_api::FUEL
    + tee_market_api::MINER_ORDER_ORDER_FUEL;

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN].into(),
        service_package: [3; 32],
        order_package: [4; 32],
        order_selected_code_id: [5; 32],
        order_code_hash: [6; 32],
        order_descriptor_hash: [7; 32],
    }
}

fn seller() -> SigningKey {
    SigningKey::from_bytes(&[0x62; 32])
}

fn module_key() -> SigningKey {
    SigningKey::from_bytes(&[0x92; 32])
}

fn module_authority(key: &SigningKey) -> Event {
    fx::authority(&wallet(key), &key.verifying_key().to_bytes())
}

fn stable_id(key: &SigningKey) -> [u8; 32] {
    fx::module_id(&key.verifying_key().to_bytes())
}
fn wallet(key: &SigningKey) -> A64 {
    release().seller_wallet(&stable_id(key)).unwrap()
}

fn order_contract() -> A64 {
    let r = release();
    sbc3::operator_order(&r.network, &r.market_package_vector, &OPERATOR).unwrap()
}

fn manifest() -> DaughterManifest {
    DaughterManifest {
        network_release_sha256: release().sha256(),
        release_id: DAUGHTER,
        launch: Launch::Uki {
            image_sha256: DAUGHTER,
            measurements: Vec::new(),
            vlek_miner_release: None,
        },
        service_binding: release().service_binding(),
        source: Source {
            snapshot_hash: [5; 32],
            build_inputs_sha256: [6; 32],
        },
        build_evidence_sha256: [7; 32],
        hosting_profiles: vec![HostingProfile {
            provider_id: "vpsbg".into(),
            route: Route::Module,
            platform: "snp".into(),
            launch: "uki".into(),
            adapter_release_id: [0x41; 32],
            artifact_release_ids: vec![DAUGHTER],
            api_manifest_sha256: [0x42; 32],
        }],
        profiles: Vec::new(),
    }
}

fn profile() -> [u8; 32] {
    manifest().hosting_profiles[0].sha256()
}

fn rental() -> Rental {
    let terms = Terms {
        customer_pubkey: [1; 32],
        profile: Profile {
            vcpu: 2,
            ram_mib: 4096,
            disk_mib: 20480,
        },
        seconds: 60,
        price_per_second: 5,
        access_key: [2; 32],
        byop: false,
        seller_wallet: wallet(&seller()),
        inference: None,
        referral_policy: sandbox_records::ReferralPolicy { covered: false },
    };
    let (nonce, init_hash) = ([0x44; 32], [0x19; 32]);
    let order = sbc3::order_address(
        &release().order_package,
        &terms.customer_pubkey,
        &nonce,
        &init_hash,
    );
    Rental {
        identity: sbc3::rental_correlation(&release().network, &order, &terms.seller_wallet),
        order: VerifiedOrder {
            funding_wallet: crate::sandbox::tests::test_funder(),
            payer: release()
                .seller_wallet(&crate::sandbox::tests::test_funder().wallet_id)
                .unwrap(),
            order,
            rent: terms.rent().unwrap(),
            terms_sha256: terms.sha256(),
            terms,
            nonce,
            init_hash,
        },
    }
}

struct State {
    events: Vec<(A64, Event)>,
    balances: BTreeMap<A64, (bool, u128)>,
    /// S8.4: the node's storage state of the initialized wallets.
    rent: Rent,
    /// Every call with the wallet that sent it.
    calls: Vec<(A64, WalletCall)>,
    /// The results of the next calls; `Accepted` without one.
    outcomes: Vec<Outcome>,
    /// Whether the contracts execute an accepted or unknown call, and refuse R2.
    executes: bool,
    refuses: bool,
    /// The message of an unknown call left its queue unconsumed.
    dropped: bool,
    orders: u64,
    now: u64,
    finalized_time: Option<u64>,
    delivery_during_retirement_read: Option<SigningKey>,
    /// An earlier ingress commits in the finalized block observed by this read.
    commit_during_finalized_time: Option<(A64, u64, WalletCall)>,
    /// The account whose listing fails.
    fails: Option<A64>,
    payer: A64,
    /// W1: the operational key that replaced the one of the start, which the miner holds.
    replaced: Option<SigningKey>,
    /// T §10.12: the stored keys of the orders, and whether the store fails.
    kept: BTreeMap<A64, SigningKey>,
    store_failed: bool,
}

struct World(Mutex<State>);

fn u128_field(name: &str, v: u128) -> (String, &'static str, String) {
    (name.to_owned(), "u128", v.to_string())
}

/// The operator's hosting list `list` with its parts.
fn hosting_v2(oc: &A64, list: &str, at: u8) -> Event {
    let digest = fx::data("hosting_sha256", &sha256(list.as_bytes()));
    let mut e = fx::event(oc, "miner.order.hosting_v2", &[digest], at);
    fx::numbered(&mut e, "miner.order.hosting_list", list.as_bytes(), &[]);
    e
}

impl World {
    /// The module operator's admitted daughter release at the current serving pair, and the
    /// module's active registration.
    fn new() -> Arc<Self> {
        let oc = order_contract();
        let nitro = dc::verifier(&release(), "nitro").unwrap();
        let binding = sha256(&release().service_binding().to_canonical());
        let list = format!(
            r#"[{{"number":2,"name":"vpsbg","price":{PRICE},"profile_sha256":"{}"}}]"#,
            hex::encode(profile())
        );
        let module = module_key().verifying_key().to_bytes();
        let order = rental().order.order;
        let mut created = fx::event(&order, dc::ACCOUNT_INIT, &[], 1);
        created.time = 1_000;
        let [verified, authority, active] = fx::module_registered(
            &nitro,
            &OPERATOR,
            &wallet(&module_key()),
            &module,
            &MODULE_RELEASE,
        );
        assert_eq!(
            dc::active_module(
                &release(),
                &wallet(&module_key()),
                &OPERATOR,
                &[authority.clone(), active.clone()]
            ),
            Some((module, MODULE_RELEASE))
        );
        assert_eq!(
            dc::module_wallets(&nitro, &OPERATOR, std::slice::from_ref(&verified)).next(),
            Some(wallet(&module_key()))
        );
        let events = vec![
            (order, created),
            (oc, hosting_v2(&oc, &list, 1)),
            (
                oc,
                fx::event(
                    &oc,
                    dc::ORDER_ADMITTED,
                    &[
                        fx::data("hosting_profile_sha256", &profile()),
                        fx::num("module_generation", 3),
                        fx::data("module_release_id", &MODULE_RELEASE),
                        fx::data("provider_name", b"vpsbg"),
                        fx::data("release_id", &DAUGHTER),
                        fx::data("service_binding_sha256", &binding),
                    ],
                    2,
                ),
            ),
            (nitro, verified),
            (wallet(&module_key()), active),
        ];
        let world = Arc::new(World(Mutex::new(State {
            events,
            balances: BTreeMap::new(),
            rent: Rent {
                last_paid: 1_000,
                ..Rent::default()
            },
            calls: Vec::new(),
            outcomes: Vec::new(),
            executes: true,
            refuses: false,
            dropped: false,
            orders: 0,
            now: 1_000_000,
            finalized_time: Some(1_000),
            delivery_during_retirement_read: None,
            commit_during_finalized_time: None,
            fails: None,
            payer: wallet(&seller()),
            replaced: None,
            kept: BTreeMap::new(),
            store_failed: false,
        })));
        world.initialize(&seller());
        world
            .state()
            .events
            .push((wallet(&module_key()), module_authority(&module_key())));
        world
    }

    fn initialize(&self, key: &SigningKey) {
        let addr = wallet(key);
        let authority = module_authority(key);
        self.state().events.push((addr, authority));
        let address = wallet(key);
        self.state()
            .balances
            .insert(address, (true, 20_000_000_000 * tee_market_api::FEE_UNIT));
        let r = release();
        let shared = sbc3::shared(&r.network, &r.market_package_vector).unwrap();
        let mut e = fx::event(
            &address,
            dc::ACCOUNT_INIT,
            &[
                fx::data("salt", &stable_id(key)),
                fx::data("selected_code", &[5; 32]),
                fx::data("package", &shared.ids.packages.wallet),
                fx::data(
                    "init_data_hash",
                    &sandbox_records::crypto::blake3(&tee_market_api::k1::shared_init(&shared)),
                ),
            ],
            1,
        );
        e.kind = "EXTERNAL".into();
        self.state().events.push((address, e));
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    fn hosting(self: &Arc<Self>) -> ModuleHosting {
        self.hosting_of(Some(TENANT))
    }

    /// The route of an image that names `tenant`.
    fn hosting_of(self: &Arc<Self>, tenant: Option<[u8; 32]>) -> ModuleHosting {
        let target = Target {
            operator: OPERATOR,
            tenant,
            manifest: manifest(),
        };
        ModuleHosting::new(
            release(),
            target,
            seller(),
            stable_id(&seller()),
            self.clone(),
            Tls::new().unwrap(),
        )
        .unwrap()
    }

    /// The calls of `method`.
    fn sent(&self, method: &str) -> Vec<(A64, WalletCall)> {
        let state = self.state();
        state
            .calls
            .iter()
            .filter(|(_, c)| c.method == method)
            .cloned()
            .collect()
    }

    /// The contracts' execution of `call` from `from`.
    fn execute(state: &mut State, from: A64, nonce: u64, call: &WalletCall) {
        let oc = order_contract();
        let to = format!(
            "{}:{}",
            hex::encode(&call.to[..32]),
            hex::encode(&call.to[32..])
        );
        let sent = fx::event(
            &from,
            WALLET_SENT,
            &[
                fx::data("body_sha256", &sha256(&fx::abi(&call.body))),
                fx::num("method", crate::method_id(&call.method)),
                fx::num("nonce", nonce),
                ("to".into(), "address", to.clone()),
                u128_field("value", call.value),
            ],
            4,
        );
        state.events.push((from, sent));
        if state.refuses {
            let e = fx::event(
                &from,
                sandbox::CALL_FAILED,
                &[
                    fx::num("nonce", nonce),
                    fx::num("status", 0x3001),
                    ("to".into(), "address", to),
                ],
                4,
            );
            state.events.push((from, e));
            return;
        }
        match call.method.as_str() {
            "receive" => state.balances.entry(call.to).or_default().1 += call.value,
            "miner.order.order" => {
                state.balances.get_mut(&from).unwrap().1 -= call.wallet_cost().unwrap();
                state.orders += 1;
                let b = &call.body;
                let bytes = |key: &str| hex::decode(b[key].as_str().unwrap()).unwrap();
                // Ordinary (non-daughter) R2s only emit deploy.order.
                if b.get("authorization").is_none() {
                    let paid = fx::event(
                        &oc,
                        "deploy.order",
                        &[
                            fx::data("name", b"vpsbg"),
                            fx::num("order", state.orders),
                            u128_field("price", PRICE),
                            fx::num("provider", 2),
                            fx::data("release_id", &bytes("release_id")),
                            fx::data("wallet", &from),
                        ],
                        5,
                    );
                    state.events.push((oc, paid));
                    return;
                }
                let mut ordered = fx::event(
                    &oc,
                    dc::DAUGHTER_ORDERED,
                    &[
                        fx::address("lease", &bytes("lease").try_into().unwrap()),
                        fx::num("module_generation", 3),
                        fx::data("module_release_id", &bytes("module_release_id")),
                        fx::num("order", state.orders),
                        fx::num("provider", 2),
                        fx::data("release_id", &bytes("release_id")),
                        fx::data("service", &bytes("service")),
                        fx::data("wallet", &from),
                    ],
                    5,
                );
                let paid = fx::event(
                    &oc,
                    "deploy.order",
                    &[
                        fx::data("name", b"vpsbg"),
                        fx::num("order", state.orders),
                        u128_field("price", PRICE),
                        fx::num("provider", 2),
                        fx::data("release_id", &bytes("release_id")),
                        fx::data("wallet", &from),
                    ],
                    5,
                );
                let terms = [
                    "authorization",
                    "hosting_profile_sha256",
                    "lease_init_hash",
                    "lease_nonce",
                    "lease_owner",
                    "tenant_sha256",
                ]
                .map(|name| fx::data(name, &bytes(name)));
                let (signer, generation) = match &state.replaced {
                    Some(key) => (key.clone(), 2),
                    None => (seller(), 1),
                };
                let mut terms = terms.to_vec();
                terms.push(fx::num("order", state.orders));
                fx::part(&mut ordered, "deploy.daughter.terms_v2", &terms);
                fx::part(
                    &mut ordered,
                    "deploy.daughter.authority_v2",
                    &[
                        fx::num("order", state.orders),
                        fx::data("ordering_wallet_id", &bytes("ordering_wallet_id")),
                        fx::data("seller_wallet_id", &bytes("seller_wallet_id")),
                        fx::data("seller_operational_key", &signer.verifying_key().to_bytes()),
                        fx::num("seller_generation", generation),
                    ],
                );
                state.events.push((oc, paid));
                state.events.push((oc, ordered));
            }
            "miner.order.delete_machine" => {
                let e = fx::event(
                    &oc,
                    DELETE_ORDERED,
                    &[
                        fx::data("delivery_answer_sha256", &[0; 32]),
                        fx::num("order", call.body["order"].as_u64().unwrap()),
                    ],
                    6,
                );
                state.events.push((oc, e));
            }
            "miner.order.transfer" => {
                state.balances.get_mut(&from).unwrap().1 -= call
                    .cost_with_fuel(tee_market_api::MINER_ORDER_CLEANUP_FUEL)
                    .unwrap();
                let e = fx::event(
                    &oc,
                    REFUND_REQUESTED,
                    &[
                        fx::num("module_generation", 3),
                        fx::num("order", call.body["order"].as_u64().unwrap()),
                    ],
                    8,
                );
                state.events.push((oc, e));
            }
            other => panic!("{other}"),
        }
    }

    fn submit(&self, from: A64, nonce: u64, call: WalletCall) -> Submission {
        let mut state = self.state();
        let outcome = if state.outcomes.is_empty() {
            Outcome::Accepted
        } else {
            state.outcomes.remove(0)
        };
        if outcome != Outcome::Refused && state.executes {
            Self::execute(&mut state, from, nonce, &call);
        }
        state.calls.push((from, call));
        Submission {
            outcome,
            nonce: Some(nonce),
            status: (outcome == Outcome::Unknown).then(|| ("node".into(), "hash".into())),
        }
    }

    /// The confirmed absence of `order` (R7), by the module of `generation`.
    fn disposed(&self, order: u64, outcome: u64, generation: u64) {
        let oc = order_contract();
        let e = fx::event(
            &oc,
            DELETE_COMPLETED,
            &[
                fx::data("answer_sha256", &[0x77; 32]),
                fx::num("module_generation", generation),
                fx::data("module_release_id", &MODULE_RELEASE),
                fx::num("order", order),
                fx::num("outcome", outcome),
            ],
            7,
        );
        self.state().events.push((oc, e));
    }

    /// The module's signed delivery of `order` to the ordering wallet, with the machine at
    /// `address` for the wallet's key alone (TDA2, T §22.6).
    fn deliver(&self, ordering: &SigningKey, order: u64, address: &str) {
        self.deliver_to(ordering, order, address, ordering);
    }

    /// `deliver` with the address for the key `reader`.
    fn deliver_to(&self, ordering: &SigningKey, order: u64, address: &str, reader: &SigningKey) {
        let d = fx::ModuleDelivery {
            release: release(),
            ordering_wallet_id: stable_id(ordering),
            operator: OPERATOR,
            code_store: dc::code_store(&release()).unwrap(),
            nitro: dc::verifier(&release(), "nitro").unwrap(),
            order_contract: order_contract(),
            ordering: ordering.clone(),
            ordering_wallet: wallet(ordering),
            module: module_key(),
            order,
            provider: 2,
            release_id: DAUGHTER,
            module_release_id: MODULE_RELEASE,
            generation: 3,
            lease: rental().order.order,
            seller_wallet_id: stable_id(&seller()),
            machine_id_sha256: [0x94; 32],
            hw_identity: [0x95; 32],
            nitro_epoch: 0,
            deployed_at: 1_000,
        };
        let sealed = address::seal(
            &reader.verifying_key().to_bytes(),
            address::ANSWER,
            &wallet(ordering),
            address.parse().unwrap(),
        );
        let answer = d.tda2_at(0, [0; 32], [0x96; 32], &sealed.unwrap());
        let digest = sha256(&answer);
        let mut state = self.state();
        state.events.push((order_contract(), d.recorded(&digest)));
        state.events.push((d.code_store, d.certified(&digest)));
        // The published order contract returns no order number to the ordering wallet, which
        // therefore emits no `tee.machine` (W6).
        let mut result = d.answered(&answer, 13);
        let id = stable_id(&d.module);
        let shared = sbc3::shared(&release().network, &release().market_package_vector).unwrap();
        let preimage = tee_market_api::module_identity::preimage(
            tee_market_api::module_identity::ANSWER,
            &shared,
            &id,
            1,
            &digest,
        );
        use ed25519_dalek::Signer;
        let signed = [
            answer,
            d.module.sign(&sha256(&preimage)).to_bytes().to_vec(),
        ]
        .concat();
        result.parts.clear();
        fx::numbered(
            &mut result,
            "deploy.answer_v2",
            &signed,
            &[
                fx::data("module_release_id", &d.module_release_id),
                fx::num("nitro_epoch", d.nitro_epoch),
                fx::data("operator", &d.operator),
                fx::data("module_wallet_id", &id),
                fx::num("generation", 1),
            ],
        );
        state.events.push((d.nitro, result));
    }
}

/// T §22.6: a delivery whose address box the key of the ordering wallet does not open names no
/// machine to connect to.
#[tokio::test]
async fn an_address_for_another_key_is_no_placement() {
    let world = World::new();
    let hosting = world.hosting();
    let key = order_paid(&hosting).await;
    world.deliver_to(&key, 1, "203.0.113.9:23456", &module_key());
    assert_eq!(hosting.find(&rental()).await, Ok(Found::Attempt));
}

#[async_trait]
impl OrderingChain for World {
    async fn events(&self, account: &A64, name: Option<&str>) -> Result<Vec<Event>, String> {
        if self.state().fails == Some(*account) {
            return Err("a partial listing".into());
        }
        if name == Some(dc::DAUGHTER_RETIRING) {
            let delivery = self.state().delivery_during_retirement_read.take();
            if let Some(key) = delivery {
                self.deliver(&key, 1, "203.0.113.9:23456");
            }
        }
        let state = self.state();
        Ok(state
            .events
            .iter()
            .filter(|(a, e)| a == account && name.is_none_or(|n| n == e.event_name))
            .map(|(_, e)| e.clone())
            .collect())
    }
    async fn account(&self, address: &A64) -> Result<(Account, Option<Rent>), String> {
        let state = self.state();
        Ok(match state.balances.get(address) {
            None => (Account::Absent, None),
            Some((false, shell)) => (Account::Uninitialized { shell: *shell }, None),
            Some((true, shell)) => (Account::Initialized { shell: *shell }, Some(state.rent)),
        })
    }
    async fn fund(&self, call: WalletCall) -> Submission {
        let nonce = self.state().calls.len() as u64 + 1;
        let payer = self.state().payer;
        self.submit(payer, nonce, call)
    }
    async fn seller_key(&self) -> Option<SigningKey> {
        self.state().replaced.clone()
    }
    async fn keep_key(&self, order: &A64, key: &SigningKey) -> bool {
        let mut state = self.state();
        if !state.store_failed {
            state.kept.insert(*order, key.clone());
        }
        !state.store_failed
    }
    fn kept_keys(&self) -> Vec<SigningKey> {
        self.state().kept.values().cloned().collect()
    }
    async fn not_consumed(&self, _node: &str, _message_hash: &str) -> bool {
        self.state().dropped
    }
    async fn finalized_time(&self) -> Result<u64, String> {
        let mut state = self.state();
        if let Some((from, nonce, call)) = state.commit_during_finalized_time.take() {
            Self::execute(&mut state, from, nonce, &call);
        }
        state.finalized_time.ok_or("unknown chain time".into())
    }
    fn now_ms(&self) -> u64 {
        self.state().now
    }
}

async fn order_paid(hosting: &ModuleHosting) -> SigningKey {
    let rental = rental();
    assert_eq!(hosting.find(&rental).await, Ok(Found::None));
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    hosting.seller.clone()
}

/// §3, S8.2: the existing mining wallet pays one R2 of the module's serving release, profile and tenant; the recorded delivery is
/// the placement, also for a restarted parent; only then the wallet signs the assignment.
#[tokio::test]
async fn a_rental_is_bought_by_the_seller_wallet_and_found_at_its_delivery() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let key = order_paid(&hosting).await;
    assert!(world.sent("receive").is_empty());
    let orders = world.sent("miner.order.order");
    assert_eq!(orders.len(), 1);
    let (from, call) = &orders[0];
    assert_eq!(
        (*from, call.to, call.value),
        (wallet(&key), order_contract(), PRICE)
    );
    assert_eq!(call.body["tenant_sha256"], hex::encode(TENANT));
    assert_eq!(call.body["hosting_profile_sha256"], hex::encode(profile()));
    assert_eq!(call.body["module_release_id"], hex::encode(MODULE_RELEASE));

    // A paid order without its whole delivery is an attempt, for a restarted parent too.
    let restarted = world.hosting();
    for hosting in [&hosting, &restarted] {
        assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
    }
    world.deliver(&key, 1, "203.0.113.9:23456");
    failed_answer(&world, 2, "provider_rejected_402", wallet(&key));
    let Ok(Found::Placed(placed)) = restarted.find(&rental).await else {
        panic!("no placement")
    };
    assert_eq!(placed.endpoint.text(), "https://203.0.113.9:23456");
    let placement = Placement::Module {
        module_operator: OPERATOR,
        order: 1,
        ordering_wallet: wallet(&key),
        provider: 2,
        hosting_profile_sha256: profile(),
    };
    assert_eq!(placed.placement, placement);
    let lineage = placed.lineage.as_ref().unwrap();
    assert_eq!(lineage.ordering_signer, key.verifying_key().to_bytes());

    let mut assignment = Assignment {
        network: release().network,
        allocation: placed.placement.sha256(),
        boot_sha256: [8; 32],
        lease: rental.order.order,
        terms_sha256: rental.order.terms_sha256,
        challenge: [10; 32],
        seller_wallet: wallet(&seller()),
        parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
    };
    let signature = restarted.co_sign(&placed, &assignment).await.unwrap();
    assert!(sandbox_records::crypto::verify_strict(
        &key.verifying_key().to_bytes(),
        &assignment.sha256(),
        &signature
    ));
    // Another order's assignment is not for this placement.
    assignment.lease = [9; 64];
    assert_eq!(restarted.co_sign(&placed, &assignment).await, None);
}

/// §3 "before spending": nothing is paid unless the chain shows that a module of the operator is
/// registered with the serving release and the operator's tenant is known.
#[tokio::test]
async fn nothing_is_paid_without_a_registration_of_the_serving_release_or_without_a_tenant() {
    type Fault = fn(&mut State);
    /// Another value of the field `name` of the module's registration.
    fn active(s: &mut State, name: &str) {
        let rows = s.events.iter_mut().map(|(_, event)| event);
        let mut events = rows.filter(|event| event.event_name == MODULE_ACTIVE);
        let mut fields = events.next().unwrap().fields.iter_mut();
        fields.find(|f| f.name == name).unwrap().value = Some("23".repeat(32));
    }
    let faults: [(Option<[u8; 32]>, Fault); 8] = [
        (Some(TENANT), |s| active(s, "generation")),
        (None, |_| {}),
        (Some(TENANT), |s| active(s, "release_id")),
        (Some(TENANT), |s| active(s, "operator")),
        (Some(TENANT), |s| {
            s.events.retain(|(_, e)| e.event_name != MODULE_ACTIVE)
        }),
        (Some(TENANT), |s| {
            s.events.retain(|(_, e)| e.event_name != dc::ORDER_ADMITTED)
        }),
        // W3: the wallet's newest registration replaced the one of the serving release.
        (Some(TENANT), |s| {
            let mut rows = s.events.iter();
            let row = rows.find(|(_, e)| e.event_name == MODULE_ACTIVE);
            let serving = row.unwrap().clone();
            active(s, "release_id");
            let at = s
                .events
                .iter()
                .position(|(_, e)| e.event_name == MODULE_ACTIVE);
            s.events.insert(at.unwrap(), serving);
        }),
        // Another operator's module.
        (Some(TENANT), |s| {
            let mut rows = s.events.iter_mut().map(|(_, e)| e);
            let row = rows.find(|e| e.event_name == VERIFIED).unwrap();
            *row = fx::with_field(row, "operator", &hex::encode([0x82; 32]));
        }),
    ];
    for (i, (tenant, fault)) in faults.into_iter().enumerate() {
        let world = World::new();
        fault(&mut world.state());
        let hosting = world.hosting_of(tenant);
        for _ in 0..3 {
            assert_eq!(hosting.provision(&rental()).await, Outcome::Refused, "{i}");
        }
        assert!(world.state().calls.is_empty(), "{i}");
        assert_eq!(hosting.find(&rental()).await, Ok(Found::None), "{i}");
    }
}

/// §3: the reason why no order goes out is named once, and the same run orders by itself once
/// it is gone.
#[tokio::test]
async fn a_reason_not_to_order_is_named_and_the_order_follows_once_it_is_gone() {
    let world = World::new();
    let rows = world.state().events.clone();
    let others = |(_, e): &(A64, Event)| e.event_name != VERIFIED;
    world.state().events.retain(others);
    let error = "no module of the serving release is registered".to_owned();
    let hosting = world.hosting();
    for _ in 0..2 {
        assert_eq!(hosting.provision(&rental()).await, Outcome::Refused);
        let named = hosting.sends()[&rental().identity].unsent.clone();
        assert_eq!(named, Some(error.clone()));
    }
    assert!(hosting.unsent(&rental(), Some(&error)).is_none(), "once");
    let other = hosting.unsent(&rental(), Some(&"another reason".into()));
    let order = hex::encode(rental().order.order);
    let line = json!({"sandbox_not_ordered":{"order":order,"error":"another reason"}});
    assert_eq!(other, Some(line));
    assert!(world.state().calls.is_empty());
    world.state().events = rows;
    order_paid(&hosting).await;
    assert_eq!(hosting.sends()[&rental().identity].unsent, None);
}

/// W3: a restarted module has a new key and wallet, whose registration need not be of the serving
/// release yet; the operator's earlier one still is.
#[tokio::test]
async fn a_registration_of_the_serving_release_is_found_behind_a_newer_one() {
    let world = World::new();
    let newer = wallet(&SigningKey::from_bytes(&[0x93; 32]));
    {
        let mut state = world.state();
        let mut rows = state.events.clone();
        rows.retain(|(_, e)| [VERIFIED, MODULE_ACTIVE].contains(&&e.event_name[..]));
        for (account, event) in &mut rows {
            let changed = if event.event_name == VERIFIED {
                ("wallet", hex::encode(newer))
            } else {
                (*account, event.src_account) = (newer, hex::encode(&newer[32..]));
                (event.src_dapp_id, event.topics) =
                    (hex::encode(&newer[..32]), vec![hex::encode(newer)]);
                ("release_id", "23".repeat(32))
            };
            let mut fields = event.fields.iter_mut();
            fields.find(|f| f.name == changed.0).unwrap().value = Some(changed.1);
        }
        state.events.extend(rows);
    }
    assert!(world.hosting().purchase().await.is_ok());
    world
        .state()
        .events
        .retain(|(account, _)| *account != wallet(&module_key()));
    assert!(world.hosting().purchase().await.is_err());
}

/// §3: the tenant is the one that the image names, else that of the operator's newest order with
/// a recorded delivery (R7) for the same provider.
#[tokio::test]
async fn the_tenant_is_the_named_one_or_that_of_the_newest_recorded_delivery() {
    let world = World::new();
    let unnamed = world.hosting_of(None);
    let key = order_paid(&world.hosting()).await;
    assert!(unnamed.purchase().await.is_err());
    world.deliver(&key, 1, "203.0.113.9:23456");
    // The order `number` of `provider` in the tenant `tenant`, with or without its delivery.
    let again = |number: u64, provider: u64, tenant: [u8; 32], recorded: bool| {
        let mut state = world.state();
        let mut rows = state.events.clone();
        rows.retain(|(_, event)| {
            event
                .fields
                .iter()
                .any(|f| f.name == "order" && f.value.as_deref() == Some("1"))
                && (event.event_name == dc::DAUGHTER_ORDERED
                    || recorded && event.event_name == dc::DAUGHTER_RECORDED)
        });
        for (_, event) in &mut rows {
            for field in &mut event.fields {
                match field.name.as_str() {
                    "order" => field.value = Some(number.to_string()),
                    "provider" => field.value = Some(provider.to_string()),
                    _ => {}
                }
            }
            if event.event_name == dc::DAUGHTER_ORDERED {
                *event = fx::with_field(event, "tenant_sha256", &hex::encode(tenant));
                for part in &mut event.parts {
                    for field in &mut part.fields {
                        if field.name == "order" {
                            field.value = Some(number.to_string());
                        }
                    }
                }
            }
        }
        state.events.extend(rows);
    };
    let tenant = async |hosting: &ModuleHosting| hosting.purchase().await.unwrap().tenant_sha256;
    assert_eq!(tenant(&unnamed).await, TENANT);
    again(2, 3, [0x9d; 32], true);
    again(3, 2, [0x9e; 32], false);
    assert_eq!(tenant(&unnamed).await, TENANT);
    again(4, 2, [0x9f; 32], true);
    assert_eq!(tenant(&unnamed).await, [0x9f; 32]);
    assert_eq!(tenant(&world.hosting()).await, TENANT);
}

/// §3, S8.3: an R2 of unknown result stays an attempt; a recorded refusal authorizes the next one
/// with the same wallet.
#[tokio::test]
async fn an_unknown_order_is_an_attempt_and_a_refused_one_is_ordered_again() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    world.state().executes = false;
    world.state().outcomes = vec![Outcome::Unknown];
    assert_eq!(hosting.provision(&rental).await, Outcome::Unknown);
    assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    world.state().dropped = true;
    assert_eq!(hosting.find(&rental).await, Ok(Found::None));

    // The contract refuses the second one, for example after another order took its number.
    world.state().executes = true;
    world.state().refuses = true;
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    assert_eq!(hosting.find(&rental).await, Ok(Found::None));
    world.state().refuses = false;
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
    // A restarted parent waits for the wallet's committed call before the contract's events.
    let oc = order_contract();
    world
        .state()
        .events
        .retain(|(a, e)| *a != oc || !e.event_name.starts_with("deploy."));
    let found = world.hosting().find(&rental).await;
    assert_eq!(found, Ok(Found::Unresolved));
    let orders = world.sent("miner.order.order");
    assert_eq!(orders.len(), 3);
    assert!(orders.iter().all(|(from, _)| *from == orders[0].0));
    assert!(world.sent("receive").is_empty());
}

/// S8.3, R7: the exact paid order is disposed of without a placement, requested once by its
/// original wallet, and is clean only with the module's confirmed absence.
#[tokio::test]
async fn a_paid_order_is_cleaned_only_by_its_confirmed_absence() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    assert_eq!(hosting.clean(&rental, None).await, Ok(true));
    let key = order_paid(&hosting).await;
    for hosting in [&hosting, &world.hosting()] {
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    }
    let deletes = world.sent("miner.order.delete_machine");
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        (deletes[0].0, deletes[0].1.to),
        (wallet(&key), order_contract())
    );
    assert_eq!(deletes[0].1.body, json!({"order":1}));
    world.disposed(2, 0, 3);
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    world.disposed(1, 0, 3);
    assert_eq!(hosting.clean(&rental, None).await, Ok(true));
    // The module that sold the order ended it: its price is the operator's (R7).
    assert!(world.sent("miner.order.transfer").is_empty());
    // The ended order stays an attempt: the rental is never bought a second time.
    assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
}

/// R3, R7, X13.1: the original wallet asks for the price of its undelivered order once a later
/// module disposed of it, or the module disposed of it for a retired release. It pays the refund
/// chain, repeats nothing, also after a restart, and asks for no price of a delivered order.
#[tokio::test]
async fn the_price_of_an_undelivered_order_is_requested_once_by_its_wallet() {
    for (outcome, generation, delivered) in [(0, 4, false), (2, 3, false), (2, 3, true)] {
        let (world, rental) = (World::new(), rental());
        let hosting = world.hosting();
        let key = order_paid(&hosting).await;
        if delivered {
            world.deliver(&key, 1, "203.0.113.9:23456");
        }
        world.disposed(1, outcome, generation);
        if delivered {
            assert_eq!(hosting.clean(&rental, None).await, Ok(true));
            assert!(world.sent("miner.order.transfer").is_empty());
            continue;
        }
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
        let requests = world.sent("miner.order.transfer");
        assert_eq!(
            (requests[0].0, requests[0].1.to),
            (wallet(&key), order_contract())
        );
        assert_eq!(requests[0].1.body, json!({"order":1}));
        let funding = tee_market_api::MINER_ORDER_COLLECT_FUNDING;
        assert_eq!(requests[0].1.value, funding);
        // X13.1: the wallet's `send` carries exactly the refund chain's funding and the receiver's
        // FUEL.
        use tee_market_api::{codec::body_bytes, Decode as _, SendArgs};
        let body = requests[0].1.send_body(10_000).unwrap();
        let send = SendArgs::from_bytes(body_bytes(&body).unwrap()).unwrap();
        assert_eq!(send.to.0, order_contract());
        assert_eq!(send.method, crate::method_id("miner.order.transfer"));
        assert_eq!(send.value.len(), 1);
        assert_eq!(
            (send.value[0].currency_id, send.value[0].amount),
            (2, funding)
        );
        assert_eq!(send.fuel, 10_000);
        for hosting in [&hosting, &world.hosting()] {
            assert_eq!(hosting.clean(&rental, None).await, Ok(true));
        }
        assert_eq!(world.sent("miner.order.transfer").len(), 1);
        assert!(world.sent("miner.order.delete_machine").is_empty());
    }
}

/// M D3: a refund request with an unknown outcome is not repeated, and a refused one does not hold
/// the slot of the cleaned order.
#[tokio::test]
async fn a_refused_refund_request_ends_the_cleanup() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    order_paid(&hosting).await;
    world.disposed(1, 2, 3);
    world.state().executes = false;
    world.state().outcomes = vec![Outcome::Unknown];
    for _ in 0..3 {
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
        assert_eq!(world.sent("miner.order.transfer").len(), 1);
    }
    // The message left its queue unconsumed, and the contract refuses the next one.
    {
        let mut state = world.state();
        (state.dropped, state.executes, state.refuses) = (true, true, true);
    }
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    for _ in 0..2 {
        assert_eq!(hosting.clean(&rental, None).await, Ok(true));
    }
    assert_eq!(world.sent("miner.order.transfer").len(), 2);
}

/// M D5: after K3 retired the daughter release nothing is paid for it, and its order without a
/// recorded delivery is due for the original wallet's disposition, not before `retire_at`.
#[tokio::test]
async fn a_retired_daughter_is_not_bought_and_its_undelivered_order_is_due_for_disposal() {
    let k3 = dc::code_store(&release()).unwrap();
    let retire = |world: &World, at: u64| {
        let event = fx::daughter_retiring(&k3, &DAUGHTER, at);
        world.state().events.push((k3, event));
    };
    let (world, rental) = (World::new(), rental());
    let now = world.state().finalized_time.unwrap();
    retire(&world, now);
    for _ in 0..3 {
        assert_eq!(world.hosting().provision(&rental).await, Outcome::Refused);
    }
    assert!(world.state().calls.is_empty());
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::None));

    let world = World::new();
    let key = order_paid(&world.hosting()).await;
    retire(&world, now + 1);
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Attempt));
    world.state().finalized_time = Some(now + 1);
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Retired));
    // A recorded delivery is deleted only after the order's release (R7).
    world.deliver(&key, 1, "203.0.113.9:23456");
    let found = world.hosting().find(&rental).await;
    assert!(matches!(found, Ok(Found::Placed(_))));
}

/// The event of a failed `attempt` at order 1 of `wallet`.
fn failed_answer(world: &World, attempt: u64, code: &str, wallet: A64) {
    let nitro = dc::verifier(&release(), "nitro").unwrap();
    let mut padded = code.as_bytes().to_vec();
    padded.resize(32, 0);
    let fields = [
        fx::data("answer_sha256", &[attempt as u8; 32]),
        fx::num("attempt", attempt),
        fx::data("code", &padded),
        fx::data("failed_ids", &[0; 4]),
        fx::data("image_id_sha256", &[0; 32]),
        fx::num("kind", 1),
        fx::data("machine_id_sha256", &[0; 32]),
        fx::data("operator", &OPERATOR),
        fx::num("order", 1),
        fx::num("step", 4),
        fx::data("wallet", &wallet),
    ];
    let event = fx::event(&nitro, dc::DEPLOY_RESULT, &fields, 20 + attempt as u8);
    world.state().events.push((nitro, event));
}

/// M D4: an incurable failure gives the paid order up with its reason. A restart of the module,
/// an answer to another wallet and a repeated attempt number are no further failures.
#[tokio::test]
async fn an_incurable_failure_gives_the_order_up_with_its_reason() {
    let (world, rental) = (World::new(), rental());
    let key = order_paid(&world.hosting()).await;
    let answer = |attempt, code: &str, wallet| failed_answer(&world, attempt, code, wallet);
    let ours = wallet(&key);
    for (attempt, code, of) in [
        (1, "provider_refused_409", ours),
        (2, dc::RESTARTED, ours),
        (3, "guest_switched_off", ours),
        (3, "guest_switched_off", ours),
        (4, "evidence_refused", wallet(&seller())),
    ] {
        answer(attempt, code, of);
        let found = world.hosting().find(&rental).await;
        assert_eq!(found, Ok(Found::Attempt), "{attempt} {code}");
    }
    answer(5, "evidence_refused", ours);
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Attempt));
    answer(6, "provider_rejected_401", ours);
    let found = world.hosting().find(&rental).await;
    assert_eq!(found, Ok(Found::Failed("provider_rejected_401".into())));
}

/// M D4: one failure that repeating cannot cure gives the order up; any other one does not.
#[test]
fn an_incurable_failure_gives_the_order_up_at_once() {
    for (code, last) in [
        ("provider_rejected_401", true),
        ("provider_rejected_402", true),
        ("provider_rejected_405", false),
        ("provider_rejected_422x", false),
        ("provider_rejected_422", true),
        ("rejected_by_plugin", false),
        ("bad_secret", false),
        ("not_found", false),
        ("provider_refused_409", false),
        ("provider_refused_422", false),
        ("provider_error", false),
        ("provider_timeout", false),
        ("policy_rejected", false),
        ("measurement_mismatch", false),
        ("evidence_refused", false),
        ("guest_switched_off", false),
        ("guest_silent", false),
        ("internal", false),
    ] {
        assert_eq!(dc::given_up([(1, code)]), last, "{code}");
        assert_eq!(
            dc::given_up([(1, dc::RESTARTED), (2, code)]),
            last,
            "{code}"
        );
        assert_eq!(
            dc::given_up([(1, code), (1, code), (2, code)]),
            last,
            "{code}"
        );
        assert_eq!(
            dc::given_up([(1, code), (2, code), (3, code)]),
            last,
            "{code}"
        );
    }
}

/// M D4: the seller learns of such an order from its first failed answer, with the reason.
#[tokio::test]
async fn the_first_incurable_answer_gives_the_order_up_with_its_reason() {
    for reason in [
        "provider_rejected_401",
        "repeat_policy_rejected",
        "repeat_provider_refused_409",
        "order_time_exceeded",
    ] {
        let (world, rental) = (World::new(), rental());
        let key = order_paid(&world.hosting()).await;
        failed_answer(&world, 1, reason, wallet(&key));
        let found = world.hosting().find(&rental).await;
        assert_eq!(found, Ok(Found::Failed(reason.into())));
    }
}

#[tokio::test]
async fn retirement_uses_the_finalized_time_with_the_local_clock_ahead_or_behind() {
    let k3 = dc::code_store(&release()).unwrap();
    let at = 1_001;
    for (finalized_time, local_time, retired) in [
        (None, at + 1, false),
        (Some(at - 1), at + 1, false),
        (Some(at), at - 1, true),
        (Some(at + 1), at - 1, true),
    ] {
        let world = World::new();
        let hosting = world.hosting();
        order_paid(&hosting).await;
        {
            let mut state = world.state();
            state
                .events
                .push((k3, fx::daughter_retiring(&k3, &DAUGHTER, at)));
            state.finalized_time = finalized_time;
            state.now = local_time * 1000;
        }
        let purchase = hosting.purchase().await;
        let retirement_refusal = purchase
            .as_ref()
            .is_err_and(|error| error == "K3 retired the daughter release");
        assert_eq!(retirement_refusal, retired, "chain time {finalized_time:?}");
        if finalized_time.is_none() {
            assert!(purchase.is_err());
        } else if !retired {
            assert!(purchase.is_ok());
        }
        if hosting.find(&rental()).await == Ok(Found::Retired) {
            hosting.clean(&rental(), None).await.unwrap();
        }
        assert_eq!(
            !world.sent("miner.order.delete_machine").is_empty(),
            retired,
            "chain time {finalized_time:?}"
        );
    }
}

#[tokio::test]
async fn r7_recording_during_the_retirement_read_prevents_retirement_cleanup() {
    let world = World::new();
    let hosting = world.hosting();
    let key = order_paid(&hosting).await;
    let k3 = dc::code_store(&release()).unwrap();
    world
        .state()
        .events
        .push((k3, fx::daughter_retiring(&k3, &DAUGHTER, 1_000)));
    world.state().delivery_during_retirement_read = Some(key);
    let rental = rental();
    if hosting.find(&rental).await == Ok(Found::Retired) {
        hosting.clean(&rental, None).await.unwrap();
    }
    assert!(world.sent("miner.order.delete_machine").is_empty());
    assert!(matches!(hosting.find(&rental).await, Ok(Found::Placed(_))));
}

#[tokio::test]
async fn serving_release_uses_finalized_time_for_the_order_contract_cutoff() {
    let world = World::new();
    let address = order_contract();
    let event = fx::event(
        &address,
        dc::ORDER_RETIRING,
        &[
            fx::data("release_id", &DAUGHTER),
            fx::num("retire_at", 1_001),
        ],
        4,
    );
    {
        let mut state = world.state();
        state.events.push((address, event));
        state.now = 1_002_000;
    }
    let hosting = world.hosting();
    assert!(hosting.purchase().await.is_ok());
    {
        let mut state = world.state();
        state.finalized_time = Some(1_001);
        state.now = 1_000_000;
    }
    assert!(hosting.purchase().await.is_err());
}

#[tokio::test]
async fn ordering_wallet_storage_uses_elapsed_chain_time() {
    let world = World::new();
    let hosting = world.hosting();
    let key = order_paid(&hosting).await;
    {
        let mut state = world.state();
        state.finalized_time = Some(501_000);
        state.rent.bytes = 1;
        state.balances.insert(wallet(&key), (true, CALL_COST));
    }
    let due = world.state().rent.owed(501_000).unwrap();
    assert_eq!(
        hosting.check_purchase_balance(CALL_COST).await,
        Err(format!(
            "the seller wallet needs {} more SHELL base units for its hosting call",
            tee_market_api::ACCOUNT_MINIMUM + due
        ))
    );
    assert!(world.sent("receive").is_empty());
}

/// S8.2, GOSH Sandbox §5: a replacement miner that shares only the seller's key with the lost one
/// finds the delivered daughter of the old rental and deletes it with the original ordering wallet.
#[tokio::test]
async fn a_replacement_miner_of_the_seller_deletes_the_delivered_daughter() {
    let (world, rental) = (World::new(), rental());
    let key = order_paid(&world.hosting()).await;
    world.deliver(&key, 1, "203.0.113.9:23456");
    let replacement = world.hosting();
    let Ok(Found::Placed(placed)) = replacement.find(&rental).await else {
        panic!("no placement")
    };
    assert_eq!(replacement.clean(&rental, Some(&placed)).await, Ok(false));
    let deletes = world.sent("miner.order.delete_machine");
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        (deletes[0].0, deletes[0].1.to),
        (wallet(&key), order_contract())
    );
    world.disposed(1, 0, 3);
    assert_eq!(replacement.clean(&rental, Some(&placed)).await, Ok(true));
}

/// A queued purchase is not repeated while it can still run. Expiry proves that
/// the original call cannot run.
#[tokio::test]
async fn a_call_of_an_earlier_run_is_not_repeated_while_it_can_still_run() {
    let (world, rental) = (World::new(), rental());
    let expired = |world: &World| {
        let started = world.state().now / 1000;
        world.state().finalized_time = Some(started + crate::state::EXTERNAL_EXPIRE_S + 1);
    };
    let restarted = |world: &Arc<World>| {
        world.state().now += 1_000;
        world.hosting()
    };
    world.state().executes = false;
    let hosting = world.hosting();
    let run_late = |world: &World| {
        let mut state = world.state();
        let (from, call) = state.calls.last().cloned().unwrap();
        World::execute(&mut state, from, 1, &call);
    };
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    let time = world.state().finalized_time.unwrap();
    world.state().now = time * 1000;
    let hosting = restarted(&world);
    // Also in the last block that can run it.
    world.state().finalized_time = Some(time + crate::state::EXTERNAL_EXPIRE_S + 1);
    assert_eq!(hosting.find(&rental).await, Ok(Found::Unresolved));
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    let before = world.state().finalized_time;
    expired(&world);
    assert_eq!(hosting.find(&rental).await, Ok(Found::None));
    world.state().finalized_time = before;
    run_late(&world);
    for hosting in [&hosting, &restarted(&world)] {
        assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
    }
    assert_eq!(world.sent("miner.order.order").len(), 1);
}

/// Security Protocol S8.3, Interfaces §4: `connect` proves in the handshake the key of the wallet
/// that paid for this rental, which its daughter knows. A connection
/// is opened only to a public address, so the call is compared in its text.
#[test]
fn s8_3_connect_proves_the_ordering_key_of_its_rental() {
    let source = include_str!("module_hosting.rs");
    let connect = source.split("async fn connect(").nth(1).unwrap();
    let connect = connect.split_once('{').unwrap().1;
    let body = connect.split("\n    }\n").next().unwrap();
    assert_eq!(
        body.split_whitespace().collect::<Vec<_>>().join(" "),
        "let key = self.key_of(rental); Some(Box::new(self.tls.open(endpoint, &key).await.ok()?))"
    );
}

#[path = "module_hosting_rule_tests.rs"]
mod rule_tests;

/// #329: one already initialized mining Wallet buys and manages multiple rentals. No extra
/// Wallet/Boosts Init, self-funding or per-rental balance is introduced.
#[tokio::test]
async fn shared_mining_wallet_buys_distinct_rentals_and_refunds_the_original_payer() {
    let world = World::new();
    let hosting = world.hosting();
    let first = rental();
    let mut second = rental();
    second.order.nonce[0] ^= 1;
    second.order.order = sbc3::order_address(
        &release().order_package,
        &second.order.terms.customer_pubkey,
        &second.order.nonce,
        &second.order.init_hash,
    );
    second.identity = sbc3::rental_correlation(
        &release().network,
        &second.order.order,
        &second.order.terms.seller_wallet,
    );
    let mut created = world.state().events[0].clone();
    created.0 = second.order.order;
    created.1.src_dapp_id = hex::encode(&second.order.order[..32]);
    created.1.src_account = hex::encode(&second.order.order[32..]);
    world.state().events.push(created);
    assert_eq!(hosting.find(&first).await, Ok(Found::None));
    assert_eq!(hosting.provision(&first).await, Outcome::Accepted);
    assert_eq!(hosting.find(&first).await, Ok(Found::Attempt));
    assert_eq!(hosting.find(&second).await, Ok(Found::None));
    assert_eq!(hosting.provision(&second).await, Outcome::Accepted);
    assert_eq!(hosting.find(&second).await, Ok(Found::Attempt));
    let calls = world.sent("miner.order.order");
    assert_eq!(calls.len(), 2);
    assert!(calls.iter().all(|(from, c)| *from == wallet(&seller())
        && c.body["ordering_wallet_id"] == c.body["seller_wallet_id"]));
    assert_ne!(calls[0].1.body["lease"], calls[1].1.body["lease"]);
    assert!(world.sent("receive").is_empty());
    assert_eq!(world.state().balances.len(), 1);
    // Restart sees both exact original paid orders, not a match by wallet alone.
    let again = world.hosting();
    assert_eq!(again.find(&first).await, Ok(Found::Attempt));
    assert_eq!(again.find(&second).await, Ok(Found::Attempt));
    assert_eq!(again.clean(&first, None).await, Ok(false));
    assert_eq!(world.sent("miner.order.delete_machine").len(), 1);
    assert_eq!(
        world.sent("miner.order.delete_machine")[0].1.body["order"],
        1
    );
    assert_eq!(again.find(&second).await, Ok(Found::Attempt));
    world.disposed(1, 2, 3);
    assert_eq!(again.clean(&first, None).await, Ok(false));
    let refunds = world.sent("miner.order.transfer");
    assert_eq!(refunds.len(), 1);
    assert_eq!(refunds[0].0, wallet(&seller()));
    assert_eq!(refunds[0].1.body["order"], 1);
    assert_eq!(again.find(&second).await, Ok(Found::Attempt));
}

/// Shared-wallet calls use the native sender's common nonce sequence; an unknown R2 does not
/// authorize a new purchase for either the same rental or another rental.
#[tokio::test]
async fn shared_unknown_order_is_not_repeated_or_misattributed() {
    let world = World::new();
    let hosting = world.hosting();
    let first = rental();
    world.state().executes = false;
    world.state().outcomes = vec![Outcome::Unknown];
    assert_eq!(hosting.provision(&first).await, Outcome::Unknown);
    assert_eq!(hosting.find(&first).await, Ok(Found::Attempt));
    assert_eq!(hosting.provision(&first).await, Outcome::Refused);
    assert_eq!(world.sent("miner.order.order").len(), 1);
    world.state().dropped = true;
    assert_eq!(hosting.find(&first).await, Ok(Found::None));
    world.state().executes = true;
    assert_eq!(hosting.provision(&first).await, Outcome::Accepted);
    assert_eq!(hosting.find(&first).await, Ok(Found::Attempt));
    assert!(world.sent("receive").is_empty());
}

/// #329: after restart, a committed W1 for rental A cannot stand for rental B, and while its
/// original internal R2 is unresolved it also cannot authorize a conflicting new paid order.
#[tokio::test]
async fn shared_wallet_restart_binds_pending_native_r2_to_its_exact_rental() {
    let world = World::new();
    let first = rental();
    let hosting = world.hosting();
    assert_eq!(hosting.provision(&first).await, Outcome::Accepted);
    let paid: Vec<_> = world
        .state()
        .events
        .iter()
        .filter(|(a, _)| *a == order_contract())
        .cloned()
        .collect();
    world.state().events.retain(|(a, e)| {
        *a != order_contract()
            || !["deploy.order", dc::DAUGHTER_ORDERED].contains(&e.event_name.as_str())
    });
    let mut second = first.clone();
    second.order.nonce[0] ^= 1;
    second.order.order = sbc3::order_address(
        &release().order_package,
        &second.order.terms.customer_pubkey,
        &second.order.nonce,
        &second.order.init_hash,
    );
    second.identity = sbc3::rental_correlation(
        &release().network,
        &second.order.order,
        &second.order.terms.seller_wallet,
    );
    let mut created = world.state().events[0].clone();
    created.0 = second.order.order;
    created.1.src_dapp_id = hex::encode(&second.order.order[..32]);
    created.1.src_account = hex::encode(&second.order.order[32..]);
    world.state().events.push(created);
    let again = world.hosting();
    // The event of the call names neither rental, so both wait for its outcome.
    assert_eq!(again.find(&first).await, Ok(Found::Unresolved));
    assert_eq!(again.find(&second).await, Ok(Found::Unresolved));
    assert_eq!(again.provision(&second).await, Outcome::Refused);
    assert_eq!(world.sent("miner.order.order").len(), 1);
    world.state().events.extend(
        paid.into_iter().filter(|(_, e)| {
            ["deploy.order", dc::DAUGHTER_ORDERED].contains(&e.event_name.as_str())
        }),
    );
    assert_eq!(again.provision(&second).await, Outcome::Accepted);
    assert_eq!(world.sent("miner.order.order").len(), 2);
    let nonces: Vec<_> = world
        .state()
        .events
        .iter()
        .filter_map(|(a, e)| dc::values(e, a, WALLET_SENT, &SENT_FIELDS).map(|v| v[2].to_owned()))
        .collect();
    assert_eq!(nonces.len(), 2);
    assert_ne!(nonces[0], nonces[1]);
}

/// The common signer is not authority for another lease: a co-signature still needs the exact
/// original paid order and this placement's own lease binding.
#[tokio::test]
async fn shared_payer_cosigns_only_the_placement_of_its_exact_paid_lease() {
    let world = World::new();
    let hosting = world.hosting();
    let rental = rental();
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    world.deliver(&seller(), 1, "203.0.113.9:23456");
    let Found::Placed(placed) = hosting.find(&rental).await.unwrap() else {
        panic!("no placement")
    };
    let mut assignment = Assignment {
        network: release().network,
        allocation: placed.placement.sha256(),
        boot_sha256: [8; 32],
        lease: rental.order.order,
        terms_sha256: rental.order.terms_sha256,
        challenge: [10; 32],
        seller_wallet: wallet(&seller()),
        parent_addresses_sha256: sandbox_records::parent_addresses_sha256(&[], &[0; 32]),
    };
    let signature = hosting
        .co_sign(&placed, &assignment)
        .await
        .expect("co-sign the paid assignment");
    assert!(sandbox_records::crypto::verify_strict(
        &seller().verifying_key().to_bytes(),
        &assignment.sha256(),
        &signature
    ));
    assignment.allocation[0] ^= 1;
    assert_eq!(hosting.co_sign(&placed, &assignment).await, None);
    assignment.allocation = placed.placement.sha256();
    let mut wrong_profile = (*placed).clone();
    if let Placement::Module {
        hosting_profile_sha256,
        ..
    } = &mut wrong_profile.placement
    {
        hosting_profile_sha256[0] ^= 1;
    }
    assignment.allocation = wrong_profile.placement.sha256();
    assert_eq!(hosting.co_sign(&wrong_profile, &assignment).await, None);
    assignment.allocation = placed.placement.sha256();
    assignment.lease[0] ^= 1;
    assert_eq!(hosting.co_sign(&placed, &assignment).await, None);
}

/// Ordinary mining deployment orders share the same R2 method and Wallet, but
/// are not unresolved sandbox purchases.
#[tokio::test]
async fn completed_ordinary_deploy_does_not_block_two_sandbox_rentals() {
    ordinary_deploy_and_two_rentals().await;
}

async fn ordinary_deploy_and_two_rentals() -> (Arc<World>, Rental, Rental) {
    let world = World::new();
    assert_eq!(
        world
            .fund(WalletCall {
                to: order_contract(),
                method: "miner.order.order".into(),
                body: json!({"provider":2,"release_id":hex::encode(DAUGHTER)}),
                value: PRICE,
            })
            .await
            .outcome,
        Outcome::Accepted
    );
    let first = rental();
    let mut second = first.clone();
    second.order.nonce[0] ^= 1;
    second.order.order = sbc3::order_address(
        &release().order_package,
        &second.order.terms.customer_pubkey,
        &second.order.nonce,
        &second.order.init_hash,
    );
    second.identity = sbc3::rental_correlation(
        &release().network,
        &second.order.order,
        &second.order.terms.seller_wallet,
    );
    let mut created = world.state().events[0].clone();
    created.0 = second.order.order;
    created.1.src_dapp_id = hex::encode(&second.order.order[..32]);
    created.1.src_account = hex::encode(&second.order.order[32..]);
    world.state().events.push(created);
    for rental in [&first, &second] {
        let hosting = world.hosting();
        assert_eq!(hosting.find(rental).await, Ok(Found::None));
        assert_eq!(hosting.provision(rental).await, Outcome::Accepted);
        assert_eq!(hosting.find(rental).await, Ok(Found::Attempt));
    }
    assert_eq!(world.sent("miner.order.order").len(), 3);
    assert!(world.sent("receive").is_empty());
    (world, first, second)
}

/// #329: ordinary R2 is 1. Cancellation of 2 must leave 3 live on the same W1 sequence.
#[tokio::test]
async fn one_miner_two_rentals_and_one_cancellation_share_one_payer() {
    let (world, first, second) = ordinary_deploy_and_two_rentals().await;
    let payer = wallet(&seller());
    let buys = world.sent("miner.order.order");
    assert!(buys.iter().all(|(from, _)| *from == payer));
    assert!(buys[0].1.body.get("authorization").is_none());
    for (rental, (_, call)) in [&first, &second].into_iter().zip(&buys[1..]) {
        assert_eq!(call.body["lease"], hex::encode(rental.order.order));
        assert_eq!(
            call.body["ordering_wallet_id"],
            call.body["seller_wallet_id"]
        );
    }

    let restarted = world.hosting();
    assert_eq!(restarted.clean(&first, None).await, Ok(false));
    let deletes = world.sent("miner.order.delete_machine");
    assert_eq!(deletes.len(), 1);
    assert_eq!(deletes[0].0, payer);
    assert_eq!(deletes[0].1.body, json!({"order":2}));
    world.disposed(2, 2, 3);
    assert_eq!(restarted.clean(&first, None).await, Ok(false));
    let refunds = world.sent("miner.order.transfer");
    assert_eq!(refunds.len(), 1);
    assert_eq!(refunds[0].0, buys[1].0);
    assert_eq!(refunds[0].1.body, json!({"order":2}));
    assert_eq!(refunds[0].1.to, order_contract());

    // Complete the module's refund to the original R2 payer in the chain double.
    let rows = world.events(&order_contract(), None).await.unwrap();
    let number = refunds[0].1.body["order"].as_u64().unwrap();
    let original = rows
        .iter()
        .filter_map(|event| dc::paid_daughter_order(&order_contract(), &rows, &release(), event))
        .map(|(order, _)| order)
        .find(|order| order.order == number)
        .unwrap();
    assert_eq!(original.lease, first.order.order);
    assert_eq!(original.ordering_wallet, payer);
    assert_eq!(original.price, PRICE);
    let before = world.state().balances[&payer].1;
    let paid = fx::event(
        &order_contract(),
        REFUND_SENT,
        &[
            u128_field("amount", original.price),
            fx::num("order", number),
        ],
        9,
    );
    {
        let mut state = world.state();
        state.balances.get_mut(&original.ordering_wallet).unwrap().1 += original.price;
        state.events.push((order_contract(), paid));
    }
    let after = world.hosting();
    assert_eq!(after.clean(&first, None).await, Ok(true));
    assert_eq!(after.find(&second).await, Ok(Found::Attempt));
    assert_eq!(after.provision(&second).await, Outcome::Refused);
    let state = world.state();
    assert_eq!(state.balances[&payer].1, before + PRICE);
    assert_eq!(state.balances.len(), 1);
    assert_eq!(state.calls.len(), 5);
    let nonces: Vec<_> = state
        .events
        .iter()
        .filter_map(|(a, e)| dc::values(e, a, WALLET_SENT, &SENT_FIELDS).map(|v| v[2].to_owned()))
        .collect();
    assert_eq!(nonces, ["1", "2", "3", "4", "5"]);
}

/// The wallet has committed its W1, but the receiver's resulting event has not
/// arrived. A fresh process must wait, for both cleanup stages.
#[tokio::test]
async fn committed_cleanup_calls_wait_for_receiver_after_restart() {
    let world = World::new();
    let original = world.hosting();
    assert_eq!(original.provision(&rental()).await, Outcome::Accepted);
    assert_eq!(original.clean(&rental(), None).await, Ok(false));
    // Temporarily hide only the internal receiver's event, keeping the wallet's own event.
    let hide = |name| {
        let mut state = world.state();
        let at = state
            .events
            .iter()
            .position(|(a, e)| *a == order_contract() && e.event_name == name)
            .unwrap();
        state.events.remove(at)
    };
    let delete = hide(DELETE_ORDERED);
    assert_eq!(world.hosting().clean(&rental(), None).await, Ok(false));
    assert_eq!(world.sent("miner.order.delete_machine").len(), 1);
    world.state().events.push(delete);
    world.disposed(1, 2, 3);
    assert_eq!(world.hosting().clean(&rental(), None).await, Ok(false));
    let refund = hide(REFUND_REQUESTED);
    assert_eq!(world.hosting().clean(&rental(), None).await, Ok(false));
    assert_eq!(world.sent("miner.order.transfer").len(), 1);
    world.state().events.push(refund);
    assert_eq!(world.hosting().clean(&rental(), None).await, Ok(true));
    assert_eq!(world.sent("miner.order.transfer").len(), 1);
}

/// An accepted external cleanup call from a previous process can still enter
/// the Wallet until its ordinary external expiry, even without its W1 event.
#[tokio::test]
async fn earlier_uncommitted_cleanup_waits_for_external_expiry() {
    for refund in [false, true] {
        let world = World::new();
        let hosting = world.hosting();
        assert_eq!(hosting.provision(&rental()).await, Outcome::Accepted);
        if refund {
            world.disposed(1, 2, 3);
        }
        let method = if refund {
            "miner.order.transfer"
        } else {
            "miner.order.delete_machine"
        };
        world.state().executes = false;
        world.state().outcomes = vec![Outcome::Unknown];
        assert_eq!(hosting.clean(&rental(), None).await, Ok(false));
        assert_eq!(world.sent(method).len(), 1);
        world.state().now += 1_000;
        let restarted = world.hosting();
        // The last possible block carrying the earlier request has not finalized.
        let expiry = world.state().now / 1000 + EXTERNAL_EXPIRE_S;
        world.state().finalized_time = Some(expiry);
        assert_eq!(restarted.clean(&rental(), None).await, Ok(false));
        assert_eq!(world.sent(method).len(), 1);
        world.state().finalized_time = Some(expiry + 1);
        world.state().executes = true;
        assert_eq!(restarted.clean(&rental(), None).await, Ok(false));
        assert_eq!(world.sent(method).len(), 2);
    }
}

/// external request has expired. The event read must follow that time read.
#[tokio::test]
async fn expiry_block_can_commit_earlier_cleanup_without_resubmission() {
    for refund in [false, true] {
        let world = World::new();
        let hosting = world.hosting();
        assert_eq!(hosting.provision(&rental()).await, Outcome::Accepted);
        if refund {
            world.disposed(1, 2, 3);
        }
        let method = if refund {
            "miner.order.transfer"
        } else {
            "miner.order.delete_machine"
        };
        world.state().executes = false;
        world.state().outcomes = vec![Outcome::Unknown];
        assert_eq!(hosting.clean(&rental(), None).await, Ok(false));
        world.state().now += 1_000;
        let restarted = world.hosting();
        {
            let mut state = world.state();
            state.finalized_time = Some(state.now / 1000 + EXTERNAL_EXPIRE_S + 1);
            let (payer, call) = state.calls.last().unwrap().clone();
            let nonce = state.calls.len() as u64;
            state.commit_during_finalized_time = Some((payer, nonce, call));
            state.executes = true;
        }
        // The events are read after the time, so that they show an accepted refund at once.
        assert_eq!(restarted.clean(&rental(), None).await, Ok(refund));
        assert_eq!(world.sent(method).len(), 1);
        assert!(world.state().commit_during_finalized_time.is_none());
        assert_eq!(restarted.clean(&rental(), None).await, Ok(refund));
        assert_eq!(world.sent(method).len(), 1);
    }
}

/// G8. A paid rental must be deletable with exactly its call cost and recorded debt.
#[tokio::test]
async fn g8_cleanup_of_a_paid_rental_can_spend_the_wallet_minimum() {
    let (world, rental) = (World::new(), rental());
    let key = order_paid(&world.hosting()).await;
    world.deliver(&key, 1, "203.0.113.9:23456");
    {
        let mut state = world.state();
        state.rent.due = 7;
        state.balances.insert(wallet(&key), (true, CALL_COST + 7));
    }
    let replacement = world.hosting();
    let Ok(Found::Placed(placed)) = replacement.find(&rental).await else {
        panic!("no placement")
    };
    let answer = replacement.clean(&rental, Some(&placed)).await;
    assert_eq!(
        world.sent("miner.order.delete_machine").len(),
        1,
        "{answer:?}"
    );
}

/// M D4, GOSH Sandbox §3: a paid order that comes while the seller wallet cannot pay its machine stays
/// open, the reason is named, and the same run orders the machine once the money is there. The owner's
/// client names the same amount (`sell_on_network`).
#[tokio::test]
async fn a_rental_that_came_without_money_is_ordered_once_the_money_is_there() {
    const BESIDE_THE_PRICE: u128 = 132_500_000_000;
    let world = World::new();
    let hosting = world.hosting();
    let held = 8_200_000_000;
    let holds = |balance| {
        let mut state = world.state();
        state.balances.insert(wallet(&seller()), (true, balance));
    };
    holds(held);
    let needed = PRICE + BESIDE_THE_PRICE;
    for _ in 0..3 {
        assert_eq!(hosting.provision(&rental()).await, Outcome::Refused);
        let named = hosting.sends()[&rental().identity].unsent.clone();
        let error = format!(
            "the seller wallet needs {} more SHELL base units for its hosting call",
            needed - held
        );
        assert_eq!(named, Some(error));
        assert_eq!(hosting.find(&rental()).await, Ok(Found::None));
    }
    assert!(world.state().calls.is_empty());
    holds(needed);
    order_paid(&hosting).await;
    assert_eq!(world.sent("miner.order.order").len(), 1);
}

#[tokio::test]
async fn only_a_purchase_reserves_the_wallet_minimum() {
    let probe = World::new();
    order_paid(&probe.hosting()).await;
    let order = probe.sent("miner.order.order").pop().unwrap().1;
    let _ = probe.hosting().clean(&rental(), None).await;
    let deletion = probe.sent("miner.order.delete_machine").pop().unwrap().1;
    let deletion = deletion
        .cost_with_fuel(tee_market_api::MINER_ORDER_CLEANUP_FUEL)
        .unwrap();
    let opening = order.wallet_cost().unwrap() + deletion + tee_market_api::ACCOUNT_MINIMUM + 7;
    assert!(opening > PRICE + 2 * deletion + tee_market_api::ACCOUNT_MINIMUM + 7);
    for balance in [0, opening - 1, opening] {
        let world = World::new();
        let hosting = world.hosting();
        world.state().rent.due = 7;
        world
            .state()
            .balances
            .insert(wallet(&seller()), (true, balance));
        let result = hosting.provision(&rental()).await;
        assert_eq!(
            world.sent("miner.order.order").len(),
            usize::from(balance == opening),
            "{result:?}"
        );
    }
    for (collect, method) in [
        (false, "miner.order.delete_machine"),
        (true, "miner.order.transfer"),
    ] {
        let paid = World::new();
        order_paid(&paid.hosting()).await;
        if collect {
            paid.disposed(1, 0, 4);
        }
        let _ = paid.hosting().clean(&rental(), None).await;
        let call = paid.sent(method).pop().unwrap().1;
        let cost = call
            .cost_with_fuel(tee_market_api::MINER_ORDER_CLEANUP_FUEL)
            .unwrap();
        for balance in [0, cost + 6, cost + 7] {
            let world = World::new();
            order_paid(&world.hosting()).await;
            if collect {
                world.disposed(1, 0, 4);
            }
            {
                let mut state = world.state();
                state.rent.due = 7;
                state.balances.insert(wallet(&seller()), (true, balance));
            }
            let hosting = world.hosting();
            if balance < cost + 7 {
                assert!(hosting.clean(&rental(), None).await.is_err());
                assert!(world.sent(method).is_empty());
                world
                    .state()
                    .balances
                    .insert(wallet(&seller()), (true, cost + 7));
            }
            assert_eq!(hosting.clean(&rental(), None).await, Ok(false));
            assert_eq!(world.sent(method).len(), 1);
        }
    }
}

#[path = "module_hosting_outage_tests.rs"]
mod outage;

/// G6: a call that runs out of its receiver reserve goes out once. A later run asks once more.
#[tokio::test]
async fn a_transfer_out_of_fuel_is_not_sent_again() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    order_paid(&hosting).await;
    world.disposed(1, 2, 3);
    world.state().refuses = true;
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    {
        let mut state = world.state();
        let event = &mut state.events.last_mut().unwrap().1;
        assert_eq!(event.event_name, sandbox::CALL_FAILED);
        event.fields[1].value = Some("31".into());
        state.refuses = false;
    }
    for _ in 0..3 {
        assert_eq!(hosting.clean(&rental, None).await, Ok(true));
    }
    assert_eq!(world.sent("miner.order.transfer").len(), 1);
    let later = world.hosting();
    assert_eq!(later.clean(&rental, None).await, Ok(false));
    assert_eq!(later.clean(&rental, None).await, Ok(true));
    assert_eq!(world.sent("miner.order.transfer").len(), 2);
}

/// The same for the deletion of a machine, which stays the module's until it is deleted.
#[tokio::test]
async fn a_deletion_out_of_fuel_is_not_sent_again() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    order_paid(&hosting).await;
    world.state().refuses = true;
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    {
        let mut state = world.state();
        let event = &mut state.events.last_mut().unwrap().1;
        assert_eq!(event.event_name, sandbox::CALL_FAILED);
        event.fields[1].value = Some("31".into());
        state.refuses = false;
    }
    for _ in 0..3 {
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    }
    assert_eq!(world.sent("miner.order.delete_machine").len(), 1);
}

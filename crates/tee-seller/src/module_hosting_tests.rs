//! GOSH Sandbox §§3, 5, Security Protocol S8.2 and S8.3: the module route over proved-event
//! doubles of the contracts, which execute the calls of the seller and ordering wallets.

use super::*;
use crate::daughter_chain::tests::fx;
use sandbox_records::{HostingProfile, Launch, Profile, Route, Source, Terms};

/// S8.4: a configured storage funding other than the image's usual one.
const STORAGE: StorageFunding = StorageFunding {
    attachment: 700_000_007,
    interval_s: 500_000,
};
const DAUGHTER: [u8; 32] = [0x71; 32];
const MODULE_RELEASE: [u8; 32] = [0x22; 32];
const OPERATOR: [u8; 32] = [0x81; 32];
const TENANT: [u8; 32] = [0x9c; 32];
const PRICE: u128 = 5_000;
const INIT_FUNDING: u128 = 1_000;
const FUEL: u64 = 3;
const CALL_COST: u128 = 2 * FUEL as u128 + 2;

fn release() -> NetworkRelease {
    NetworkRelease {
        network: [1; 32],
        market_package_vector: [2; sbc3::VECTOR_LEN],
        service_package: [3; 32],
        order_package: [4; 32],
        sponsor: [0; 64],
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

fn wallet(key: &SigningKey) -> A64 {
    release()
        .seller_wallet(&key.verifying_key().to_bytes())
        .unwrap()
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
        minutes: 60,
        price_per_minute: 5,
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
    events: Vec<(A64, fx::Proved)>,
    balances: BTreeMap<A64, (bool, u128)>,
    /// S8.4: the node's storage state of the initialized wallets.
    rent: Rent,
    seeds: Vec<[u8; 32]>,
    /// Every call with the wallet that sent it.
    calls: Vec<(A64, WalletCall)>,
    /// The results of the next calls; `Accepted` without one.
    outcomes: Vec<Outcome>,
    /// Whether the contracts execute an accepted or unknown call, and refuse R2.
    executes: bool,
    refuses: bool,
    /// The message of an unknown call left its queue unconsumed.
    dropped: bool,
    module_release: [u8; 32],
    status: Value,
    orders: u64,
    now: u64,
    finalized_time: Option<u64>,
    delivery_during_retirement_read: Option<SigningKey>,
}

struct World(Mutex<State>);

fn u128_field(name: &str, v: u128) -> (String, &'static str, String) {
    (name.to_owned(), "u128", v.to_string())
}

impl World {
    /// The module operator's admitted daughter release at the current serving pair, and the
    /// module's active registration.
    fn new() -> Arc<Self> {
        let oc = order_contract();
        let k3 = dc::code_store(&release()).unwrap();
        let binding = sha256(&release().service_binding().to_canonical());
        let list = json!([{"number":2,"name":"vpsbg","price":PRICE as u64,
            "profile_sha256":hex::encode(profile())}]);
        let digest = sha256(
            format!(
                r#"[{{"number":2,"name":"vpsbg","price":{PRICE},"profile_sha256":"{}"}}]"#,
                hex::encode(profile())
            )
            .as_bytes(),
        );
        let module = module_key().verifying_key().to_bytes();
        let order = rental().order.order;
        let deploy = fx::internal(&order, &order, "deploy", Vec::new());
        let mut created = fx::event(&order, dc::ACCOUNT_INIT, &[], 1);
        created.time = 1_000;
        let events = vec![
            (order, (created, deploy)),
            (
                oc,
                (
                    fx::event(
                        &oc,
                        "miner.order.hosting_v2",
                        &[fx::data("hosting_sha256", &digest)],
                        1,
                    ),
                    fx::internal(
                        &oc,
                        &oc,
                        "miner.order.set_hosting",
                        fx::abi(&json!({"hosting":list})),
                    ),
                ),
            ),
            (
                oc,
                (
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
                    fx::internal(&k3, &oc, "miner.order.admit_daughter", vec![0; 4]),
                ),
            ),
            (
                wallet(&module_key()),
                (
                    fx::event(
                        &wallet(&module_key()),
                        MODULE_ACTIVE,
                        &[
                            fx::data("module_pubkey", &module),
                            fx::num("nitro_epoch", 0),
                            fx::data("operator", &OPERATOR),
                            fx::data("release_id", &MODULE_RELEASE),
                        ],
                        3,
                    ),
                    fx::internal(&oc, &wallet(&module_key()), "tee.verified", vec![0; 4]),
                ),
            ),
        ];
        Arc::new(World(Mutex::new(State {
            events,
            balances: BTreeMap::new(),
            rent: Rent {
                last_paid: 1_000,
                ..Rent::default()
            },
            seeds: Vec::new(),
            calls: Vec::new(),
            outcomes: Vec::new(),
            executes: true,
            refuses: false,
            dropped: false,
            module_release: MODULE_RELEASE,
            status: json!({"providers":{"vpsbg":{"ready":true,"daughters":[{
                "release_id":hex::encode(DAUGHTER),
                "hosting_profile_sha256":hex::encode(profile()),
                "tenant_sha256":hex::encode(TENANT)}]}}}),
            orders: 0,
            now: 1_000_000,
            finalized_time: Some(1_000),
            delivery_during_retirement_read: None,
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    fn hosting(self: &Arc<Self>) -> ModuleHosting {
        let target = Target {
            operator: OPERATOR,
            manifest: manifest(),
        };
        ModuleHosting::new(
            release(),
            target,
            seller(),
            self.clone(),
            self.clone(),
            Tls::new(&[]).unwrap(),
            STORAGE,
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
                fx::num("nonce", nonce),
                ("to".into(), "address", to.clone()),
                u128_field("value", call.value),
            ],
            4,
        );
        let input = fx::internal(&from, &from, "wallet.send", vec![0; 4]);
        state.events.push((from, (sent, input)));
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
            let input = fx::internal(&call.to, &from, "callback", vec![0; 4]);
            state.events.push((from, (e, input)));
            return;
        }
        match call.method.as_str() {
            "receive" => state.balances.entry(call.to).or_default().1 += call.value,
            "miner.order.order" => {
                state.balances.get_mut(&from).unwrap().1 -= call.value + CALL_COST;
                state.orders += 1;
                let b = &call.body;
                let bytes = |key: &str| hex::decode(b[key].as_str().unwrap()).unwrap();
                let input = fx::internal(&from, &oc, "miner.order.order", fx::abi(b));
                let ordered = fx::event(
                    &oc,
                    dc::DAUGHTER_ORDERED,
                    &[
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
                state.events.push((oc, (paid, input.clone())));
                state.events.push((oc, (ordered, input)));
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
                let input = fx::internal(
                    &from,
                    &oc,
                    "miner.order.delete_machine",
                    fx::abi(&call.body),
                );
                state.events.push((oc, (e, input)));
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

    /// The module's confirmed absence of `order` (R7).
    fn disposed(&self, order: u64) {
        let oc = order_contract();
        let e = fx::event(
            &oc,
            DELETE_COMPLETED,
            &[
                fx::data("answer_sha256", &[0x77; 32]),
                fx::num("order", order),
                fx::num("outcome", 0),
            ],
            7,
        );
        let input = fx::internal(
            &oc,
            &oc,
            "miner.order.confirm_daughter_deletion",
            vec![0; 4],
        );
        self.state().events.push((oc, (e, input)));
    }

    /// The module's signed delivery of `order` to the ordering wallet, with the machine at
    /// `address` (TDA2).
    fn deliver(&self, ordering: &SigningKey, order: u64, address: &str) {
        let d = fx::ModuleDelivery {
            operator: OPERATOR,
            module_wallet: wallet(&module_key()),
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
            seller_pubkey: seller().verifying_key().to_bytes(),
            machine_id_sha256: [0x94; 32],
            hw_identity: [0x95; 32],
            deployed_at: 1_000,
        };
        let answer = d.tda2_at(0, [0; 32], [0x96; 32], address);
        let digest = sha256(&answer);
        let mut state = self.state();
        state.events.push((order_contract(), d.recorded(&digest)));
        state.events.push((d.code_store, d.certified(&digest)));
        // The published order contract returns no order number to the ordering wallet, which
        // therefore emits no `tee.machine` (W6).
        state.events.push((d.nitro, d.answered(&answer, 13)));
    }
}

#[async_trait]
impl Module for World {
    async fn status(&self) -> Result<ModuleStatus, String> {
        let state = self.state();
        Ok(ModuleStatus {
            release_id: state.module_release,
            module_pubkey: module_key().verifying_key().to_bytes(),
            status: state.status.clone(),
        })
    }
}

#[async_trait]
impl OrderingChain for World {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        if name == Some(dc::DAUGHTER_RETIRING) {
            let delivery = self.state().delivery_during_retirement_read.take();
            if let Some(key) = delivery {
                self.deliver(&key, 1, "203.0.113.9");
            }
        }
        let state = self.state();
        Ok(state
            .events
            .iter()
            .filter(|(a, (e, _))| a == account && name.is_none_or(|n| n == e.event_name))
            .map(|(_, proved)| proved.clone())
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
        self.submit(wallet(&seller()), 1, call)
    }
    async fn init(&self, seed: &[u8; 32]) {
        let key = SigningKey::from_bytes(seed);
        let address = wallet(&key);
        let mut state = self.state();
        state.seeds.push(*seed);
        let account = state.balances.get_mut(&address).unwrap();
        *account = (true, account.1 - INIT_FUNDING);
        let e = fx::event(
            &address,
            dc::ACCOUNT_INIT,
            &[fx::data("selected_code", &[0; 32])],
            4,
        );
        let mut input = fx::internal(&address, &address, "deploy", Vec::new());
        input.source = None;
        input.signer = Some(key.verifying_key().to_bytes());
        input.deploy = true;
        state.events.push((address, (e, input)));
    }
    async fn call(&self, seed: &[u8; 32], nonce: u64, call: WalletCall) -> Submission {
        self.submit(wallet(&SigningKey::from_bytes(seed)), nonce, call)
    }
    async fn not_consumed(&self, _node: &str, _message_hash: &str) -> bool {
        self.state().dropped
    }
    async fn finalized_time(&self) -> Result<u64, String> {
        self.state()
            .finalized_time
            .ok_or("unknown chain time".into())
    }
    fn now_ms(&self) -> u64 {
        self.state().now
    }
    fn fuel_fee_shells(&self) -> u64 {
        FUEL
    }
    fn wallet_init_funding(&self) -> u128 {
        INIT_FUNDING
    }
}

/// Provisions until the route reports something other than "no R2 was sent".
async fn order_paid(hosting: &ModuleHosting, world: &World) -> SigningKey {
    let rental = rental();
    assert_eq!(hosting.find(&rental).await, Ok(Found::None));
    for _ in 0..2 {
        assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
        assert_eq!(hosting.find(&rental).await, Ok(Found::None));
        assert!(world.sent("miner.order.order").is_empty());
    }
    assert_eq!(hosting.provision(&rental).await, Outcome::Accepted);
    SigningKey::from_bytes(&world.state().seeds[0])
}

/// §3, S8.2: the dedicated wallet is funded once with exactly what it needs, initialized, and
/// then pays one R2 of the module's serving release, profile and tenant; the proved delivery is
/// the placement, also for a restarted parent; only then the wallet signs the assignment.
#[tokio::test]
async fn a_rental_is_bought_by_its_own_wallet_and_found_at_its_proved_delivery() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    let key = order_paid(&hosting, &world).await;
    let funding = world.sent("receive");
    let needed = PRICE + 2 * CALL_COST + INIT_FUNDING;
    assert_eq!(funding.len(), 1);
    assert_eq!(
        (funding[0].0, funding[0].1.to),
        (wallet(&seller()), wallet(&key))
    );
    assert_eq!(funding[0].1.value, needed + STORAGE.attachment);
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
    world.deliver(&key, 1, "203.0.113.9");
    let Ok(Found::Placed(placed)) = restarted.find(&rental).await else {
        panic!("no placement")
    };
    assert_eq!(placed.endpoint.text(), "https://203.0.113.9:8700");
    let placement = Placement::Module {
        module_operator: OPERATOR,
        order: 1,
        ordering_wallet: wallet(&key),
        provider: 2,
        hosting_profile_sha256: profile(),
    };
    assert_eq!(placed.placement, placement);
    let lineage = placed.lineage.as_ref().unwrap();
    assert_eq!(lineage.ordering_pubkey, key.verifying_key().to_bytes());

    let mut assignment = Assignment {
        network: release().network,
        allocation: placed.placement.sha256(),
        boot_sha256: [8; 32],
        lease: rental.order.order,
        terms_sha256: rental.order.terms_sha256,
        challenge: [10; 32],
        seller_wallet: wallet(&seller()),
        parent_addresses: Vec::new(),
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

/// §3 "before spending": nothing is paid unless the attested module is the serving release with
/// its registration and its active session lists this daughter.
#[tokio::test]
async fn nothing_is_paid_to_a_module_that_cannot_host_the_daughter() {
    let faults: [fn(&mut State); 5] = [
        |s| s.status = json!({"providers":{"vpsbg":{"ready":true}}}),
        |s| {
            s.status["providers"]["vpsbg"]["daughters"][0]["hosting_profile_sha256"] =
                json!(hex::encode([0x9e; 32]))
        },
        |s| s.status["providers"]["vpsbg"]["daughters"][0]["release_id"] = json!("72".repeat(32)),
        |s| s.module_release = [0x23; 32],
        |s| s.events.retain(|(_, (e, _))| e.event_name != MODULE_ACTIVE),
    ];
    for (i, fault) in faults.into_iter().enumerate() {
        let world = World::new();
        fault(&mut world.state());
        let hosting = world.hosting();
        for _ in 0..3 {
            assert_eq!(hosting.provision(&rental()).await, Outcome::Refused, "{i}");
        }
        assert!(world.state().calls.is_empty(), "{i}");
        assert_eq!(hosting.find(&rental()).await, Ok(Found::None), "{i}");
    }
}

/// S8.2: a payment of unknown result is never repeated, unless its message was proved dropped.
#[tokio::test]
async fn an_unknown_funding_is_not_repeated() {
    let world = World::new();
    world.state().executes = false;
    world.state().outcomes = vec![Outcome::Unknown];
    let hosting = world.hosting();
    for _ in 0..3 {
        assert_eq!(hosting.provision(&rental()).await, Outcome::Refused);
    }
    assert_eq!(world.sent("receive").len(), 1);
    world.state().dropped = true;
    assert_eq!(hosting.provision(&rental()).await, Outcome::Refused);
    assert_eq!(world.sent("receive").len(), 2);
}

/// §3, S8.3: an R2 of unknown result stays an attempt; a proved refusal authorizes the next one
/// with the same wallet.
#[tokio::test]
async fn an_unknown_order_is_an_attempt_and_a_refused_one_is_ordered_again() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    for _ in 0..2 {
        hosting.provision(&rental).await;
    }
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
    // A restarted parent sees the wallet's committed call even before the contract's events.
    let oc = order_contract();
    world
        .state()
        .events
        .retain(|(a, (e, _))| *a != oc || !e.event_name.starts_with("deploy."));
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Attempt));
    let orders = world.sent("miner.order.order");
    assert_eq!(orders.len(), 3);
    assert!(orders.iter().all(|(from, _)| *from == orders[0].0));
    assert_eq!(world.sent("receive").len(), 1);
}

/// S8.3, R7: the exact paid order is disposed of without a placement, requested once by its
/// original wallet, and is clean only with the module's confirmed absence.
#[tokio::test]
async fn a_paid_order_is_cleaned_only_by_its_confirmed_absence() {
    let (world, rental) = (World::new(), rental());
    let hosting = world.hosting();
    assert_eq!(hosting.clean(&rental, None).await, Ok(true));
    let key = order_paid(&hosting, &world).await;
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
    world.disposed(2);
    assert_eq!(hosting.clean(&rental, None).await, Ok(false));
    world.disposed(1);
    assert_eq!(hosting.clean(&rental, None).await, Ok(true));
    // The ended order stays an attempt: the rental is never bought a second time.
    assert_eq!(hosting.find(&rental).await, Ok(Found::Attempt));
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
    let key = order_paid(&world.hosting(), &world).await;
    retire(&world, now + 1);
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Attempt));
    world.state().finalized_time = Some(now + 1);
    assert_eq!(world.hosting().find(&rental).await, Ok(Found::Retired));
    // A recorded delivery is deleted only after the order's release (R7).
    world.deliver(&key, 1, "203.0.113.9");
    let found = world.hosting().find(&rental).await;
    assert!(matches!(found, Ok(Found::Placed(_))));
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
        order_paid(&hosting, &world).await;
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
    let key = order_paid(&hosting, &world).await;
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
    let input = fx::internal(
        &dc::code_store(&release()).unwrap(),
        &address,
        "miner.order.retire",
        vec![0; 4],
    );
    {
        let mut state = world.state();
        state.events.push((address, (event, input)));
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
    let key = order_paid(&hosting, &world).await;
    {
        let mut state = world.state();
        state.finalized_time = Some(1_000 + STORAGE.interval_s);
        state.rent.bytes = 1;
        state.balances.insert(wallet(&key), (true, CALL_COST));
    }
    assert_eq!(
        hosting.funded(&rental(), &wallet(&key), CALL_COST).await,
        Ok(false)
    );
    assert_eq!(world.sent("receive").len(), 2);
}

/// S8.2, GOSH Sandbox §5: a replacement miner that shares only the seller's key with the lost one
/// finds the delivered daughter of the old rental and deletes it with the original ordering wallet.
#[tokio::test]
async fn a_replacement_miner_of_the_seller_deletes_the_delivered_daughter() {
    let (world, rental) = (World::new(), rental());
    let key = order_paid(&world.hosting(), &world).await;
    world.deliver(&key, 1, "203.0.113.9");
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
    world.disposed(1);
    assert_eq!(replacement.clean(&rental, Some(&placed)).await, Ok(true));
}

/// S8.2: a payment is in flight until the dedicated wallet holds it, also for a restarted parent
/// and when someone else changed the wallet's balance; a proved refusal permits the next one.
#[tokio::test]
async fn a_funding_in_flight_is_not_repeated_after_a_restart_or_a_foreign_deposit() {
    let world = World::new();
    let mut hosting = world.hosting();
    assert_eq!(hosting.provision(&rental()).await, Outcome::Refused);
    let (_, funding) = world.sent("receive").pop().unwrap();
    // The seller wallet sent the payment, which has not arrived yet.
    for held in [None, Some(0), Some(1), Some(funding.value - 1)] {
        world.state().balances.clear();
        if let Some(held) = held {
            world.state().balances.insert(funding.to, (false, held));
        }
        for _ in 0..2 {
            hosting.provision(&rental()).await;
            assert_eq!(world.sent("receive").len(), 1, "{held:?}");
            hosting = world.hosting();
        }
    }
    world.state().balances.clear();
    world.state().refuses = true;
    let nonce = 1;
    let e = {
        let to = format!(
            "{}:{}",
            hex::encode(&funding.to[..32]),
            hex::encode(&funding.to[32..])
        );
        let fields = [
            fx::num("nonce", nonce),
            fx::num("status", 0x3001),
            ("to".into(), "address", to),
        ];
        fx::event(&wallet(&seller()), sandbox::CALL_FAILED, &fields, 4)
    };
    let input = fx::internal(&funding.to, &wallet(&seller()), "callback", vec![0; 4]);
    world.state().events.push((wallet(&seller()), (e, input)));
    hosting.provision(&rental()).await;
    assert_eq!(world.sent("receive").len(), 2);
}

/// S8.2, S8.3: a payment and an R2 that the node took but no block executed before a restart are
/// not repeated while they can still run: they run late and count, or their expiry proves that
/// they never will.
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
    let run_late = |world: &World| {
        let mut state = world.state();
        let (from, call) = state.calls.last().cloned().unwrap();
        World::execute(&mut state, from, 1, &call);
    };
    world.state().executes = false;
    world.hosting().provision(&rental).await;
    assert_eq!(world.sent("receive").len(), 1);
    let hosting = restarted(&world);
    for _ in 0..2 {
        assert_eq!(hosting.find(&rental).await, Ok(Found::None));
        assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
        assert_eq!(world.sent("receive").len(), 1);
    }
    expired(&world);
    hosting.provision(&rental).await;
    assert_eq!(world.sent("receive").len(), 2);
    run_late(&world);

    // The Init, then an R2 that is not executed yet.
    assert_eq!(hosting.provision(&rental).await, Outcome::Refused);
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
    assert_eq!(world.sent("receive").len(), 2);
}

/// §5, S8.3, S8.4: the reserve of the order pays the wallet's rent until it is used up: then the
/// recorded balance does not cover the deletion after the rent that the wallet owes when the call
/// runs, at most its lifetime later, and the deletion waits for another payment, sent once; with
/// an unknown storage state nothing is sent.
#[tokio::test]
async fn the_deletion_after_a_long_rental_waits_for_the_rent_of_its_wallet() {
    const PAID: u64 = 1_000;
    const BYTES: u32 = 1_000;
    // The time in which the wallet's rent uses up one reserve.
    let covered = (STORAGE.attachment / u128::from(BYTES)) as u64 - EXTERNAL_EXPIRE_S;
    // A larger wallet, which owes more than one reserve within one interval.
    const LARGE: u32 = 3_000;
    let owed = u128::from(LARGE) * u128::from(400_000 + EXTERNAL_EXPIRE_S);
    assert!(owed > STORAGE.attachment);
    for (bytes, unpaid, due, paid) in [
        (BYTES, 0, 0, 0),
        (BYTES, covered, 0, 0),
        (BYTES, covered + 1, 0, 2 * STORAGE.attachment),
        (BYTES, covered + 1, 3, 2 * STORAGE.attachment + 3),
        (BYTES, 1_250_000, 0, 3 * STORAGE.attachment),
        // A debt that the balance does not cover.
        (BYTES, 60, STORAGE.attachment * 2, 3 * STORAGE.attachment),
        (LARGE, 400_000, 0, owed),
    ] {
        let (world, rental) = (World::new(), rental());
        let hosting = world.hosting();
        let key = order_paid(&hosting, &world).await;
        let held = world.state().balances[&wallet(&key)].1;
        assert!(held >= CALL_COST);
        // The time of the wallet's last event does not matter.
        world.state().now = (PAID + unpaid) * 1000;
        world.state().finalized_time = Some(PAID + unpaid);
        world.state().rent = Rent {
            last_paid: 0,
            due,
            bytes,
            frozen: false,
        };
        assert!(hosting.clean(&rental, None).await.is_err());
        assert!(world.sent("miner.order.delete_machine").is_empty());
        assert_eq!(world.sent("receive").len(), 1);
        world.state().rent.last_paid = PAID as u32;
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
        if paid == 0 {
            assert_eq!(world.sent("miner.order.delete_machine").len(), 1);
            assert_eq!(world.sent("receive").len(), 1);
            continue;
        }
        assert!(world.sent("miner.order.delete_machine").is_empty());
        let (_, funding) = world.sent("receive").pop().unwrap();
        assert_eq!(funding.to, wallet(&key));
        assert_eq!(held + funding.value, CALL_COST + paid);
        // Sent by the seller wallet after the wallet's Init and not received yet: nothing repeats,
        // also after a restart.
        let sent_at = PAID + unpaid;
        let last = |state: &mut State, name: &str, time| {
            let mut events = state.events.iter_mut().rev();
            let event = events.find(|(_, (e, _))| e.event_name == name).unwrap();
            event.1 .0.time = time;
        };
        last(&mut world.state(), WALLET_SENT, sent_at);
        let arrived = world.state().balances[&wallet(&key)];
        world.state().balances.insert(wallet(&key), (true, held));
        for hosting in [&hosting, &world.hosting()] {
            assert_eq!(hosting.clean(&rental, None).await, Ok(false));
            assert_eq!(world.sent("receive").len(), 2);
            assert!(world.sent("miner.order.delete_machine").is_empty());
        }
        // The payment is the wallet's new last message; its event may be read after an account
        // state that does not include it yet.
        {
            let mut state = world.state();
            let mut received = fx::event(&wallet(&key), "tee.received", &[], 6);
            received.time = sent_at;
            let input = fx::internal(&wallet(&seller()), &wallet(&key), "receive", Vec::new());
            state.events.push((wallet(&key), (received, input)));
        }
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
        assert_eq!(world.sent("receive").len(), 2);
        {
            let mut state = world.state();
            state.balances.insert(wallet(&key), arrived);
            state.rent.last_paid = sent_at as u32;
            state.rent.due = 0;
        }
        assert_eq!(hosting.clean(&rental, None).await, Ok(false));
        assert_eq!(world.sent("miner.order.delete_machine").len(), 1);
        assert_eq!(world.sent("receive").len(), 2);
    }
}

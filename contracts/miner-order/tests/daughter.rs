//! R7: the module daughter class (GOSH Sandbox §§3–5, market R2, R3 and R7).
mod support;

use avm_contract_sdk::{
    AccountAddress, CallbackHeader, Caller, Contract, EventValue, MessageOutput, StateOutputMode,
    StateUpdate,
};
use common::testing::{self, Call};
use ed25519_dalek::{Signer, SigningKey};
use miner_order_contract::MinerOrder;
use sandbox_records::crypto::sha256;
use sandbox_records::{sbc3, DaughterOrder, Placement, Record, ServiceBinding};
use support::{abi, address_bytes, event, field, hex, invoke, method, state, DAPP, ORDER, OWNER};
use tee_market_api::{k1, platform, Shared};

const DAUGHTER: [u8; 32] = [0xd1; 32];
const MODULE: [u8; 32] = [0xe1; 32];
const NOW: u32 = 1000;
const PRICE: u128 = 100;
/// X3: the hosting profile digest of the daughter entry.
const PROFILE: [u8; 32] = [0xa8; 32];

/// The R1 list with the daughter entry 7 of `PROFILE`.
fn hosting() -> String {
    format!(
        r#"{{"hosting":[{{"name":"dummy","number":7,"price":100,"profile_sha256":"{0}"}}]}}"#,
        hex(&PROFILE)
    )
}

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pk(seed: u8) -> [u8; 32] {
    sk(seed).verifying_key().to_bytes()
}

/// The market's native K1 vector: the ten package ids and a catalog id.
fn vector() -> sbc3::Vector {
    let mut ids = k1::ids_of(&support::package_ids()).unwrap();
    ids.packages.boosts = ::wallet::boosts_code().package_id;
    k1::shared_init(&k1::shared(&DAPP, &ids))
        .try_into()
        .unwrap()
}

/// K1: the code-store of this vector in the GOSH DApp.
fn store() -> AccountAddress {
    let a = k1::code_store(&shared()).0;
    AccountAddress {
        dapp_id: a[..32].try_into().unwrap(),
        account_id: a[32..].try_into().unwrap(),
    }
}

fn shared() -> Shared {
    sbc3::shared(&DAPP, &vector()).unwrap()
}

fn acc(a: tee_market_api::Address) -> AccountAddress {
    AccountAddress {
        dapp_id: a.dapp_id(),
        account_id: a.account_id(),
    }
}

fn nitro() -> AccountAddress {
    acc(k1::verifier(&shared(), platform::NITRO).unwrap())
}

fn owner_of(seed: u8) -> tee_market_api::Address {
    tee_market_api::Address::new([seed; 32], [seed; 32])
}
fn nonce_of(seed: u8) -> [u8; 32] {
    [seed.wrapping_add(100); 32]
}
fn stable_id(seed: u8) -> [u8; 32] {
    tee_market_api::wallet_account::multisig_identity(owner_of(seed), &nonce_of(seed), false)
}
fn wallet_in(market: &Shared, seed: u8) -> AccountAddress {
    acc(k1::wallet(market, &stable_id(seed)))
}
fn wallet(seed: u8) -> AccountAddress {
    wallet_in(&shared(), seed)
}
fn legacy_wallet_in(market: &Shared, seed: u8) -> AccountAddress {
    acc(k1::wallet(market, &pk(seed)))
}

fn binding() -> ServiceBinding {
    ServiceBinding {
        service_package: [0x33; 32],
        order_package: [0x44; 32],
    }
}

fn binding_sha256() -> [u8; 32] {
    sha256(&binding().to_canonical())
}

fn lease() -> [u8; 64] {
    sbc3::order_address(&[0x44; 32], &pk(1), &[0x55; 32], &[0x66; 32])
}

/// New daughter service in the stable seller Wallet DApp.
fn service_in(vector: sbc3::Vector, seller: u8) -> [u8; 64] {
    sbc3::StableServiceInit {
        network: DAPP,
        vector,
        seller_wallet_id: stable_id(seller),
        order_package: binding().order_package,
    }
    .address(&binding().service_package)
    .unwrap()
}
fn service(seller: u8) -> [u8; 64] {
    service_in(vector(), seller)
}
fn legacy_service(seller: u8) -> [u8; 64] {
    sbc3::ServiceInit {
        network: DAPP,
        vector: vector(),
        seller_key: pk(seller),
        order_package: binding().order_package,
    }
    .address(&binding().service_package)
    .unwrap()
}

struct Chain {
    destination: AccountAddress,
    state: Vec<u8>,
    market: Shared,
    seller_source: tee_market_api::Address,
    seller_events: Vec<(u32, avm_contract_sdk::EventIntent)>,
    balance: u128,
    now: u32,
    /// The inbound `fuel_fee_shells`; it never classifies the route (G6).
    fuel: u128,
}

impl Chain {
    fn new() -> Self {
        Self::new_at(ORDER)
    }

    fn new_at(destination: AccountAddress) -> Self {
        let market = shared();
        let (seller_source, _, _, seller_events) =
            stable_wallet_fixture_in(&market, owner_of(5), nonce_of(5), pk(5), NOW - 2);
        let mut c = Chain {
            destination,
            market,
            seller_source,
            seller_events,
            state: state(&invoke(
                &support::at(support::deployment_with(OWNER, &vector()), destination),
                true,
            )),
            balance: 10_000 + tee_market_api::MINER_ORDER_REFUND_FUNDING - 2,
            now: NOW,
            fuel: 0,
        };
        assert_eq!(
            c.call(OWNER, "miner.order.set_hosting", &hosting(), 0)
                .status_code,
            0
        );
        c
    }

    fn call(&mut self, from: AccountAddress, name: &str, json: &str, value: u128) -> MessageOutput {
        self.raw(from, method(name), abi(json.as_bytes()), value, None)
    }

    fn input(&self, call: &Call) -> Vec<u8> {
        self.input_for(&self.state, call)
    }
    fn input_for(&self, state: &[u8], call: &Call) -> Vec<u8> {
        // Attach the canonical Wallet guest's own emitted authority event to
        // the normal R2 input; this is the native test transport, not a caller key.
        let actual_seller = (call.method == method("miner.order.order"))
            .then(|| {
                call.body
                    .get(4..)
                    .and_then(|body| serde_json::from_slice::<serde_json::Value>(body).ok())
            })
            .flatten()
            .is_some_and(|value| {
                value.get("seller_wallet_id").and_then(|v| v.as_str())
                    == Some(hex(&stable_id(5)).as_str())
            });
        if actual_seller {
            return wallet_event_input(state, call, self.seller_source, &self.seller_events);
        }
        testing::raw_input(state, call)
    }
    fn execute(&self, call: &Call) -> MessageOutput {
        if call.method == method("miner.order.order")
            && matches!(call.from, Caller::Internal(_))
            && call.callback.is_none()
        {
            let raw = self.input(call);
            MinerOrder::process_message(avm_contract_sdk::decode_message_input(&raw).unwrap())
        } else {
            // The common native helper retains actual callback headers and external caller kind.
            testing::call::<MinerOrder>(&self.state, call.clone())
        }
    }
    fn vector(&self, name: &str, call: &Call) -> String {
        let raw = self.input(call);
        let output =
            MinerOrder::process_message(avm_contract_sdk::decode_message_input(&raw).unwrap());
        let output = avm_contract_sdk::encode_message_output(&output).unwrap();
        format!(
            r#"{{"name":"{name}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":1031871955,"output_cap":1048576,"direct":true}}
"#,
            hex(&raw),
            hex(&output)
        )
    }
    fn raw(
        &mut self,
        from: AccountAddress,
        id: u64,
        body: Vec<u8>,
        value: u128,
        callback: Option<CallbackHeader>,
    ) -> MessageOutput {
        let mut call = Call::new(self.destination, Caller::Internal(from), id, body, self.now);
        call.value = vec![(2, value)];
        call.balance = vec![(2, self.balance)];
        call.callback = callback;
        call.fuel = self.fuel;
        call.mode = StateOutputMode::FullReplace;
        if let Ok(path) = std::env::var("SANDBOX_MODULE_ORDER_VECTORS") {
            use std::io::Write;
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let name = format!(
                "sandbox-shared-wallet-{}",
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let row = self.vector(&name, &call);
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap()
                .write_all(row.as_bytes())
                .unwrap();
        }
        let out = self.execute(&call);
        avm_contract_sdk::encode_message_output(&out).expect("legal SDK output envelope");
        if out.status_code == 0 {
            self.state = match out.state_update.as_ref().unwrap() {
                StateUpdate::FullReplace(s) => s.clone(),
                _ => panic!(),
            };
        }
        out
    }

    fn admit(
        &mut self,
        release: [u8; 32],
        digest: [u8; 32],
        module: [u8; 32],
        gen: u64,
    ) -> MessageOutput {
        self.admit_profile(release, PROFILE, "dummy", digest, module, gen)
    }

    fn admit_profile(
        &mut self,
        release: [u8; 32],
        profile: [u8; 32],
        name: &str,
        digest: [u8; 32],
        module: [u8; 32],
        gen: u64,
    ) -> MessageOutput {
        let body = admit_body(release, profile, name, digest, module, gen);
        self.call(store(), "miner.order.admit_daughter", &body, 0)
    }

    fn admitted() -> Self {
        let mut c = Self::new();
        assert_eq!(
            c.admit(DAUGHTER, binding_sha256(), MODULE, 1).status_code,
            0
        );
        c
    }

    fn orders(&self) -> u64 {
        let json: serde_json::Value =
            serde_json::from_slice(&miner_order_contract::inspect_saved_json(&self.state).unwrap())
                .unwrap();
        json["orders"].as_u64().unwrap()
    }
}

/// A daughter order body signed by the seller for the next order number.
struct Purchase {
    seller: u8,
    ordering: u8,
    signer: u8,
    provider_name: String,
    profile: [u8; 32],
    service: [u8; 64],
    lease: [u8; 64],
    lease_nonce: [u8; 32],
    module: [u8; 32],
    generation: u64,
    binding: ServiceBinding,
    order: u64,
    price: u128,
}

impl Purchase {
    fn new(order: u64) -> Self {
        Purchase {
            seller: 5,
            ordering: 6,
            signer: 5,
            provider_name: "dummy".into(),
            profile: PROFILE,
            service: service(5),
            lease: lease(),
            lease_nonce: [0x55; 32],
            module: MODULE,
            generation: 1,
            binding: binding(),
            order,
            price: PRICE,
        }
    }

    fn signed(&self) -> DaughterOrder {
        DaughterOrder {
            network: DAPP,
            order_contract: tee_market_api::Address::new(ORDER.dapp_id, ORDER.account_id).0,
            order: self.order,
            service: self.service,
            lease: self.lease,
            lease_owner: pk(1),
            lease_nonce: self.lease_nonce,
            lease_init_hash: [0x66; 32],
            ordering_wallet: address_bytes(wallet(self.ordering)).try_into().unwrap(),
            provider: 7,
            provider_name: self.provider_name.clone(),
            hosting_profile_sha256: self.profile,
            tenant_sha256: [0x77; 32],
            release_id: DAUGHTER,
            module_release_id: self.module,
            module_generation: self.generation,
            price: self.price,
        }
    }

    fn body(&self) -> String {
        self.body_at(ORDER)
    }

    fn body_at(&self, destination: AccountAddress) -> String {
        self.body_at_market(destination, &shared())
    }
    fn body_at_market(&self, destination: AccountAddress, market: &Shared) -> String {
        let mut order = self.signed();
        order.order_contract = address_bytes(destination).try_into().unwrap();
        order.ordering_wallet = address_bytes(wallet_in(market, self.ordering))
            .try_into()
            .unwrap();
        let record = sandbox_records::DaughterOrderV2 {
            order,
            ordering_wallet_id: stable_id(self.ordering),
            seller_wallet_id: stable_id(self.seller),
            seller_generation: 1,
        };
        let sig = sk(self.signer).sign(&record.sha256()).to_bytes();
        let b = &self.binding;
        let mut body = serde_json::json!({
            "authorization":hex(&sig), "hosting_profile_sha256":hex(&self.profile),
            "lease":hex(&self.lease), "lease_init_hash":hex(&[0x66;32]),
            "lease_nonce":hex(&self.lease_nonce), "lease_owner":hex(&pk(1)),
            "module_generation":self.generation, "module_release_id":hex(&self.module),
            "ordering_wallet_id":hex(&stable_id(self.ordering)), "provider":7,
            "provider_name":self.provider_name, "release_id":hex(&DAUGHTER),
            "seller_wallet_id":hex(&stable_id(self.seller)), "seller_generation":1,"version":2,"service":hex(&self.service),
            "service_binding":{"order_package":hex(&b.order_package),
                "service_package":hex(&b.service_package)},
            "tenant_sha256":hex(&[0x77;32])
        });
        body.sort_all_objects();
        body.to_string()
    }

    fn buy(&self, c: &mut Chain, value: u128) -> MessageOutput {
        let body = self.body_at_market(c.destination, &c.market);
        let from = wallet_in(&c.market, self.ordering);
        c.call(from, "miner.order.order", &body, value)
    }
    // Historical body exists only for a test that new admission refuses it.
    fn legacy_body(&self) -> String {
        let mut order = self.signed();
        order.service = legacy_service(self.seller);
        order.ordering_wallet = address_bytes(legacy_wallet_in(&shared(), self.ordering))
            .try_into()
            .unwrap();
        let sig = sk(self.signer)
            .sign(&sha256(&order.to_canonical()))
            .to_bytes();
        let mut body: serde_json::Value = serde_json::from_str(&self.body()).unwrap();
        let fields = body.as_object_mut().unwrap();
        for name in [
            "seller_wallet_id",
            "ordering_wallet_id",
            "seller_generation",
            "version",
        ] {
            fields.remove(name);
        }
        fields.insert("authorization".into(), hex(&sig).into());
        fields.insert("service".into(), hex(&order.service).into());
        fields.insert("seller_pubkey".into(), hex(&pk(self.seller)).into());
        fields.insert("ordering_pubkey".into(), hex(&pk(self.ordering)).into());
        body.sort_all_objects();
        body.to_string()
    }
}

/// The event-read fixture uses the actual events emitted by the canonical
/// Wallet guest at native Init and owner key installation. The transport is
/// the same SDK input framing used by the rest of the native tests; this is
/// guest qualification, not a live finalized host transaction.
type StableWalletFixture = (
    tee_market_api::Address,
    [u8; 32],
    Vec<u8>,
    Vec<(u32, avm_contract_sdk::EventIntent)>,
);

fn stable_wallet_fixture(
    owner: tee_market_api::Address,
    nonce: [u8; 32],
    key: [u8; 32],
) -> StableWalletFixture {
    stable_wallet_fixture_in(&shared(), owner, nonce, key, NOW)
}
fn stable_wallet_fixture_in(
    market: &Shared,
    owner: tee_market_api::Address,
    nonce: [u8; 32],
    key: [u8; 32],
    created_at: u32,
) -> StableWalletFixture {
    use tee_market_api::{wallet_account, Encode};
    let wallet_id = wallet_account::multisig_identity(owner, &nonce, false);
    let address = wallet_account::multisig_wallet(market, owner, &nonce, false);
    let code = k1::child_code_in_package(&market.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let body = wallet_account::multisig_deploy_body(&code, market, owner, &nonce, false).unwrap();
    let mut init = Call::new(
        acc(address),
        Caller::External(pk(41)),
        tee_market_api::method::WALLET_INIT_MULTISIG,
        body,
        created_at,
    );
    init.balance = vec![(2, 1000 * tee_market_api::FEE_UNIT)];
    init.value = init.balance.clone();
    let opened = testing::init::<::wallet::Wallet>(init);
    assert_eq!(opened.status_code, 0, "{opened:?}");
    let state = testing::state(&opened);
    let mut set = Call::new(
        acc(address),
        Caller::Internal(acc(owner)),
        tee_market_api::method::WALLET_SET_OPERATIONAL_KEY,
        key.to_body(),
        created_at + 1,
    );
    set.balance = vec![(2, 1000 * tee_market_api::FEE_UNIT)];
    let rotated = testing::call::<::wallet::Wallet>(&state, set);
    assert_eq!(rotated.status_code, 0, "{rotated:?}");
    let active = testing::state(&rotated);
    let event = |time, out: MessageOutput| {
        (
            time,
            out.event_intents
                .into_iter()
                .find(|e| e.event_class == wallet_account::OPERATIONAL_KEY_EVENT_CLASS)
                .unwrap(),
        )
    };
    (
        address,
        wallet_id,
        active,
        vec![event(created_at, opened), event(created_at + 1, rotated)],
    )
}

fn stable_wallet_events(
    owner: tee_market_api::Address,
    nonce: [u8; 32],
    key: [u8; 32],
) -> (
    tee_market_api::Address,
    [u8; 32],
    Vec<(u32, avm_contract_sdk::EventIntent)>,
) {
    let (address, id, _, events) = stable_wallet_fixture(owner, nonce, key);
    (address, id, events)
}
fn wallet_event_input(
    state: &[u8],
    call: &Call,
    source: tee_market_api::Address,
    events: &[(u32, avm_contract_sdk::EventIntent)],
) -> Vec<u8> {
    let raw = testing::raw_input(state, call);
    let length_at = 260 + 2 + 20 * call.balance.len() + 4 + state.len();
    attach_wallet_event_read(raw, length_at, 0, source, events)
}

fn attach_wallet_event_read(
    mut raw: Vec<u8>,
    length_at: usize,
    callback_request_len: usize,
    source: tee_market_api::Address,
    events: &[(u32, avm_contract_sdk::EventIntent)],
) -> Vec<u8> {
    let class = tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT_CLASS;
    let message_at = length_at + 4;
    let mut section = 1u32.to_le_bytes().to_vec();
    section.extend_from_slice(&source.0);
    section.extend_from_slice(&class.to_le_bytes());
    let mut results = 1u32.to_le_bytes().to_vec();
    results.extend_from_slice(&[0, 0, events.len() as u8, 0]);
    for (time, event) in events {
        assert_eq!(event.event_class, class);
        assert_eq!(event.topics, [source.0.to_vec()]);
        results.extend_from_slice(&[0; 32]);
        results.extend_from_slice(&u64::from(*time).to_le_bytes());
        results.extend_from_slice(&time.to_le_bytes());
        results.extend_from_slice(&0u32.to_le_bytes());
        results.extend_from_slice(&class.to_le_bytes());
        results.extend_from_slice(&(event.event_name.len() as u16).to_le_bytes());
        results.extend_from_slice(&1u16.to_le_bytes());
        results.extend_from_slice(&(event.fields_binary.len() as u32).to_le_bytes());
        results.extend_from_slice(event.event_name.as_bytes());
        results.extend_from_slice(&64u16.to_le_bytes());
        results.extend_from_slice(&source.0);
        results.extend_from_slice(&event.fields_binary);
    }
    let n = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
    raw[length_at..message_at].copy_from_slice(&(n + section.len() as u32).to_le_bytes());
    raw[message_at + 1] |= 8;
    let at = message_at + 176 + callback_request_len;
    raw.splice(at..at, section);
    raw.truncate(raw.len() - 4);
    raw.extend_from_slice(&(results.len() as u32).to_le_bytes());
    raw.extend_from_slice(&results);
    raw
}
#[test]
fn stable_daughter_order_uses_actual_wallet_authority_and_original_price() {
    use tee_market_api::Address;
    let (seller, seller_id, events) =
        stable_wallet_events(Address::new([0xA1; 32], [0xA1; 32]), [0xA1; 32], pk(5));
    let (ordering, ordering_id, _) =
        stable_wallet_events(Address::new([0xA2; 32], [0xA2; 32]), [0xA2; 32], pk(6));
    let p = Purchase::new(1);
    let svc = sbc3::StableServiceInit {
        network: DAPP,
        vector: vector(),
        seller_wallet_id: seller_id,
        order_package: binding().order_package,
    };
    let service = svc.address(&binding().service_package).unwrap();
    assert_eq!(&service[..32], &seller.dapp_id());
    let mut original = p.signed();
    original.service = service;
    original.ordering_wallet = ordering.0;
    let record = sandbox_records::DaughterOrderV2 {
        order: original,
        ordering_wallet_id: ordering_id,
        seller_generation: 1,
        seller_wallet_id: seller_id,
    };
    let signature = sk(5).sign(&record.sha256()).to_bytes();
    let mut json: serde_json::Value = serde_json::from_str(&p.body()).unwrap();
    let fields = json.as_object_mut().unwrap();
    fields.remove("seller_pubkey");
    fields.remove("ordering_pubkey");
    for (name, value) in [
        ("authorization", serde_json::json!(hex(&signature))),
        ("service", serde_json::json!(hex(&service))),
        ("seller_wallet_id", serde_json::json!(hex(&seller_id))),
        ("ordering_wallet_id", serde_json::json!(hex(&ordering_id))),
        ("seller_generation", serde_json::json!(1)),
        ("version", serde_json::json!(2)),
    ] {
        fields.insert(name.into(), value);
    }
    json.sort_all_objects();
    let c = Chain::admitted();
    let mut call = Call::new(
        c.destination,
        Caller::Internal(acc(ordering)),
        method("miner.order.order"),
        abi(json.to_string().as_bytes()),
        NOW + 2,
    );
    call.value = vec![(2, PRICE)];
    call.balance = vec![(2, c.balance)];
    let raw = wallet_event_input(&c.state, &call, seller, &events);
    let out = MinerOrder::process_message(avm_contract_sdk::decode_message_input(&raw).unwrap());
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(
        names(&out),
        [
            "deploy.order",
            "deploy.daughter.ordered",
            "deploy.daughter.terms_v2",
            "deploy.daughter.authority_v2"
        ]
    );
    assert!(out.outbound_intents.is_empty());
    let after = testing::state(&out);
    let inspect: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&after).unwrap()).unwrap();
    assert_eq!(inspect["orders"].as_u64(), Some(1));
    assert!(out
        .event_intents
        .iter()
        .all(|e| testing::event_size(e) <= 500));
}

fn refused(out: &MessageOutput, status: u32) {
    support::refused(out, status);
}

fn names(out: &MessageOutput) -> Vec<&str> {
    out.event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect()
}

fn ordered() -> Chain {
    let mut c = Chain::admitted();
    let out = Purchase::new(1).buy(
        &mut c,
        PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING + 48,
    );
    assert_eq!(out.status_code, 0, "{out:?}");
    c
}

fn funded_turnover(c: &mut Chain) -> MessageOutput {
    c.balance += tee_market_api::MINER_ORDER_COLLECT_FUNDING;
    c.call(
        wallet(6),
        "miner.order.transfer",
        r#"{"order":1}"#,
        tee_market_api::MINER_ORDER_COLLECT_FUNDING,
    )
}

fn delivered_body(order: u64, answer: u8) -> String {
    let mut body = serde_json::json!({
        "delivery_answer_sha256":hex(&[answer;32]), "image_id_sha256":hex(&[0x82;32]),
        "machine_id_sha256":hex(&[0x81;32]), "module_generation":1,
        "module_release_id":hex(&MODULE), "order":order, "provider":7,
        "release_id":hex(&DAUGHTER), "submitting_release_id":hex(&MODULE),
        "wallet":hex(&address_bytes(wallet(6)))
    });
    body.sort_all_objects();
    body.to_string()
}

fn lease_at() -> AccountAddress {
    let l = lease();
    AccountAddress {
        dapp_id: l[..32].try_into().unwrap(),
        account_id: l[32..].try_into().unwrap(),
    }
}

fn deletion_body(
    order: u64,
    delivery: [u8; 32],
    outcome: u8,
    module: [u8; 32],
    generation: u64,
) -> String {
    let mut body = serde_json::json!({
        "answer_sha256":hex(&[0x99;32]), "delivery_answer_sha256":hex(&delivery),
        "image_id_sha256":hex(&[0x82;32]), "machine_id_sha256":hex(&[0x81;32]),
        "module_generation":generation, "module_release_id":hex(&module), "order":order,
        "outcome":outcome, "provider":7, "release_id":hex(&DAUGHTER),
        "submitting_release_id":hex(&module), "wallet":hex(&address_bytes(wallet(6)))
    });
    body.sort_all_objects();
    body.to_string()
}

/// A V2 terminal marker is carried by the fixed authenticated producer;
/// the receiver's native route is separate from the held purchase price.
fn with_terminal_receipt(body: &str, receipt: [u8; 32], only: bool) -> String {
    let mut value: serde_json::Value = serde_json::from_str(body).unwrap();
    value["receipt_id"] = serde_json::json!(hex(&receipt));
    if only {
        value["terminal_only"] = serde_json::json!(true);
    }
    value.sort_all_objects();
    value.to_string()
}
fn assert_terminal_ack(out: &MessageOutput, receipt: [u8; 32], kind: u8) {
    assert_eq!(out.status_code, 0, "{out:?}");
    let [ack] = out.outbound_intents.as_slice() else {
        panic!("one separately funded terminal ACK")
    };
    assert_eq!(ack.destination, nitro());
    assert_eq!(
        ack.method_id,
        tee_market_api::method::MODULE_RECEIPT_TERMINAL
    );
    assert_eq!(ack.fuel_fee_shells, tee_market_api::MODULE_TERMINAL_FUEL);
    assert!(ack.extra.is_empty());
    assert_eq!(
        ack.body,
        tee_market_api::module_identity::terminal_body(&receipt, 1, 1, kind)
    );
}
#[test]
fn v2_terminal_receipts_follow_only_completed_delivery_and_disposal() {
    use tee_market_api::{
        module_identity::{DELIVERY, DISPOSAL},
        MODULE_TERMINAL_ROUTE,
    };
    let mut c = ordered();
    let delivery = delivered_body(1, 0xaa);
    let receipt = sha256(delivery.as_bytes());
    c.balance += MODULE_TERMINAL_ROUTE;
    let recorded = c.call(
        store(),
        "miner.order.daughter_delivered",
        &with_terminal_receipt(&delivery, receipt, false),
        MODULE_TERMINAL_ROUTE,
    );
    assert_terminal_ack(&recorded, receipt, DELIVERY);
    assert_eq!(names(&recorded), ["deploy.daughter.recorded"]);
    assert!(!recorded.callback_result_body.is_empty());
    let state = c.state.clone();
    c.balance += MODULE_TERMINAL_ROUTE;
    let retry = c.call(
        store(),
        "miner.order.daughter_delivered",
        &with_terminal_receipt(&delivery, receipt, true),
        MODULE_TERMINAL_ROUTE,
    );
    assert_terminal_ack(&retry, receipt, DELIVERY);
    assert!(retry.event_intents.is_empty());
    assert_eq!(retry.callback_result_body, recorded.callback_result_body);
    assert_eq!(c.state, state);
    assert_eq!(
        c.call(
            lease_at(),
            "miner.order.release_daughter",
            r#"{"order":1}"#,
            0
        )
        .status_code,
        0
    );
    assert_eq!(
        c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0)
            .status_code,
        0
    );
    let disposal = deletion_body(1, [0xaa; 32], 0, MODULE, 1);
    let receipt = sha256(disposal.as_bytes());
    c.balance += MODULE_TERMINAL_ROUTE;
    let completed = c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &with_terminal_receipt(&disposal, receipt, false),
        MODULE_TERMINAL_ROUTE,
    );
    assert_terminal_ack(&completed, receipt, DISPOSAL);
    assert_eq!(names(&completed), ["deploy.delete.completed"]);
    let state = c.state.clone();
    c.balance += MODULE_TERMINAL_ROUTE;
    let retry = c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &with_terminal_receipt(&disposal, receipt, false),
        MODULE_TERMINAL_ROUTE,
    );
    assert_terminal_ack(&retry, receipt, DISPOSAL);
    assert!(retry.event_intents.is_empty());
    assert_eq!(c.state, state);
}

/// The exact K3 `miner.order.admit_daughter` body (Extensions X3).
fn admit_body(
    release: [u8; 32],
    profile: [u8; 32],
    name: &str,
    digest: [u8; 32],
    module: [u8; 32],
    gen: u64,
) -> String {
    format!(
        r#"{{"hosting_profile_sha256":"{1}","module_generation":{gen},"module_release_id":"{3}","provider_name":"{name}","release_id":"{0}","service_binding_sha256":"{2}"}}"#,
        hex(&release),
        hex(&profile),
        hex(&digest),
        hex(&module)
    )
}

#[test]
fn admission_comes_only_from_the_fixed_code_contract() {
    let mut c = Chain::new();
    let body = admit_body(DAUGHTER, PROFILE, "dummy", binding_sha256(), MODULE, 1);
    for from in [nitro(), OWNER, wallet(6)] {
        refused(&c.call(from, "miner.order.admit_daughter", &body, 0), 1001);
    }
    // Every field is required and no other field is accepted.
    for (from, to) in [
        (r#""provider_name":"dummy","#, ""),
        (r#""hosting_profile_sha256":"#, r#""profile_sha256":"#),
        (
            r#""module_generation":1"#,
            r#""module_generation":1,"operator":"00""#,
        ),
        (r#""provider_name":"dummy""#, r#""provider_name":"\u00e9""#),
        (
            r#""provider_name":"dummy""#,
            r#""provider_name":"seventeen-bytes-x""#,
        ),
    ] {
        let bad = body.replacen(from, to, 1);
        assert_ne!(bad, body);
        refused(
            &c.call(store(), "miner.order.admit_daughter", &bad, 0),
            1002,
        );
    }
    let out = c.admit(DAUGHTER, binding_sha256(), MODULE, 1);
    support::event(
        &out,
        "tee.daughter_order.admitted",
        vec![
            field("hosting_profile_sha256", EventValue::Data(PROFILE.to_vec())),
            field("module_generation", EventValue::U64(1)),
            field("module_release_id", EventValue::Data(MODULE.to_vec())),
            field("provider_name", EventValue::Data(b"dummy".to_vec())),
            field("release_id", EventValue::Data(DAUGHTER.to_vec())),
            field(
                "service_binding_sha256",
                EventValue::Data(binding_sha256().to_vec()),
            ),
        ],
    );
    // An identical repeat and an older generation have no effect.
    let before = c.state.clone();
    assert!(c
        .admit(DAUGHTER, binding_sha256(), MODULE, 1)
        .event_intents
        .is_empty());
    assert!(c
        .admit(DAUGHTER, binding_sha256(), [0xe0; 32], 0)
        .event_intents
        .is_empty());
    assert_eq!(c.state, before);
    // A conflicting binding or another release for the same generation.
    refused(&c.admit(DAUGHTER, [0; 32], MODULE, 2), 1002);
    refused(&c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 1), 1002);
    // A newer generation moves the serving pair.
    assert_eq!(
        names(&c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2)),
        ["tee.daughter_order.admitted"]
    );
    // X3: another profile of the release is its own association; the same profile under
    // another provider name conflicts.
    refused(
        &c.admit_profile(DAUGHTER, PROFILE, "other", binding_sha256(), [0xe2; 32], 2),
        1002,
    );
    assert_eq!(
        names(&c.admit_profile(
            DAUGHTER,
            [0xa9; 32],
            "other",
            binding_sha256(),
            [0xe2; 32],
            2
        )),
        ["tee.daughter_order.admitted"]
    );
    // One class per release id.
    let miner = format!(r#"{{"release_id":"{}"}}"#, hex(&DAUGHTER));
    refused(&c.call(store(), "miner.order.admit", &miner, 0), 1002);
    assert_eq!(
        c.call(
            store(),
            "miner.order.admit",
            &format!(r#"{{"release_id":"{}"}}"#, hex(&[0xab; 32])),
            0
        )
        .status_code,
        0
    );
    refused(&c.admit([0xab; 32], binding_sha256(), [0xe2; 32], 2), 1002);
}

#[test]
fn a_daughter_order_needs_the_installed_profile_association() {
    let mut c = Chain::new();
    let other = c.admit_profile(DAUGHTER, [0xa9; 32], "dummy", binding_sha256(), MODULE, 1);
    assert_eq!(other.status_code, 0);
    refused(&Purchase::new(1).buy(&mut c, 100), 1005);
    assert_eq!(
        c.admit(DAUGHTER, binding_sha256(), MODULE, 1).status_code,
        0
    );
    assert_eq!(Purchase::new(1).buy(&mut c, 100).status_code, 0);
}

#[test]
fn an_account_without_the_init_vector_is_not_ready() {
    let mut c = Chain::new();
    let mut json: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    json.as_object_mut().unwrap().remove("vector");
    c.state = abi(&[&c.state[4..36], &serde_json::to_vec(&json).unwrap()].concat());
    refused(&c.admit(DAUGHTER, binding_sha256(), MODULE, 1), 1005);
}

#[test]
fn retirement_comes_from_the_code_contract_and_stops_new_orders() {
    let mut c = Chain::admitted();
    let body = format!(
        r#"{{"release_id":"{}","retire_at":{}}}"#,
        hex(&DAUGHTER),
        NOW + 5
    );
    refused(
        &c.call(OWNER, "miner.order.retire_daughter", &body, 0),
        1001,
    );
    let other = format!(r#"{{"release_id":"{}","retire_at":1}}"#, hex(&[0xab; 32]));
    refused(
        &c.call(store(), "miner.order.retire_daughter", &other, 0),
        1802,
    );
    assert_eq!(
        names(&c.call(store(), "miner.order.retire_daughter", &body, 0)),
        ["tee.daughter_order.retiring"]
    );
    assert_eq!(Purchase::new(1).buy(&mut c, 100).status_code, 0);
    c.now = NOW + 5;
    // No new association after the cutoff; the existing one repeats without effect.
    refused(
        &c.admit_profile(DAUGHTER, [0xa9; 32], "dummy", binding_sha256(), MODULE, 1),
        1006,
    );
    assert!(c
        .admit(DAUGHTER, binding_sha256(), MODULE, 1)
        .event_intents
        .is_empty());
    c.now = NOW + 5;
    refused(&Purchase::new(2).buy(&mut c, 100), 1802);
}

#[test]
fn a_signed_daughter_order_freezes_its_terms_and_holds_the_price() {
    let mut c = Chain::admitted();
    let out = Purchase::new(1).buy(
        &mut c,
        PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING + 48,
    );
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(
        names(&out),
        [
            "deploy.order",
            "deploy.daughter.ordered",
            "deploy.daughter.terms_v2",
            "deploy.daughter.authority_v2"
        ]
    );
    assert_eq!(out.outbound_intents.len(), 1);
    // R2, G6: the change pays its fixed outgoing funding, whatever the inbound FUEL.
    assert_eq!(out.outbound_intents[0].extra[0].amount, 48);
    assert_eq!(c.orders(), 1);
    // The signature binds the order number: a replay is refused.
    let replay = Purchase::new(1).body();
    refused(
        &c.call(wallet(6), "miner.order.order", &replay, PRICE),
        1001,
    );
    // The operator cannot withdraw the held price, nor pay the withdrawal's
    // own reserve and delivery fee from it on a paid route (C15.10).
    c.fuel = 7;
    refused(
        &c.call(
            OWNER,
            "miner.order.transfer",
            &format!(r#"{{"amount":{}}}"#, 10_000 - 100 - 1),
            0,
        ),
        1002,
    );
    assert_eq!(
        c.call(
            OWNER,
            "miner.order.transfer",
            &format!(r#"{{"amount":{}}}"#, 10_000 - 100 - 2),
            0
        )
        .status_code,
        0
    );
    // Zero inbound FUEL does not make the route free (G6): the withdrawal
    // still pays its fixed outgoing funding, never the held price.
    c.fuel = 0;
    refused(
        &c.call(
            OWNER,
            "miner.order.transfer",
            &format!(r#"{{"amount":{}}}"#, 10_000 - 100 - 1),
            0,
        ),
        1002,
    );
    assert_eq!(
        c.call(
            OWNER,
            "miner.order.transfer",
            &format!(r#"{{"amount":{}}}"#, 10_000 - 100 - 2),
            0
        )
        .status_code,
        0
    );
}

#[test]
fn daughter_order_refusals() {
    let mut c = Chain::admitted();
    let cases: Vec<(Purchase, AccountAddress, u128, u32)> = vec![
        (
            Purchase {
                signer: 9,
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1001,
        ),
        (
            Purchase {
                provider_name: "other".into(),
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            // No installed association at the current pair (Canon Changes R2).
            1005,
        ),
        (
            Purchase {
                service: service(9),
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1001,
        ),
        (
            Purchase {
                lease: [1; 64],
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1001,
        ),
        (
            Purchase {
                binding: ServiceBinding {
                    service_package: [1; 32],
                    ..binding()
                },
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1001,
        ),
        (
            Purchase {
                profile: [0x89; 32],
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            // No installed association at the current pair (Canon Changes R2).
            1005,
        ),
        (Purchase::new(1), wallet(7), 100, 1001),
        (
            Purchase {
                generation: 2,
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1005,
        ),
        (
            Purchase {
                module: [0xe0; 32],
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1005,
        ),
        (
            Purchase {
                price: 99,
                ..Purchase::new(1)
            },
            wallet(6),
            99,
            1801,
        ),
    ];
    for (n, (p, from, value, want)) in cases.into_iter().enumerate() {
        let out = c.call(from, "miner.order.order", &p.body(), value);
        assert_eq!(out.status_code, want, "case {n}");
        refused(&out, want);
    }
    let unknown = Purchase::new(1)
        .body()
        .replace(r#""provider":7"#, r#""provider":8"#);
    refused(&c.call(wallet(6), "miner.order.order", &unknown, 100), 1803);
    let bad_hex = Purchase::new(1)
        .body()
        .replace(&hex(&[0x77; 32]), &"7".repeat(63));
    refused(&c.call(wallet(6), "miner.order.order", &bad_hex, 100), 1002);
    let extra = Purchase::new(1).body().replacen('{', r#"{"x":1,"#, 1);
    refused(&c.call(wallet(6), "miner.order.order", &extra, 100), 1002);
    // A daughter release is not orderable with the miner body.
    let miner = format!(r#"{{"provider":7,"release_id":"{}"}}"#, hex(&DAUGHTER));
    refused(&c.call(wallet(6), "miner.order.order", &miner, 100), 1802);
    assert_eq!(c.orders(), 0);
}

/// X3: R2 requires the exact profile of the admitted R1 entry and freezes it in the paid record;
/// an entry without a profile takes no daughter order.
#[test]
fn the_r1_entry_profile_is_required_and_frozen() {
    let mut c = Chain::admitted();
    let plain = r#"{"hosting":[{"name":"dummy","number":7,"price":100}]}"#;
    assert_eq!(
        c.call(OWNER, "miner.order.set_hosting", plain, 0)
            .status_code,
        0
    );
    refused(&Purchase::new(1).buy(&mut c, 100), 1001);
    assert_eq!(
        c.call(OWNER, "miner.order.set_hosting", &hosting(), 0)
            .status_code,
        0
    );
    assert_eq!(Purchase::new(1).buy(&mut c, 100).status_code, 0);
    let json: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    let frozen: Vec<u8> = serde_json::from_value(json["daughters"][0]["profile"].clone()).unwrap();
    assert_eq!(frozen, PROFILE);
}

/// R1: a provider name has at most 16 bytes: a name of exactly 16 is listed, admitted and bought, and
/// the admission publishes all of them; one of 17 is malformed in the list and in the admission.
#[test]
fn a_provider_name_of_sixteen_bytes_is_taken() {
    let list = |name: &str| hosting().replace("dummy", name);
    let admit = |c: &mut Chain, name: &str| {
        c.admit_profile(DAUGHTER, PROFILE, name, binding_sha256(), MODULE, 1)
    };
    let (name, long) = ("n".repeat(16), "n".repeat(17));
    let mut c = Chain::new();
    refused(
        &c.call(OWNER, "miner.order.set_hosting", &list(&long), 0),
        1002,
    );
    refused(&admit(&mut c, &long), 1002);
    let out = c.call(OWNER, "miner.order.set_hosting", &list(&name), 0);
    assert_eq!(out.status_code, 0, "{out:?}");
    let out = admit(&mut c, &name);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(names(&out), ["tee.daughter_order.admitted"]);
    let published = testing::fields(&out.event_intents[0]);
    assert!(published.contains(&("provider_name".into(), name.as_bytes().to_vec())));
    let purchase = Purchase {
        provider_name: name,
        ..Purchase::new(1)
    };
    assert_eq!(purchase.buy(&mut c, PRICE).status_code, 0);
    assert_eq!(c.orders(), 1);
}

/// X3: K3's profile row does not by itself create a provider entry. R2 still
/// requires the same profile and provider name in the current GOSH-published
/// hosting list.
#[test]
fn a_daughter_order_needs_a_current_gosh_hosting_entry() {
    let mut c = Chain::new();
    let profile = [0xb9; 32];
    assert_eq!(
        c.admit_profile(DAUGHTER, profile, "other", binding_sha256(), MODULE, 1)
            .status_code,
        0
    );
    let purchase = Purchase {
        profile,
        provider_name: "other".into(),
        ..Purchase::new(1)
    };
    refused(&purchase.buy(&mut c, PRICE), 1001);
    assert_eq!(c.orders(), 0);
}

/// The removed sponsor member is rejected by the strict binding schema.
#[test]
fn a_sponsor_member_is_malformed_even_when_zero() {
    let mut c = Chain::new();
    let p = Purchase::new(1);
    let mut args: serde_json::Value = serde_json::from_str(&p.body()).unwrap();
    args["service_binding"]["sponsor"] = serde_json::Value::String("00".repeat(64));
    args.sort_all_objects();
    refused(
        &c.call(
            wallet(p.ordering),
            "miner.order.order",
            &args.to_string(),
            100,
        ),
        1002,
    );
    assert_eq!(c.orders(), 0);
}

/// X3: a hosting list with a daughter entry emits `miner.order.hosting_v2{hosting_sha256}` over
/// the exact compact stored array; a list-only update keeps `miner.order.hosting`; a profile
/// that is not lowercase 32-byte hex is malformed.
#[test]
fn a_list_with_a_daughter_entry_emits_its_digest() {
    let mut c = Chain::new();
    let list = format!(
        r#"[{{"number":7,"name":"dummy","price":100,"profile_sha256":"{0}"}}]"#,
        hex(&PROFILE)
    );
    let out = c.call(OWNER, "miner.order.set_hosting", &hosting(), 0);
    assert_eq!(
        testing::joined_numbered(&out.event_intents, "miner.order.hosting_list", "data"),
        list.as_bytes()
    );
    event(
        &out,
        "miner.order.hosting_v2",
        vec![field(
            "hosting_sha256",
            EventValue::Data(sha256(list.as_bytes()).to_vec()),
        )],
    );
    let plain = r#"[{"name":"dummy","number":7,"price":100}]"#;
    event(
        &c.call(
            OWNER,
            "miner.order.set_hosting",
            &format!(r#"{{"hosting":{plain}}}"#),
            0,
        ),
        "miner.order.hosting",
        vec![field(
            "hosting",
            EventValue::Data(br#"[{"number":7,"name":"dummy","price":100}]"#.to_vec()),
        )],
    );
    for bad in [hex(&PROFILE).to_uppercase(), "a8".repeat(31)] {
        let body = hosting().replace(&hex(&PROFILE), &bad);
        refused(&c.call(OWNER, "miner.order.set_hosting", &body, 0), 1002);
    }
}

#[test]
fn k3_certification_records_delivery_once_with_a_receipt() {
    let mut c = ordered();
    refused(
        &c.call(
            nitro(),
            "miner.order.daughter_delivered",
            &delivered_body(1, 0xaa),
            0,
        ),
        1001,
    );
    let out = c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    assert_eq!(names(&out), ["deploy.daughter.recorded"]);
    let receipt = format!(
        r#"{{"delivery_answer_sha256":"{0}","module_generation":1,"order":1}}"#,
        hex(&[0xaa; 32])
    );
    assert_eq!(out.callback_result_body, abi(receipt.as_bytes()));
    let again = c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    assert!(again.event_intents.is_empty());
    assert_eq!(again.callback_result_body, abi(receipt.as_bytes()));
    refused(
        &c.call(
            store(),
            "miner.order.daughter_delivered",
            &delivered_body(1, 0xab),
            0,
        ),
        1002,
    );
    refused(
        &c.call(
            store(),
            "miner.order.daughter_delivered",
            &delivered_body(2, 0xaa),
            0,
        ),
        1002,
    );
    let wrong =
        delivered_body(1, 0xaa).replace(r#""module_generation":1"#, r#""module_generation":2"#);
    refused(
        &c.call(store(), "miner.order.daughter_delivered", &wrong, 0),
        1001,
    );
    // The recorded price is the operator's, less the withdrawal's own costs on a paid route.
    c.fuel = 7;
    assert_eq!(
        c.call(OWNER, "miner.order.transfer", r#"{"amount":9998}"#, 0)
            .status_code,
        0
    );
}

#[test]
fn release_comes_only_from_the_exact_lease() {
    let mut c = ordered();
    let body = r#"{"order":1}"#;
    refused(
        &c.call(wallet(1), "miner.order.release_daughter", body, 0),
        1001,
    );
    let out = c.call(lease_at(), "miner.order.release_daughter", body, 0);
    assert_eq!(names(&out), ["deploy.daughter.released"]);
    let allocation = sha256(
        &Placement::Module {
            hosting_profile_sha256: PROFILE,
            module_operator: OWNER.account_id,
            order: 1,
            ordering_wallet: address_bytes(wallet(6)).try_into().unwrap(),
            provider: 7,
        }
        .to_canonical(),
    );
    assert!(
        support::field(
            "allocation",
            avm_contract_sdk::EventValue::Data(allocation.to_vec())
        )
        .name
            == "allocation"
    );
    assert!(out.event_intents[0]
        .fields_binary
        .windows(32)
        .any(|w| w == allocation));
    assert!(c
        .call(
            lease_at(),
            "miner.order.release_daughter",
            r#"{"order":1}"#,
            0
        )
        .event_intents
        .is_empty());
    refused(
        &c.call(
            lease_at(),
            "miner.order.release_daughter",
            r#"{"order":0}"#,
            0,
        ),
        1002,
    );
}

#[test]
fn a_delivered_daughter_is_deleted_only_after_its_release() {
    let mut c = ordered();
    c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    refused(
        &c.call(wallet(9), "miner.order.delete_machine", r#"{"order":1}"#, 0),
        1001,
    );
    refused(
        &c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0),
        1005,
    );
    c.call(
        lease_at(),
        "miner.order.release_daughter",
        r#"{"order":1}"#,
        0,
    );
    let out = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    assert_eq!(names(&out), ["deploy.delete.order"]);
    assert!(out.event_intents[0]
        .fields_binary
        .windows(32)
        .any(|w| w == [0xaa; 32]));
    refused(
        &c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0),
        1006,
    );
    let done = c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0xaa; 32], 0, MODULE, 1),
        0,
    );
    assert_eq!(names(&done), ["deploy.delete.completed"]);
    // The settled record is gone; a later notice for it has no effect.
    let json: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    assert!(json.get("daughters").is_none());
    let late = c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    assert!(late.event_intents.is_empty());
}

#[test]
fn an_undelivered_disposal_forecloses_recording_and_refunds_on_outcome_2() {
    let mut c = ordered();
    refused(
        &c.call(
            nitro(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0; 32], 2, MODULE, 1),
            0,
        ),
        1005,
    );
    let out = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    assert!(out.event_intents[0]
        .fields_binary
        .windows(32)
        .any(|w| w == [0; 32]));
    // A certification arriving later is foreclosed: a receipt, no recording.
    let late = c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    assert_eq!(late.status_code, 0);
    assert!(late.event_intents.is_empty() && !late.callback_result_body.is_empty());
    refused(
        &c.call(
            store(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0; 32], 2, MODULE, 1),
            0,
        ),
        1001,
    );
    refused(
        &c.call(
            nitro(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0; 32], 1, MODULE, 1),
            0,
        ),
        1002,
    );
    refused(
        &c.call(
            nitro(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0xaa; 32], 2, MODULE, 1),
            0,
        ),
        1001,
    );
    let done = c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 2, MODULE, 1),
        0,
    );
    assert_eq!(names(&done), ["deploy.delete.completed"]);
    refused(
        &c.call(
            nitro(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0; 32], 0, MODULE, 1),
            0,
        ),
        1006,
    );
    // The refund belongs to the ordering wallet only.
    refused(
        &c.call(OWNER, "miner.order.transfer", r#"{"amount":9901}"#, 0),
        1002,
    );
    refused(
        &c.call(wallet(9), "miner.order.transfer", r#"{"order":1}"#, 0),
        1001,
    );
    let sent = c.call(
        wallet(6),
        "miner.order.transfer",
        r#"{"order":1}"#,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    );
    assert_eq!(names(&sent), ["deploy.daughter.refund_sent"]);
    assert_eq!(sent.outbound_intents[0].extra[0].amount, PRICE);
    assert!(sent.callback_intents.is_empty());
    // Paid and cleaned: the record is removed.
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1006,
    );
}

#[test]
fn turnover_refunds_a_held_price_of_an_older_generation() {
    let mut c = ordered();
    // While the purchase generation still serves, there is no decision to ask for.
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1005,
    );
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    let ask = funded_turnover(&mut c);
    assert_eq!(names(&ask), ["deploy.daughter.refund_requested"]);
    assert_eq!(ask.outbound_intents[0].destination, store());
    assert_eq!(
        ask.outbound_intents[0].body,
        abi(br#"{"module_generation":1,"order":1}"#)
    );
    refused(
        &c.call(
            wallet(6),
            "miner.order.transfer",
            r#"{"module_generation":1,"order":1}"#,
            0,
        ),
        1001,
    );
    refused(
        &c.call(
            store(),
            "miner.order.transfer",
            r#"{"module_generation":2,"order":1}"#,
            0,
        ),
        1002,
    );
    let sent = c.call(
        store(),
        "miner.order.transfer",
        r#"{"module_generation":1,"order":1}"#,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    );
    assert_eq!(names(&sent), ["deploy.daughter.refund_sent"]);
    assert_eq!(sent.outbound_intents[0].extra[0].amount, PRICE);
    // A duplicate notice or a late certification adds no second disposition.
    assert!(c
        .call(
            store(),
            "miner.order.transfer",
            r#"{"module_generation":1,"order":1}"#,
            0
        )
        .outbound_intents
        .is_empty());
    let late = c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    assert!(late.event_intents.is_empty());
}

#[test]
fn r7_messages_for_a_miner_order_have_no_effect_and_future_orders_are_malformed() {
    let mut c = Chain::admitted();
    assert_eq!(
        c.call(
            store(),
            "miner.order.admit",
            &format!(r#"{{"release_id":"{}"}}"#, hex(&[0xab; 32])),
            0
        )
        .status_code,
        0
    );
    let miner = format!(r#"{{"provider":7,"release_id":"{}"}}"#, hex(&[0xab; 32]));
    assert_eq!(
        c.call(wallet(6), "miner.order.order", &miner, 100)
            .status_code,
        0
    );
    let before = c.state.clone();
    let out = c.call(
        lease_at(),
        "miner.order.release_daughter",
        r#"{"order":1}"#,
        0,
    );
    assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    assert_eq!(c.state, before);
    refused(
        &c.call(wallet(6), "miner.order.delete_machine", r#"{"order":2}"#, 0),
        1002,
    );
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1006,
    );
}

#[test]
fn a_successor_cleanup_leaves_the_held_price_for_the_turnover_refund() {
    let mut c = ordered();
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    // The serving successor proves absence: cleanup only, the price stays held.
    let done = c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 0, [0xe2; 32], 2),
        0,
    );
    assert_eq!(names(&done), ["deploy.delete.completed"]);
    refused(
        &c.call(OWNER, "miner.order.transfer", r#"{"amount":9901}"#, 0),
        1002,
    );
    let ask = funded_turnover(&mut c);
    assert_eq!(names(&ask), ["deploy.daughter.refund_requested"]);
    // The K3 turnover decision refunds the still-held price.
    let sent = c.call(
        store(),
        "miner.order.transfer",
        r#"{"module_generation":1,"order":1}"#,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    );
    assert_eq!(names(&sent), ["deploy.daughter.refund_sent"]);
    assert_eq!(sent.outbound_intents[0].destination, wallet(6));
    assert_eq!(sent.outbound_intents[0].extra[0].amount, PRICE);
    // Cleaned and paid: the record is removed.
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1006,
    );
}

#[test]
fn an_elective_undelivered_cleanup_pays_proceeds_only_to_the_purchase_module() {
    let undelivered_cleanup = |module: [u8; 32], generation: u64| {
        let mut c = ordered();
        c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
        let done = c.call(
            nitro(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0; 32], 0, module, generation),
            0,
        );
        assert_eq!(names(&done), ["deploy.delete.completed"]);
        c
    };
    // C:1224 the original purchase release and generation: the price is the operator's.
    let mut c = undelivered_cleanup(MODULE, 1);
    assert_eq!(
        c.call(OWNER, "miner.order.transfer", r#"{"amount":9901}"#, 0)
            .status_code,
        0
    );
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1006,
    );
    // Another release or generation completes cleanup only: the price stays held
    // for the K3 turnover decision.
    for (module, generation) in [(MODULE, 2), ([0xe2; 32], 1), ([0xe2; 32], 2)] {
        let mut c = undelivered_cleanup(module, generation);
        refused(
            &c.call(OWNER, "miner.order.transfer", r#"{"amount":9901}"#, 0),
            1002,
        );
        c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 3);
        let ask = funded_turnover(&mut c);
        assert_eq!(names(&ask), ["deploy.daughter.refund_requested"]);
        let sent = c.call(
            store(),
            "miner.order.transfer",
            r#"{"module_generation":1,"order":1}"#,
            tee_market_api::MINER_ORDER_REFUND_FUNDING,
        );
        assert_eq!(
            names(&sent),
            ["deploy.daughter.refund_sent"],
            "{generation}"
        );
        assert_eq!(sent.outbound_intents[0].extra[0].amount, PRICE);
    }
}

#[test]
fn withdrawals_and_refunds_keep_their_own_route_costs() {
    let mut c = ordered();
    // Held price plus 10: the operator's withdrawal on a paid route pays its
    // reserve and delivery fee from its own part, never from the held price.
    c.balance = PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING + 8;
    c.fuel = 7;
    refused(
        &c.call(OWNER, "miner.order.transfer", r#"{"amount":9}"#, 0),
        1002,
    );
    assert_eq!(
        c.call(OWNER, "miner.order.transfer", r#"{"amount":8}"#, 0)
            .status_code,
        0
    );
    // Zero inbound FUEL does not make the route free (C15.10, G6).
    c.fuel = 0;
    refused(
        &c.call(OWNER, "miner.order.transfer", r#"{"amount":9}"#, 0),
        1002,
    );
    assert_eq!(
        c.call(OWNER, "miner.order.transfer", r#"{"amount":8}"#, 0)
            .status_code,
        0
    );
    // An ordinary refund covers its reserve and delivery fee; no callback.
    c.balance = 10_000 + tee_market_api::MINER_ORDER_REFUND_FUNDING - 2;
    c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 2, MODULE, 1),
        0,
    );
    c.balance = PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING - 1;
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1007,
    );
    c.balance = PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING;
    assert_eq!(
        names(&c.call(
            wallet(6),
            "miner.order.transfer",
            r#"{"order":1}"#,
            tee_market_api::MINER_ORDER_REFUND_FUNDING
        )),
        ["deploy.daughter.refund_sent"]
    );
}

#[test]
fn a_refund_never_pays_its_route_out_of_another_held_price() {
    let mut c = ordered();
    let out = Purchase::new(2).buy(&mut c, PRICE);
    assert_eq!(out.status_code, 0, "{out:?}");
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    let turnover = r#"{"module_generation":1,"order":1}"#;
    // Both held prices remain protected; the ordinary refund's route
    // must be funded beside them, without a receipt callback fee.
    c.balance = 2 * PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING - 1;
    refused(
        &c.call(
            store(),
            "miner.order.transfer",
            turnover,
            tee_market_api::MINER_ORDER_REFUND_FUNDING,
        ),
        1007,
    );
    c.balance = 2 * PRICE + tee_market_api::MINER_ORDER_REFUND_FUNDING;
    assert_eq!(
        names(&c.call(
            store(),
            "miner.order.transfer",
            turnover,
            tee_market_api::MINER_ORDER_REFUND_FUNDING
        )),
        ["deploy.daughter.refund_sent"]
    );
}

#[test]
fn a_turnover_request_preserves_every_held_price_and_funds_its_callback() {
    let mut c = ordered();
    assert_eq!(Purchase::new(2).buy(&mut c, PRICE).status_code, 0);
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    let held = 2 * PRICE;
    let costs = tee_market_api::MINER_ORDER_COLLECT_FUNDING;
    let original = c.state.clone();
    for available in [held, held + costs - 1] {
        c.balance = available;
        let output = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
        refused(&output, 1007);
        assert!(output.callback_intents.is_empty());
        assert_eq!(c.state, original);
    }
    // Native input balance already includes attached SHELL. Do not add the
    // attachment a second time when checking the protected held prices.
    c.balance = held + costs - 1;
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, costs),
        1007,
    );
    c.balance = held + costs;
    let output = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, costs);
    assert_eq!(output.status_code, 0, "{output:?}");
    assert_eq!(names(&output), ["deploy.daughter.refund_requested"]);
    assert_eq!(output.outbound_intents.len(), 1);
    assert_eq!(
        output.outbound_intents[0].extra[0].amount,
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING
    );
    assert_eq!(
        output.outbound_intents[0].fuel_fee_shells,
        tee_market_api::MINER_ORDER_TURNOVER_FUEL
    );
    assert_eq!(output.callback_intents.len(), 1);
    assert_eq!(output.callback_intents[0].outbound_index, 0);
    assert_eq!(c.state, original);
}

#[test]
fn a_turnover_request_requires_its_actual_wallet_funding_and_shell_only() {
    let mut c = ordered();
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    c.balance = PRICE + 10 * tee_market_api::MINER_ORDER_COLLECT_FUNDING;
    for value in [0, tee_market_api::MINER_ORDER_COLLECT_FUNDING - 1] {
        refused(
            &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, value),
            1007,
        );
    }
    let mut call = Call::new(
        ORDER,
        Caller::Internal(wallet(6)),
        method("miner.order.transfer"),
        abi(br#"{"order":1}"#),
        NOW,
    );
    call.balance = vec![(2, c.balance)];
    call.value = vec![(2, tee_market_api::MINER_ORDER_COLLECT_FUNDING), (3, 1)];
    refused(&testing::call::<MinerOrder>(&c.state, call), 1002);
}

#[test]
fn turnover_callback_is_independent_of_saved_state_and_preserves_native_authentication() {
    use avm_contract_sdk::{CanonicalMessage, Contract};
    let valid = ordered().state;
    for (name, state, mode) in [
        ("small", valid.clone(), StateOutputMode::FullReplace),
        (
            "full_limit",
            {
                let mut state = valid.clone();
                state.resize(65_536, b' ');
                let n = (state.len() - 4) as u32;
                state[..4].copy_from_slice(&n.to_le_bytes());
                state
            },
            StateOutputMode::FullReplace,
        ),
        (
            "patch_limit",
            {
                let mut state = valid.clone();
                state.resize(262_144, b' ');
                let n = (state.len() - 4) as u32;
                state[..4].copy_from_slice(&n.to_le_bytes());
                state
            },
            StateOutputMode::DataPatchList,
        ),
        (
            "unreadable",
            vec![0xff; 262_144],
            StateOutputMode::DataPatchList,
        ),
    ] {
        for status in [0, 1005] {
            let mut call = Call::new(
                ORDER,
                Caller::Internal(store()),
                method("miner.order.transfer"),
                Vec::new(),
                NOW,
            );
            call.callback = Some(CallbackHeader {
                cause_msg_hash: [7; 32],
                cause_address: ORDER,
                status_code: status,
            });
            call.mode = mode;
            let mut raw = testing::raw_input(&state, &call);
            // raw_input is an ordinary-message helper; append the actual
            // SDK native callback header and mark its canonical flag.
            let length_at = 260 + 2 + 20 * call.balance.len() + 4 + state.len();
            let start = length_at + 4;
            raw[start + 1] = 1;
            let mut header = vec![7; 32];
            header.extend_from_slice(&ORDER.dapp_id);
            header.extend_from_slice(&ORDER.account_id);
            header.extend_from_slice(&status.to_le_bytes());
            raw.splice(start + 176..start + 176, header);
            raw[length_at..length_at + 4].copy_from_slice(&276u32.to_le_bytes());
            let input = avm_contract_sdk::decode_message_input(&raw).unwrap();
            let out = MinerOrder::process_message(input);
            assert_eq!(out.status_code, 0, "{name} {status} {out:?}");
            assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
            match out.state_update.as_ref().unwrap() {
                StateUpdate::FullReplace(bytes) => assert_eq!(bytes, &state),
                StateUpdate::DataPatchList(patches) => assert!(patches.is_empty()),
            }
            assert_eq!(out.event_intents.len(), usize::from(status != 0));
            if let Some(dir) = std::env::var_os("MINER_ORDER_CALLBACK_CAPTURES") {
                let dir = std::path::PathBuf::from(dir);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(format!("{name}-{status}.input")), &raw).unwrap();
                std::fs::write(
                    dir.join(format!("{name}-{status}.output")),
                    avm_contract_sdk::encode_message_output(&out).unwrap(),
                )
                .unwrap();
            }
            let mut spoof = avm_contract_sdk::decode_message_input(&raw).unwrap();
            spoof.caller = Caller::External([9; 32]);
            refused(&MinerOrder::process_message(spoof), 1001);
            let mut spoof = avm_contract_sdk::decode_message_input(&raw).unwrap();
            let CanonicalMessage::Internal(ref mut m) = spoof.message else {
                unreachable!()
            };
            m.callback.as_mut().unwrap().cause_address = wallet(9);
            refused(&MinerOrder::process_message(spoof), 1001);
        }
    }
}

#[test]
fn wallet_funding_covers_the_paid_turnover_chain_without_spending_another_order() {
    for unused_fuel in [0, tee_market_api::MINER_ORDER_TURNOVER_FUEL] {
        let mut c = ordered();
        assert_eq!(Purchase::new(2).buy(&mut c, PRICE).status_code, 0);
        c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
        let held = 2 * PRICE;
        c.balance = held + tee_market_api::MINER_ORDER_COLLECT_FUNDING;
        let ask = c.call(
            wallet(6),
            "miner.order.transfer",
            r#"{"order":1}"#,
            tee_market_api::MINER_ORDER_COLLECT_FUNDING,
        );
        assert_eq!(ask.status_code, 0);
        assert_eq!(ask.outbound_intents[0].extra.len(), 1);
        assert_eq!(
            ask.outbound_intents[0].extra[0].amount,
            tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING
        );
        // Worst paid route consumes all reserve plus the native delivery and callback fees.
        c.balance -= ask.outbound_intents[0].fuel_fee_shells
            + tee_market_api::DELIVERY_FEE
            + tee_market_api::CALLBACK_FEE
            + ask.outbound_intents[0].extra[0].amount;
        assert_eq!(c.balance, held);
        // No retained refund funding can be stolen during the asynchronous decision.
        refused(
            &c.call(OWNER, "miner.order.transfer", r#"{"amount":1}"#, 0),
            1002,
        );
        // CodeStore's reply carries its own two-unit refund funding even when
        // the reply's execution reserve was fully consumed. A free route's
        // credited unused reserve is additional ordinary money, counted once.
        c.balance += tee_market_api::MINER_ORDER_REFUND_FUNDING + unused_fuel;
        let refund = c.call(
            store(),
            "miner.order.transfer",
            r#"{"module_generation":1,"order":1}"#,
            tee_market_api::MINER_ORDER_REFUND_FUNDING,
        );
        assert_eq!(refund.status_code, 0, "{refund:?}");
        assert_eq!(refund.outbound_intents[0].extra[0].amount, PRICE);
        c.balance -=
            PRICE + refund.outbound_intents[0].fuel_fee_shells + tee_market_api::DELIVERY_FEE;
        assert_eq!(c.balance, PRICE + unused_fuel);
        let state: serde_json::Value =
            serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
                .unwrap();
        let second = state["daughters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["order"] == 2)
            .unwrap();
        assert_eq!(second["held"], true);
        assert_eq!(second["price"], PRICE as u64);
    }
}

#[test]
fn a_refused_turnover_request_is_reported_under_g11() {
    let mut c = ordered();
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    let ask = funded_turnover(&mut c);
    assert_eq!(ask.callback_intents.len(), 1);
    assert_eq!(ask.callback_intents[0].outbound_index, 0);
    assert_eq!(
        ask.callback_intents[0].handler_method_id,
        method("miner.order.transfer")
    );
    let before = c.state.clone();
    let refusal = CallbackHeader {
        cause_msg_hash: [0x77; 32],
        cause_address: ORDER,
        status_code: 1005,
    };
    let handler = method("miner.order.transfer");
    // An ordinary source message cannot forge the native callback flag/header.
    refused(&c.raw(wallet(6), handler, Vec::new(), 0, None), 1001);
    let failed = c.raw(store(), handler, Vec::new(), 0, Some(refusal));
    event(
        &failed,
        "tee.call.failed",
        vec![
            field("cause_msg_hash", EventValue::Data(vec![0x77; 32])),
            field("method", EventValue::U64(handler)),
            field("status", EventValue::U64(1005)),
            field("to", EventValue::Address(store())),
        ],
    );
    assert!(failed.outbound_intents.is_empty() && failed.callback_intents.is_empty());
    assert_eq!(c.state, before);
    let ok = CallbackHeader {
        status_code: 0,
        ..refusal
    };
    let success = c.raw(store(), handler, Vec::new(), 0, Some(ok));
    assert_eq!(success.status_code, 0);
    assert!(success.event_intents.is_empty());
    assert_eq!(c.state, before);
    // The wallet may repeat the request after the proved refusal.
    assert_eq!(
        names(&funded_turnover(&mut c)),
        ["deploy.daughter.refund_requested"]
    );
}

/// R7/X3: an association is the exact release, profile, provider name and serving generation;
/// R2 requires that association for the current serving pair. A profile admitted only at an
/// earlier generation, or a delayed older notice, never authorizes an order at the current one.
#[test]
fn an_association_holds_only_for_its_own_serving_generation() {
    const MODULE2: [u8; 32] = [0xe2; 32];
    let b = [0xb2; 32];
    let mut c = Chain::new();
    assert_eq!(
        c.admit(DAUGHTER, binding_sha256(), MODULE, 1).status_code,
        0
    );
    assert_eq!(
        c.admit_profile(DAUGHTER, b, "other", binding_sha256(), MODULE2, 2)
            .status_code,
        0
    );
    let at = |module, generation| Purchase {
        module,
        generation,
        ..Purchase::new(1)
    };
    // PROFILE was admitted only at generation 1, which no longer serves.
    refused(&at(MODULE2, 2).buy(&mut c, PRICE), 1005);
    refused(&at(MODULE, 1).buy(&mut c, PRICE), 1005);
    assert_eq!(c.orders(), 0);
    // A delayed older notice has no effect: no tuple and no current authority.
    let late = [0xb3; 32];
    let before = c.state.clone();
    let out = c.admit_profile(DAUGHTER, late, "late", binding_sha256(), MODULE, 1);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    assert_eq!(c.state, before);
    for (module, generation, status) in [(MODULE, 1, 1005), (MODULE2, 2, 1005)] {
        let p = Purchase {
            profile: late,
            provider_name: "late".into(),
            ..at(module, generation)
        };
        refused(&p.buy(&mut c, PRICE), status);
    }
    // Conflicting notices for one release/profile/generation are malformed.
    refused(
        &c.admit_profile(DAUGHTER, b, "renamed", binding_sha256(), MODULE2, 2),
        1002,
    );
    refused(
        &c.admit_profile(DAUGHTER, b, "other", binding_sha256(), [0xe3; 32], 2),
        1002,
    );
    // An identical repeat has no effect.
    let out = c.admit_profile(DAUGHTER, b, "other", binding_sha256(), MODULE2, 2);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    assert_eq!(c.orders(), 0);
    // PROFILE admitted at generation 2 orders at the current pair.
    assert_eq!(
        c.admit(DAUGHTER, binding_sha256(), MODULE2, 2).status_code,
        0
    );
    assert_eq!(at(MODULE2, 2).buy(&mut c, PRICE).status_code, 0);
    assert_eq!(c.orders(), 1);
}

/// R7: a stale notice for a release never seen before creates no release and emits nothing.
#[test]
fn an_older_notice_for_an_unknown_release_has_no_effect() {
    let mut c = Chain::new();
    assert_eq!(
        c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2)
            .status_code,
        0
    );
    let before = c.state.clone();
    let out = c.admit([0xd2; 32], binding_sha256(), MODULE, 1);
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    assert_eq!(c.state, before);
}

/// Retired refund-ledger members are not accepted in fresh order state.
#[test]
fn retired_refund_state_is_malformed() {
    let mut c = ordered();
    let mut json: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    let d = &mut json["daughters"][0];
    d["refund"] = (PRICE as u64).into();
    d["in_flight"] = 0.into();
    c.state = abi(&[&c.state[4..36], &serde_json::to_vec(&json).unwrap()].concat());
    refused(&c.call(OWNER, "receive", "{}", 0), 1002);
}

#[test]
fn a_zero_price_cleanup_needs_no_refund_route() {
    let mut c = Chain::admitted();
    let zero = format!(
        r#"{{"hosting":[{{"name":"dummy","number":7,"price":0,"profile_sha256":"{0}"}}]}}"#,
        hex(&PROFILE)
    );
    assert_eq!(
        c.call(OWNER, "miner.order.set_hosting", &zero, 0)
            .status_code,
        0
    );
    let mut purchase = Purchase::new(1);
    purchase.price = 0;
    assert_eq!(purchase.buy(&mut c, 0).status_code, 0);
    c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 2, MODULE, 1),
        0,
    );
    c.balance = 0;
    let out = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert!(out.outbound_intents.is_empty());
    assert!(out.callback_intents.is_empty());
    assert!(out.event_intents.is_empty());
    let json: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    assert!(json.get("daughters").is_none());
}

/// G6: `miner.order.confirm_daughter_deletion` from the Nitro verifier at the
/// largest state and body, the receiver reserve that the verifier's
/// `NOTIFY_RESERVE` covers. The cases go to `g6-daughter.jsonl` in
/// `CARGO_TARGET_TMPDIR`, which the verifier stand replays against the order
/// module: the frozen deletion of a delivered daughter confirmed with its body
/// padded to the largest message body (65,536 bytes), with patches on the
/// largest state that R6 keeps (admitted ids of the widest JSON) and on the
/// largest state that keeps full replacement.
#[test]
fn g6_confirm_daughter_deletion_at_the_largest_state_and_body() {
    let mut c = ordered();
    c.call(
        store(),
        "miner.order.daughter_delivered",
        &delivered_body(1, 0xaa),
        0,
    );
    c.call(
        lease_at(),
        "miner.order.release_daughter",
        r#"{"order":1}"#,
        0,
    );
    let out = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    assert_eq!(names(&out), ["deploy.delete.order"]);
    let decoded = miner_order_contract::inspect_saved_json(&c.state).unwrap();
    let json = std::str::from_utf8(&decoded).unwrap();
    let (head, _) = json.rsplit_once(r#""admitted":"#).unwrap();
    let id = |index: usize| {
        let mut id = [255; 32];
        id[30] = 100 + (index / 156) as u8;
        id[31] = 100 + (index % 156) as u8;
        id
    };
    let encode = |held: usize| {
        let admitted: Vec<_> = (0..held).map(|index| (id(index), u64::MAX)).collect();
        let json = format!(
            r#"{head}"admitted":{}}}"#,
            serde_json::to_string(&admitted).unwrap()
        );
        abi(&[&c.state[4..36], json.as_bytes()].concat())
    };
    let mut body = deletion_body(1, [0xaa; 32], 0, MODULE, 1).into_bytes();
    body.resize(65_532, b' ');
    let confirm = |mode| {
        let mut call = Call::new(
            ORDER,
            Caller::Internal(nitro()),
            method("miner.order.confirm_daughter_deletion"),
            abi(&body),
            c.now,
        );
        call.balance = vec![(2, c.balance)];
        call.mode = mode;
        call
    };
    // The most ids whose state the confirmation still commits (R6).
    let patch = StateOutputMode::DataPatchList;
    let mut held = (262_144 - encode(0).len()) / (encode(1).len() - encode(0).len()) + 1;
    while testing::call::<MinerOrder>(&encode(held), confirm(patch)).status_code != 0 {
        held -= 1;
    }
    let mut full = 0;
    while encode(full + 1).len() <= 65_536 {
        full += 1;
    }
    let mut cases = String::new();
    for (state, mode) in [
        (encode(held), patch),
        (encode(full), StateOutputMode::FullReplace),
    ] {
        let call = confirm(mode);
        let out = testing::call::<MinerOrder>(&state, call.clone());
        assert_eq!(names(&out), ["deploy.delete.completed"]);
        cases += &testing::vector::<MinerOrder>("g6-confirm", &state, &call);
    }
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(directory).unwrap();
    std::fs::write(directory.join("g6-daughter.jsonl"), cases).unwrap();
}

/// GOSH Sandbox §6: the ordering wallet's disposition of an undelivered daughter, its outcome
/// and the refund send nothing to the buyer's Sandbox Order.
#[test]
fn an_undelivered_disposition_sends_the_buyer_order_nothing() {
    let mut c = ordered();
    let deletion = deletion_body(1, [0; 32], 2, MODULE, 1);
    let asked = c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    let done = c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion,
        0,
    );
    let sent = c.call(
        wallet(6),
        "miner.order.transfer",
        r#"{"order":1}"#,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    );
    for (out, event) in [
        (&asked, "deploy.delete.order"),
        (&done, "deploy.delete.completed"),
        (&sent, "deploy.daughter.refund_sent"),
    ] {
        assert_eq!(names(out), [event], "{out:?}");
        assert!(out
            .outbound_intents
            .iter()
            .all(|m| m.destination != lease_at()));
    }
    assert!(asked.outbound_intents.is_empty() && done.outbound_intents.is_empty());
    assert_eq!(sent.outbound_intents[0].destination, wallet(6));
}

#[path = "daughter/transitions.rs"]
mod transitions;

#[path = "daughter/table_cases.rs"]
mod table_cases;

/// #329: a miner pays hosting with its existing seller Wallet. Reusing the payer does not
/// replace the exact lease, service, order number or seller authorization.
#[test]
fn seller_wallet_places_multiple_distinct_daughter_orders_without_another_wallet() {
    let mut c = Chain::admitted();
    let first = Purchase {
        ordering: 5,
        ..Purchase::new(1)
    };
    let out = c.call(wallet(5), "miner.order.order", &first.body(), PRICE);
    assert_eq!(
        names(&out),
        [
            "deploy.order",
            "deploy.daughter.ordered",
            "deploy.daughter.terms_v2",
            "deploy.daughter.authority_v2"
        ]
    );
    let second = Purchase {
        ordering: 5,
        lease_nonce: [0x56; 32],
        lease: sbc3::order_address(&binding().order_package, &pk(1), &[0x56; 32], &[0x66; 32]),
        ..Purchase::new(2)
    };
    let out = c.call(wallet(5), "miner.order.order", &second.body(), PRICE);
    assert_eq!(
        names(&out),
        [
            "deploy.order",
            "deploy.daughter.ordered",
            "deploy.daughter.terms_v2",
            "deploy.daughter.authority_v2"
        ]
    );
    let wrong = Purchase {
        ordering: 5,
        signer: 9,
        ..Purchase::new(3)
    };
    let before = c.state.clone();
    refused(
        &c.call(wallet(5), "miner.order.order", &wrong.body(), PRICE),
        1001,
    );
    assert_eq!(c.state, before);
    // Cancelling the first order returns only its held price to the same mining wallet;
    // the second order remains held and cannot be claimed or withdrawn as the first.
    assert_eq!(
        names(&c.call(wallet(5), "miner.order.delete_machine", r#"{"order":1}"#, 0)),
        ["deploy.delete.order"]
    );
    assert_eq!(
        names(&c.call(
            nitro(),
            "miner.order.confirm_daughter_deletion",
            &deletion_body(1, [0; 32], 2, MODULE, 1).replace(
                &hex(&address_bytes(wallet(6))),
                &hex(&address_bytes(wallet(5)))
            ),
            0
        )),
        ["deploy.delete.completed"]
    );
    let refund = c.call(
        wallet(5),
        "miner.order.transfer",
        r#"{"order":1}"#,
        tee_market_api::MINER_ORDER_REFUND_FUNDING,
    );
    assert_eq!(names(&refund), ["deploy.daughter.refund_sent"]);
    assert_eq!(refund.outbound_intents[0].destination, wallet(5));
    assert_eq!(refund.outbound_intents[0].extra[0].amount, PRICE);
    refused(
        &c.call(wallet(5), "miner.order.transfer", r#"{"order":2}"#, 0),
        1005,
    );
    refused(
        &c.call(wallet(5), "miner.order.transfer", r#"{"order":1}"#, 0),
        1006,
    );
}

/// Encode the synthetic integrated test call in the pinned SDK's ordinary ACMI
/// format, including callback flags. Replay precisely these calls against the
/// two production WASM artifacts (the SDK invocation is not network qualification).
fn integrated_call<C: avm_contract_sdk::Contract>(
    artifact: &str,
    name: &str,
    state: &[u8],
    call: Call,
    request: Option<u64>,
    read: Option<(
        tee_market_api::Address,
        &[(u32, avm_contract_sdk::EventIntent)],
    )>,
) -> MessageOutput {
    let (source, signer, external) = match call.from {
        Caller::External(key) => (vec![0; 64], key, true),
        Caller::Internal(from) => (address_bytes(from), [0; 32], false),
    };
    let mut message = vec![0u8; if external { 192 } else { 176 }];
    message[0] = u8::from(external);
    message[1] = if external || call.callback.is_some() {
        1
    } else if request.is_some() {
        4
    } else {
        0
    };
    message[2..4].copy_from_slice(&(call.value.len() as u16).to_le_bytes());
    message[4..8].copy_from_slice(&(call.body.len() as u32).to_le_bytes());
    message[8..16].copy_from_slice(&call.method.to_le_bytes());
    message[16..32].copy_from_slice(&call.fuel.to_le_bytes());
    message[32..40].copy_from_slice(
        &if external {
            call.nonce
        } else {
            call.created_lt
        }
        .to_le_bytes(),
    );
    message[40..44].copy_from_slice(&call.time.to_le_bytes());
    let destination = address_bytes(call.to);
    if external {
        message[44..48].copy_from_slice(&(call.time + 100).to_le_bytes());
        message[48..112].copy_from_slice(&destination);
        message[112..144].copy_from_slice(&signer);
        message[144..146].copy_from_slice(&64u16.to_le_bytes());
    } else {
        message[48..112].copy_from_slice(&source);
        message[112..176].copy_from_slice(&destination);
        if let Some(callback) = call.callback {
            message.extend_from_slice(&callback.cause_msg_hash);
            message.extend_from_slice(&address_bytes(callback.cause_address));
            message.extend_from_slice(&callback.status_code.to_le_bytes());
        }
        if let Some(handler) = request {
            message.extend_from_slice(&handler.to_le_bytes());
        }
    }
    for (id, value) in call.value {
        message.extend_from_slice(&id.to_le_bytes());
        message.extend_from_slice(&value.to_le_bytes());
    }
    message.extend_from_slice(&call.body);
    if external {
        // Runtime authenticates the ingress before the contract sees it, as in common::testing.
        message.extend_from_slice(&[0; 64]);
    }
    let mut raw = b"ACMI".to_vec();
    raw.extend_from_slice(&1u64.to_le_bytes());
    raw.extend_from_slice(&call.time.to_le_bytes());
    raw.extend_from_slice(&call.seq_no.to_le_bytes());
    raw.extend_from_slice(&call.rand);
    raw.push(u8::from(external));
    raw.extend_from_slice(&[0; 7]);
    raw.extend_from_slice(&source);
    raw.extend_from_slice(&signer);
    raw.extend_from_slice(&destination);
    raw.extend_from_slice(&[8; 32]);
    raw.extend_from_slice(&[0; 8]); // FullReplace
    raw.extend_from_slice(&(call.balance.len() as u16).to_le_bytes());
    for (id, value) in call.balance {
        raw.extend_from_slice(&id.to_le_bytes());
        raw.extend_from_slice(&value.to_le_bytes());
    }
    raw.extend_from_slice(&abi(state));
    let length_at = raw.len();
    raw.extend_from_slice(&abi(&message));
    // Native empty ring results are a zero-length suffix. With declared
    // reads the real result replaces exactly that suffix.
    if read.is_some() {
        raw.extend_from_slice(&0u32.to_le_bytes());
    } else {
        raw.extend_from_slice(&abi(&[0; 4]));
    }
    if let Some((source, events)) = read {
        assert!(!external && message[1] & 1 == 0);
        raw = attach_wallet_event_read(
            raw,
            length_at,
            if request.is_some() { 8 } else { 0 },
            source,
            events,
        );
    }
    let output = C::process_message(avm_contract_sdk::decode_message_input(&raw).unwrap());
    let encoded = avm_contract_sdk::encode_message_output(&output).unwrap();
    if let Ok(dir) = std::env::var("SANDBOX_INTEGRATED_VECTORS") {
        use std::io::Write;
        let row = serde_json::json!({
            "name":name, "entrypoint":"process_message", "input":hex(&raw),
            "output":hex(&encoded), "vm_status":0, "fuel_budget":1031871955u64,
            "output_cap":1048576,"direct":true
        });
        writeln!(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(std::path::Path::new(&dir).join(format!("{artifact}.jsonl")))
                .unwrap(),
            "{row}"
        )
        .unwrap();
    }
    output
}

/// The fixture mirrors the Nitro verifier's authenticated forwarded body for an
/// ordinary TDA1 success or a daughter TDA2 success/recheck. The real Wallet
/// applies the fixed Nitro sender predicate to these synthetic certificates.
fn w6_forwarded(
    wallet: AccountAddress,
    destination: AccountAddress,
    order: u64,
    daughter: Option<u8>,
) -> Vec<u8> {
    let signer = sk(8);
    let public = pk(8);
    let machine = if daughter.is_some() {
        b"daughter".as_slice()
    } else {
        b"miner".as_slice()
    };
    let hardware = if daughter.is_some() {
        [0x72; 32]
    } else {
        [0x71; 32]
    };
    let mut answer = if daughter.is_some() { b"TDA2" } else { b"TDA1" }.to_vec();
    answer.extend(public);
    answer.extend(MODULE);
    answer.extend(address_bytes(wallet));
    answer.extend(order.to_be_bytes());
    answer.extend(1u32.to_be_bytes());
    if let Some(mode) = daughter {
        answer.extend(address_bytes(destination));
        answer.extend(7u16.to_be_bytes());
        answer.extend(DAUGHTER);
        answer.extend(1u64.to_be_bytes());
        answer.push(mode);
        answer.extend([u8::from(mode == 1) * 0x0a; 32]);
        answer.extend([0x0b; 32]);
    }
    answer.extend([0, 0]); // no deletion failures, success
    let cert = tee_market_api::DeployCertFields {
        module_pubkey: public,
        module_release_id: MODULE,
        provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
        machine_id_sha256: sha256(machine),
        hw_identity: hardware,
        deployed_at: 10,
    }
    .preimage();
    answer.extend(cert);
    answer.extend(signer.sign(&sha256(&cert)).to_bytes());
    for bytes in [machine, b"203.0.113.9", b"image"] {
        answer.push(bytes.len() as u8);
        answer.extend(bytes);
    }
    let body = serde_json::json!({
        "answer":hex(&answer),
        "answer_sig":hex(&signer.sign(&sha256(&answer)).to_bytes()),
        "hw_identity":hex(&hardware),
        "module_pubkey":hex(&public),
        "nitro_epoch":17,
        "operator":hex(&OWNER.account_id),
        "order":order,
    });
    abi(body.to_string().as_bytes())
}

/// #329: actual Wallet W1 output and MinerOrder receiver/callback run on the
/// same Wallet, with canonical operator destination. TDA2 notifications cannot
/// displace the ordinary W6 candidate, regardless of arrival before/after R2.
#[test]
fn shared_wallet_native_r2_callback_preserves_ordinary_w6() {
    use ::wallet::Wallet;
    use tee_market_api::{
        method as m, wallet_account::WalletAccount, Address, Amount, Decode, Encode, SendArgs,
        WalletState,
    };
    let destination = acc(k1::order_of(&shared(), &OWNER.account_id));
    // Distinct immutable owner-mode Wallets. Both key installations come
    // from their canonical owner and the seller evidence is the genuine
    // event emitted by its Wallet guest, not a body-supplied key.
    let (buyer, buyer_id, wallet_initial, _) =
        stable_wallet_fixture(Address::new([0xA3; 32], [0xA3; 32]), [0xA3; 32], pk(5));
    let (seller, seller_id, seller_events) =
        stable_wallet_events(Address::new([0xA4; 32], [0xA4; 32]), [0xA4; 32], pk(5));
    let me = acc(buyer);
    let nonce_at = |n: u64| u64::from(NOW + 2) * 1000 + n;
    let seller_service = sbc3::StableServiceInit {
        network: DAPP,
        vector: vector(),
        seller_wallet_id: seller_id,
        order_package: binding().order_package,
    }
    .address(&binding().service_package)
    .unwrap();
    let daughter_body = |p: &Purchase| {
        let mut order = p.signed();
        order.order_contract = address_bytes(destination).try_into().unwrap();
        order.ordering_wallet = buyer.0;
        order.service = seller_service;
        let record = sandbox_records::DaughterOrderV2 {
            order,
            ordering_wallet_id: buyer_id,
            seller_generation: 1,
            seller_wallet_id: seller_id,
        };
        let sig = sk(p.signer).sign(&record.sha256()).to_bytes();
        let mut json: serde_json::Value = serde_json::from_str(&p.body_at(destination)).unwrap();
        let fields = json.as_object_mut().unwrap();
        fields.remove("seller_pubkey");
        fields.remove("ordering_pubkey");
        for (name, value) in [
            ("authorization", serde_json::json!(hex(&sig))),
            ("service", serde_json::json!(hex(&seller_service))),
            ("seller_wallet_id", serde_json::json!(hex(&seller_id))),
            ("ordering_wallet_id", serde_json::json!(hex(&buyer_id))),
            ("seller_generation", serde_json::json!(1)),
            ("version", serde_json::json!(2)),
        ] {
            fields.insert(name.into(), value);
        }
        json.sort_all_objects();
        abi(json.to_string().as_bytes())
    };
    let ordinary_release = [0x31; 32];
    let ordinary = |release: &[u8; 32]| {
        abi(format!(r#"{{"provider":7,"release_id":"{}"}}"#, hex(release)).as_bytes())
    };
    fn decode_wallet(data: &[u8]) -> WalletState {
        let WalletAccount::MultisigWallet(state, authority) =
            WalletAccount::from_bytes(data).unwrap()
        else {
            panic!("owner-mode wallet");
        };
        assert_eq!(authority.key_generation, 1);
        assert_eq!(authority.operational_key, pk(5));
        *state
    }
    // Callback first, ordinary notification first, and daughter notification first.
    for branch in 0..3 {
        let mut chain = Chain::new_at(destination);
        assert_eq!(
            chain
                .admit(DAUGHTER, binding_sha256(), MODULE, 1)
                .status_code,
            0
        );
        assert_eq!(
            chain
                .call(
                    OWNER,
                    "miner.order.admit",
                    &format!(r#"{{"release_id":"{}"}}"#, hex(&ordinary_release)),
                    0
                )
                .status_code,
            0
        );
        let mut wallet_state = wallet_initial.clone();
        let apply_callback = |state: &mut Vec<u8>, callback: Call| {
            let result = integrated_call::<Wallet>(
                "wallet",
                &format!("branch{branch}-callback-{}", callback.method),
                state,
                callback,
                None,
                None,
            );
            assert_eq!(result.status_code, 0);
            *state = testing::state(&result);
            result
        };
        // Exactly the actual Wallet outbound body, extra funds, target and native callback handler.
        let send = |state: &mut Vec<u8>,
                    chain: &mut Chain,
                    nonce,
                    body: Vec<u8>|
         -> (MessageOutput, Call) {
            let args = SendArgs {
                to: tee_market_api::Address::new(destination.dapp_id, destination.account_id),
                method: m::MINER_ORDER,
                value: vec![Amount {
                    currency_id: 2,
                    amount: PRICE,
                }],
                fuel: tee_market_api::MINER_ORDER_ORDER_FUEL,
                body,
            };
            let mut ingress = Call::new(
                me,
                Caller::External(pk(5)),
                m::WALLET_SEND,
                args.to_body(),
                NOW + 2,
            );
            ingress.nonce = nonce_at(nonce);
            ingress.balance = vec![(2, 1000 * tee_market_api::FEE_UNIT)];
            let w1 = integrated_call::<Wallet>(
                "wallet",
                &format!("branch{branch}-w1-{nonce}"),
                state,
                ingress,
                None,
                None,
            );
            assert_eq!(w1.status_code, 0);
            *state = testing::state(&w1);
            assert_eq!(w1.outbound_intents.len(), 1);
            assert_eq!(w1.callback_intents.len(), 1);
            let outgoing = &w1.outbound_intents[0];
            let handler = &w1.callback_intents[0];
            assert_eq!(handler.outbound_index, 0);
            assert_eq!(handler.handler_method_id, nonce_at(nonce));
            assert_eq!(outgoing.destination, destination);
            let mut r2 = Call::new(
                outgoing.destination,
                Caller::Internal(me),
                outgoing.method_id,
                outgoing.body.clone(),
                NOW + 2,
            );
            r2.value = outgoing
                .extra
                .iter()
                .map(|v| (v.currency_id, v.amount))
                .collect();
            r2.fuel = outgoing.fuel_fee_shells;
            r2.balance = vec![(2, chain.balance)];
            let read = if w1.outbound_event_reads.is_empty() {
                None
            } else {
                let [entry] = w1.outbound_event_reads.as_slice() else {
                    panic!("one actual seller read");
                };
                assert_eq!(entry.outbound_index, 0);
                assert_eq!(
                    entry.reads,
                    [common::wallet_authority::request(&shared(), &seller_id)]
                );
                Some((seller, seller_events.as_slice()))
            };
            let receiver = integrated_call::<MinerOrder>(
                "miner-order",
                &format!("branch{branch}-r2-{nonce}"),
                &chain.state,
                r2,
                Some(handler.handler_method_id),
                read,
            );
            if receiver.status_code == 0 {
                chain.state = testing::state(&receiver);
            }
            let mut callback = Call::new(
                me,
                Caller::Internal(outgoing.destination),
                handler.handler_method_id,
                receiver.callback_result_body.clone(),
                NOW + 2,
            );
            callback.callback = Some(CallbackHeader {
                cause_msg_hash: [0x5a; 32],
                cause_address: me,
                status_code: receiver.status_code,
            });
            (receiver, callback)
        };

        // Ordinary refusal is still handled by W6's original native callback.
        let (refused_order, refusal) =
            send(&mut wallet_state, &mut chain, 1, ordinary(&[0x32; 32]));
        assert_ne!(refused_order.status_code, 0);
        assert_eq!(
            names(&apply_callback(&mut wallet_state, refusal)),
            ["tee.call.failed"]
        );
        assert!(decode_wallet(&wallet_state).pending_deployment.is_none());

        let mut a = Purchase::new(1);
        a.ordering = 5;
        let (one, callback) = send(&mut wallet_state, &mut chain, 2, daughter_body(&a));
        assert_eq!(one.status_code, 0);
        assert!(one.callback_result_body.is_empty());
        apply_callback(&mut wallet_state, callback);
        assert!(decode_wallet(&wallet_state).pending_deployment.is_none());

        let (normal, callback) = send(
            &mut wallet_state,
            &mut chain,
            3,
            ordinary(&ordinary_release),
        );
        assert_eq!(normal.status_code, 0);
        assert_eq!(normal.callback_result_body, 2u64.to_le_bytes());
        let mut normal_callback = Some(callback);
        if branch == 0 {
            apply_callback(&mut wallet_state, normal_callback.take().unwrap());
        }
        let before = decode_wallet(&wallet_state);
        let pending = before.pending_deployment.unwrap();
        assert_eq!(
            (pending.nonce, pending.order),
            (nonce_at(3), (branch == 0).then_some(2))
        );

        let mut b = Purchase::new(3);
        b.ordering = 5;
        b.lease_nonce[0] ^= 1;
        b.lease = sbc3::order_address(
            &binding().order_package,
            &pk(1),
            &b.lease_nonce,
            &[0x66; 32],
        );
        let (two, callback) = send(&mut wallet_state, &mut chain, 4, daughter_body(&b));
        assert_eq!(two.status_code, 0);
        assert!(two.callback_result_body.is_empty());
        apply_callback(&mut wallet_state, callback);
        let after = decode_wallet(&wallet_state);
        assert_eq!(after.pending_deployment, Some(pending));
        assert_eq!(
            (after.machine, after.paid_deployment),
            (before.machine, before.paid_deployment)
        );
        assert_eq!(chain.orders(), 3);

        // A refused daughter does not touch the exact original ordinary W6 pending.
        b.order = 4;
        b.signer = 7;
        let (denied, result) = send(&mut wallet_state, &mut chain, 5, daughter_body(&b));
        assert_ne!(denied.status_code, 0);
        assert_eq!(
            names(&apply_callback(&mut wallet_state, result)),
            ["tee.call.failed"]
        );
        assert_eq!(
            decode_wallet(&wallet_state).pending_deployment,
            Some(pending)
        );
        assert_eq!(chain.orders(), 3);

        // Ordinary and malformed R2s retain the existing pending guard.
        for (i, body) in [ordinary(&ordinary_release), abi(br#"{"provider":7}"#)]
            .into_iter()
            .enumerate()
        {
            let mut ingress = Call::new(
                me,
                Caller::External(pk(5)),
                m::WALLET_SEND,
                SendArgs {
                    to: tee_market_api::Address::new(destination.dapp_id, destination.account_id),
                    method: m::MINER_ORDER,
                    value: vec![],
                    fuel: tee_market_api::MINER_ORDER_ORDER_FUEL,
                    body,
                }
                .to_body(),
                NOW + 2,
            );
            ingress.nonce = nonce_at(6);
            ingress.balance = vec![(2, 1000 * tee_market_api::FEE_UNIT)];
            let out = integrated_call::<Wallet>(
                "wallet",
                &format!("branch{branch}-ordinary-pending-guard-{i}"),
                &wallet_state,
                ingress,
                None,
                None,
            );
            assert_eq!(out.status_code, tee_market_api::status::UNAUTHORIZED);
            assert!(out.outbound_intents.is_empty());
        }

        // Real Wallet's fixed Nitro predicate validates both body classes. The
        // actual ordinary R2 callback may arrive after both notifications, in either order.
        let notify = |state: &mut Vec<u8>, daughter: Option<u8>, name: &str| {
            let order = if daughter.is_some() { 3 } else { 2 };
            let input = Call::new(
                me,
                Caller::Internal(nitro()),
                m::DEPLOY_ORDER_SUCCESS,
                w6_forwarded(me, destination, order, daughter),
                NOW + 2,
            );
            let out = integrated_call::<Wallet>(
                "wallet",
                &format!("branch{branch}-{name}"),
                state,
                input,
                None,
                None,
            );
            assert_eq!(out.status_code, 0);
            *state = testing::state(&out);
            out
        };
        let order_of_notifications = if branch == 2 {
            [Some(0), None]
        } else {
            [None, Some(0)]
        };
        for mode in order_of_notifications {
            let state_before = wallet_state.clone();
            let out = notify(
                &mut wallet_state,
                mode,
                if mode.is_some() {
                    "daughter"
                } else {
                    "ordinary"
                },
            );
            if mode.is_some() {
                assert_eq!(wallet_state, state_before);
                assert!(out.event_intents.is_empty());
            }
        }
        if let Some(callback) = normal_callback {
            assert_eq!(
                decode_wallet(&wallet_state)
                    .pending_deployment
                    .unwrap()
                    .early
                    .unwrap()
                    .order,
                2
            );
            let out = apply_callback(&mut wallet_state, callback);
            assert_eq!(names(&out), ["tee.machine"]);
        }
        let paid = decode_wallet(&wallet_state);
        assert_eq!(paid.machine, Some(([0x71; 32], 17)));
        assert_eq!(paid.paid_deployment.unwrap().order, 2);
        assert!(paid.pending_deployment.is_none());
        let paid_state = wallet_state.clone();
        let out = notify(&mut wallet_state, Some(1), "daughter-recheck");
        assert!(out.event_intents.is_empty());
        assert_eq!(wallet_state, paid_state);
    }
}

#[test]
fn indexed_release_reads_one_machine_through_large_ordinary_signed_history() {
    use std::io::Write;
    let mut c = Chain::admitted();
    c.balance = 1_000_000_000_000_000;
    // Existing ordinary signed purchase machinery, not a constructed account
    // image. Complete realistic history while remaining comfortably below
    // the durable bound; no failed-at-limit transaction is part of this test.
    let mut samples = vec![];
    for number in 1..=1500u64 {
        let purchase = distinct_purchase(number);
        let mut call = Call::new(
            c.destination,
            Caller::Internal(wallet(purchase.ordering)),
            method("miner.order.order"),
            abi(purchase.body().as_bytes()),
            c.now,
        );
        call.value = vec![(2, PRICE)];
        call.balance = vec![(2, c.balance)];
        call.fuel = tee_market_api::MINER_ORDER_ORDER_FUEL;
        // For small states the normal native host can request FullReplace.
        // A large existing canonical account uses DataPatchList, preserving
        // each previous committed row rather than rewriting the history.
        call.mode = if c.state.len() + 128 <= 65_536 {
            StateOutputMode::FullReplace
        } else {
            StateOutputMode::DataPatchList
        };
        let out = c.execute(&call);
        assert_eq!(out.status_code, 0, "ordinary order {number}");
        c.state = match out.state_update.unwrap() {
            StateUpdate::FullReplace(s) => s,
            StateUpdate::DataPatchList(patches) => {
                assert!(patches.len() <= common::MAX_PATCH_RANGES);
                assert!(
                    patches.iter().map(|p| p.new_bytes.len()).sum::<usize>()
                        <= common::MAX_PATCH_BYTES
                );
                common::testing::apply(&c.state, &patches)
            }
        };
        if [3, 10, 50, 100].contains(&number) {
            samples.push(number);
            check_indexed_release(&c, number);
        }
    }
    let count = c.orders();
    assert_eq!(count, 1500);
    assert!(
        c.state.len() > 900_000 && c.state.len() < 1_048_576,
        "{}",
        c.state.len()
    );
    assert_eq!(samples, [3, 10, 50, 100]);
    println!(
        "ordinary signed history: {count} committed guest rows, {} canonical state bytes",
        c.state.len()
    );
    check_indexed_release(&c, count);

    fn distinct_purchase(order: u64) -> Purchase {
        let mut purchase = Purchase::new(order);
        purchase.lease_nonce[..8].copy_from_slice(&order.to_le_bytes());
        purchase.lease = sbc3::order_address(
            &purchase.binding.order_package,
            &pk(1),
            &purchase.lease_nonce,
            &[0x66; 32],
        );
        purchase
    }

    fn check_indexed_release(c: &Chain, count: u64) {
        // Existing admitted, correctly signed purchases created the entire state.
        assert_eq!(&c.state[36..40], b"MO02");
        for order in [1, count.div_ceil(2), count] {
            let mut call = Call::new(
                c.destination,
                Caller::Internal({
                    let l = distinct_purchase(order).lease;
                    AccountAddress {
                        dapp_id: l[..32].try_into().unwrap(),
                        account_id: l[32..].try_into().unwrap(),
                    }
                }),
                method("miner.order.release_daughter"),
                abi(format!(r#"{{"order":{order}}}"#).as_bytes()),
                c.now,
            );
            call.value = vec![(2, 0)];
            call.balance = vec![(2, c.balance)];
            call.fuel = tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUEL;
            call.mode = StateOutputMode::DataPatchList;
            if let Ok(path) = std::env::var("INDEXED_RELEASE_VECTORS") {
                let name = format!("release-{count}-{order}");
                let row = testing::vector::<MinerOrder>(&name, &c.state, &call);
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .unwrap()
                    .write_all(row.as_bytes())
                    .unwrap();
            }
            if c.state.len() + 128 <= 65_536 {
                let mut full_call = call.clone();
                full_call.mode = StateOutputMode::FullReplace;
                if let Ok(path) = std::env::var("INDEXED_FULL_RELEASE_VECTORS") {
                    let row = testing::vector::<MinerOrder>(
                        &format!("release-full-{count}-{order}"),
                        &c.state,
                        &full_call,
                    );
                    std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .unwrap()
                        .write_all(row.as_bytes())
                        .unwrap();
                }
            }
            let result = testing::call::<MinerOrder>(&c.state, call.clone());
            assert_eq!(result.status_code, 0);
            assert_eq!(names(&result), ["deploy.daughter.released"]);
            assert!(result.outbound_intents.is_empty());
            let Some(StateUpdate::DataPatchList(patches)) = result.state_update else {
                panic!("expected one state patch")
            };
            assert_eq!(patches.len(), 1);
            assert_eq!(patches[0].new_bytes, [1]);
            assert_eq!(patches[0].old_len, 1);
            let next = common::testing::apply(&c.state, &patches);
            let before: serde_json::Value = serde_json::from_slice(
                &miner_order_contract::inspect_saved_json(&c.state).unwrap(),
            )
            .unwrap();
            let mut expected = before;
            expected["daughters"][(order - 1) as usize]["released"] = true.into();
            let actual: serde_json::Value =
                serde_json::from_slice(&miner_order_contract::inspect_saved_json(&next).unwrap())
                    .unwrap();
            assert_eq!(actual, expected);
            let repeat = testing::call::<MinerOrder>(&next, call);
            assert_eq!(repeat.status_code, 0);
            assert!(repeat.event_intents.is_empty());
            assert!(repeat.outbound_intents.is_empty());
            assert_eq!(
                repeat.state_update,
                Some(StateUpdate::DataPatchList(vec![]))
            );
        }
        // Same complete machine history, ordinary single-order operations. The
        // order path must preserve all old records, delete changes one record,
        // owner withdrawal must not touch any of the held prices.
        let order = count.div_ceil(2);
        for (label, sender, method_name, body, value, reserve) in [
            (
                "order",
                wallet(6),
                "miner.order.order",
                distinct_purchase(count + 1).body(),
                PRICE,
                tee_market_api::MINER_ORDER_ORDER_FUEL,
            ),
            (
                "delete",
                wallet(6),
                "miner.order.delete_machine",
                format!(r#"{{"order":{order}}}"#),
                0,
                tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUEL,
            ),
            (
                "transfer",
                OWNER,
                "miner.order.transfer",
                r#"{"amount":1}"#.to_owned(),
                0,
                tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUEL,
            ),
        ] {
            let mut call = Call::new(
                c.destination,
                Caller::Internal(sender),
                method(method_name),
                abi(body.as_bytes()),
                c.now,
            );
            call.value = vec![(2, value)];
            call.balance = vec![(2, c.balance)];
            call.fuel = reserve;
            call.mode = StateOutputMode::DataPatchList;
            if let Ok(path) = std::env::var("INDEXED_OPERATION_VECTORS") {
                let line = c.vector(&format!("{label}-{count}"), &call);
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .unwrap()
                    .write_all(line.as_bytes())
                    .unwrap();
            }
            let result = c.execute(&call);
            assert_eq!(result.status_code, 0, "{label}-{count}");
            let Some(StateUpdate::DataPatchList(patches)) = result.state_update else {
                panic!()
            };
            let next = common::testing::apply(&c.state, &patches);
            let before: serde_json::Value = serde_json::from_slice(
                &miner_order_contract::inspect_saved_json(&c.state).unwrap(),
            )
            .unwrap();
            let after: serde_json::Value =
                serde_json::from_slice(&miner_order_contract::inspect_saved_json(&next).unwrap())
                    .unwrap();
            if label == "transfer" {
                assert_eq!(next, c.state);
                assert_eq!(result.outbound_intents.len(), 1);
                assert_eq!(result.outbound_intents[0].extra[0].amount, 1);
            }
            if label == "order" {
                assert_eq!(
                    &after["daughters"].as_array().unwrap()[..count as usize],
                    before["daughters"].as_array().unwrap()
                );
                assert_eq!(after["orders"], count + 1);
            }
            if label == "delete" {
                let mut expected = before;
                expected["daughters"][(order - 1) as usize]["delete"] =
                    serde_json::json!(vec![0; 32]);
                assert_eq!(after, expected);
            }
            if c.state.len() + 128 <= 65_536 {
                call.mode = StateOutputMode::FullReplace;
                let full = c.execute(&call);
                assert_eq!(full.state_update, Some(StateUpdate::FullReplace(next)));
                assert_eq!(full.event_intents, result.event_intents);
                assert_eq!(full.outbound_intents, result.outbound_intents);
            }
        }
    }
}

#[test]
fn a_legacy_account_drains_old_daughters_before_indexing_new_orders() {
    // Exact previous V1 purchase exported from the native guest at 0b3bdd4,
    // represented in the prior contract JSON format. No fresh V1 admission.
    let legacy_json = include_bytes!("fixtures/v1-order-state.json");
    let saved: serde_json::Value = serde_json::from_slice(legacy_json).unwrap();
    let bytes: Vec<u8> = serde_json::from_value(saved["vector"].clone()).unwrap();
    let v = sbc3::Vector::parse(&bytes).unwrap();
    let market = sbc3::shared(&DAPP, &v).unwrap();
    let (seller_source, _, _, seller_events) =
        stable_wallet_fixture_in(&market, owner_of(5), nonce_of(5), pk(5), NOW - 2);
    let mut c = Chain {
        destination: ORDER,
        market,
        seller_source,
        seller_events,
        state: abi(&[&OWNER.account_id, legacy_json.as_slice()].concat()),
        balance: 10_000 + tee_market_api::MINER_ORDER_REFUND_FUNDING - 2,
        now: NOW,
        fuel: 0,
    };
    let old_wallet = legacy_wallet_in(&c.market, 6);
    let old_nitro = acc(k1::verifier(&c.market, platform::NITRO).unwrap());
    let mut purchase = Purchase::new(2);
    purchase.service = service_in(v, 5);
    let before = c.state.clone();
    let out = purchase.buy(&mut c, PRICE);
    refused(&out, 1005);
    assert_eq!(c.state, before);
    assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
    let released = c.call(
        lease_at(),
        "miner.order.release_daughter",
        r#"{"order":1}"#,
        0,
    );
    assert_eq!(names(&released), ["deploy.daughter.released"]);
    assert_eq!(
        names(&c.call(
            old_wallet,
            "miner.order.delete_machine",
            r#"{"order":1}"#,
            0
        )),
        ["deploy.delete.order"]
    );
    let cleanup = c.call(
        old_nitro,
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 0, MODULE, 1).replace(
            &hex(&address_bytes(wallet(6))),
            &hex(&address_bytes(old_wallet)),
        ),
        0,
    );
    assert_eq!(names(&cleanup), ["deploy.delete.completed"]);
    assert!(serde_json::from_slice::<serde_json::Value>(&c.state[36..])
        .unwrap()
        .get("daughters")
        .is_none());
    let next = purchase.buy(&mut c, PRICE);
    assert_eq!(next.status_code, 0);
    assert_eq!(&c.state[36..40], b"MO02");
    let saved: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    assert_eq!(saved["orders"], 2);
    assert_eq!(saved["daughters"].as_array().unwrap().len(), 1);
    assert_eq!(saved["daughters"][0]["order"], 2);
    assert_eq!(saved["daughters"][0]["held"], true);
}

#[test]
fn fresh_daughter_admission_requires_v2() {
    let mut c = Chain::admitted();
    let p = Purchase::new(1);
    let old = p.legacy_body();
    let before = c.state.clone();
    let sender = legacy_wallet_in(&c.market, p.ordering);
    refused(&c.call(sender, "miner.order.order", &old, PRICE), 1002);
    assert_eq!(c.state, before);
    let out = p.buy(&mut c, PRICE);
    assert_eq!(out.status_code, 0);
    assert_eq!(c.orders(), 1);
}

#[test]
fn anchored_miner_order_preserves_vector_in_mo03_and_uses_configured_wallets() {
    let mut raw = vector().to_vec();
    raw.extend_from_slice(b"ROOT");
    raw.extend_from_slice(&[0x91; 32]);
    let anchor = sbc3::Vector::parse(&raw).unwrap();
    let shared = sbc3::shared(&DAPP, &anchor).unwrap();
    let avm = |bytes: [u8; 64]| AccountAddress {
        dapp_id: bytes[..32].try_into().unwrap(),
        account_id: bytes[32..].try_into().unwrap(),
    };
    let destination = avm(k1::order_of(&shared, &OWNER.account_id).0);
    let configured_store = avm(k1::code_store(&shared).0);
    let (seller_source, _, _, seller_events) =
        stable_wallet_fixture_in(&shared, owner_of(5), nonce_of(5), pk(5), NOW - 2);
    let mut c = Chain {
        destination,
        market: shared,
        seller_source,
        seller_events,
        state: state(&invoke(
            &support::at(support::deployment_with(OWNER, &raw), destination),
            true,
        )),
        balance: 10_000 + tee_market_api::MINER_ORDER_REFUND_FUNDING,
        now: NOW,
        fuel: 0,
    };
    assert_eq!(
        c.call(OWNER, "miner.order.set_hosting", &hosting(), 0)
            .status_code,
        0
    );
    let admission = admit_body(DAUGHTER, PROFILE, "dummy", binding_sha256(), MODULE, 1);
    refused(
        &c.call(store(), "miner.order.admit_daughter", &admission, 0),
        1001,
    );
    assert_eq!(
        c.call(
            configured_store,
            "miner.order.admit_daughter",
            &admission,
            0
        )
        .status_code,
        0
    );
    let mut purchase = Purchase::new(1);
    purchase.service = service_in(anchor, purchase.seller);
    let configured_wallet = wallet_in(&shared, purchase.ordering);
    let body = purchase.body_at_market(destination, &shared);
    let held = c.state.clone();
    refused(&c.call(wallet(6), "miner.order.order", &body, PRICE), 1001);
    assert_eq!(c.state, held);
    let out = c.call(configured_wallet, "miner.order.order", &body, PRICE);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(&c.state[36..40], b"MO03");
    let restored: serde_json::Value =
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(&c.state).unwrap())
            .unwrap();
    assert_eq!(restored["vector"], serde_json::json!(raw));
    assert_eq!(
        restored["daughters"][0]["wallet"]["account_id"],
        serde_json::json!(configured_wallet.account_id)
    );
    let mut call = Call::new(
        destination,
        Caller::Internal(lease_at()),
        method("miner.order.release_daughter"),
        abi(br#"{"order":1}"#),
        NOW,
    );
    call.balance = vec![(2, c.balance)];
    call.fuel = tee_market_api::SANDBOX_RELEASE_DAUGHTER_FUEL;
    for mode in [StateOutputMode::DataPatchList, StateOutputMode::FullReplace] {
        call.mode = mode;
        if let Ok(path) = std::env::var("INDEXED_ANCHORED_VECTORS") {
            use std::io::Write;
            let row = testing::vector::<MinerOrder>(
                &format!("anchored-release-{mode:?}"),
                &c.state,
                &call,
            );
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap()
                .write_all(row.as_bytes())
                .unwrap();
        }
        assert_eq!(
            testing::call::<MinerOrder>(&c.state, call.clone()).status_code,
            0
        );
    }
    let release = c.call(
        lease_at(),
        "miner.order.release_daughter",
        r#"{"order":1}"#,
        0,
    );
    assert_eq!(names(&release), ["deploy.daughter.released"]);
    assert_eq!(&c.state[36..40], b"MO03");
}

#[test]
fn indexed_ordinary_orders_keep_metadata_and_prune_only_expired_admissions() {
    let mut c = Chain::admitted();
    let active = [0x31; 32];
    let retired = [0x32; 32];
    for id in [active, retired] {
        let body = format!(r#"{{"release_id":"{}"}}"#, hex(&id));
        assert_eq!(
            c.call(store(), "miner.order.admit", &body, 0).status_code,
            0
        );
    }
    let body = format!(
        r#"{{"release_id":"{}","retire_at":{}}}"#,
        hex(&retired),
        NOW + 100
    );
    assert_eq!(
        c.call(store(), "miner.order.retire", &body, 0).status_code,
        0
    );
    assert_eq!(
        c.call(
            wallet(6),
            "miner.order.order",
            &Purchase::new(1).body(),
            PRICE
        )
        .status_code,
        0
    );
    let inspect = |state: &[u8]| -> serde_json::Value {
        serde_json::from_slice(&miner_order_contract::inspect_saved_json(state).unwrap()).unwrap()
    };
    let original = inspect(&c.state);
    let ordinary = format!(r#"{{"provider":7,"release_id":"{}"}}"#, hex(&active));
    let mut call = Call::new(
        c.destination,
        Caller::Internal(wallet(6)),
        method("miner.order.order"),
        abi(ordinary.as_bytes()),
        NOW + 1,
    );
    call.value = vec![(2, PRICE)];
    call.balance = vec![(2, c.balance)];
    for now in [NOW + 1, NOW + 100] {
        call.time = now;
        call.mode = StateOutputMode::FullReplace;
        let full = c.execute(&call);
        assert_eq!(full.status_code, 0);
        call.mode = StateOutputMode::DataPatchList;
        let patched = c.execute(&call);
        assert_eq!(patched.status_code, 0);
        let next = testing::applied(&c.state, &full);
        assert_eq!(testing::applied(&c.state, &patched), next);
        let result = inspect(&next);
        assert_eq!(result["hosting"], original["hosting"]);
        assert_eq!(result["daughter_releases"], original["daughter_releases"]);
        assert_eq!(result["daughters"], original["daughters"]);
        assert_eq!(result["orders"].as_u64().unwrap(), c.orders() + 1);
        let active_rows = result["admitted"].as_array().unwrap();
        if now == NOW + 1 {
            assert_eq!(result["admitted"], original["admitted"]);
        } else {
            assert_eq!(active_rows.len(), 1);
            assert_eq!(active_rows[0][0], serde_json::json!(active));
        }
        assert_eq!(full.event_intents, patched.event_intents);
        assert_eq!(full.outbound_intents, patched.outbound_intents);
        c.state = next;
    }
}

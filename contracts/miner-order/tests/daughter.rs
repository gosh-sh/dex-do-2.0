//! R7: the module daughter class (GOSH Sandbox §§3–5, market R2, R3 and R7).
mod support;

use avm_contract_sdk::{
    AccountAddress, CallbackHeader, Caller, EventValue, MessageOutput, StateOutputMode, StateUpdate,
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
        r#"{{"hosting":[{{"number":7,"name":"dummy","price":100,"profile_sha256":"{}"}}]}}"#,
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
    [support::package_ids().as_slice(), &[11; 32]]
        .concat()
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

fn wallet(seed: u8) -> AccountAddress {
    acc(k1::wallet(&shared(), &pk(seed)))
}

fn binding() -> ServiceBinding {
    ServiceBinding {
        service_package: [0x33; 32],
        order_package: [0x44; 32],
        sponsor: [0; 64],
    }
}

fn binding_sha256() -> [u8; 32] {
    sha256(&binding().to_canonical())
}

fn lease() -> [u8; 64] {
    sbc3::order_address(&[0x44; 32], &pk(1), &[0x55; 32], &[0x66; 32])
}

/// GOSH Sandbox X2: the external originator service of the seller key, in its own DApp.
fn service(seller: u8) -> [u8; 64] {
    let mut init = Vec::new();
    init.extend_from_slice(&DAPP);
    init.extend_from_slice(&DAPP);
    init.extend_from_slice(&vector());
    init.extend_from_slice(&pk(seller));
    init.extend_from_slice(&[0x44; 32]);
    init.extend_from_slice(&[0; 64]);
    let id = k1::account_id(&[0x33; 32], &pk(seller), b"tee.sandbox", &init);
    tee_market_api::Address::new(id, id).0
}

struct Chain {
    state: Vec<u8>,
    balance: u128,
    now: u32,
    /// The inbound `fuel_fee_shells`; it never classifies the route (G6).
    fuel: u128,
}

impl Chain {
    fn new() -> Self {
        let mut c = Chain {
            state: state(&invoke(&support::deployment_with(OWNER, &vector()), true)),
            balance: 10_000,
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

    fn raw(
        &mut self,
        from: AccountAddress,
        id: u64,
        body: Vec<u8>,
        value: u128,
        callback: Option<CallbackHeader>,
    ) -> MessageOutput {
        let mut call = Call::new(ORDER, Caller::Internal(from), id, body, self.now);
        call.value = vec![(2, value)];
        call.balance = vec![(2, self.balance)];
        call.callback = callback;
        call.fuel = self.fuel;
        call.mode = StateOutputMode::FullReplace;
        let out = testing::call::<MinerOrder>(&self.state, call);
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
        let json: serde_json::Value = serde_json::from_slice(&self.state[36..]).unwrap();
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
            lease_nonce: [0x55; 32],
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
        let sig = sk(self.signer)
            .sign(&sha256(&self.signed().to_canonical()))
            .to_bytes();
        let b = &self.binding;
        format!(
            concat!(
                r#"{{"provider":7,"provider_name":"{}","hosting_profile_sha256":"{}","#,
                r#""tenant_sha256":"{}","release_id":"{}","#,
                r#""service":"{}","lease":"{}","lease_owner":"{}","lease_nonce":"{}","lease_init_hash":"{}","#,
                r#""seller_pubkey":"{}","ordering_pubkey":"{}","module_release_id":"{}","module_generation":{},"#,
                r#""service_binding":{{"order_package":"{}","service_package":"{}","sponsor":"{}"}},"#,
                r#""authorization":"{}"}}"#
            ),
            self.provider_name,
            hex(&self.profile),
            hex(&[0x77; 32]),
            hex(&DAUGHTER),
            hex(&self.service),
            hex(&self.lease),
            hex(&pk(1)),
            hex(&[0x55; 32]),
            hex(&[0x66; 32]),
            hex(&pk(self.seller)),
            hex(&pk(self.ordering)),
            hex(&self.module),
            self.generation,
            hex(&b.order_package),
            hex(&b.service_package),
            hex(&b.sponsor),
            hex(&sig)
        )
    }

    fn buy(&self, c: &mut Chain, value: u128) -> MessageOutput {
        c.call(
            wallet(self.ordering),
            "miner.order.order",
            &self.body(),
            value,
        )
    }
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
    let out = Purchase::new(1).buy(&mut c, 150);
    assert_eq!(out.status_code, 0, "{out:?}");
    c
}

fn delivered_body(order: u64, answer: u8) -> String {
    format!(
        concat!(
            r#"{{"order":{},"wallet":"{}","provider":7,"release_id":"{}","machine_id_sha256":"{}","#,
            r#""image_id_sha256":"{}","delivery_answer_sha256":"{}","module_release_id":"{}","#,
            r#""module_generation":1,"submitting_release_id":"{}"}}"#
        ),
        order,
        hex(&address_bytes(wallet(6))),
        hex(&DAUGHTER),
        hex(&[0x81; 32]),
        hex(&[0x82; 32]),
        hex(&[answer; 32]),
        hex(&MODULE),
        hex(&MODULE)
    )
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
    format!(
        concat!(
            r#"{{"order":{},"wallet":"{}","provider":7,"release_id":"{}","delivery_answer_sha256":"{}","#,
            r#""machine_id_sha256":"{}","image_id_sha256":"{}","answer_sha256":"{}","outcome":{},"#,
            r#""module_release_id":"{}","module_generation":{},"submitting_release_id":"{}"}}"#
        ),
        order,
        hex(&address_bytes(wallet(6))),
        hex(&DAUGHTER),
        hex(&delivery),
        hex(&[0x81; 32]),
        hex(&[0x82; 32]),
        hex(&[0x99; 32]),
        outcome,
        hex(&module),
        generation,
        hex(&module)
    )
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
        r#"{{"release_id":"{}","hosting_profile_sha256":"{}","provider_name":"{name}","service_binding_sha256":"{}","module_release_id":"{}","module_generation":{gen}}}"#,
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
    let mut json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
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
    let out = Purchase::new(1).buy(&mut c, 150);
    assert_eq!(out.status_code, 0, "{out:?}");
    assert_eq!(names(&out), ["deploy.order", "deploy.daughter.ordered"]);
    assert_eq!(out.outbound_intents.len(), 1);
    // R2, G6: the change pays its fixed outgoing funding, whatever the inbound FUEL.
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        50 - miner_order_contract::RECEIVE_RESERVE - miner_order_contract::PAID_DELIVERY_FEE
    );
    assert_eq!(c.orders(), 1);
    // The signature binds the order number: a replay is refused.
    let replay = Purchase::new(1).body();
    refused(&c.call(wallet(6), "miner.order.order", &replay, 150), 1001);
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
                    sponsor: [1; 64],
                    ..binding()
                },
                ..Purchase::new(1)
            },
            wallet(6),
            100,
            1002,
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
        (
            Purchase {
                ordering: 5,
                ..Purchase::new(1)
            },
            wallet(5),
            100,
            1001,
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
    let plain = r#"{"hosting":[{"number":7,"name":"dummy","price":100}]}"#;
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
    let json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
    let frozen: Vec<u8> = serde_json::from_value(json["daughters"][0]["profile"].clone()).unwrap();
    assert_eq!(frozen, PROFILE);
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

/// GOSH Sandbox §4: the ServiceBinding sponsor is exactly 64 zero bytes, also when the admitted
/// binding digest names another sponsor.
#[test]
fn a_sponsored_binding_is_malformed_even_when_admitted() {
    let mut c = Chain::new();
    let sponsored = ServiceBinding {
        sponsor: [1; 64],
        ..binding()
    };
    assert_eq!(
        c.admit(DAUGHTER, sha256(&sponsored.to_canonical()), MODULE, 1)
            .status_code,
        0
    );
    let p = Purchase {
        binding: sponsored,
        ..Purchase::new(1)
    };
    refused(&p.buy(&mut c, 100), 1002);
    assert_eq!(c.orders(), 0);
}

/// X3: a hosting list with a daughter entry emits `miner.order.hosting_v2{hosting_sha256}` over
/// the exact compact stored array; a list-only update keeps `miner.order.hosting`; a profile
/// that is not lowercase 32-byte hex is malformed.
#[test]
fn a_list_with_a_daughter_entry_emits_its_digest() {
    let mut c = Chain::new();
    let list = format!(
        r#"[{{"number":7,"name":"dummy","price":100,"profile_sha256":"{}"}}]"#,
        hex(&PROFILE)
    );
    event(
        &c.call(OWNER, "miner.order.set_hosting", &hosting(), 0),
        "miner.order.hosting_v2",
        vec![field(
            "hosting_sha256",
            EventValue::Data(sha256(list.as_bytes()).to_vec()),
        )],
    );
    let plain = r#"[{"number":7,"name":"dummy","price":100}]"#;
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
            EventValue::Data(plain.as_bytes().to_vec()),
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
        r#"{{"order":1,"module_generation":1,"delivery_answer_sha256":"{}"}}"#,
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
    let json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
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
    let sent = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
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
    let ask = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
    assert_eq!(names(&ask), ["deploy.daughter.refund_requested"]);
    assert_eq!(ask.outbound_intents[0].destination, store());
    assert_eq!(
        ask.outbound_intents[0].body,
        abi(br#"{"order":1,"module_generation":1}"#)
    );
    refused(
        &c.call(
            wallet(6),
            "miner.order.transfer",
            r#"{"order":1,"module_generation":1}"#,
            0,
        ),
        1001,
    );
    refused(
        &c.call(
            store(),
            "miner.order.transfer",
            r#"{"order":1,"module_generation":2}"#,
            0,
        ),
        1002,
    );
    let sent = c.call(
        store(),
        "miner.order.transfer",
        r#"{"order":1,"module_generation":1}"#,
        0,
    );
    assert_eq!(names(&sent), ["deploy.daughter.refund_sent"]);
    assert_eq!(sent.outbound_intents[0].extra[0].amount, PRICE);
    // A duplicate notice or a late certification adds no second disposition.
    assert!(c
        .call(
            store(),
            "miner.order.transfer",
            r#"{"order":1,"module_generation":1}"#,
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
    let ask = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
    assert_eq!(names(&ask), ["deploy.daughter.refund_requested"]);
    // The K3 turnover decision refunds the still-held price.
    let sent = c.call(
        store(),
        "miner.order.transfer",
        r#"{"order":1,"module_generation":1}"#,
        0,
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
        let ask = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
        assert_eq!(names(&ask), ["deploy.daughter.refund_requested"]);
        let sent = c.call(
            store(),
            "miner.order.transfer",
            r#"{"order":1,"module_generation":1}"#,
            0,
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
    c.balance = PRICE + 10;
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
    c.balance = 10_000;
    c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 2, MODULE, 1),
        0,
    );
    c.balance = PRICE + 1;
    refused(
        &c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0),
        1007,
    );
    c.balance = PRICE + 2;
    assert_eq!(
        names(&c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0)),
        ["deploy.daughter.refund_sent"]
    );
}

#[test]
fn a_refund_never_pays_its_route_out_of_another_held_price() {
    let mut c = ordered();
    let out = Purchase::new(2).buy(&mut c, PRICE);
    assert_eq!(out.status_code, 0, "{out:?}");
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    let turnover = r#"{"order":1,"module_generation":1}"#;
    // Both held prices remain protected; the ordinary refund's route
    // must be funded beside them, without a receipt callback fee.
    c.balance = 2 * PRICE + 1;
    refused(&c.call(store(), "miner.order.transfer", turnover, 0), 1007);
    c.balance = 2 * PRICE + 2;
    assert_eq!(
        names(&c.call(store(), "miner.order.transfer", turnover, 0)),
        ["deploy.daughter.refund_sent"]
    );
}

#[test]
fn a_refused_turnover_request_is_reported_under_g11() {
    let mut c = ordered();
    c.admit(DAUGHTER, binding_sha256(), [0xe2; 32], 2);
    let ask = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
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
    refused(
        &c.raw(wallet(6), handler, Vec::new(), 0, Some(refusal)),
        1001,
    );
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
        names(&c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0)),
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

/// The retired receipt fields are consumed only while reading an old state.
/// Returned principal remains the original held price and cannot be withdrawn
/// by the operator; no outgoing-payment ledger is serialized again.
#[test]
fn retired_refund_state_becomes_the_original_held_price() {
    let mut c = ordered();
    c.call(wallet(6), "miner.order.delete_machine", r#"{"order":1}"#, 0);
    c.call(
        nitro(),
        "miner.order.confirm_daughter_deletion",
        &deletion_body(1, [0; 32], 2, MODULE, 1),
        0,
    );
    let mut json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
    let d = &mut json["daughters"][0];
    d["held"] = false.into();
    d["refund"] = (PRICE as u64).into();
    d["in_flight"] = 0.into();
    c.state = abi(&[&c.state[4..36], &serde_json::to_vec(&json).unwrap()].concat());
    assert_eq!(c.call(OWNER, "receive", "{}", 0).status_code, 0);
    let json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
    let d = &json["daughters"][0];
    assert_eq!(d["held"], true);
    assert!(d.get("refund").is_none());
    assert!(d.get("in_flight").is_none());
    refused(
        &c.call(OWNER, "miner.order.transfer", r#"{"amount":9901}"#, 0),
        1002,
    );
    let paid = c.call(wallet(6), "miner.order.transfer", r#"{"order":1}"#, 0);
    assert_eq!(paid.status_code, 0, "{paid:?}");
    assert!(paid.callback_intents.is_empty());
    assert_eq!(paid.outbound_intents[0].extra[0].amount, PRICE);
    let json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
    assert!(json.get("daughters").is_none());
}

#[test]
fn a_zero_price_cleanup_needs_no_refund_route() {
    let mut c = Chain::admitted();
    let zero = format!(
        r#"{{"hosting":[{{"number":7,"name":"dummy","price":0,"profile_sha256":"{}"}}]}}"#,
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
    let json: serde_json::Value = serde_json::from_slice(&c.state[36..]).unwrap();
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
    let json = std::str::from_utf8(&c.state[36..]).unwrap();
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

//! Event doubles of the daughter chain facts (K3, R7, W6, V12, K4) for tests: each event
//! carries the exact name, class, source topic and fields, in the AVM's ascending name order, that
//! the contracts emit, with its parts. They stand for `NetworkChain::events` results.
#![allow(
    dead_code,
    reason = "shared by the seller and client tests, each using a part"
)]

use super::method_id;
use super::SandboxClosed;
use super::{Event, EventField};
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::{sbc3, NetworkRelease, OrderInit, Record, Terms};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use tee_market_api::DeployCertFields;

/// The part of `rows` after the cursor `after`, the number of rows already read, and the next
/// cursor.
pub fn after(rows: Vec<Event>, after: Option<String>) -> (Vec<Event>, Option<String>) {
    let read = after.map_or(0, |after| after.parse().unwrap());
    let end = rows.len().max(read);
    (rows.into_iter().skip(read).collect(), Some(end.to_string()))
}

pub fn data(name: &str, bytes: &[u8]) -> (String, &'static str, String) {
    (name.to_owned(), "data", hex::encode(bytes))
}

pub fn num(name: &str, v: u64) -> (String, &'static str, String) {
    (name.to_owned(), "u64", v.to_string())
}

pub fn address(name: &str, a: &[u8; 64]) -> (String, &'static str, String) {
    let (dapp, account) = (hex::encode(&a[..32]), hex::encode(&a[32..]));
    (name.to_owned(), "address", format!("{dapp}:{account}"))
}

pub fn funding_wallet() -> sandbox_records::LeaseFundingWallet {
    let owner = tee_market_api::Address([0x99; 64]);
    let deployment_nonce = [7; 32];
    sandbox_records::LeaseFundingWallet {
        owner: owner.0,
        deployment_nonce,
        migrate_boosts: false,
        wallet_id: tee_market_api::wallet_account::multisig_identity(
            owner,
            &deployment_nonce,
            false,
        ),
    }
}

pub fn module_id(key: &[u8; 32]) -> [u8; 32] {
    tee_market_api::wallet_account::multisig_identity(
        tee_market_api::Address([0x41; 64]),
        key,
        false,
    )
}

pub fn authority(addr: &[u8; 64], key: &[u8; 32]) -> Event {
    let mut proof = event(
        addr,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        &[
            data("deployment_nonce", key),
            num("generation", 1),
            num("migrate_boosts", 0),
            data("operational_key", key),
            address("owner", &[0x41; 64]),
            num("version", 1),
            data("wallet_id", &module_id(key)),
        ],
        1,
    );
    proof.kind = "EXTERNAL".into();
    proof
}

pub fn funded(
    release: &NetworkRelease,
    order: &[u8; 64],
    terms: &Terms,
    key: &[u8; 32],
) -> [Event; 2] {
    let funding = funding_wallet();
    let payer = release.seller_wallet(&funding.wallet_id).unwrap();
    let mut paid = event(
        order,
        "tee.sandbox.order_funded",
        &[
            address("payer", &payer),
            ("rent".into(), "u128", terms.rent().unwrap().to_string()),
        ],
        2,
    );
    paid.event_class = "1300".into();
    let mut authority = event(
        &payer,
        tee_market_api::wallet_account::OPERATIONAL_KEY_EVENT,
        &[
            data("deployment_nonce", &funding.deployment_nonce),
            num("generation", 1),
            num("migrate_boosts", 0),
            data("operational_key", key),
            address("owner", &funding.owner),
            num("version", 1),
            data("wallet_id", &funding.wallet_id),
        ],
        1,
    );
    authority.kind = "EXTERNAL".into();
    [paid, authority]
}

/// The events that the K3 code store emits through `common::Out`, with its
/// constant class `common::EVENT_CLASS`; R7 and the verifiers use BLAKE3 of the name.
const COMMON_OUT: [&str; 6] = [
    "tee.daughter_release.admitted",
    "tee.daughter_release.retiring",
    "deploy.daughter.delivered",
    "tee.release.added",
    "tee.release.admitted",
    "tee.release.retiring",
];

/// An event `name` of `source` in block/transaction `at`, with its source address topic.
pub fn event(source: &[u8; 64], name: &str, fields: &[(String, &str, String)], at: u8) -> Event {
    let mut fields = fields.to_vec();
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    Event {
        block_id: hex::encode([at; 32]),
        src_dapp_id: hex::encode(&source[..32]),
        src_account: hex::encode(&source[32..]),
        tx_hash: hex::encode([!at; 32]),
        lt: "1".into(),
        time: 0,
        // Another position than that of the transaction's first event.
        seq: 7,
        kind: "EXTERNAL".into(),
        event_class: if COMMON_OUT.contains(&name) {
            "1300".into()
        } else {
            method_id(name).to_string()
        },
        event_name: name.into(),
        topics: vec![hex::encode(source)],
        fields: fields
            .iter()
            .map(|(n, k, v)| EventField {
                name: n.clone(),
                kind: (*k).into(),
                value: Some(v.clone()),
            })
            .collect(),
        parts: Vec::new(),
    }
}

/// Adds the part `name` with `fields` to `event`, the next event of its transaction.
pub fn part(event: &mut Event, name: &str, fields: &[(String, &str, String)]) {
    let source = hex::decode([&event.src_dapp_id[..], &event.src_account[..]].concat()).unwrap();
    let mut part = self::event(&source.try_into().unwrap(), name, fields, 0);
    (part.block_id, part.tx_hash) = (event.block_id.clone(), event.tx_hash.clone());
    (part.lt, part.time) = (event.lt.clone(), event.time);
    part.seq = event.seq + 1 + event.parts.len() as u32;
    event.parts.push(part);
}

/// Adds `value` as the numbered parts `name` to `event`, each with the fields `repeated`.
pub fn numbered(event: &mut Event, name: &str, value: &[u8], repeated: &[(String, &str, String)]) {
    let pieces: Vec<_> = value.chunks(326).collect();
    for (i, piece) in pieces.iter().enumerate() {
        let mut fields = repeated.to_vec();
        fields.push(data("data", piece));
        fields.push(num("part", i as u64 + 1));
        fields.push(num("parts", pieces.len() as u64));
        part(event, name, &fields);
    }
}

/// `event` with the field `name` set to `value`, in each of its parts that has the field if the
/// event itself has none.
pub fn with_field(event: &Event, name: &str, value: &str) -> Event {
    let mut event = event.clone();
    let mut set = 0;
    for event in
        std::iter::once(&mut event.fields).chain(event.parts.iter_mut().map(|p| &mut p.fields))
    {
        if let Some(field) = event.iter_mut().find(|f| f.name == name) {
            field.value = Some(value.to_owned());
            set += 1;
        }
    }
    assert_ne!(set, 0, "{name}");
    event
}

/// R2: the `deploy.daughter.ordered` of `order` at `contract` with its terms, as the call `body` of
/// the ordering wallet `wallet` gives them.
pub fn daughter_ordered(
    seller_key: &[u8; 32],
    contract: &[u8; 64],
    wallet: &[u8; 64],
    order: u64,
    body: &Value,
    at: u8,
) -> Event {
    let bytes = |name: &str| hex::decode(body[name].as_str().unwrap()).unwrap();
    let number = |name: &str| num(name, body[name].as_u64().unwrap());
    let fields = [
        address("lease", &bytes("lease").try_into().unwrap()),
        number("module_generation"),
        data("module_release_id", &bytes("module_release_id")),
        num("order", order),
        number("provider"),
        data("release_id", &bytes("release_id")),
        data("service", &bytes("service")),
        data("wallet", wallet),
    ];
    let mut ordered = event(contract, "deploy.daughter.ordered", &fields, at);
    let terms = [
        "authorization",
        "hosting_profile_sha256",
        "lease_init_hash",
        "lease_nonce",
        "lease_owner",
        "tenant_sha256",
    ];
    let mut terms = terms.map(|name| data(name, &bytes(name))).to_vec();
    terms.push(num("order", order));
    part(&mut ordered, "deploy.daughter.terms_v2", &terms);
    part(
        &mut ordered,
        "deploy.daughter.authority_v2",
        &[
            num("order", order),
            data("ordering_wallet_id", &bytes("ordering_wallet_id")),
            num(
                "seller_generation",
                body["seller_generation"].as_u64().unwrap(),
            ),
            data("seller_operational_key", seller_key),
            data("seller_wallet_id", &bytes("seller_wallet_id")),
        ],
    );
    ordered
}

/// The deploy of the Sandbox order of `terms` with `nonce`, its `avm.account.init`, and its
/// `tee.sandbox.order_created` with the Terms, both of the transaction `at`.
pub fn sandbox_order(
    release: &NetworkRelease,
    terms: &Terms,
    nonce: &[u8; 32],
    at: u8,
) -> ([u8; 64], [Event; 2]) {
    let funding = funding_wallet();
    let init = sandbox_records::OrderInitV2 {
        funding_wallet: funding,
        order: OrderInit {
            network: release.network,
            market_package_vector: release.market_package_vector,
            terms: terms.clone(),
        },
    };
    let hash = sandbox_records::crypto::blake3(&init.to_canonical());
    let (package, owner) = (&release.order_package, &terms.customer_pubkey);
    let order = sbc3::order_address(package, owner, nonce, &hash);
    let deploy = [
        data("init_data_hash", &hash),
        data("owner", owner),
        data("package", package),
        data("salt", &sbc3::order_salt(nonce)),
        data("selected_code", &release.order_selected_code_id),
    ];
    let rent = terms.rent().unwrap().to_string();
    let fields = [
        ("rent".to_owned(), "u128", rent),
        data("terms_sha256", &terms.sha256()),
    ];
    let mut created = event(&order, "tee.sandbox.order_created", &fields, at);
    created.topics.push(hex::encode(package));
    numbered(
        &mut created,
        "tee.sandbox.order_init",
        &init.to_canonical(),
        &[],
    );
    (
        order,
        [event(&order, "avm.account.init", &deploy, at), created],
    )
}

/// The `tee.sandbox.lease_delivered` of `order` that took `carrier` from `seller` for the lease
/// from `lease.0` to `lease.1`.
/// S2: the `lease_closed` of `order` with its bill `closed`.
pub fn sandbox_closed(order: &[u8; 64], closed: &SandboxClosed, at: u8) -> Event {
    let amount = |name: &str, v: u128| (name.to_owned(), "u128", v.to_string());
    let fields = [
        num("closed_at", closed.closed_at),
        num("delivered", closed.delivered.into()),
        num("ends_at", closed.ends_at),
        amount("paid", closed.paid),
        amount("refund", closed.refund),
        amount("rent_refund", closed.rent_refund),
        num("starts_at", closed.starts_at),
    ];
    event(order, "tee.sandbox.lease_closed", &fields, at)
}

pub fn sandbox_delivered(
    order: &[u8; 64],
    seller: &[u8; 64],
    carrier: &sbc3::Carrier,
    lease: (u64, u64),
    rent: u128,
    at: u8,
) -> Event {
    let delivery = carrier.delivery.unwrap();
    let fields = [
        data("data_sha256", &sandbox_records::crypto::sha256(delivery)),
        num("ends_at", lease.1),
        ("rent".to_owned(), "u128", rent.to_string()),
        address("seller_wallet", seller),
        num("starts_at", lease.0),
    ];
    let mut delivered = event(order, "tee.sandbox.lease_delivered", &fields, at);
    let stamped = [data("carrier", &carrier.stamped())];
    part(&mut delivered, "tee.sandbox.delivery_carrier", &stamped);
    numbered(&mut delivered, "tee.sandbox.delivery", delivery, &[]);
    delivered
}

/// G12: one ABI bytes value of a JSON object.
pub fn abi(v: &Value) -> Vec<u8> {
    let content = serde_json::to_vec(v).unwrap();
    [&(content.len() as u32).to_le_bytes()[..], &content].concat()
}

/// K3 `add_daughter` of `release_id` (C11.6), without its `tee.daughter_release.body`.
pub fn daughter_admitted(
    k3: &[u8; 64],
    release_id: &[u8; 32],
    manifest_sha256: &[u8; 32],
    platform: &str,
    vlek: Option<[u8; 32]>,
) -> Event {
    let mut fields = vec![
        data("manifest_sha256", manifest_sha256),
        data("platform", platform.as_bytes()),
        data("release_id", release_id),
    ];
    if let Some(v) = vlek {
        fields.push(data("vlek_miner_release", &v));
    }
    event(k3, "tee.daughter_release.admitted", &fields, 1)
}

/// K3 `retire_daughter` of `release_id` (C11.6).
pub fn daughter_retiring(k3: &[u8; 64], release_id: &[u8; 32], retire_at: u64) -> Event {
    let fields = [data("release_id", release_id), num("retire_at", retire_at)];
    event(k3, "tee.daughter_release.retiring", &fields, 2)
}

/// K3: the admission of an SNP miner release `miner` with `csp_ids` (K3, V2).
pub fn miner_release(k3: &[u8; 64], miner: &[u8; 32], csp_ids: &[&str]) -> Event {
    release_admitted(k3, miner, "snp", b"{}", csp_ids, 4)
}

/// K3: `tee.release.admitted` of `release_id` on `platform` with its body.
pub fn release_admitted(
    k3: &[u8; 64],
    release_id: &[u8; 32],
    platform: &str,
    measurements: &[u8],
    csp_ids: &[&str],
    at: u8,
) -> Event {
    let fields = [
        num("admission", 1),
        data(
            "measurements_sha256",
            &sandbox_records::crypto::sha256(measurements),
        ),
        data("platform", platform.as_bytes()),
        data("release_id", release_id),
    ];
    let mut e = event(k3, "tee.release.admitted", &fields, at);
    let body = format!(
        r#"{{"csp_ids":{},"measurements":{},"module":{},"release_id":"{}"}}"#,
        json!(csp_ids),
        std::str::from_utf8(measurements).unwrap(),
        platform == "nitro",
        hex::encode(release_id)
    );
    numbered(&mut e, "tee.release.body", body.as_bytes(), &[]);
    e
}

/// K3 `retire` of a miner release (K3).
pub fn miner_retiring(k3: &[u8; 64], miner: &[u8; 32], retire_at: u64) -> Event {
    let fields = [data("release_id", miner), num("retire_at", retire_at)];
    event(k3, "tee.release.retiring", &fields, 5)
}

/// K4: a `tee.policy` change announced by `verifier`.
pub fn policy(verifier: &[u8; 64], scope: &str, effective_at: u64, critical: bool) -> Event {
    let fields = [
        data("critical", &[u8::from(critical)]),
        num("effective_at", effective_at),
        data("scope", scope.as_bytes()),
    ];
    event(verifier, "tee.policy", &fields, 6)
}

/// The transaction LT of the next fixture selection: each is a later transaction of its verifier
/// than its Init (LT 1) and than the fixture selections made before it.
static SELECTION_LT: AtomicU64 = AtomicU64::new(2);

/// K4: a successful native code selection that `verifier` announced.
pub fn code_selected(
    verifier: &[u8; 64],
    selected_code_id: &[u8; 32],
    code_hash: &[u8; 32],
) -> Event {
    let fields = [
        data("code_hash", code_hash),
        data("selected_code_id", selected_code_id),
    ];
    let mut e = event(verifier, "tee.code.selected", &fields, 9);
    e.lt = SELECTION_LT.fetch_add(1, Ordering::Relaxed).to_string();
    e
}

/// K4: a verifier executable whose admitted static data holds exactly one `tee.policy.v1` record of
/// `scope`, `effective_at` and `critical`, and its BLAKE3 code hash.
pub fn policy_wasm(scope: &str, effective_at: u64, critical: bool) -> (Vec<u8>, [u8; 32]) {
    rules_wasm(scope, effective_at, critical, json!({}), json!({}))
}

/// K4: as `policy_wasm`, with the `previous` and `current` rules of the record.
pub fn rules_wasm(
    scope: &str,
    effective_at: u64,
    critical: bool,
    previous: Value,
    current: Value,
) -> (Vec<u8>, [u8; 32]) {
    let mut opening = json!({"critical": critical, "current": current,
        "effective_at": effective_at.to_string(), "previous": previous, "scope": scope});
    opening.sort_all_objects();
    let json = opening.to_string();
    let mut segment = b"tee.policy.v1\0".to_vec();
    segment.extend((json.len() as u32).to_le_bytes());
    segment.extend(json.as_bytes());
    // One active data segment of memory 0 at the offset `i32.const 0`.
    let mut data = vec![1, 0, 0x41, 0, 0x0b];
    leb128(&mut data, segment.len());
    data.extend(&segment);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.push(11);
    leb128(&mut wasm, data.len());
    wasm.extend(&data);
    let code_hash = tee_market_api::blake3::hash(&wasm);
    (wasm, code_hash)
}

fn leb128(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// X12: the initial selection of `verifier`, the VM-generated `avm.account.init` of its deploy with
/// `selected_code_id` and the code `code_hash`.
pub fn account_init(
    verifier: &[u8; 64],
    selected_code_id: &[u8; 32],
    code_hash: &[u8; 32],
) -> Event {
    let package = tee_market_api::k1::child_code(code_hash, &[0; 32]).package_id;
    let fields = [
        data("package", &package),
        data("selected_code", selected_code_id),
    ];
    event(verifier, "avm.account.init", &fields, 3)
}

/// W3: the verified registration of the module `key` of `operator` with its `wallet`: the Nitro
/// verifier's `tee.verified` and the wallet's `tee.module.active`.
pub fn module_registered(
    nitro: &[u8; 64],
    operator: &[u8; 32],
    wallet: &[u8; 64],
    key: &[u8; 32],
    release_id: &[u8; 32],
) -> [Event; 3] {
    let verified = event(
        nitro,
        "tee.verified",
        &[
            num("expires_at", 90_000),
            data("hw_identity", &[]),
            data("miner_pubkey", key),
            data("operator", operator),
            data("wallet", wallet),
        ],
        3,
    );
    let active = event(
        wallet,
        "tee.module.active_v2",
        &[
            num("generation", 1),
            data("wallet_id", &module_id(key)),
            data("module_pubkey", key),
            num("nitro_epoch", 0),
            data("operator", operator),
            data("release_id", release_id),
        ],
        3,
    );
    [verified, authority(wallet, key), active]
}

/// X3: the hosting profile digest every fixture R2 order freezes.
pub const HOSTING_PROFILE: [u8; 32] = [0x9d; 32];

/// One module daughter delivery as the contracts record it (C15.7, C11.6, C10.2, W6).
pub struct ModuleDelivery {
    pub release: NetworkRelease,
    pub ordering_wallet_id: [u8; 32],
    pub operator: [u8; 32],
    pub code_store: [u8; 64],
    pub nitro: [u8; 64],
    pub order_contract: [u8; 64],
    pub ordering: SigningKey,
    pub ordering_wallet: [u8; 64],
    pub module: SigningKey,
    pub order: u64,
    pub provider: u16,
    pub release_id: [u8; 32],
    pub module_release_id: [u8; 32],
    pub generation: u64,
    pub lease: [u8; 64],
    pub seller_wallet_id: [u8; 32],
    pub machine_id_sha256: [u8; 32],
    pub hw_identity: [u8; 32],
    /// W4: the Nitro epoch of the submitting registration.
    pub nitro_epoch: u64,
    /// The time of the delivery; a recheck is `mode` later.
    pub deployed_at: u64,
}

impl ModuleDelivery {
    /// The signed TDA2 answer (T C6.1) of `mode` for `boot_sha256`.
    pub fn tda2(&self, mode: u8, original: [u8; 32], boot_sha256: [u8; 32]) -> Vec<u8> {
        self.tda2_at(mode, original, boot_sha256, &[0x62; 66])
    }

    /// `tda2` with the address box `address`.
    pub fn tda2_at(
        &self,
        mode: u8,
        original: [u8; 32],
        boot_sha256: [u8; 32],
        address: &[u8],
    ) -> Vec<u8> {
        let mut a = b"TDA2".to_vec();
        a.extend_from_slice(&self.module.verifying_key().to_bytes());
        a.extend_from_slice(&self.module_release_id);
        a.extend_from_slice(&self.ordering_wallet);
        a.extend_from_slice(&self.order.to_be_bytes());
        a.extend_from_slice(&1u32.to_be_bytes());
        a.extend_from_slice(&self.order_contract);
        a.extend_from_slice(&self.provider.to_be_bytes());
        a.extend_from_slice(&self.release_id);
        a.extend_from_slice(&self.generation.to_be_bytes());
        a.push(mode);
        a.extend_from_slice(&original);
        a.extend_from_slice(&boot_sha256);
        // One deletion failure of an earlier attempt, success, the certificate, the identifiers.
        a.extend_from_slice(&[1, 0, 2, b'4', b'2', 0]);
        let mut provider = [0; 16];
        provider[..5].copy_from_slice(b"vpsbg");
        let certificate = DeployCertFields {
            module_pubkey: self.module.verifying_key().to_bytes(),
            module_release_id: self.module_release_id,
            provider,
            machine_id_sha256: self.machine_id_sha256,
            hw_identity: self.hw_identity,
            deployed_at: self.deployed_at + u64::from(mode),
        }
        .preimage();
        a.extend_from_slice(&certificate);
        let digest = sandbox_records::crypto::sha256(&certificate);
        a.extend_from_slice(&self.module.sign(&digest).to_bytes());
        for value in [&b"machine-1"[..], address, b"image-1"] {
            a.push(value.len() as u8);
            a.extend_from_slice(value);
        }
        a
    }

    /// V12: adds the signed `answer` as the `deploy.answer` parts of `event` with the registration of
    /// the submitting wallet (W4).
    fn submitted(&self, event: &mut Event, answer: &[u8]) {
        let digest = sandbox_records::crypto::sha256(answer);
        let id = module_id(&self.module.verifying_key().to_bytes());
        let shared =
            sbc3::shared(&self.release.network, &self.release.market_package_vector).unwrap();
        let preimage = tee_market_api::module_identity::preimage(
            tee_market_api::module_identity::ANSWER,
            &shared,
            &id,
            1,
            &digest,
        );
        let signed = [
            answer,
            &self
                .module
                .sign(&sandbox_records::crypto::sha256(&preimage))
                .to_bytes(),
        ]
        .concat();
        let registration = [
            data("module_release_id", &self.module_release_id),
            num("nitro_epoch", self.nitro_epoch),
            data("operator", &self.operator),
            data("module_wallet_id", &id),
            num("generation", 1),
        ];
        numbered(event, "deploy.answer_v2", &signed, &registration);
    }

    /// V12: `deploy.result` of the successful mode 0 `answer` at the Nitro verifier contract.
    pub fn answered(&self, answer: &[u8], at: u8) -> Event {
        let mut e = event(
            &self.nitro,
            "deploy.result",
            &[
                data("answer_sha256", &sandbox_records::crypto::sha256(answer)),
                num("attempt", 1),
                data("code", &[0; 32]),
                data("failed_ids", &[0; 4]),
                data("image_id_sha256", &[0x55; 32]),
                num("kind", 0),
                data("machine_id_sha256", &self.machine_id_sha256),
                data("operator", &self.operator),
                num("order", self.order),
                num("step", 4),
                data("wallet", &self.ordering_wallet),
            ],
            at,
        );
        e.lt = u64::from(at).to_string();
        self.submitted(&mut e, answer);
        e
    }

    /// R2: `deploy.daughter.ordered` with its terms.
    pub fn ordered(&self) -> Event {
        let fields = [
            address("lease", &self.lease),
            num("module_generation", self.generation),
            data("module_release_id", &self.module_release_id),
            num("order", self.order),
            num("provider", self.provider.into()),
            data("release_id", &self.release_id),
            data("service", &[0x44; 64]),
            data("wallet", &self.ordering_wallet),
        ];
        let mut e = event(&self.order_contract, "deploy.daughter.ordered", &fields, 10);
        let terms = [
            data("authorization", &[0; 64]),
            data("hosting_profile_sha256", &HOSTING_PROFILE),
            data("lease_init_hash", &[0x45; 32]),
            data("lease_nonce", &[0x46; 32]),
            data("lease_owner", &[0x47; 32]),
            num("order", self.order),
            data("tenant_sha256", &[0x48; 32]),
        ];
        part(&mut e, "deploy.daughter.terms_v2", &terms);
        part(
            &mut e,
            "deploy.daughter.authority_v2",
            &[
                num("order", self.order),
                data("ordering_wallet_id", &self.ordering_wallet_id),
                num("seller_generation", 1),
                data(
                    "seller_operational_key",
                    &self.ordering.verifying_key().to_bytes(),
                ),
                data("seller_wallet_id", &self.seller_wallet_id),
            ],
        );
        e
    }

    /// The delivery fields that R7 and K3 both record.
    fn delivery(&self) -> Vec<(String, &'static str, String)> {
        vec![
            data("image_id_sha256", &[0x55; 32]),
            data("machine_id_sha256", &self.machine_id_sha256),
            num("module_generation", self.generation),
            data("module_release_id", &self.module_release_id),
            num("order", self.order),
            data("submitting_release_id", &self.module_release_id),
        ]
    }

    /// R7: `deploy.daughter.recorded` of `answer_sha256`.
    pub fn recorded(&self, answer_sha256: &[u8; 32]) -> Event {
        let mut fields = self.delivery();
        fields.push(data("delivery_answer_sha256", answer_sha256));
        event(
            &self.order_contract,
            "deploy.daughter.recorded",
            &fields,
            11,
        )
    }

    /// K3: `deploy.daughter.delivered` of `answer_sha256`.
    pub fn certified(&self, answer_sha256: &[u8; 32]) -> Event {
        let mut fields = self.delivery();
        fields.push(data("answer_sha256", answer_sha256));
        fields.push(address("order_contract", &self.order_contract));
        event(&self.code_store, "deploy.daughter.delivered", &fields, 12)
    }

    /// V12: `deploy.daughter.rechecked` of the successful mode 1 `answer` at the Nitro verifier
    /// contract.
    pub fn rechecked(&self, answer: &[u8], at: u8) -> Event {
        let digest = sandbox_records::crypto::sha256(answer);
        let fields = [data("answer_sha256", &digest)];
        let mut e = event(&self.nitro, "deploy.daughter.rechecked", &fields, at);
        e.lt = u64::from(at).to_string();
        self.submitted(&mut e, answer);
        e
    }

    /// The whole original delivery of `boot_sha256`: R7 events, K3 events and V12 events.
    pub fn delivered(&self, boot_sha256: [u8; 32]) -> (Vec<Event>, Vec<Event>, Vec<Event>) {
        let answer = self.tda2(0, [0; 32], boot_sha256);
        let digest = sandbox_records::crypto::sha256(&answer);
        (
            vec![self.ordered(), self.recorded(&digest)],
            vec![self.certified(&digest)],
            vec![self.answered(&answer, 13)],
        )
    }
}

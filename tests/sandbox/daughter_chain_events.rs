//! Proved-event doubles of the daughter chain facts (K3, R7, W6, V12, K4) for tests: each event
//! carries the exact name, class, source topic and fields, in the AVM's ascending name order, that
//! the contracts emit, with the inbound message of its transaction. They stand for `NetworkChain::proved_events` results.
#![allow(
    dead_code,
    reason = "shared by the seller and client tests, each using a part"
)]

use super::method_id;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use tee_event_proof::{Event, EventField, Inbound};
use tee_market_api::{AddArgs, DeployCertFields, Encode, MinerRelease, Release};

pub type Proved = (Event, Inbound);

pub fn data(name: &str, bytes: &[u8]) -> (String, &'static str, String) {
    (name.to_owned(), "data", hex::encode(bytes))
}

pub fn num(name: &str, v: u64) -> (String, &'static str, String) {
    (name.to_owned(), "u64", v.to_string())
}

fn split(a: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    (a[..32].try_into().unwrap(), a[32..].try_into().unwrap())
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
        seq: 0,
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
    }
}

/// An ordinary internal message `method` from `source` to `destination`.
pub fn internal(source: &[u8; 64], destination: &[u8; 64], method: &str, body: Vec<u8>) -> Inbound {
    Inbound {
        hash: [0xab; 32],
        source: Some(split(source)),
        destination: split(destination),
        signer: None,
        method_id: method_id(method),
        deploy: false,
        body,
        // A block-log position other than the per-execution `seq` 0 of the event doubles.
        event_index: 7,
    }
}

/// G12: one ABI bytes value of a JSON object.
pub fn abi(v: &Value) -> Vec<u8> {
    let content = serde_json::to_vec(v).unwrap();
    [&(content.len() as u32).to_le_bytes()[..], &content].concat()
}

/// K3 `add_daughter` of `release_id` (C11.6).
pub fn daughter_admitted(
    k3: &[u8; 64],
    release_id: &[u8; 32],
    manifest_sha256: &[u8; 32],
    platform: &str,
    vlek: Option<[u8; 32]>,
) -> Proved {
    let mut fields = vec![
        data("manifest_sha256", manifest_sha256),
        data("platform", platform.as_bytes()),
        data("release_id", release_id),
    ];
    if let Some(v) = vlek {
        fields.push(data("vlek_miner_release", &v));
    }
    let e = event(k3, "tee.daughter_release.admitted", &fields, 1);
    (
        e,
        internal(&[0; 64], k3, "code_store.add_daughter", Vec::new()),
    )
}

/// K3 `retire_daughter` of `release_id` (C11.6).
pub fn daughter_retiring(k3: &[u8; 64], release_id: &[u8; 32], retire_at: u64) -> Proved {
    let fields = [data("release_id", release_id), num("retire_at", retire_at)];
    let e = event(k3, "tee.daughter_release.retiring", &fields, 2);
    (
        e,
        internal(&[0; 64], k3, "code_store.retire_daughter", Vec::new()),
    )
}

/// K3 `add` of an SNP miner release `miner` with `csp_ids`, and its admission (K3, V2).
pub fn miner_release(k3: &[u8; 64], miner: &[u8; 32], csp_ids: &[&str]) -> Vec<Proved> {
    let add = AddArgs {
        snapshot_hash: [0x21; 32],
        module: Release {
            release_id: [0x22; 32],
            measurements: b"{}".to_vec(),
        },
        miner_releases: vec![MinerRelease {
            platform: tee_market_api::platform::SNP,
            release: Release {
                release_id: *miner,
                measurements: b"{}".to_vec(),
            },
        }],
        csp_ids: serde_json::to_vec(csp_ids).unwrap(),
        adapter_digests: Vec::new(),
    };
    let added = event(
        k3,
        "tee.release.added",
        &[
            data("module_release_id", &[0x22; 32]),
            data("snapshot_hash", &[0x21; 32]),
        ],
        3,
    );
    let admitted = event(
        k3,
        "tee.release.admitted",
        &[
            data("measurements_sha256", &[0x23; 32]),
            data("platform", b"snp"),
            data("release_id", miner),
        ],
        4,
    );
    vec![
        (
            added,
            internal(&[0; 64], k3, "code_store.add", add.to_body()),
        ),
        (admitted, internal(k3, k3, "code_store.add", vec![0; 4])),
    ]
}

/// K3 `retire` of a miner release (K3).
pub fn miner_retiring(k3: &[u8; 64], miner: &[u8; 32], retire_at: u64) -> Proved {
    let fields = [data("release_id", miner), num("retire_at", retire_at)];
    let e = event(k3, "tee.release.retiring", &fields, 5);
    (e, internal(&[0; 64], k3, "code_store.retire", Vec::new()))
}

/// K4: a `tee.policy` change announced by `verifier`.
pub fn policy(verifier: &[u8; 64], scope: &str, effective_at: u64, critical: bool) -> Proved {
    let fields = [
        data("critical", &[u8::from(critical)]),
        num("effective_at", effective_at),
        data("scope", scope.as_bytes()),
    ];
    let e = event(verifier, "tee.policy", &fields, 6);
    (
        e,
        internal(&[0; 64], verifier, "tee.policy_announce", Vec::new()),
    )
}

/// The transaction LT of the next fixture selection: each is a later transaction of its verifier
/// than its Init (LT 1) and than the fixture selections made before it.
static SELECTION_LT: AtomicU64 = AtomicU64::new(2);

/// K4: a successful native code selection that `verifier` announced.
pub fn code_selected(
    verifier: &[u8; 64],
    selected_code_id: &[u8; 32],
    code_hash: &[u8; 32],
) -> Proved {
    let fields = [
        data("code_hash", code_hash),
        data("selected_code_id", selected_code_id),
    ];
    let mut e = event(verifier, "tee.code.selected", &fields, 9);
    e.lt = SELECTION_LT.fetch_add(1, Ordering::Relaxed).to_string();
    (e, internal(&[0; 64], verifier, "code_upgrade", Vec::new()))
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

/// X12: the initial selection of `verifier`, the VM-generated `avm.account.init` of its
/// deploy, whose linked input is the deploy body (288-byte `ACDP` header, no sections) of
/// `selected_code_id` and `code_hash`.
pub fn account_init(
    verifier: &[u8; 64],
    selected_code_id: &[u8; 32],
    code_hash: &[u8; 32],
) -> Proved {
    let mut body = b"ACDP".to_vec();
    body.resize(288, 0);
    body[8..40].copy_from_slice(selected_code_id);
    body[72..104].copy_from_slice(code_hash);
    let e = event(
        verifier,
        "avm.account.init",
        &[data("selected_code", selected_code_id)],
        3,
    );
    let mut deploy = internal(&[0; 64], verifier, "deploy", body);
    deploy.deploy = true;
    (e, deploy)
}

/// X3: the hosting profile digest every fixture R2 order freezes.
pub const HOSTING_PROFILE: [u8; 32] = [0x9d; 32];

/// One module daughter delivery as the contracts record it (C15.7, C11.6, C10.2, W6).
pub struct ModuleDelivery {
    pub operator: [u8; 32],
    /// The K1 wallet of the module key.
    pub module_wallet: [u8; 64],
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
    pub seller_pubkey: [u8; 32],
    pub machine_id_sha256: [u8; 32],
    pub hw_identity: [u8; 32],
    /// The time of the delivery; a recheck is `mode` later.
    pub deployed_at: u64,
}

impl ModuleDelivery {
    /// The signed TDA2 answer (T C6.1) of `mode` for `boot_sha256`.
    pub fn tda2(&self, mode: u8, original: [u8; 32], boot_sha256: [u8; 32]) -> Vec<u8> {
        self.tda2_at(mode, original, boot_sha256, "203.0.113.9")
    }

    /// `tda2` of the machine at `address`.
    pub fn tda2_at(
        &self,
        mode: u8,
        original: [u8; 32],
        boot_sha256: [u8; 32],
        address: &str,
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
        for text in ["machine-1", address, "image-1"] {
            a.push(text.len() as u8);
            a.extend_from_slice(text.as_bytes());
        }
        a
    }

    /// W4, V12: the module wallet's `tee.deploy_answer` with its registration over the first 72
    /// bytes and the signed `answer`.
    fn submitted(&self, answer: &[u8]) -> Inbound {
        let digest = sandbox_records::crypto::sha256(answer);
        let mut body = [self.operator, self.module_release_id].concat();
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend(abi(&json!({
            "answer": hex::encode(answer),
            "answer_sig": hex::encode(self.module.sign(&digest).to_bytes()),
        })));
        internal(&self.module_wallet, &self.nitro, "tee.deploy_answer", body)
    }

    /// V12: `deploy.result` of the successful mode 0 `answer` at the Nitro verifier contract.
    pub fn answered(&self, answer: &[u8], at: u8) -> Proved {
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
        (e, self.submitted(answer))
    }

    /// R2: `deploy.daughter.ordered` with its input from the ordering wallet.
    pub fn ordered(&self) -> Proved {
        let e = event(
            &self.order_contract,
            "deploy.daughter.ordered",
            &[
                num("module_generation", self.generation),
                data("module_release_id", &self.module_release_id),
                num("order", self.order),
                num("provider", self.provider.into()),
                data("release_id", &self.release_id),
                data("service", &[0x44; 64]),
                data("wallet", &self.ordering_wallet),
            ],
            10,
        );
        let body = abi(&json!({
            "provider": self.provider,
            "hosting_profile_sha256": hex::encode(HOSTING_PROFILE),
            "lease": hex::encode(self.lease),
            "seller_pubkey": hex::encode(self.seller_pubkey),
            "ordering_pubkey": hex::encode(self.ordering.verifying_key().to_bytes()),
        }));
        let i = internal(
            &self.ordering_wallet,
            &self.order_contract,
            "miner.order.order",
            body,
        );
        (e, i)
    }

    /// R7: `deploy.daughter.recorded` of `answer_sha256`.
    pub fn recorded(&self, answer_sha256: &[u8; 32]) -> Proved {
        let e = event(
            &self.order_contract,
            "deploy.daughter.recorded",
            &[
                data("delivery_answer_sha256", answer_sha256),
                num("order", self.order),
            ],
            11,
        );
        let mut notice: Value =
            serde_json::from_slice(&self.certified(answer_sha256).1.body[4..]).unwrap();
        notice.as_object_mut().unwrap().remove("order_contract");
        let i = internal(
            &self.code_store,
            &self.order_contract,
            "miner.order.daughter_delivered",
            abi(&notice),
        );
        (e, i)
    }

    /// K3: `deploy.daughter.delivered` with the Nitro notification of `answer_sha256`.
    pub fn certified(&self, answer_sha256: &[u8; 32]) -> Proved {
        let e = event(
            &self.code_store,
            "deploy.daughter.delivered",
            &[data("answer_sha256", answer_sha256)],
            12,
        );
        let body = abi(&json!({
            "order_contract": hex::encode(self.order_contract),
            "order": self.order,
            "wallet": hex::encode(self.ordering_wallet),
            "provider": self.provider,
            "release_id": hex::encode(self.release_id),
            "machine_id_sha256": hex::encode(self.machine_id_sha256),
            "image_id_sha256": hex::encode([0x55; 32]),
            "delivery_answer_sha256": hex::encode(answer_sha256),
            "module_release_id": hex::encode(self.module_release_id),
            "module_generation": self.generation,
            "submitting_release_id": hex::encode(self.module_release_id),
        }));
        let i = internal(
            &self.nitro,
            &self.code_store,
            "miner.order.daughter_delivered",
            body,
        );
        (e, i)
    }

    /// V12: `deploy.daughter.rechecked` of the successful mode 1 `answer` at the Nitro verifier
    /// contract.
    pub fn rechecked(&self, answer: &[u8], at: u8) -> Proved {
        let digest = sandbox_records::crypto::sha256(answer);
        let fields = [data("answer_sha256", &digest)];
        let mut e = event(&self.nitro, "deploy.daughter.rechecked", &fields, at);
        e.lt = u64::from(at).to_string();
        (e, self.submitted(answer))
    }

    /// The whole original delivery of `boot_sha256`: R7 events, K3 events and V12 events.
    pub fn delivered(&self, boot_sha256: [u8; 32]) -> (Vec<Proved>, Vec<Proved>, Vec<Proved>) {
        let answer = self.tda2(0, [0; 32], boot_sha256);
        let digest = sandbox_records::crypto::sha256(&answer);
        (
            vec![self.ordered(), self.recorded(&digest)],
            vec![self.certified(&digest)],
            vec![self.answered(&answer, 13)],
        )
    }
}

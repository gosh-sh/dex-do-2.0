#![allow(dead_code)]
pub(crate) mod stand;

use avm_contract_sdk::{
    decode_message_input, encode_event_fields, AccountAddress, Contract, EventField, EventKind,
    EventValue, MessageOutput, StateUpdate,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_verifier as verifier;
use tee_verifier_contract::TeeVerifier;
#[cfg(feature = "snp")]
#[path = "../../../../tests/tee-verifier/fixtures/synthetic-https-v2/snp.rs"]
pub mod synthetic;

/// The GOSH DApp: its id is the GOSH multisig's account id (K1).
pub const DAPP: [u8; 32] = [0x21; 32];
pub const OWNER: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [0x21; 32],
};
pub const WALLET: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [0x23; 32],
};
pub const OTHER: AccountAddress = AccountAddress {
    dapp_id: DAPP,
    account_id: [0x24; 32],
};
pub const NOW: u32 = 1_800_000_000;
pub const RAND: [u8; 32] = [0x31; 32];
pub const RELEASE: [u8; 32] = [0xab; 32];

pub fn address_bytes(a: AccountAddress) -> Vec<u8> {
    [a.dapp_id.as_slice(), a.account_id.as_slice()].concat()
}
pub fn address(a: AccountAddress) -> Value {
    json!({"dapp_id":hex::encode(a.dapp_id),"account_id":hex::encode(a.account_id)})
}
pub fn method(name: &str) -> u64 {
    u64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .unwrap(),
    )
}
pub fn abi(bytes: &[u8]) -> Vec<u8> {
    [(bytes.len() as u32).to_le_bytes().as_slice(), bytes].concat()
}
/// K1: the package ids in the order of their names.
pub const PACKAGES: [&str; 10] = [
    "book",
    "boosts",
    "code_store",
    "miner_order",
    "mining_root",
    "parameters",
    "tee_verifier_nitro",
    "tee_verifier_snp",
    "tee_verifier_tdx",
    "wallet",
];
pub fn package_ids() -> [u8; 320] {
    std::array::from_fn(|i| 0x41 + (i / 32) as u8)
}
/// The account in the GOSH DApp of `package`, which GOSH owns.
pub fn k1(package: &str, salt: &[u8]) -> AccountAddress {
    let i = PACKAGES.iter().position(|name| *name == package).unwrap();
    let mut data = b"AVM_ACCOUNT_ID".to_vec();
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&package_ids()[32 * i..32 * (i + 1)]);
    data.extend_from_slice(&OWNER.account_id);
    data.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    data.extend_from_slice(salt);
    data.extend_from_slice(blake3::hash(&package_ids()).as_bytes());
    AccountAddress {
        dapp_id: DAPP,
        account_id: *blake3::hash(&data).as_bytes(),
    }
}
pub fn store() -> AccountAddress {
    k1("code_store", b"code_store")
}
pub fn shared(platform: &str) -> AccountAddress {
    k1(
        &format!("tee_verifier_{platform}"),
        format!("tee.verifier.{platform}").as_bytes(),
    )
}
pub fn platform() -> &'static str {
    if cfg!(feature = "snp") {
        "snp"
    } else if cfg!(feature = "tdx") {
        "tdx"
    } else {
        "nitro"
    }
}
pub fn destination() -> AccountAddress {
    shared(platform())
}
pub fn wallet_address(key: &[u8; 32]) -> AccountAddress {
    let wallet = k1("wallet", key);
    // K1: a wallet lives in its own DApp, whose id is the wallet's account id.
    AccountAddress {
        dapp_id: wallet.account_id,
        account_id: wallet.account_id,
    }
}

/// SHELL the fixtures attach to every paid call: enough for any cache entry.
pub const PAID: u128 = 1_000_000_000_000_000_000;

/// The SHELL a fixture's call of `name` attaches.
pub fn value_of(name: &str) -> u128 {
    match name {
        "tee.challenge" | "tee.verify" | "tee.prepare_collateral" | "tee.deploy_answer" => PAID,
        _ => 0,
    }
}

pub fn frame(
    state: &[u8],
    sender: AccountAddress,
    name: &str,
    body: &[u8],
    now: u32,
    deploy: bool,
) -> Vec<u8> {
    frame_paying(state, sender, name, body, now, deploy, value_of(name))
}

pub fn frame_paying(
    state: &[u8],
    sender: AccountAddress,
    name: &str,
    body: &[u8],
    now: u32,
    deploy: bool,
    value: u128,
) -> Vec<u8> {
    let dest = destination();
    let mut wire = vec![0; 176];
    wire[1] = if deploy { 2 } else { 0 };
    wire[2..4].copy_from_slice(&1u16.to_le_bytes());
    wire[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    wire[8..16].copy_from_slice(&method(name).to_le_bytes());
    wire[32..40].copy_from_slice(&1u64.to_le_bytes());
    wire[40..44].copy_from_slice(&now.to_le_bytes());
    wire[48..112].copy_from_slice(&address_bytes(sender));
    wire[112..176].copy_from_slice(&address_bytes(dest));
    wire.extend_from_slice(&2u32.to_le_bytes());
    wire.extend_from_slice(&value.to_le_bytes());
    wire.extend_from_slice(body);
    let mut frame = b"ACMI".to_vec();
    frame.extend_from_slice(&2u64.to_le_bytes());
    frame.extend_from_slice(&now.to_le_bytes());
    frame.extend_from_slice(&1u32.to_le_bytes());
    frame.extend_from_slice(&RAND);
    frame.extend_from_slice(&[0; 8]);
    frame.extend_from_slice(&address_bytes(sender));
    frame.extend_from_slice(&[0; 32]);
    frame.extend_from_slice(&address_bytes(dest));
    frame.extend_from_slice(&[0x41; 32]);
    frame.extend_from_slice(&[0; 8]);
    frame.extend_from_slice(&1u16.to_le_bytes());
    frame.extend_from_slice(&2u32.to_le_bytes());
    frame.extend_from_slice(&10_000u128.to_le_bytes());
    frame.extend_from_slice(&abi(state));
    frame.extend_from_slice(&abi(&wire));
    frame.extend_from_slice(&4u32.to_le_bytes());
    frame.extend_from_slice(&[0; 4]);
    decode_message_input(&frame).expect("canonical SDK frame");
    frame
}
/// The frame of an external message with `method_id` and `body` from the key
/// `sender.account_id`.
pub fn external_frame(
    state: &[u8],
    sender: AccountAddress,
    method_id: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut bytes = frame(state, sender, "", body, NOW, false);
    let wire_offset = 290 + state.len();
    let mut wire = vec![0; 192];
    wire[0] = 1;
    wire[1] = 1;
    wire[2..4].copy_from_slice(&1u16.to_le_bytes());
    wire[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    wire[8..16].copy_from_slice(&method_id.to_le_bytes());
    wire[32..40].copy_from_slice(&1u64.to_le_bytes());
    wire[40..44].copy_from_slice(&NOW.to_le_bytes());
    wire[44..48].copy_from_slice(&(NOW + 3600).to_le_bytes());
    wire[48..112].copy_from_slice(&address_bytes(destination()));
    wire[112..144].copy_from_slice(&sender.account_id);
    wire[144..146].copy_from_slice(&64u16.to_le_bytes());
    wire.extend_from_slice(&2u32.to_le_bytes());
    wire.extend_from_slice(&0u128.to_le_bytes());
    wire.extend_from_slice(body);
    wire.extend_from_slice(&[0; 64]);
    bytes[52] = 1;
    bytes[60..124].fill(0);
    bytes[124..156].copy_from_slice(&sender.account_id);
    bytes.truncate(wire_offset - 4);
    bytes.extend_from_slice(&abi(&wire));
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    bytes
}
/// The same signature with `S` + L in place of `S`, where L is the order of the Ed25519 base
/// point: it satisfies the verification equation, but its scalar is not canonical (RFC 8032
/// §5.1.7), so `verify_strict` refuses it.
pub fn non_canonical(mut signature: [u8; 64]) -> [u8; 64] {
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0;
    for (byte, order) in signature[32..].iter_mut().zip(ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "S + L fits in 32 bytes because S < L");
    signature
}
/// A signature over `message` that plain Ed25519 verification accepts and `verify_strict`
/// refuses under an ordinary key: `R` is the identity point, which has small order, and `S` is
/// k * a for k = SHA-512(`R` || `A` || `message`) mod L and the key's scalar a, so [S]B - [k]A is
/// the identity. Only the holder of the key can make it.
pub fn identity_r(key: &ed25519_dalek::SigningKey, message: &[u8]) -> [u8; 64] {
    // The digest as a little-endian number modulo L, in the scalar type of `a`.
    fn reduce<S: From<u64> + std::ops::Add<Output = S> + std::ops::Mul<Output = S>>(
        digest: &[u8],
        _: &S,
    ) -> S {
        digest.iter().rev().fold(S::from(0), |k, byte| {
            k * S::from(256) + S::from(u64::from(*byte))
        })
    }
    let mut signature = [0; 64];
    signature[0] = 1;
    let digest = sha2::Sha512::new()
        .chain_update(&signature[..32])
        .chain_update(key.verifying_key().as_bytes())
        .chain_update(message)
        .finalize();
    let a = key.to_scalar();
    signature[32..].copy_from_slice(&(reduce(&digest, &a) * a).to_bytes());
    let public = key.verifying_key();
    let lax = ed25519_dalek::Signature::from_bytes(&signature);
    assert!(ed25519_dalek::Verifier::verify(&public, message, &lax).is_ok());
    assert!(public.verify_strict(message, &lax).is_err());
    signature
}
pub fn deployment(init: &[u8]) -> Vec<u8> {
    let mut body = vec![0; 288];
    body[..4].copy_from_slice(b"ACDP");
    body[40..72].copy_from_slice(&[0x42; 32]);
    body[136..168].copy_from_slice(&OWNER.account_id);
    body[268..272].copy_from_slice(&(init.len() as u32).to_le_bytes());
    body.extend_from_slice(init);
    frame(&[], WALLET, "", &body, NOW, true)
}
pub fn invoke(frame: &[u8], init: bool) -> MessageOutput {
    let input = decode_message_input(frame).unwrap();
    let required_mode = input.required_state_output_mode;
    let (output, output_len) = if stand::enabled() {
        stand::invoke(frame, init)
    } else {
        let output = if init {
            TeeVerifier::init(input)
        } else {
            TeeVerifier::process_message(input)
        };
        let encoded =
            avm_contract_sdk::encode_message_output(&output).expect("legal SDK output envelope");
        (output, encoded.len())
    };
    assert!(output_len <= 1_048_576, "normal SDK output limit");
    if output.status_code == 0 {
        assert_eq!(output.state_update.as_ref().unwrap().mode(), required_mode);
    }
    output
}
pub fn state(output: &MessageOutput) -> Vec<u8> {
    assert_eq!(output.status_code, 0, "successful transition: {output:?}");
    match output.state_update.as_ref().unwrap() {
        StateUpdate::FullReplace(v) => v.clone(),
        _ => panic!("full replacement requested"),
    }
}
pub struct Fixture {
    pub state: Vec<u8>,
    pub now: u32,
    pub patch: bool,
}
impl Fixture {
    pub fn new() -> Self {
        Self {
            state: state(&invoke(&deployment(&package_ids()), true)),
            now: NOW,
            patch: false,
        }
    }
    pub fn patched() -> Self {
        let mut f = Self::new();
        f.patch = true;
        f
    }
    pub fn raw(&mut self, sender: AccountAddress, name: &str, body: &[u8]) -> MessageOutput {
        self.raw_paying(sender, name, body, value_of(name))
    }
    pub fn raw_paying(
        &mut self,
        sender: AccountAddress,
        name: &str,
        body: &[u8],
        value: u128,
    ) -> MessageOutput {
        let mut input = frame_paying(&self.state, sender, name, body, self.now, false, value);
        input[252] = u8::from(self.patch);
        let result = invoke(&input, false);
        if result.status_code == 0 {
            self.state = apply_state(&self.state, &result);
        }
        assert!(
            self.state.len() <= 4_194_304,
            "serialized account data limit"
        );
        result
    }
    pub fn call(&mut self, sender: AccountAddress, name: &str, value: &Value) -> MessageOutput {
        self.raw(sender, name, &abi(&serde_json::to_vec(value).unwrap()))
    }
    /// V12: `deploy_answer` with the registration that the module's wallet writes in front of it.
    pub fn deploy_answer(
        &mut self,
        sender: AccountAddress,
        registration: &[u8],
        call: &Value,
    ) -> MessageOutput {
        let call = abi(&serde_json::to_vec(call).unwrap());
        self.raw(sender, "tee.deploy_answer", &[registration, &call].concat())
    }
    pub fn challenge(&mut self, sender: AccountAddress, counter: u64) -> [u8; 32] {
        let output = self.call(sender, "tee.challenge", &json!({}));
        let nonce = challenge_nonce(sender, counter);
        event(
            &output,
            "tee.challenge",
            vec![
                ("caller", EventValue::Data(address_bytes(sender))),
                ("nonce", EventValue::Data(nonce.to_vec())),
                ("expires_at", EventValue::U64(self.now as u64 + 600)),
            ],
        );
        nonce
    }
    pub fn admit(
        &mut self,
        release: [u8; 32],
        measurements: Value,
        csp_ids: Vec<&str>,
    ) -> MessageOutput {
        self.call(store(),"tee.admit",&json!({"release_id":hex::encode(release),"measurements":measurements,"csp_ids":csp_ids,"module":false}))
    }
}
pub fn apply_state(previous: &[u8], output: &MessageOutput) -> Vec<u8> {
    assert_eq!(output.status_code, 0, "successful transition: {output:?}");
    match output.state_update.as_ref().unwrap() {
        StateUpdate::FullReplace(v) => v.clone(),
        StateUpdate::DataPatchList(patches) => {
            assert!(patches.len() <= 512, "SDK patch range limit");
            assert!(
                patches.iter().map(|p| p.new_bytes.len()).sum::<usize>() <= 262_144,
                "SDK patch byte limit"
            );
            let mut state = Vec::new();
            let mut end = 0;
            for patch in patches {
                let start = patch.offset as usize;
                let next = start + patch.old_len as usize;
                assert!(
                    start >= end && next <= previous.len(),
                    "patch ranges refer to the original state"
                );
                state.extend_from_slice(&previous[end..start]);
                state.extend_from_slice(&patch.new_bytes);
                end = next;
            }
            state.extend_from_slice(&previous[end..]);
            state
        }
    }
}

/// Exercise all required object keys, including raw duplicate keys that Value would lose.
pub fn malformed_objects(value: &Value) -> Vec<Vec<u8>> {
    let object = value.as_object().unwrap();
    let mut cases = vec![b"[]".to_vec(), b"null".to_vec(), b"true".to_vec()];
    cases.push(serde_json::to_vec(&object.values().collect::<Vec<_>>()).unwrap());
    // Derived structs can accept populated positional arrays in declaration order.
    for order in [
        &["v", "nonce", "key_manifest", "attestation"][..],
        &[
            "v",
            "network",
            "owner_contract",
            "owner_pubkey",
            "miner_pubkey",
            "nonce",
            "binding_hash",
            "owner_sig",
            "miner_sig",
        ][..],
        &["dapp_id", "account_id"][..],
        &[
            "v",
            "platform",
            "hw_identity",
            "release_id",
            "miner_pubkey",
            "key_manifest_hash",
            "tool_keys",
            "tcb_status",
            "collateral_expires_at",
            "attestation_hash",
        ][..],
        &["ark_der", "intermediate_der", "vek_der", "crls_der"][..],
        &[
            "release_id",
            "measurement",
            "guest_policy",
            "firmware_sha256",
            "vcpus",
            "vcpu_type",
            "guest_features",
        ][..],
        &[
            "vm_config_sha256",
            "mrtd",
            "rtmr0",
            "rtmr1",
            "rtmr2",
            "acpi",
        ][..],
        &["loader", "rsdp", "tables"][..],
        &["release_id", "measurements", "csp_ids", "module"][..],
        &["evidence", "collateral", "binding"][..],
        &["answer", "answer_sig"][..],
        &[
            "pck_crl_issuer_chain",
            "root_ca_crl",
            "pck_crl",
            "tcb_info_issuer_chain",
            "tcb_info",
            "tcb_info_signature",
            "qe_identity_issuer_chain",
            "qe_identity",
            "qe_identity_signature",
            "pck_certificate_chain",
        ][..],
    ] {
        if object.len() == order.len() && order.iter().all(|key| object.contains_key(*key)) {
            let values = order.iter().map(|key| &object[*key]).collect::<Vec<_>>();
            cases.push(serde_json::to_vec(&values).unwrap());
        }
    }
    let mut extra = value.clone();
    extra["unexpected"] = json!(0);
    cases.push(serde_json::to_vec(&extra).unwrap());
    for (key, entry) in object {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(key);
        cases.push(serde_json::to_vec(&missing).unwrap());
        let raw = serde_json::to_string(value).unwrap();
        let field = format!(
            "{}:{}",
            serde_json::to_string(key).unwrap(),
            serde_json::to_string(entry).unwrap()
        );
        cases.push(format!("{{{field},{}", &raw[1..]).into_bytes());
    }
    cases
}

pub fn replace_nested(root: &Value, path: &[&str], raw: &[u8]) -> Vec<u8> {
    let marker = "STRICT_RAW_OBJECT_REPLACEMENT";
    let mut copy = root.clone();
    let mut selected = &mut copy;
    for name in path {
        selected = if selected.is_array() {
            &mut selected[name.parse::<usize>().unwrap()]
        } else {
            &mut selected[*name]
        };
    }
    *selected = json!(marker);
    let encoded = serde_json::to_string(&copy).unwrap();
    let placeholder = format!("\"{marker}\"");
    encoded
        .replacen(&placeholder, std::str::from_utf8(raw).unwrap(), 1)
        .into_bytes()
}
pub fn challenge_nonce(sender: AccountAddress, counter: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tee-verifier/v1/challenge\0");
    h.update(address_bytes(destination()));
    h.update(address_bytes(sender));
    h.update(RAND);
    h.update(counter.to_be_bytes());
    h.finalize().into()
}
pub const CHALLENGE_BYTES: usize = 64 + 32 + 8 + 8 + 4;
// Independent byte oracle for V7: common header (473), admission counters (12),
// 33 native-body-sized records (65,521), four-byte release indexes and, on SNP,
// 191 eight-byte UKI indexes per record. These are storage, not WASM-code limits.
pub const RELEASE_RESERVE_BYTES: usize = if cfg!(feature = "snp") {
    2_213_234
} else {
    2_162_810
};

pub fn partition_bytes(state: &[u8]) -> usize {
    let (_, actual_releases) = admission_records(state);
    (4_194_304 - actual_releases.max(RELEASE_RESERVE_BYTES)) / 2
}
/// The synthetic K4 changes that only test-policy builds carry, oldest first.
pub const POLICY_CHANGES: [(&str, u64, bool); 3] = [
    ("snp:Genoa:*", SNP_CRITICAL_AT, true),
    ("nitro:*:*", NITRO_CRITICAL_AT, true),
    ("nitro:*:vpsbg", 1_870_000_000, false),
];
/// W4: the module operator of the fixtures, and its module's registration of `release` in `nitro_epoch`.
pub const OPERATOR: [u8; 32] = [0x66; 32];
pub fn registration(sample: &Value, nitro_epoch: u64) -> Vec<u8> {
    let mut bytes = OPERATOR.to_vec();
    bytes.extend_from_slice(&hex::decode(sample["admit"]["release_id"].as_str().unwrap()).unwrap());
    bytes.extend_from_slice(&nitro_epoch.to_le_bytes());
    bytes
}
pub const SNP_CRITICAL_AT: u64 = 1_850_000_000;
pub const NITRO_CRITICAL_AT: u64 = 1_860_000_000;

/// Add valid challenge records without capturing thousands of setup calls.
/// Preserve every existing partition and prove the one-record construction
/// equals an actual contract transition before constructing the bulk fixture.
pub fn append_challenge_fixture(f: &mut Fixture, callers: &[AccountAddress]) -> Vec<[u8; 32]> {
    assert!(!callers.is_empty());
    let original = f.state.clone();
    // State header: ABI length, owner key, magic, owner address, ten package
    // IDs, the code lock, challenge/registration durations, then the counter.
    let counter_offset = 4 + 32 + 4 + 64 + 10 * 32 + 1 + 4 + 4;
    let read_u32 = |bytes: &[u8], offset| {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
    };
    let counter = u64::from_le_bytes(
        original[counter_offset..counter_offset + 8]
            .try_into()
            .unwrap(),
    );
    let (_, mut cursor) = admission_records(&original);
    let cached = read_u32(&original, cursor);
    cursor += 4;
    for _ in 0..cached {
        let length = read_u32(&original, cursor + 40);
        cursor += tee_market_api::VERIFIER_CACHE_HEADER_BYTES + length;
    }
    let count_offset = cursor;
    let existing = read_u32(&original, cursor);
    let records_offset = cursor + 4;
    let records_end = records_offset + existing * CHALLENGE_BYTES;
    let (old_chunks, remainder) =
        original[records_offset..records_end].as_chunks::<CHALLENGE_BYTES>();
    assert!(remainder.is_empty());
    let old_records: Vec<_> = old_chunks.iter().map(|record| record.to_vec()).collect();
    let mut seed = Fixture {
        state: original.clone(),
        now: f.now,
        patch: f.patch,
    };
    let seed_output = seed.call(callers[0], "tee.challenge", &json!({}));
    assert_eq!(seed_output.status_code, 0);
    assert_eq!(seed.state.len(), original.len() + CHALLENGE_BYTES);
    assert_eq!(read_u32(&seed.state, count_offset), existing + 1);
    let first_caller = address_bytes(callers[0]);
    let (seed_chunks, remainder) =
        seed.state[records_offset..records_end + CHALLENGE_BYTES].as_chunks::<CHALLENGE_BYTES>();
    assert!(remainder.is_empty());
    let template = seed_chunks
        .iter()
        .find(|record| record[..64] == first_caller)
        .unwrap();
    assert_eq!(&template[64..96], &challenge_nonce(callers[0], counter));
    assert_eq!(&template[96..104], &u64::from(f.now).to_le_bytes());
    let expires_at = u64::from(f.now) + read_u32(&original, counter_offset - 8) as u64;
    assert_eq!(&template[104..112], &expires_at.to_le_bytes());
    assert_eq!(&template[112..], &u32::MAX.to_le_bytes());
    event(
        &seed_output,
        "tee.challenge",
        vec![
            ("caller", EventValue::Data(first_caller)),
            (
                "nonce",
                EventValue::Data(challenge_nonce(callers[0], counter).to_vec()),
            ),
            ("expires_at", EventValue::U64(expires_at)),
        ],
    );
    let construct = |count: usize| {
        let mut records = old_records.clone();
        for (index, caller) in callers[..count].iter().enumerate() {
            let mut record = address_bytes(*caller);
            record.extend_from_slice(&challenge_nonce(*caller, counter + index as u64));
            record.extend_from_slice(&template[96..]);
            records.push(record);
        }
        // The production encoder sorts by (expiration, address), so an older
        // expiring prefix stays before these newly issued live records.
        records.sort_by_key(|record| {
            (
                u64::from_le_bytes(record[104..112].try_into().unwrap()),
                record[..64].to_vec(),
            )
        });
        let unique: std::collections::BTreeSet<_> = records.iter().map(|r| &r[..64]).collect();
        assert_eq!(
            unique.len(),
            records.len(),
            "fixture callers must be distinct"
        );
        drop(unique);
        let mut state = original[..count_offset].to_vec();
        state.extend_from_slice(&((existing + count) as u32).to_le_bytes());
        for record in records {
            state.extend_from_slice(&record);
        }
        state.extend_from_slice(&original[records_end..]);
        state[counter_offset..counter_offset + 8]
            .copy_from_slice(&(counter + count as u64).to_le_bytes());
        let length = (state.len() - 4) as u32;
        state[..4].copy_from_slice(&length.to_le_bytes());
        state
    };
    assert_eq!(construct(0), original);
    assert_eq!(
        construct(1),
        seed.state,
        "fixture matches the real state encoder"
    );
    f.state = construct(callers.len());
    callers
        .iter()
        .enumerate()
        .map(|(index, caller)| challenge_nonce(*caller, counter + index as u64))
        .collect()
}

/// Add synthetic cache keys beside the real cache records, in the encoder's (expires_at, key)
/// order, each with the first real record's expiry and prepared bytes.
pub fn add_cache(f: &mut Fixture, extra: usize) {
    let read = |state: &[u8], offset: usize| {
        u32::from_le_bytes(state[offset..offset + 4].try_into().unwrap()) as usize
    };
    // The cache count follows the admitted releases (see append_challenge_fixture).
    let (_, count) = admission_records(&f.state);
    let real = read(&f.state, count);
    let mut records = Vec::new();
    let mut cursor = count + 4;
    for _ in 0..real {
        let length = tee_market_api::VERIFIER_CACHE_HEADER_BYTES + read(&f.state, cursor + 40);
        records.push(f.state[cursor..cursor + length].to_vec());
        cursor += length;
    }
    let template = records[0].clone();
    for index in 0..extra as u64 {
        let mut record = template.clone();
        record[..32].fill(0xa0);
        record[..8].copy_from_slice(&index.to_be_bytes());
        records.push(record);
    }
    // One expiry, so the encoder's order is the key order.
    assert!(records
        .iter()
        .all(|record| record[32..40] == template[32..40]));
    records.sort();
    records.dedup_by(|a, b| a[..32] == b[..32]);
    assert_eq!(records.len(), real + extra, "distinct cache keys");
    let mut state = f.state[..count].to_vec();
    state.extend_from_slice(&((real + extra) as u32).to_le_bytes());
    state.extend_from_slice(&records.concat());
    state.extend_from_slice(&f.state[cursor..]);
    let length = (state.len() - 4) as u32;
    state[..4].copy_from_slice(&length.to_le_bytes());
    f.state = state;
}

/// The collateral that the platform's verifier contract prepares (V4); the Nitro verifier contract
/// prepares none.
#[cfg(feature = "snp")]
pub fn preparation() -> Option<Value> {
    let body = snp_verify([0x55; 32], synthetic::ReportCase::InvalidSignature);
    Some(json!({"evidence":body["evidence"],"collateral":body["collateral"]}))
}
#[cfg(feature = "tdx")]
pub fn preparation() -> Option<Value> {
    Some(tdx_preparation(0))
}
#[cfg(feature = "nitro")]
pub fn preparation() -> Option<Value> {
    None
}

pub const ADMISSION_COUNT_OFFSET: usize = 4 + 32 + 4 + 64 + 10 * 32 + 1 + 4 + 4 + 8;

pub fn admission_records(state: &[u8]) -> (usize, usize) {
    let read =
        |offset: usize| u32::from_le_bytes(state[offset..offset + 4].try_into().unwrap()) as usize;
    let count = read(ADMISSION_COUNT_OFFSET);
    let start = ADMISSION_COUNT_OFFSET + 4;
    match &state[36..40] {
        b"TVS1" => {
            let mut end = start;
            for _ in 0..count {
                end += 36 + read(end + 32);
            }
            (start, end)
        }
        b"TVS2" => {
            let bytes = read(start);
            let uki_count = start + 4 + count * 4;
            let records = uki_count + 4 + read(uki_count) * 8;
            (records, records + bytes)
        }
        _ => panic!("unexpected admission storage version"),
    }
}

/// Add synthetic release ids beside the real admitted records in release order.
/// The size fixtures use release records without UKI measurements.
pub fn add_admissions(f: &mut Fixture, extra: usize) {
    let (start, end) = admission_records(&f.state);
    let read = |offset: usize| {
        u32::from_le_bytes(f.state[offset..offset + 4].try_into().unwrap()) as usize
    };
    let real = read(ADMISSION_COUNT_OFFSET);
    let mut records = Vec::new();
    let mut cursor = start;
    for _ in 0..real {
        let length = 36 + read(cursor + 32);
        records.push(f.state[cursor..cursor + length].to_vec());
        cursor += length;
    }
    let template = records[0].clone();
    for index in 0..extra {
        let mut record = template.clone();
        record[..32].fill(0xa0);
        record[..8].copy_from_slice(&(index as u64).to_be_bytes());
        records.push(record);
    }
    records.sort();
    records.dedup_by(|a, b| a[..32] == b[..32]);
    assert_eq!(records.len(), real + extra, "distinct release ids");
    assert_eq!(cursor, end);
    let mut state = f.state[..ADMISSION_COUNT_OFFSET].to_vec();
    state.extend_from_slice(&((real + extra) as u32).to_le_bytes());
    if &state[36..40] == b"TVS2" {
        assert_eq!(&f.state[start - 4..start], &[0; 4], "no UKI entries");
        let length: usize = records.iter().map(Vec::len).sum();
        state.extend_from_slice(&(length as u32).to_le_bytes());
        let mut offset = 0u32;
        for record in &records {
            state.extend_from_slice(&offset.to_le_bytes());
            offset += record.len() as u32;
        }
        state.extend_from_slice(&[0; 4]);
    }
    for record in records {
        state.extend_from_slice(&record);
    }
    state.extend_from_slice(&f.state[cursor..]);
    let length = (state.len() - 4) as u32;
    state[..4].copy_from_slice(&length.to_le_bytes());
    f.state = state;
}

pub fn challenge_caller(index: u64) -> avm_contract_sdk::AccountAddress {
    let mut caller = OTHER;
    caller.account_id[..8].copy_from_slice(&index.to_be_bytes());
    caller
}

/// Construct the canonical state immediately below the last two admitted
/// challenge writes. Derive its record from a real transition and check the
/// one-entry construction byte-for-byte before constructing the larger fixture.
pub fn near_full_challenges(f: &mut Fixture) -> usize {
    // The challenge count and every packed record are charged to their own
    // half of the bytes left after the reserved or actual release region.
    assert_eq!(&f.state[f.state.len() - 4..], &[0; 4]);
    let capacity = (partition_bytes(&f.state) - 4) / CHALLENGE_BYTES;
    assert!(capacity > 2);
    let callers: Vec<_> = (0..(capacity - 2) as u64).map(challenge_caller).collect();
    append_challenge_fixture(f, &callers);
    capacity
}

pub fn fill_last_challenges(f: &mut Fixture, capacity: usize) {
    // Exercise the last entry below capacity, the last admitted entry, and the
    // first refused entry through both the native and captured WASM assertions.
    for index in capacity - 2..capacity {
        let before = f.state.len();
        assert_eq!(
            f.call(challenge_caller(index as u64), "tee.challenge", &json!({}))
                .status_code,
            0
        );
        assert_eq!(f.state.len(), before + CHALLENGE_BYTES);
    }
    let before = f.state.clone();
    refused(
        &f.call(
            challenge_caller(capacity as u64),
            "tee.challenge",
            &json!({}),
        ),
        1004,
    );
    assert_eq!(f.state, before, "refusal preserves every state byte");
}

pub fn refused(output: &MessageOutput, status: u32) {
    assert_eq!(output.status_code, status);
    assert!(output.state_update.is_none());
    assert!(output.event_intents.is_empty());
    assert!(output.outbound_intents.is_empty());
    assert!(output.callback_result_body.is_empty());
    assert!(output.callback_intents.is_empty());
    assert!(output.code_upgrade_intent.is_none());
}
pub fn event(output: &MessageOutput, name: &str, fields: Vec<(&str, EventValue)>) {
    assert_eq!(output.status_code, 0);
    assert!(output.callback_result_body.is_empty());
    let found: Vec<_> = output
        .event_intents
        .iter()
        .filter(|e| e.event_name == name)
        .collect();
    assert_eq!(found.len(), 1, "{name}");
    let e = found[0];
    assert_eq!(e.kind, EventKind::External);
    assert_eq!(e.topics, vec![address_bytes(destination())]);
    assert_eq!(e.input_index, 0);
    let mut fields: Vec<_> = fields
        .into_iter()
        .map(|(name, value)| EventField {
            name: name.into(),
            value,
        })
        .collect();
    fields.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        e.fields_binary,
        encode_event_fields(&fields).unwrap(),
        "exact {name} fields"
    );
}
/// The aggregate event bytes of market section 3.1: topic, name, field names and values.
pub fn aggregate_bytes(event: &avm_contract_sdk::EventIntent) -> usize {
    let bytes = &event.fields_binary;
    let word = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize;
    let mut total = event.topics.iter().map(Vec::len).sum::<usize>() + event.event_name.len();
    let mut offset = 4;
    for _ in 0..word(0) {
        let (name, value) = (word(offset), word(offset + 3));
        offset += 5 + name + value;
        total += name + value;
    }
    assert_eq!(offset, bytes.len());
    total
}
/// V5: the `tee.verified` event of a passed report, within its V10 bound.
pub fn verified_event(
    output: &MessageOutput,
    wallet: AccountAddress,
    tee: &verifier::VerifiedTee,
    expires_at: u64,
) {
    let hw_identity = match &tee.hw_identity {
        verifier::HardwareIdentity::Nitro => Vec::new(),
        identity => serde_json::to_vec(identity).unwrap(),
    };
    event(
        output,
        "tee.verified",
        vec![
            ("wallet", EventValue::Data(address_bytes(wallet))),
            ("miner_pubkey", EventValue::Data(tee.miner_pubkey.to_vec())),
            ("hw_identity", EventValue::Data(hw_identity)),
            ("expires_at", EventValue::U64(expires_at)),
        ],
    );
    let found = output
        .event_intents
        .iter()
        .find(|event| event.event_name == "tee.verified")
        .unwrap();
    assert!(aggregate_bytes(found) <= 392, "V10 tee.verified bound");
}
pub fn result(output: &MessageOutput, sender: AccountAddress, code: u64) {
    event(
        output,
        "tee.verify.result",
        vec![
            ("caller", EventValue::Data(address_bytes(sender))),
            ("code", EventValue::U64(code)),
        ],
    );
}
pub fn measurements() -> Value {
    if cfg!(feature = "snp") {
        json!({"os_images":[],"uki":[]})
    } else if cfg!(feature = "tdx") {
        json!({"os_images":[]})
    } else {
        json!({"pcr0":["55".repeat(48)]})
    }
}

pub fn policy() -> verifier::VerificationPolicy {
    serde_json::from_str(include_str!("../fixtures/synthetic_policy.json")).unwrap()
}
pub fn manifest() -> Vec<u8> {
    use ed25519_dalek::SigningKey;
    serde_json::to_vec(&json!({"kem":"55".repeat(32),"operator":hex::encode(SigningKey::from_bytes(&[0x22;32]).verifying_key().as_bytes()),
        "sign":hex::encode(SigningKey::from_bytes(&[0x11;32]).verifying_key().as_bytes()),"tls_spki_sha256":"33".repeat(32),"tools":{},"v":2})).unwrap()
}
pub fn binding(owner: AccountAddress) -> Value {
    use ed25519_dalek::{Signer, SigningKey};
    let owner_key = SigningKey::from_bytes(&[0x22; 32]);
    let miner = SigningKey::from_bytes(&[0x11; 32]);
    let mut preimage = b"tee-miner/v1/owner-binding\0\x01".to_vec();
    preimage.extend_from_slice(&[0x66; 32]);
    preimage.extend_from_slice(&address_bytes(owner));
    preimage.extend_from_slice(owner_key.verifying_key().as_bytes());
    preimage.extend_from_slice(miner.verifying_key().as_bytes());
    preimage.extend_from_slice(&[0x77; 32]);
    let digest = Sha256::digest(preimage);
    json!({"v":1,"network":"66".repeat(32),"owner_contract":address(owner),"owner_pubkey":hex::encode(owner_key.verifying_key().as_bytes()),
        "miner_pubkey":hex::encode(miner.verifying_key().as_bytes()),"nonce":"77".repeat(32),"binding_hash":hex::encode(digest),
        "owner_sig":hex::encode(owner_key.sign(&digest).to_bytes()),"miner_sig":hex::encode(miner.sign(&digest).to_bytes())})
}
#[cfg(feature = "snp")]
pub fn snp_measurements() -> Value {
    json!({"os_images":[],"uki":[{"release_id":hex::encode(RELEASE),"measurement":"42".repeat(48),"guest_policy":131072,
        "firmware_sha256":"81".repeat(32),"vcpus":1,"vcpu_type":"EPYC-Genoa","guest_features":0}]})
}
#[cfg(feature = "snp")]
pub fn snp_verify(nonce: [u8; 32], case: synthetic::ReportCase) -> Value {
    let mut evidence = synthetic::evidence(nonce, manifest(), case);
    let document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
    evidence.attestation = messagepack(&document);
    json!({"evidence":evidence,"collateral":synthetic::collateral(),"binding":binding(WALLET)})
}
#[cfg(feature = "snp")]
pub fn vlek_verify(nonce: [u8; 32]) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use sha2::Sha384;
    let mut evidence = synthetic::evidence(nonce, manifest(), synthetic::ReportCase::Good);
    let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
    let mut report: Vec<u8> = document["platform"]["data"]["report"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_u64().unwrap() as u8)
        .collect();
    report[0x48] = 4;
    let signature: Signature = SigningKey::from_slice(&[0x73; 48])
        .unwrap()
        .sign_prehash(&Sha384::digest(&report[..0x2a0]))
        .unwrap();
    let signature = signature.to_bytes();
    report[0x2a0..0x2e8].fill(0);
    report[0x2e8..0x330].fill(0);
    for (offset, scalar) in [(0x2a0, &signature[..48]), (0x2e8, &signature[48..])] {
        for (i, b) in scalar.iter().rev().enumerate() {
            report[offset + i] = *b;
        }
    }
    document["platform"]["data"]["report"] = json!(report);
    evidence.attestation = messagepack(&document);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/tee-verifier/fixtures/synthetic-vlek");
    let encoded = |name: &str| STANDARD.encode(std::fs::read(root.join(name)).unwrap());
    json!({"evidence":evidence,"collateral":{"kind":"snp","data":{"ark_der":encoded("synthetic-ark.der"),"intermediate_der":encoded("synthetic-asvk.der"),
        "vek_der":encoded("synthetic-vlek.der"),"crls_der":[encoded("synthetic-ark-crl.der")]}},"binding":binding(WALLET)})
}
pub fn nitro_fixture(nonce: [u8; 32], owner: AccountAddress) -> Value {
    nitro_request(
        json!({"nonce":hex::encode(nonce),"owner_contract":address(owner),"block_time":NOW}),
    )
}
/// The fixture's optional `module_pubkey` and `block_time` select another
/// signed module key or document time; the binding's miner signature is not
/// checked by the verifier contract.
pub fn nitro_request(request: Value) -> Value {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut process = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/nitro_fixture.py"
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(serde_json::to_string(&request).unwrap().as_bytes())
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}
#[cfg(feature = "tdx")]
pub fn tdx_fixture(nonce: [u8; 32]) -> Value {
    tdx_fixture_with(nonce, json!({}))
}
/// The synthetic TDX fixture with generator options (`td15`, `report_xor`,
/// `td_report_xor`, `tcb_evaluation`), or an array of `[TD report offset, hex mask]`
/// pairs to apply as `td_report_xor` before signing.
#[cfg(feature = "tdx")]
pub fn tdx_fixture_with(nonce: [u8; 32], extra: Value) -> Value {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut process = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/tdx_fixture.py"
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut request =
        json!({"nonce":hex::encode(nonce),"owner_contract":address(WALLET),"block_time":NOW});
    if extra.is_array() {
        request["td_report_xor"] = extra;
    } else {
        request.as_object_mut().unwrap().extend(
            extra
                .as_object()
                .expect("TDX fixture options must be an object or array")
                .clone(),
        );
    }
    process
        .stdin
        .take()
        .unwrap()
        .write_all(serde_json::to_string(&request).unwrap().as_bytes())
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}
pub fn routed(output: &MessageOutput, name: &str, dest: AccountAddress) -> Value {
    assert_eq!(output.status_code, 0);
    assert_eq!(output.outbound_intents.len(), 1);
    let sent = &output.outbound_intents[0];
    assert_eq!(sent.destination, dest);
    assert_eq!(sent.method_id, method(name));
    let body = &sent.body;
    assert_eq!(
        u32::from_le_bytes(body[..4].try_into().unwrap()) as usize,
        body.len() - 4
    );
    serde_json::from_slice(&body[4..]).unwrap()
}

#[cfg(feature = "tdx")]
pub const TDX_NOW: u32 = NOW;
#[cfg(feature = "tdx")]
pub fn tdx_preparation(variant: usize) -> Value {
    let source = tdx_fixture([0x55; 32]);
    let mut collateral = source["verify"]["collateral"].clone();
    // PEM whitespace changes the collateral hash while preserving authenticated certificates.
    collateral["data"]["pck_certificate_chain"] = json!(format!(
        "{}{}",
        "\n".repeat(variant),
        collateral["data"]["pck_certificate_chain"]
            .as_str()
            .unwrap()
    ));
    json!({"evidence":source["verify"]["evidence"],"collateral":collateral})
}

/// MessagePack numbers retain their numeric type even with JSON arbitrary_precision enabled.
pub fn messagepack(value: &Value) -> Vec<u8> {
    struct NumberSafe<'a>(&'a Value);
    impl serde::Serialize for NumberSafe<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::{SerializeMap, SerializeSeq};
            match self.0 {
                Value::Null => serializer.serialize_unit(),
                Value::Bool(v) => serializer.serialize_bool(*v),
                Value::String(v) => serializer.serialize_str(v),
                Value::Number(v) => {
                    if let Some(n) = v.as_u64() {
                        serializer.serialize_u64(n)
                    } else if let Some(n) = v.as_i64() {
                        serializer.serialize_i64(n)
                    } else {
                        serializer.serialize_f64(v.as_f64().unwrap())
                    }
                }
                Value::Array(values) => {
                    let mut seq = serializer.serialize_seq(Some(values.len()))?;
                    for value in values {
                        seq.serialize_element(&NumberSafe(value))?;
                    }
                    seq.end()
                }
                Value::Object(values) => {
                    let mut map = serializer.serialize_map(Some(values.len()))?;
                    for (key, value) in values {
                        map.serialize_entry(key, &NumberSafe(value))?;
                    }
                    map.end()
                }
            }
        }
    }
    rmp_serde::to_vec_named(&NumberSafe(value)).unwrap()
}

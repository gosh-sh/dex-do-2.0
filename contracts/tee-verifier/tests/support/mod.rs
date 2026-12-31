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

/// Construct message JSON independently of serde_json's preserve_order feature.
/// Raw negative inputs still go through Fixture::raw without re-encoding.
pub fn json_bytes(value: &Value) -> serde_json::Result<Vec<u8>> {
    let mut value = value.clone();
    value.sort_all_objects();
    serde_json::to_vec(&value)
}

pub fn json_string(value: &Value) -> serde_json::Result<String> {
    let mut value = value.clone();
    value.sort_all_objects();
    serde_json::to_string(&value)
}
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
pub const PACKAGES: [&str; 11] = [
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
    "mamaboard_catalog",
];
pub fn package_ids() -> [u8; 352] {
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

/// The account in another DApp, and another account of the DApp.
pub fn lookalikes(right: AccountAddress) -> [AccountAddress; 2] {
    let (mut other_dapp, mut other_account) = (right, right);
    other_dapp.dapp_id = [0x99; 32];
    other_account.account_id = [0x99; 32];
    [other_dapp, other_account]
}

/// SHELL the fixtures attach to every paid call: enough for any cache entry.
pub const PAID: u128 = 1_000_000_000_000_000_000;

/// The SHELL a fixture's call of `name` attaches.
pub fn value_of(name: &str) -> u128 {
    match name {
        "tee.challenge" | "tee.verify" | "tee.prepare_collateral" | "tee.deploy_answer_v2" => PAID,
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
/// `frame` for an AVM callback: flag 1 and the callback header
/// (cause hash, cause address = this contract, status) after the header.
pub fn callback_frame(
    state: &[u8],
    sender: AccountAddress,
    name: &str,
    status: u32,
    body: &[u8],
) -> Vec<u8> {
    callback_frame_handler(state, sender, method(name), status, body)
}
pub fn callback_frame_handler(
    state: &[u8],
    sender: AccountAddress,
    handler: u64,
    status: u32,
    body: &[u8],
) -> Vec<u8> {
    let plain = frame(state, sender, "receive", body, NOW, false);
    let input = decode_message_input(&plain).unwrap();
    let dest = input.destination;
    // Locate the message inside the frame: its ABI length prefix precedes it.
    let wire_at = plain.len() - 8 - (176 + 4 + 16 + body.len());
    let mut wire = plain[wire_at..wire_at + 176].to_vec();
    wire[1] = 1;
    wire[8..16].copy_from_slice(&handler.to_le_bytes());
    wire.extend_from_slice(&[0x77; 32]);
    wire.extend_from_slice(&address_bytes(dest));
    wire.extend_from_slice(&status.to_le_bytes());
    wire.extend_from_slice(&plain[wire_at + 176..plain.len() - 8]);
    let mut out = plain[..wire_at - 4].to_vec();
    out.extend_from_slice(&(wire.len() as u32).to_le_bytes());
    out.extend_from_slice(&wire);
    out.extend_from_slice(&plain[plain.len() - 8..]);
    decode_message_input(&out).expect("canonical callback frame");
    out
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
/// V12: `deploy_answer_v2` as an external message under the account of `sender` as its key, refused
/// without the fee, which it cannot pay, and refused as another caller with one.
pub fn refuses_external_answer(
    f: &Fixture,
    sender: AccountAddress,
    registration: &[u8],
    call: &Value,
) {
    let body = [registration, &abi(&json_bytes(call).unwrap())].concat();
    let mut frame = external_frame(&f.state, sender, method("tee.deploy_answer_v2"), &body);
    refused(&invoke(&frame, false), 1007);
    // The signature of 64 bytes and eight bytes of the input follow the body.
    let at = frame.len() - 8 - 64 - body.len() - 16;
    assert_eq!(frame[at..at + 16], [0; 16]);
    frame[at..at + 16].copy_from_slice(&PAID.to_le_bytes());
    refused(&invoke(&frame, false), 1001);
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
        let mut input = if name == "tee.deploy_answer_v2" {
            owner::answer_frame(&self.state, sender, body, self.now, value)
        } else {
            frame_paying(&self.state, sender, name, body, self.now, false, value)
        };
        if name == "tee.verify" && sender == module_address() {
            owner::attach_event(
                &mut input,
                286 + self.state.len(),
                owner::Module::new().address,
                &owner::proof(0x11),
            );
        }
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
        self.raw(sender, name, &abi(&json_bytes(value).unwrap()))
    }
    /// V12: `deploy_answer_v2` with the registration that the module's wallet writes in front of it.
    pub fn deploy_answer(
        &mut self,
        sender: AccountAddress,
        registration: &[u8],
        call: &Value,
    ) -> MessageOutput {
        let call = abi(&json_bytes(call).unwrap());
        self.raw(
            sender,
            "tee.deploy_answer_v2",
            &[registration, &call].concat(),
        )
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
    cases.push(json_bytes(&extra).unwrap());
    for (key, entry) in object {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(key);
        cases.push(json_bytes(&missing).unwrap());
        let raw = json_string(value).unwrap();
        let field = format!(
            "{}:{}",
            serde_json::to_string(key).unwrap(),
            json_string(entry).unwrap()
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
pub const POLICY_CHANGES: [(&str, u64, bool); 1] = [(
    if cfg!(feature = "snp") {
        "snp:Genoa:*"
    } else if cfg!(feature = "tdx") {
        "tdx:*:*"
    } else {
        "nitro:*:*"
    },
    SNP_CRITICAL_AT,
    true,
)];
/// W4: the module operator of the fixtures, and its module's registration of `release` in `nitro_epoch`.
pub const OPERATOR: [u8; 32] = [0x66; 32];
pub fn operator_address(id: [u8; 32]) -> AccountAddress {
    AccountAddress {
        dapp_id: id,
        account_id: id,
    }
}
pub fn registration(sample: &Value, nitro_epoch: u64) -> Vec<u8> {
    let mut bytes = OPERATOR.to_vec();
    bytes.extend_from_slice(&hex::decode(sample["admit"]["release_id"].as_str().unwrap()).unwrap());
    bytes.extend_from_slice(&nitro_epoch.to_le_bytes());
    bytes.extend_from_slice(&owner::Module::new().id);
    bytes.extend_from_slice(&1u64.to_le_bytes());
    bytes
}
pub const SNP_CRITICAL_AT: u64 = 1_850_000_000;
pub const NITRO_CRITICAL_AT: u64 = SNP_CRITICAL_AT;

/// Add valid challenge records without capturing thousands of setup calls.
/// Preserve every existing partition and prove the one-record construction
/// equals an actual contract transition before constructing the bulk fixture.
pub fn append_challenge_fixture(f: &mut Fixture, callers: &[AccountAddress]) -> Vec<[u8; 32]> {
    assert!(!callers.is_empty());
    let original = f.state.clone();
    // State header: ABI length, owner key, magic, owner address, eleven package
    // IDs, the code lock, challenge/registration durations, then the counter.
    let counter_offset = 4 + 32 + 4 + 64 + 11 * 32 + 1 + 4 + 4;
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

pub const ADMISSION_COUNT_OFFSET: usize = 4 + 32 + 4 + 64 + 11 * 32 + 1 + 4 + 4 + 8;

pub fn admission_records(state: &[u8]) -> (usize, usize) {
    let read =
        |offset: usize| u32::from_le_bytes(state[offset..offset + 4].try_into().unwrap()) as usize;
    let count = read(ADMISSION_COUNT_OFFSET);
    let start = ADMISSION_COUNT_OFFSET + 4;
    assert_eq!(&state[36..40], b"TVS3");
    let bytes = read(start);
    let uki_count = start + 4 + count * 4;
    let records = uki_count + 4 + read(uki_count) * 8;
    (records, records + bytes)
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
    if &state[36..40] == b"TVS3" {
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
    if cfg!(feature = "nitro") && index == 0 {
        return module_address();
    }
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
    // GOSH Sandbox S7: every event of a verifier has the class of its own exact name.
    assert_eq!(e.event_class, method(name), "class of {name}");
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
    verified_event_by(output, wallet, tee, expires_at, None)
}
pub fn verified_event_by(
    output: &MessageOutput,
    wallet: AccountAddress,
    tee: &verifier::VerifiedTee,
    expires_at: u64,
    _operator: Option<[u8; 32]>,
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
            #[cfg(feature = "nitro")]
            (
                "operator",
                EventValue::Data(_operator.map_or_else(
                    || {
                        common::testing::fields(
                            output
                                .event_intents
                                .iter()
                                .find(|e| e.event_name == "tee.verify.result")
                                .unwrap(),
                        )
                        .into_iter()
                        .find(|(k, _)| k == "caller")
                        .unwrap()
                        .1[32..]
                            .to_vec()
                    },
                    |id| id.to_vec(),
                )),
            ),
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
/// The `tools` that fill a key manifest up to `MAX_MANIFEST_BYTES`, the only bound of their number
/// (T 10.5): the most tools, which cost the most, and the most keys of one tool.
pub fn longest_tools() -> [Value; 2] {
    const NAME: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
    let fill = |mut room: usize, value: Value| -> Value {
        let longer = |name: String| NAME.chars().map(move |c| format!("{name}{c}"));
        let one = NAME[10..].chars().map(String::from);
        let two = one.clone().flat_map(longer);
        let three = two.clone().flat_map(longer);
        let entry = value.to_string().len() + r#""":,"#.len();
        let mut entries = serde_json::Map::new();
        for name in one.chain(two).chain(three) {
            let size = name.len() + entry;
            if size > room {
                break;
            }
            room -= size;
            entries.insert(name, value.clone());
        }
        entries.into()
    };
    // The last entry has no comma.
    let room = verifier::MAX_MANIFEST_BYTES + 1 - manifest().len();
    let keys = fill(room - r#""a":{}"#.len(), json!("44".repeat(32)));
    [fill(room, json!({})), json!({"a":keys})]
}
/// The platform's passing `verify` call for `nonce`, whose key manifest has `tools`.
pub fn verify_with_tools(nonce: [u8; 32], tools: &Value) -> Value {
    let mut keys: Value = serde_json::from_slice(&manifest()).unwrap();
    keys["tools"] = tools.clone();
    if cfg!(feature = "snp") {
        let keys = json_bytes(&keys).unwrap();
        return snp_verify_with(nonce, keys, synthetic::ReportCase::Good);
    }
    let mut fixture = if cfg!(feature = "tdx") {
        tdx_fixture_with(nonce, json!({"key_manifest":keys}))
    } else {
        nitro_request(
            json!({"nonce":hex::encode(nonce),"owner_contract":address(WALLET),"block_time":NOW,"tools":tools}),
        )
    };
    fixture["verify"].take()
}
pub fn binding(owner: AccountAddress) -> Value {
    binding_on([0x66; 32], owner)
}
pub fn binding_on(network: [u8; 32], owner: AccountAddress) -> Value {
    use ed25519_dalek::{Signer, SigningKey};
    let owner_key = SigningKey::from_bytes(&[0x22; 32]);
    let miner = SigningKey::from_bytes(&[0x11; 32]);
    let mut preimage = b"tee-miner/v1/owner-binding\0\x01".to_vec();
    preimage.extend_from_slice(&network);
    preimage.extend_from_slice(&address_bytes(owner));
    preimage.extend_from_slice(owner_key.verifying_key().as_bytes());
    preimage.extend_from_slice(miner.verifying_key().as_bytes());
    preimage.extend_from_slice(&[0x77; 32]);
    let digest = Sha256::digest(preimage);
    json!({"v":1,"network":hex::encode(network),"owner_contract":address(owner),"owner_pubkey":hex::encode(owner_key.verifying_key().as_bytes()),
        "miner_pubkey":hex::encode(miner.verifying_key().as_bytes()),"nonce":"77".repeat(32),"binding_hash":hex::encode(digest),
        "owner_sig":hex::encode(owner_key.sign(&digest).to_bytes()),"miner_sig":hex::encode(miner.sign(&digest).to_bytes())})
}
pub fn snp_measurements() -> Value {
    json!({"os_images":[],"uki":[{"release_id":hex::encode(RELEASE),"measurement":"42".repeat(48),"guest_policy":131072,
        "firmware_sha256":"81".repeat(32),"vcpus":1,"vcpu_type":"EPYC-Genoa","guest_features":0}]})
}
pub fn snp_verify(nonce: [u8; 32], case: synthetic::ReportCase) -> Value {
    snp_verify_with(nonce, manifest(), case)
}
pub fn snp_verify_with(nonce: [u8; 32], manifest: Vec<u8>, case: synthetic::ReportCase) -> Value {
    let mut evidence = synthetic::evidence(nonce, manifest, case);
    let document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
    evidence.attestation = messagepack(&document);
    json!({"evidence":evidence,"collateral":synthetic::collateral(),"binding":binding(WALLET)})
}
pub fn vlek_verify(nonce: [u8; 32]) -> Value {
    vlek_verify_with(nonce, manifest())
}
pub fn vlek_verify_with(nonce: [u8; 32], manifest: Vec<u8>) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use p384::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
    use sha2::Sha384;
    let mut evidence = synthetic::evidence(nonce, manifest, synthetic::ReportCase::Good);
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
pub fn tdx_fixture(nonce: [u8; 32]) -> Value {
    tdx_fixture_with(nonce, json!({}))
}
/// The synthetic TDX fixture with generator options (`td15`, `report_xor`,
/// `td_report_xor`, `tcb_evaluation`), or an array of `[TD report offset, hex mask]`
/// pairs to apply as `td_report_xor` before signing.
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

#[allow(dead_code)]
pub fn signed_answer_parts(output: &MessageOutput, body: &Value, summary: usize) {
    let mut expected = hex::decode(body["answer"].as_str().unwrap()).unwrap();
    expected.extend(hex::decode(body["answer_sig"].as_str().unwrap()).unwrap());
    assert_eq!(
        output
            .event_intents
            .iter()
            .filter(|e| e.event_name != "deploy.answer_v2")
            .count(),
        summary
    );
    for event in output
        .event_intents
        .iter()
        .filter(|e| e.event_name == "deploy.answer_v2")
    {
        let fields = common::testing::fields(event);
        let field = |name: &str| fields.iter().find(|f| f.0 == name).unwrap().1.as_slice();
        assert_eq!(field("module_wallet_id"), owner::Module::new().id);
        assert_eq!(field("generation"), 1u64.to_le_bytes());
    }
    let joined =
        common::testing::joined_numbered(&output.event_intents, "deploy.answer_v2", "data");
    assert_eq!(joined, expected);
    assert!(output
        .event_intents
        .iter()
        .all(|e| common::testing::event_size(e) <= 500));
}

pub mod owner {
    use super::*;
    use avm_contract_sdk::{Caller, EventIntent, EventKind};
    use common::testing::{self, Call};
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use tee_market_api::{k1, module_identity, wallet_account as wa, Address, Encode, Shared};
    #[derive(Clone)]
    pub struct Module {
        pub shared: Shared,
        pub owner: Address,
        pub id: [u8; 32],
        pub address: Address,
        pub state: Vec<u8>,
        next_nonce: u64,
    }

    impl Module {
        pub fn new() -> Self {
            Self::with_owner(
                k1::shared_from_init(&DAPP, &package_ids()).unwrap(),
                common::addr(operator_address(OPERATOR)),
                [0x61; 32],
            )
        }
        pub fn with_owner(shared: Shared, owner: Address, nonce: [u8; 32]) -> Self {
            // A genuine GOSH/EMAV2 operator owns the module Wallet. This guest
            // fixture uses the ordinary canonical operator address; full quorum
            // admission is exercised by the separate native host fixture.

            let id = wa::multisig_identity(owner, &nonce, false);
            let address = k1::wallet(&shared, &id);
            let child =
                k1::child_code_in_package(&shared.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
            let body = wa::multisig_deploy_body(&child, &shared, owner, &nonce, false).unwrap();
            let mut c = Call::new(
                common::avm(address),
                Caller::External(public_key(0x71)),
                wa::INIT_MULTISIG,
                body,
                NOW,
            );
            c.balance = vec![(2, 1_000 * tee_market_api::FEE_UNIT)];
            let output = testing::init::<wallet::Wallet>(c);
            assert_eq!(output.status_code, 0, "wallet init: {output:?}");
            Self {
                shared,
                owner,
                id,
                address,
                state: testing::state(&output),
                next_nonce: 0,
            }
        }
        pub fn rotate(&mut self, key: [u8; 32], now: u32) -> EventIntent {
            let c = Call::new(
                common::avm(self.address),
                Caller::Internal(common::avm(self.owner)),
                wa::SET_OPERATIONAL_KEY,
                key.to_body(),
                now,
            );
            let output = testing::call::<wallet::Wallet>(&self.state, c);
            assert_eq!(output.status_code, 0, "wallet rotation: {output:?}");
            self.state = testing::state(&output);
            output
                .event_intents
                .into_iter()
                .find(|e| {
                    e.kind == EventKind::Internal && e.event_name == wa::OPERATIONAL_KEY_EVENT
                })
                .expect("native authority event")
        }
        pub fn apply_verified(&mut self, output: &avm_contract_sdk::MessageOutput, now: u32) {
            let reply = output
                .outbound_intents
                .iter()
                .find(|m| m.destination == common::avm(self.address))
                .expect("canonical module wallet");
            let c = Call::new(
                common::avm(self.address),
                Caller::Internal(destination()),
                method("tee.verified"),
                reply.body.clone(),
                now,
            );
            let output = testing::call::<wallet::Wallet>(&self.state, c);
            assert_eq!(output.status_code, 0, "verified wallet receipt: {output:?}");
            assert!(output
                .event_intents
                .iter()
                .any(|e| e.event_name == "tee.module.active_v2"));
            self.state = testing::state(&output);
        }
        pub fn send_v2(
            &mut self,
            signer: &SigningKey,
            value: &serde_json::Value,
            now: u32,
        ) -> Vec<u8> {
            let args = tee_market_api::SendArgs {
                to: common::addr(destination()),
                method: tee_market_api::method::TEE_DEPLOY_ANSWER_V2,
                value: vec![tee_market_api::Amount {
                    currency_id: 2,
                    amount: PAID,
                }],
                fuel: tee_market_api::VERIFIER_NOTIFY_FUEL,
                body: [
                    vec![0; tee_market_api::MODULE_REGISTRATION_V2_LEN],
                    abi(&json_bytes(value).unwrap()),
                ]
                .concat(),
            };
            let mut c = Call::new(
                common::avm(self.address),
                Caller::External(signer.verifying_key().to_bytes()),
                tee_market_api::method::WALLET_SEND,
                args.to_body(),
                now,
            );
            self.next_nonce = self.next_nonce.saturating_add(1).max(u64::from(now) * 1000);
            c.nonce = self.next_nonce;
            c.balance = vec![(2, 2 * PAID)];
            let output = testing::call::<wallet::Wallet>(&self.state, c);
            assert_eq!(output.status_code, 0, "actual Wallet v2 send: {output:?}");
            let reads = &output.outbound_event_reads[0].reads;
            assert_eq!(reads.len(), 1);
            assert_eq!(
                reads[0],
                common::wallet_authority::request(&self.shared, &self.id)
            );
            let sent = &output.outbound_intents[0];
            assert_eq!(sent.destination, destination());
            assert_eq!(sent.method_id, tee_market_api::method::TEE_DEPLOY_ANSWER_V2);
            let body = sent.body.clone();
            self.state = testing::state(&output);
            body
        }

        pub fn signed_digest(&self, domain: &[u8], generation: u64, hash: [u8; 32]) -> [u8; 32] {
            Sha256::digest(module_identity::preimage(
                domain,
                &self.shared,
                &self.id,
                generation,
                &hash,
            ))
            .into()
        }
    }
    fn public_key(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    // Exact canonical event-read fixture encoding from common::testing,
    // additionally retaining positive raw vectors for official SDK replay.
    pub fn raw_with_event(state: &[u8], c: &Call, source: Address, event: &EventIntent) -> Vec<u8> {
        let mut raw = testing::raw_input(state, c);
        attach_event(
            &mut raw,
            260 + 2 + 20 * c.balance.len() + 4 + state.len(),
            source,
            event,
        );
        raw
    }

    pub fn attach_event(raw: &mut Vec<u8>, length_at: usize, source: Address, event: &EventIntent) {
        let mut requests = Vec::new();
        1u32.encode(&mut requests);
        source.encode(&mut requests);
        event.event_class.encode(&mut requests);
        let mut replies = Vec::new();
        1u32.encode(&mut replies);
        0u16.encode(&mut replies);
        1u16.encode(&mut replies);
        replies.extend_from_slice(&[0; 48]);
        event.event_class.encode(&mut replies);
        (event.event_name.len() as u16).encode(&mut replies);
        (event.topics.len() as u16).encode(&mut replies);
        (event.fields_binary.len() as u32).encode(&mut replies);
        replies.extend_from_slice(event.event_name.as_bytes());
        for topic in &event.topics {
            (topic.len() as u16).encode(&mut replies);
            replies.extend_from_slice(topic);
        }
        replies.extend_from_slice(&event.fields_binary);

        let message_at = length_at + 4;
        let len = u32::from_le_bytes(raw[length_at..message_at].try_into().unwrap());
        raw[length_at..message_at].copy_from_slice(&(len + requests.len() as u32).to_le_bytes());
        raw[message_at + 1] |= 8;
        raw.splice(message_at + 176..message_at + 176, requests);
        raw.truncate(raw.len() - 8);
        (replies.len() as u32).encode(raw);
        raw.extend_from_slice(&replies);
    }

    pub fn bind(module: &Module, seed: u8, nonce: [u8; 32], request: &mut Value) {
        use ed25519_dalek::Signer;
        let signer = SigningKey::from_bytes(&[seed; 32]);
        let hash = hex::decode(request["binding"]["binding_hash"].as_str().unwrap()).unwrap();
        request["binding"]["miner_sig"] = json!(hex::encode(signer.sign(&hash).to_bytes()));
        let context = Sha256::digest([nonce.as_slice(), &hash].concat());
        let digest = module.signed_digest(module_identity::REGISTRATION, 1, context.into());
        request["module_wallet"] = json!({"wallet_id":hex::encode(module.id),"generation":1,"signature":hex::encode(signer.sign(&digest).to_bytes())});
    }

    pub fn proof(seed: u8) -> EventIntent {
        Module::new().rotate(public_key(seed), NOW)
    }

    pub fn for_operator(id: [u8; 32]) -> Module {
        Module::with_owner(
            k1::shared_from_init(&DAPP, &package_ids()).unwrap(),
            common::addr(operator_address(id)),
            [0x61; 32],
        )
    }

    pub fn current() -> Module {
        Module::with_owner(
            Module::new().shared,
            common::addr(operator_address(OPERATOR)),
            [0x22; 32],
        )
    }
    pub fn stamp(operator: [u8; 32], release: [u8; 32], epoch: u64) -> Vec<u8> {
        [
            operator.as_slice(),
            &release,
            &epoch.to_le_bytes(),
            &for_operator(operator).id,
            &1u64.to_le_bytes(),
        ]
        .concat()
    }

    pub fn digest(answer: &[u8]) -> [u8; 32] {
        Module::new().signed_digest(module_identity::ANSWER, 1, Sha256::digest(answer).into())
    }
    pub fn identity() -> Value {
        json!({"wallet_id":hex::encode(Module::new().id),"generation":1})
    }
    pub fn verify(
        f: &mut Fixture,
        module: &Module,
        seed: u8,
        nonce: [u8; 32],
        request: &Value,
    ) -> MessageOutput {
        let mut request = request.clone();
        bind(module, seed, nonce, &mut request);
        let mut input = frame(
            &f.state,
            common::avm(module.address),
            "tee.verify",
            &abi(&json_bytes(&request).unwrap()),
            f.now,
            false,
        );
        input[252] = u8::from(f.patch);
        let mut wallet = module.clone();
        let proof = wallet.rotate(public_key(seed), f.now);
        attach_event(&mut input, 286 + f.state.len(), module.address, &proof);
        let out = invoke(&input, false);
        if out.status_code == 0 {
            f.state = apply_state(&f.state, &out);
        }
        out
    }
    pub fn answer_frame(
        state: &[u8],
        sender: AccountAddress,
        body: &[u8],
        now: u32,
        value: u128,
    ) -> Vec<u8> {
        let mut raw = frame_paying(
            state,
            sender,
            "tee.deploy_answer_v2",
            body,
            now,
            false,
            value,
        );
        let mut module = Module::new();
        let mut seed = 0x11;
        if let Some(id) = body.get(72..104) {
            let operator: [u8; 32] = body[..32].try_into().unwrap();
            if operator != OPERATOR && id == for_operator(operator).id {
                module = for_operator(operator);
            } else if id == current().id {
                module = current();
                seed = 0x22;
            }
        }
        let event = module.rotate(public_key(seed), now);
        attach_event(&mut raw, 286 + state.len(), module.address, &event);
        raw
    }
}
pub fn module_request(nonce: [u8; 32], now: u32) -> Value {
    nitro_request(
        json!({"nonce":hex::encode(nonce),"owner_contract":address(operator_address(OPERATOR)),"module_pubkey":hex::encode(ed25519_dalek::SigningKey::from_bytes(&[0x11;32]).verifying_key().to_bytes()),"block_time":now,"network":hex::encode(DAPP)}),
    )
}
pub fn module_report(nonce: [u8; 32]) -> Value {
    let mut sample = module_request(nonce, NOW);
    owner::bind(&owner::Module::new(), 0x11, nonce, &mut sample["verify"]);
    sample
}
pub fn verified_module(f: &mut Fixture, counter: u64, admit: bool) -> (Value, MessageOutput) {
    let module = owner::Module::new();
    let nonce = f.challenge(module_address(), counter);
    let sample = module_request(nonce, f.now);
    if admit {
        assert_eq!(
            f.call(store(), "tee.admit", &sample["admit"]).status_code,
            0
        );
    }
    let out = owner::verify(f, &module, 0x11, nonce, &sample["verify"]);
    result(&out, module_address(), 0);
    (sample, out)
}
pub fn report_sender() -> AccountAddress {
    if cfg!(feature = "nitro") {
        module_address()
    } else {
        WALLET
    }
}
pub fn module_address() -> AccountAddress {
    common::avm(owner::Module::new().address)
}

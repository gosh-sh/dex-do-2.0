#![forbid(unsafe_code)]

//! An operator's deployment-order contract from market rules R1 through R6.
//!
//! The GOSH multisig may call `avm.code_upgrade` with an empty
//! ACUG migration payload, preserving the exact order state.

use std::{collections::BTreeSet, fmt, marker::PhantomData};

use avm_contract_sdk::{
    encode_event_fields, set_owner_key, AccountAddress, CallbackIntent, Caller, CanonicalMessage,
    CodeUpgradeIntent, Contract, CurrencyAmount, EventField, EventIntent, EventKind, EventValue,
    MessageInput, MessageOutput, OutboundIntent, StateOutputMode, StatePatch, StateUpdate,
    CODE_UPGRADE_METHOD_ID, OWNER_KEY_BYTES,
};
mod daughter;
mod indexed;

#[path = "../../common/src/json_order.rs"]
mod json_order;

use serde::{
    de::{self, DeserializeOwned, MapAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use tee_market_api::k1;

const UNAUTHORIZED: u32 = 1001;
const MALFORMED: u32 = 1002;
const FULL: u32 = 1004;
const UNDERPAID: u32 = 1801;
const NOT_ADMITTED: u32 = 1802;
const UNKNOWN_PROVIDER: u32 = 1803;
const SHELL: u32 = 2;
const OWNER_KEY_OFFSET: u32 = 4;
// Fresh indexed machine history is distinct from the bounded native patch
// budget. Preserve legacy JSON capacity and its drain/transition semantics.
const MAX_INDEXED_STATE_BYTES: usize = 1_048_576;
const MAX_LEGACY_STATE_BYTES: usize = common::MAX_PATCH_BYTES;
const MAX_PATCH_BYTES: usize = common::MAX_PATCH_BYTES;
const MAX_HOSTING_BYTES: usize = 410;
const MAX_U64_DIGITS: usize = 20;
// The fixed delivery fee of a route that may be paid (G6). AVM alone selects
// the route and charges nothing on a local-free one.
pub const PAID_DELIVERY_FEE: u128 = tee_market_api::DELIVERY_FEE;
/// G6: the FUEL reserve, in SHELL, that this contract sets for its `receive` (#19), the change to the
/// ordering wallet (R2) and `transfer` to the operator (R3), a wallet or the GOSH multisig: the larger cost
/// of their handlers, measured in `.github/contract-memory/outbound-reserves.json`. The sender supplies
/// this reserve on every route.
pub const RECEIVE_RESERVE: u128 = tee_market_api::MINER_ORDER_RECEIVE_FUEL;

/// The class of every event this contract emits: the AVM method id of its name, precomputed so that
/// emitting an event hashes nothing (`event_classes_are_blake3_of_their_names`).
const EVENT_CLASSES: [(&str, u64); 14] = [
    ("deploy.order", 0x3cce4a0414e626b7),
    ("miner.order.hosting", 0xf278a66a62f93668),
    ("miner.order.hosting_v2", 0xbb4be82b2e1001d6),
    ("tee.code.locked", 0x63e4847294ca3f48),
    ("tee.daughter_order.admitted", 0xa7c1af7a530f6630),
    ("tee.daughter_order.retiring", 0xe4098e3c26225da3),
    ("deploy.daughter.ordered", 0xbb270b62e686781e),
    ("deploy.daughter.recorded", 0xe13a63296544b7b0),
    ("deploy.daughter.released", 0xc0594965dc4e46db),
    ("deploy.delete.order", 0xdaddb429d9d5687f),
    ("deploy.delete.completed", 0x1291f8a75ab66e61),
    ("deploy.daughter.refund_sent", 0xd0466817aa53e709),
    ("deploy.daughter.refund_requested", 0x9b85f09a54c97a8a),
    ("tee.call.failed", 0x465d1886e2afbd31),
];

/// AVM method ids of the order contract's methods: the first 8 bytes of BLAKE3 of the name, little-endian,
/// precomputed so that dispatch hashes nothing (`method_ids_are_blake3_of_their_names`).
const ORDER: u64 = 0xe769209310a2ab61;
const SET_HOSTING: u64 = 0xfd8a505697e6ec03;
const TRANSFER: u64 = 0x3f0a6682ef9f398a;
const ADMIT: u64 = 0xa830c01bbbd66bbd;
const RETIRE: u64 = 0xbe2a079e6565198f;
const ADMIT_DAUGHTER: u64 = 0xce9303a968723b20;
const RETIRE_DAUGHTER: u64 = 0xd9dc0f95d590cb7d;
const DAUGHTER_DELIVERED: u64 = 0xd7e09b9220966409;
const RELEASE_DAUGHTER: u64 = 0x64c1263dcef634ec;
const DELETE_MACHINE: u64 = 0x2e1310d4fd4e3307;
const CONFIRM_DAUGHTER_DELETION: u64 = 0x4e06aa1823e30638;

pub struct MinerOrder;

impl Contract for MinerOrder {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        initialize(&input).unwrap_or_else(MessageOutput::failure)
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        process(&input).unwrap_or_else(MessageOutput::failure)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Address {
    dapp_id: [u8; 32],
    account_id: [u8; 32],
}

impl From<AccountAddress> for Address {
    fn from(address: AccountAddress) -> Self {
        Self {
            dapp_id: address.dapp_id,
            account_id: address.account_id,
        }
    }
}

impl From<Address> for AccountAddress {
    fn from(address: Address) -> Self {
        Self {
            dapp_id: address.dapp_id,
            account_id: address.account_id,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Hosting {
    number: u16,
    name: String,
    price: u128,
    /// X3: the hosting profile digest of a daughter entry, lowercase 32-byte hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile_sha256: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    owner: Address,
    code_store: Address,
    /// K4: the code takes no upgrade.
    code_locked: bool,
    /// K1: the package vector from init, kept for R7 daughter checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vector: Option<Vec<u8>>,
    /// R7: admitted daughter releases with their ServiceBinding digests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    daughter_releases: Vec<daughter::DaughterRelease>,
    /// R7: the newest notified serving module release and generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    serving: Option<([u8; 32], u64)>,
    /// R7: the pending daughter orders.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    daughters: Vec<daughter::Daughter>,
    #[serde(deserialize_with = "deserialize_hosting")]
    hosting: Vec<Hosting>,
    orders: u64,
    /// R6: each id with its `retire_at`, `u64::MAX` while it is not retired.
    admitted: Vec<([u8; 32], u64)>,
    #[serde(skip)]
    indexed: Option<indexed::Layout>,
    #[serde(skip)]
    legacy_had_daughters: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetHosting {
    #[serde(deserialize_with = "deserialize_hosting")]
    hosting: Vec<Hosting>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Order {
    provider: u16,
    release_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    amount: u128,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Admit {
    release_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retire {
    release_id: String,
    retire_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput, u32> {
    if !input.state.is_empty() {
        return Err(MALFORMED);
    }
    let deployment = input.deploy().map_err(|_| MALFORMED)?;
    let packages = deployment.init_data();
    let shared = k1::shared_from_init(&input.destination.dapp_id, packages).ok_or(MALFORMED)?;
    let code_store = k1::code_store(&shared);
    // K1: the operator, the deploy's owner_id, is at {owner_id, owner_id}: the GOSH multisig or a wallet.
    let state = State {
        owner: Address {
            dapp_id: deployment.owner_id(),
            account_id: deployment.owner_id(),
        },
        code_store: Address {
            dapp_id: code_store.dapp_id(),
            account_id: code_store.account_id(),
        },
        code_locked: false,
        vector: Some(packages.to_vec()),
        daughter_releases: Vec::new(),
        serving: None,
        daughters: Vec::new(),
        hosting: Vec::new(),
        orders: 0,
        admitted: Vec::new(),
        indexed: None,
        legacy_had_daughters: false,
    };
    let mut output = commit(input, &state)?;
    output
        .event_intents
        .extend(hosting_events(input.destination, &state.hosting)?);
    Ok(output)
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput, u32> {
    // Native callback flags, cause and caller are authenticated by the SDK/runtime.
    // The fixed callback budget must not depend on the saved JSON state size.
    if input.message.is_callback() && input.message.method_id() == TRANSFER {
        return daughter::turnover_refused(input);
    }
    let method = input.message.method_id();
    let load_metadata = matches!(
        method,
        ORDER | SET_HOSTING | ADMIT | RETIRE | ADMIT_DAUGHTER | RETIRE_DAUGHTER
    );
    let mut state = indexed::decode(input.state, load_metadata)?;
    daughter::prune(&mut state);
    if input.message.is_deploy() {
        return Err(MALFORMED);
    }
    // R6: from its `retire_at` on a release is not in `admitted`.
    let now = u64::from(input.context.block_time);
    let admitted_count = state.admitted.len();
    state.admitted.retain(|(_, retire_at)| now < *retire_at);
    if method == ORDER && state.admitted.len() == admitted_count {
        // Both R2 variants only change the order counter/record. Keep the
        // validated immutable metadata bytes unless expiry actually pruned it.
        indexed::preserve_cold_metadata(&mut state);
    }
    // K1, K4: the GOSH multisig, whose account id is the GOSH DApp's id.
    let gosh = AccountAddress {
        dapp_id: state.code_store.dapp_id,
        account_id: state.code_store.dapp_id,
    };
    if input.message.is_callback() && method != CODE_UPGRADE_METHOD_ID {
        return Err(UNAUTHORIZED);
    }
    if method == CODE_UPGRADE_METHOD_ID {
        authorize(input, gosh)?;
        if state.code_locked {
            return Err(UNAUTHORIZED);
        }
        let (intent, payload) = decode_upgrade_request(input.message.body())?;
        if !payload.is_empty() {
            return Err(MALFORMED);
        }
        let update = match input.required_state_output_mode {
            StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
        };
        let mut output = MessageOutput::success(update);
        output.code_upgrade_intent = Some(intent.clone());
        output.event_intents.push(event(
            input.destination,
            "tee.code.selected",
            vec![
                EventField {
                    name: "code_hash".into(),
                    value: EventValue::Data(intent.expected_code_hash.to_vec()),
                },
                EventField {
                    name: "selected_code_id".into(),
                    value: EventValue::Data(intent.target_selected_code_id.to_vec()),
                },
            ],
        )?);
        Ok(output)
    } else if method == tee_market_api::method::LOCK_CODE {
        authorize(input, gosh)?;
        let _: Empty = decode_json(input.message.body())?;
        let locked = std::mem::replace(&mut state.code_locked, true);
        let mut output = commit(input, &state)?;
        if !locked {
            output.event_intents.push(locked_event(input)?);
        }
        Ok(output)
    } else if method == SET_HOSTING {
        authorize(input, state.owner.into())?;
        let update: SetHosting = decode_json(input.message.body())?;
        validate_hosting(&update.hosting)?;
        state.hosting = update.hosting;
        let mut output = commit(input, &state)?;
        output
            .event_intents
            .extend(hosting_events(input.destination, &state.hosting)?);
        Ok(output)
    } else if method == ADMIT {
        authorize(input, state.code_store.into())
            .or_else(|_| authorize(input, state.owner.into()))?;
        let admission: Admit = decode_json(input.message.body())?;
        let release = decode_release(&admission.release_id)?;
        // R7: a release id belongs to exactly one class.
        if state.daughter_releases.iter().any(|r| r.is(&release)) {
            return Err(MALFORMED);
        }
        if !state.admitted.iter().any(|(id, _)| *id == release) {
            state.admitted.push((release, u64::MAX));
            // R1, R2, R6: every valid hosting list, order counter and retirement
            // date must still fit after this admission.
            let hosting_bytes = serde_json::to_vec(&state.hosting)
                .map_err(|_| MALFORMED)?
                .len();
            let reserved = MAX_HOSTING_BYTES.saturating_sub(hosting_bytes)
                + (MAX_U64_DIGITS - decimal_digits(state.orders))
                + state
                    .admitted
                    .iter()
                    .map(|(_, retire_at)| MAX_U64_DIGITS - decimal_digits(*retire_at))
                    .sum::<usize>();
            return commit_with_reserve(input, &state, reserved);
        }
        commit(input, &state)
    } else if method == RETIRE {
        authorize(input, state.code_store.into())
            .or_else(|_| authorize(input, state.owner.into()))?;
        let retirement: Retire = decode_json(input.message.body())?;
        let release = decode_release(&retirement.release_id)?;
        let admitted = state.admitted.iter_mut().find(|(id, _)| *id == release);
        admitted.ok_or(NOT_ADMITTED)?.1 = retirement.retire_at;
        commit(input, &state)
    } else if method == TRANSFER {
        daughter::transfer(input, &mut state)
    } else if method == ADMIT_DAUGHTER {
        daughter::admit(input, &mut state)
    } else if method == RETIRE_DAUGHTER {
        daughter::retire(input, &mut state)
    } else if method == DAUGHTER_DELIVERED {
        daughter::delivered(input, &mut state)
    } else if method == RELEASE_DAUGHTER {
        daughter::release(input, &mut state)
    } else if method == DELETE_MACHINE {
        daughter::delete(input, &mut state)
    } else if method == CONFIRM_DAUGHTER_DELETION {
        daughter::confirm(input, &mut state)
    } else if method == ORDER {
        place_order(input, state)
    } else if method == tee_market_api::method::RECEIVE {
        let _: Empty = decode_json(input.message.body())?;
        commit(input, &state)
    } else {
        Err(MALFORMED)
    }
}

fn place_order(input: &MessageInput<'_>, mut state: State) -> Result<MessageOutput, u32> {
    let CanonicalMessage::Internal(message) = input.message else {
        return Err(UNAUTHORIZED);
    };
    if message.is_callback() {
        return Err(UNAUTHORIZED);
    }
    let order: Order = match decode_json(message.body) {
        Ok(order) => order,
        // R7: the daughter class has its own exact body.
        Err(error) => {
            return match decode_json::<daughter::OrderArgsV2>(message.body) {
                Ok(args) => daughter::order_v2(input, &mut state, args),
                Err(_) => Err(error),
            }
        }
    };
    let release = decode_release(&order.release_id)?;
    let hosting = state
        .hosting
        .iter()
        .find(|entry| entry.number == order.provider)
        .ok_or(UNKNOWN_PROVIDER)?
        .clone();
    if !state.admitted.iter().any(|(id, _)| *id == release) {
        return Err(NOT_ADMITTED);
    }
    let attached = message
        .extra
        .into_iter()
        .find(|entry| entry.currency_id == SHELL)
        .map_or(0, |entry| entry.amount);
    let change = attached.checked_sub(hosting.price).ok_or(UNDERPAID)?;
    let refund = change_after_fee(change)?;
    // Do not pay a change route out of this hosting price or any other held
    // daughter order. The caller's actual attached surplus funds the route.
    if refund.is_some()
        && daughter::reserved(&state)?
            .checked_add(attached)
            .is_none_or(|required| required > balance(input))
    {
        return Err(daughter::NOT_COVERED);
    }
    state.orders = state.orders.checked_add(1).ok_or(MALFORMED)?;
    let mut output = commit(input, &state)?;
    if message.has_callback_request() {
        output.callback_result_body = state.orders.to_le_bytes().to_vec();
    }
    output.event_intents.push(order_event(
        input.destination,
        state.orders,
        message.source,
        &hosting,
        release,
    )?);

    // The change always carries the measured reserve of the wallet's `receive`,
    // never the inbound reserve (G6, R2), and pays its fixed outgoing funding;
    // AVM alone selects the route.
    if let Some(amount) = refund {
        output
            .outbound_intents
            .push(receive_intent(message.source, amount)?);
    }
    Ok(output)
}

/// The change of an order after its fixed outgoing funding (R2, G6): the
/// `receive` reserve and the fixed delivery fee; zero change is not sent.
fn change_after_fee(change: u128) -> Result<Option<u128>, u32> {
    if change == 0 {
        return Ok(None);
    }
    // A nonzero attachment must not be silently retained merely because it
    // cannot cover the outgoing native reserve and still return a value.
    change
        .checked_sub(RECEIVE_RESERVE + PAID_DELIVERY_FEE)
        .filter(|amount| *amount != 0)
        .map(Some)
        .ok_or(daughter::NOT_COVERED)
}

fn balance(input: &MessageInput<'_>) -> u128 {
    input
        .extra
        .into_iter()
        .find(|entry| entry.currency_id == SHELL)
        .map_or(0, |entry| entry.amount)
}

fn authorize(input: &MessageInput<'_>, address: AccountAddress) -> Result<(), u32> {
    if !input.message.is_callback() && input.caller == Caller::Internal(address) {
        Ok(())
    } else {
        Err(UNAUTHORIZED)
    }
}

fn decode_upgrade_request(body: &[u8]) -> Result<(CodeUpgradeIntent, &[u8]), u32> {
    let payload = body.get(72..).ok_or(MALFORMED)?;
    let length = u32::try_from(payload.len()).map_err(|_| MALFORMED)?;
    if body.get(..4) != Some(b"ACUG") || body.get(68..72) != Some(length.to_le_bytes().as_slice()) {
        return Err(MALFORMED);
    }
    Ok((
        CodeUpgradeIntent {
            target_selected_code_id: body[4..36].try_into().map_err(|_| MALFORMED)?,
            expected_code_hash: body[36..68].try_into().map_err(|_| MALFORMED)?,
        },
        payload,
    ))
}

fn validate_hosting(hosting: &[Hosting]) -> Result<(), u32> {
    let mut numbers = BTreeSet::new();
    for entry in hosting {
        if !numbers.insert(entry.number) || !entry.name.is_ascii() || entry.name.len() > 16 {
            return Err(MALFORMED);
        }
        if let Some(profile) = &entry.profile_sha256 {
            daughter::hex::<32>(profile)?;
        }
    }
    Ok(())
}

fn commit(input: &MessageInput<'_>, state: &State) -> Result<MessageOutput, u32> {
    commit_with_reserve(input, state, 0)
}

fn decimal_digits(value: u64) -> usize {
    value.checked_ilog10().unwrap_or(0) as usize + 1
}

fn commit_with_reserve(
    input: &MessageInput<'_>,
    state: &State,
    reserved: usize,
) -> Result<MessageOutput, u32> {
    if state.indexed.is_some() || (!state.legacy_had_daughters && !state.daughters.is_empty()) {
        return indexed::commit(input, state, reserved);
    }
    let mut data = vec![0; OWNER_KEY_BYTES];
    data.extend_from_slice(&serde_json::to_vec(state).map_err(|_| MALFORMED)?);
    let mut data = encode_bytes(&data)?;
    set_owner_key(&mut data, OWNER_KEY_OFFSET, state.owner.account_id).map_err(|_| MALFORMED)?;
    if data
        .len()
        .checked_add(reserved)
        .is_none_or(|v| v > MAX_LEGACY_STATE_BYTES)
    {
        return Err(FULL);
    }
    let state = data;
    let update = match input.required_state_output_mode {
        StateOutputMode::FullReplace => StateUpdate::FullReplace(state),
        StateOutputMode::DataPatchList => {
            StateUpdate::DataPatchList(state_patches(input.state, state)?)
        }
    };
    Ok(MessageOutput::success(update))
}

// Only differing blocks need a byte scan. Compare equal words directly;
// the SDK's Wasm target otherwise meters a byte-oriented slice comparison.
const PATCH_SCAN_BLOCK: usize = 256;

fn same_bytes(old: &[u8], new: &[u8]) -> bool {
    if old.len() != new.len() {
        return false;
    }
    let (a, tail_a) = old.as_chunks::<8>();
    let (b, tail_b) = new.as_chunks::<8>();
    a.iter()
        .zip(b)
        .all(|(a, b)| u64::from_le_bytes(*a) == u64::from_le_bytes(*b))
        && tail_a == tail_b
}

fn prefix_len(old: &[u8], new: &[u8]) -> usize {
    let mut matched = 0;
    for (a, b) in old[..old.len().min(new.len())]
        .chunks(PATCH_SCAN_BLOCK)
        .zip(new[..old.len().min(new.len())].chunks(PATCH_SCAN_BLOCK))
    {
        if !same_bytes(a, b) {
            return matched + a.iter().zip(b).take_while(|(a, b)| a == b).count();
        }
        matched += a.len();
    }
    matched
}

fn suffix_len(old: &[u8], new: &[u8]) -> usize {
    let len = old.len().min(new.len());
    let mut matched = 0;
    for (a, b) in old[old.len() - len..]
        .rchunks(PATCH_SCAN_BLOCK)
        .zip(new[new.len() - len..].rchunks(PATCH_SCAN_BLOCK))
    {
        if !same_bytes(a, b) {
            return matched
                + a.iter()
                    .rev()
                    .zip(b.iter().rev())
                    .take_while(|(a, b)| a == b)
                    .count();
        }
        matched += a.len();
    }
    matched
}

fn changed_span(old: &[u8], new: &[u8], base: usize) -> Option<StatePatch> {
    let prefix = prefix_len(old, new);
    let suffix = suffix_len(&old[prefix..], &new[prefix..]);
    let end = new.len() - suffix;
    let old_len = old.len() - prefix - suffix;
    if old_len == 0 && end == prefix {
        return None;
    }
    Some(StatePatch {
        offset: (base + prefix) as u32,
        old_len: old_len as u32,
        new_bytes: new[prefix..end].to_vec(),
    })
}

/// Produce exactly the canonical replacement bytes, retaining the native
/// aggregate patch limit independently of durable indexed-state capacity.
fn checked_patch_budget(patches: Vec<StatePatch>) -> Result<Vec<StatePatch>, u32> {
    if patches.len() > common::MAX_PATCH_RANGES
        || patches
            .iter()
            .map(|p| p.new_bytes.len())
            .try_fold(0usize, usize::checked_add)
            .is_none_or(|bytes| bytes > MAX_PATCH_BYTES)
    {
        return Err(FULL);
    }
    Ok(patches)
}

fn state_patches(old: &[u8], new: Vec<u8>) -> Result<Vec<StatePatch>, u32> {
    if new.len() > MAX_INDEXED_STATE_BYTES {
        return Err(FULL);
    }
    if old.len() > u32::MAX as usize {
        return Err(MALFORMED);
    }
    if old.is_empty() {
        return checked_patch_budget(if new.is_empty() {
            Vec::new()
        } else {
            vec![StatePatch {
                offset: 0,
                old_len: 0,
                new_bytes: new,
            }]
        });
    }
    let mut patches = Vec::new();
    if old.len() != new.len() {
        // The serialized state begins with a 4-byte ABI length. Handle it
        // separately so an inserted/deleted JSON field does not cause the
        // otherwise unchanged prefix to be rewritten with that header.
        let header = 4.min(old.len()).min(new.len());
        patches.extend(changed_span(&old[..header], &new[..header], 0));
        patches.extend(changed_span(&old[header..], &new[header..], header));
        return checked_patch_budget(patches);
    }
    for (index, (a, b)) in old
        .chunks(PATCH_SCAN_BLOCK)
        .zip(new.chunks(PATCH_SCAN_BLOCK))
        .enumerate()
    {
        if same_bytes(a, b) {
            continue;
        }
        let patch = changed_span(a, b, index * PATCH_SCAN_BLOCK).expect("differing blocks");
        // Adjacent changes can be sent together. If there are too many
        // disjoint ranges, fall back to one exact trimmed replacement rather
        // than refusing an otherwise valid state.
        if let Some(last) = patches
            .last_mut()
            .filter(|last: &&mut StatePatch| last.offset + last.old_len == patch.offset)
        {
            last.old_len += patch.old_len;
            last.new_bytes.extend_from_slice(&patch.new_bytes);
        } else {
            patches.push(patch);
            if patches.len() > common::MAX_PATCH_RANGES {
                return checked_patch_budget(changed_span(old, &new, 0).into_iter().collect());
            }
        }
    }
    checked_patch_budget(patches)
}

fn receive_intent(destination: AccountAddress, amount: u128) -> Result<OutboundIntent, u32> {
    Ok(OutboundIntent {
        input_index: 0,
        destination,
        // G6: the measured reserve of the receiver's handler, never the inbound reserve.
        fuel_fee_shells: RECEIVE_RESERVE,
        extra: vec![CurrencyAmount {
            currency_id: SHELL,
            amount,
        }],
        method_id: tee_market_api::method::RECEIVE,
        body: encode_bytes(b"{}")?,
    })
}

/// R1: `miner.order.hosting` with the stored list; X3: a list with a daughter entry emits
/// `miner.order.hosting_v2{hosting_sha256}`, SHA-256 of the same compact JSON array, instead.
fn hosting_events(
    destination: AccountAddress,
    hosting: &[Hosting],
) -> Result<Vec<EventIntent>, u32> {
    let list = serde_json::to_vec(hosting).map_err(|_| MALFORMED)?;
    if hosting.iter().all(|entry| entry.profile_sha256.is_none()) {
        return Ok(vec![event(
            destination,
            "miner.order.hosting",
            vec![EventField {
                name: "hosting".into(),
                value: EventValue::Data(list),
            }],
        )?]);
    }
    let mut events = vec![event(
        destination,
        "miner.order.hosting_v2",
        vec![EventField {
            name: "hosting_sha256".into(),
            value: EventValue::Data(sandbox_records::crypto::sha256(&list).to_vec()),
        }],
    )?];
    let name = "miner.order.hosting_list";
    events.extend(common::numbered_events(
        name,
        event_class(name),
        common::addr(destination),
        "data",
        &list,
        &[],
        1,
    ));
    if events.len() > common::MAX_EVENTS_PER_CALL {
        return Err(FULL);
    }
    Ok(events)
}

fn locked_event(input: &MessageInput<'_>) -> Result<EventIntent, u32> {
    event(
        input.destination,
        "tee.code.locked",
        vec![EventField {
            name: "selected_code_id".into(),
            value: EventValue::Data(input.selected_code_id.to_vec()),
        }],
    )
}

fn order_event(
    destination: AccountAddress,
    order: u64,
    wallet: AccountAddress,
    hosting: &Hosting,
    release: [u8; 32],
) -> Result<EventIntent, u32> {
    event(
        destination,
        "deploy.order",
        vec![
            EventField {
                name: "name".into(),
                value: EventValue::Data(hosting.name.as_bytes().to_vec()),
            },
            EventField {
                name: "order".into(),
                value: EventValue::U64(order),
            },
            EventField {
                name: "price".into(),
                value: EventValue::U128(hosting.price),
            },
            EventField {
                name: "provider".into(),
                value: EventValue::U64(u64::from(hosting.number)),
            },
            EventField {
                name: "release_id".into(),
                value: EventValue::Data(release.to_vec()),
            },
            EventField {
                name: "wallet".into(),
                value: EventValue::Data(address_bytes(wallet)),
            },
        ],
    )
}

fn event(
    destination: AccountAddress,
    name: &str,
    fields: Vec<EventField>,
) -> Result<EventIntent, u32> {
    Ok(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: event_class(name),
        event_name: name.into(),
        topics: vec![address_bytes(destination)],
        fields_binary: encode_event_fields(&fields).map_err(|_| MALFORMED)?,
    })
}

fn event_class(name: &str) -> u64 {
    EVENT_CLASSES
        .iter()
        .find(|(known, _)| *known == name)
        .map_or_else(|| method_id(name), |(_, class)| *class)
}

fn address_bytes(address: AccountAddress) -> Vec<u8> {
    [address.dapp_id.as_slice(), address.account_id.as_slice()].concat()
}

fn method_id(name: &str) -> u64 {
    let hash = blake3::hash(name.as_bytes());
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&hash.as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, u32> {
    let raw = decode_bytes(bytes)?;
    json_order::validate(raw).map_err(|_| MALFORMED)?;
    serde_json::from_slice::<JsonObject<T>>(raw)
        .map(|object| object.0)
        .map_err(|_| MALFORMED)
}

// Serde structs can otherwise accept positional JSON arrays. R5 requires an
// object both for each call and for every hosting entry.
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = JsonObject<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, fields: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(fields)).map(JsonObject)
            }
        }
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn deserialize_hosting<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Hosting>, D::Error> {
    Vec::<JsonObject<Hosting>>::deserialize(deserializer)
        .map(|entries| entries.into_iter().map(|entry| entry.0).collect())
}

fn decode_bytes(bytes: &[u8]) -> Result<&[u8], u32> {
    let len = bytes
        .get(..4)
        .and_then(|prefix| prefix.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(MALFORMED)?;
    let body = bytes.get(4..).ok_or(MALFORMED)?;
    if body.len() != len as usize {
        return Err(MALFORMED);
    }
    Ok(body)
}

fn encode_bytes(bytes: &[u8]) -> Result<Vec<u8>, u32> {
    let len: u32 = bytes.len().try_into().map_err(|_| MALFORMED)?;
    let mut encoded = len.to_le_bytes().to_vec();
    encoded.extend_from_slice(bytes);
    Ok(encoded)
}

fn decode_release(value: &str) -> Result<[u8; 32], u32> {
    if value.len() != 64 {
        return Err(MALFORMED);
    }
    let mut decoded = [0; 32];
    for (byte, pair) in decoded.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let digit = |value| match value {
            b'0'..=b'9' => Ok(value - b'0'),
            b'a'..=b'f' => Ok(value - b'a' + 10),
            _ => Err(MALFORMED),
        };
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(decoded)
}

avm_contract_sdk::export_message_contract!(MinerOrder);

/// Test/diagnostic projection of either persisted state representation.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn inspect_saved_json(raw: &[u8]) -> Result<Vec<u8>, u32> {
    indexed::inspect_json(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_state_patches_preserve_exact_bytes_and_noop_is_empty() {
        let check = |old: &[u8], new: &[u8]| {
            let patches = state_patches(old, new.to_vec()).unwrap();
            assert_eq!(common::testing::apply(old, &patches), new);
            assert!(patches.len() <= common::MAX_PATCH_RANGES);
            avm_contract_sdk::encode_message_output(&MessageOutput::success(
                StateUpdate::DataPatchList(patches.clone()),
            ))
            .expect("canonical SDK patch encoding");
            patches
        };
        let old = vec![b'a'; MAX_PATCH_BYTES];
        assert!(check(&old, &old).is_empty());
        let mut new = old.clone();
        new[32] = b'b';
        new[MAX_PATCH_BYTES - 32] = b'c';
        let patches = check(&old, &new);
        assert_eq!(patches.len(), 2);
        assert_eq!(patches.iter().map(|p| p.new_bytes.len()).sum::<usize>(), 2);
        let mut inserted = old.clone();
        inserted.splice(100..100, *b"bc");
        inserted.truncate(MAX_PATCH_BYTES);
        let patches = check(&old, &inserted);
        assert_eq!(patches.iter().map(|p| p.new_bytes.len()).sum::<usize>(), 2);
        // A real length-prefix change plus one variable JSON region keeps
        // the surrounding canonical state bytes in both directions.
        let short = b"prefix-middle-unchanged-suffix";
        let long = b"prefix-inserted-middle-unchanged-suffix";
        let short = [&(short.len() as u32).to_le_bytes()[..], short].concat();
        let long = [&(long.len() as u32).to_le_bytes()[..], long].concat();
        let insert = check(&short, &long);
        assert_eq!(insert.len(), 2);
        assert_eq!(insert[1].old_len, 0);
        let remove = check(&long, &short);
        assert_eq!(remove.len(), 2);
        assert_eq!(remove[1].new_bytes.len(), 0);
        // A variable-length patch beginning directly after the ABI prefix
        // must be canonical even when the previous range touches it.
        let touching = check(b"abcdPAYLOAD-tail", b"abcEX-tail");
        assert_eq!(touching.len(), 2);
        assert_eq!(touching[0].offset + touching[0].old_len, touching[1].offset);
        let init = check(b"", b"new canonical state");
        assert_eq!(init[0].offset, 0);
        assert_eq!(init[0].old_len, 0);
    }

    #[test]
    fn changed_state_patches_respect_native_range_and_byte_caps() {
        let old = vec![b'a'; MAX_PATCH_BYTES];
        let mut new = old.clone();
        for at in (0..)
            .step_by(PATCH_SCAN_BLOCK)
            .take(common::MAX_PATCH_RANGES + 1)
        {
            new[at] = b'b';
        }
        let patches = state_patches(&old, new.clone()).unwrap();
        assert_eq!(common::testing::apply(&old, &patches), new);
        assert_eq!(patches.len(), 1, "range cap falls back without refusal");
        assert!(patches.iter().map(|p| p.new_bytes.len()).sum::<usize>() <= MAX_PATCH_BYTES);
        assert_eq!(
            state_patches(&old, vec![b'b'; MAX_PATCH_BYTES + 1]),
            Err(FULL)
        );
    }

    #[test]
    fn message_json_requires_original_key_order_without_narrowing_amounts() {
        let abi = |raw: &[u8]| {
            let mut body = (raw.len() as u32).to_le_bytes().to_vec();
            body.extend_from_slice(raw);
            body
        };
        let raw = br#"{"a":340282366920938463463374607431768211455,"b":{"a":1,"b":2}}"#;
        let decoded: serde_json::Value = decode_json(&abi(raw)).unwrap();
        assert_eq!(decoded["a"].to_string(), u128::MAX.to_string());
        for raw in [
            &br#"{"b":2,"a":1}"#[..],
            &br#"{"a":{"b":2,"a":1}}"#[..],
            &br#"{"a":1,"a":2}"#[..],
        ] {
            assert_eq!(decode_json::<serde_json::Value>(&abi(raw)), Err(MALFORMED));
        }
    }

    #[test]
    fn method_ids_are_blake3_of_their_names() {
        for (id, name) in [
            (ORDER, "miner.order.order"),
            (SET_HOSTING, "miner.order.set_hosting"),
            (TRANSFER, "miner.order.transfer"),
            (ADMIT, "miner.order.admit"),
            (RETIRE, "miner.order.retire"),
            (ADMIT_DAUGHTER, "miner.order.admit_daughter"),
            (RETIRE_DAUGHTER, "miner.order.retire_daughter"),
            (DAUGHTER_DELIVERED, "miner.order.daughter_delivered"),
            (RELEASE_DAUGHTER, "miner.order.release_daughter"),
            (DELETE_MACHINE, "miner.order.delete_machine"),
            (
                CONFIRM_DAUGHTER_DELETION,
                "miner.order.confirm_daughter_deletion",
            ),
            (tee_market_api::method::LOCK_CODE, "lock_code"),
            (tee_market_api::method::RECEIVE, "receive"),
        ] {
            assert_eq!(id, method_id(name), "{name}");
        }
    }

    #[test]
    fn event_classes_are_blake3_of_their_names() {
        for (name, class) in EVENT_CLASSES {
            assert_eq!(class, method_id(name), "{name}");
        }
    }
}

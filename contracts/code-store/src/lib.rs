#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use avm_contract_sdk::*;
use common::patch::Builder;
use common::{addr, args, internal_caller, json, respond, wire, Out, Result, FUEL};
use tee_market_api::status;
use tee_market_api::{
    event, k1, method, platform, AddArgs, CodeStoreState, Decode, DecodeError, Encode, Hash,
    Reader, RetireArgs, Shared,
};

/// Maximum account data accepted by the pinned AVM runtime.
pub const MAX_STATE: usize = 4_194_304;
/// Maximum releases to admit per call. Each admission emits one event and
/// sends up to two messages. Publication and continuation also use output slots.
pub const ADMIT_BATCH: usize = 200;
/// Maximum total admission message bytes per call, including headers. This
/// leaves room in the AVM output for events, the state patch and continuation.
pub const ADMIT_BYTES: usize = 655_360;
/// Maximum body length of a verifier admission message emitted by the code store.
const MAX_MESSAGE_BODY: usize = 65_536;
const ROLE_CATALOG_CODE_STORE: u8 = 13;

/// K3 daughter methods and the R7 selectors this store sends or accepts:
/// the first 8 bytes (little-endian) of the BLAKE3 hash of each name.
pub const CODE_STORE_ADD_DAUGHTER: u64 = 0xaf42c160fc874edb;
pub const CODE_STORE_RETIRE_DAUGHTER: u64 = 0x8142b69ff008d9fe;
pub const CODE_STORE_ALLOW_DAUGHTER_ORDER: u64 = 0xb3480b2761489c10;
pub const ORDER_DAUGHTER_DELIVERED: u64 = 0xd7e09b9220966409;
pub const ORDER_TRANSFER: u64 = method::MINER_ORDER_TRANSFER;
pub const ORDER_ADMIT_DAUGHTER: u64 = 0xce9303a968723b20;
pub const ORDER_RETIRE_DAUGHTER: u64 = 0xd9dc0f95d590cb7d;

fn order_admit_body(release_id: &[u8; 32]) -> Vec<u8> {
    let mut json = b"{\"release_id\":\"".to_vec();
    k1::hex(release_id, &mut json);
    json.extend_from_slice(b"\"}");
    k1::abi_bytes(&json)
}

/// `retire{release_id, retire_at}` (#40, V10, R6): the JSON both the verifier
/// contract and the order contract read.
fn retire_body(r: &RetireArgs) -> Vec<u8> {
    let mut json = b"{\"release_id\":\"".to_vec();
    k1::hex(&r.release_id, &mut json);
    json.extend_from_slice(b"\",\"retire_at\":");
    json::write_num(r.retire_at, &mut json);
    json.push(b'}');
    k1::abi_bytes(&json)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Account {
    Store(Box<CodeStoreState>),
}

impl Encode for Account {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Account::Store(s) => {
                let ids = k1::ids_bytes(&s.init.ids);
                (ROLE_CATALOG_CODE_STORE
                    | if s.init.root_account != [0; 32] {
                        0x40
                    } else {
                        0
                    })
                .encode(out);
                s.init.gosh.encode(out);
                out.extend_from_slice(&ids);
                if s.init.root_account != [0; 32] {
                    s.init.root_account.encode(out);
                }
                (2u8 | u8::from(s.code_locked)).encode(out);
                s.releases.encode(out);
                s.next_release.encode(out);
                s.next_item.encode(out);
                s.retired.encode(out);
                daughter::Daughters::default().encode(out);
            }
        }
    }
}

impl Decode for Account {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let init = read_init(r)?;
        let (indexed, code_locked) = read_flags(r)?;
        let state = Account::Store(Box::new(CodeStoreState {
            init,
            code_locked,
            releases: r.get()?,
            next_release: r.get()?,
            next_item: r.get()?,
            retired: r.get()?,
        }));
        let _: daughter::Daughters = if indexed {
            r.get()?
        } else {
            daughter::Daughters::decode_legacy(r)?
        };
        Ok(state)
    }
}

/// K4 upgrades preserve the original package-list preimage and state layout.
fn read_init(r: &mut Reader<'_>) -> core::result::Result<Shared, DecodeError> {
    let role: u8 = r.get()?;
    let gosh = r.get()?;
    if role & !0x40 != ROLE_CATALOG_CODE_STORE {
        return Err(DecodeError::Invalid);
    }
    let ids = k1::ids_of(r.bytes(k1::IDS_LEN)?).ok_or(DecodeError::Invalid)?;
    let mut shared = k1::shared(&gosh, &ids);
    if role & 0x40 != 0 {
        shared.root_account = r.get()?;
        if shared.root_account == [0; 32] {
            return Err(DecodeError::Invalid);
        }
    }
    Ok(shared)
}

/// Layout v6 uses the previous boolean byte as two flags: bit zero is
/// the unchanged code lock, bit one marks indexed pending footer records.
fn read_flags(r: &mut Reader<'_>) -> core::result::Result<(bool, bool), DecodeError> {
    let value: u8 = r.get()?;
    if value > 3 {
        return Err(DecodeError::Invalid);
    }
    Ok((value & 2 != 0, value & 1 != 0))
}

pub struct CodeStore;

impl Contract for CodeStore {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }

    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        // The handlers select the requested output mode and bound state growth.
        process(&input).unwrap_or_else(MessageOutput::failure)
    }
}

fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    // K1: init `ids`, owner `gosh`; in its DApp
    // only the multisig deploys it, and an external deploy is the unused copy
    // that publishes the code (line 14).
    let init =
        common::k1::shared(deploy.init_data(), deploy.owner_id()).ok_or(status::MALFORMED)?;
    common::deployed_by_dapp_root(input)?;
    let account = Account::Store(Box::new(CodeStoreState {
        init,
        code_locked: false,
        releases: Vec::new(),
        next_release: 0,
        next_item: 0,
        retired: Vec::new(),
    }));
    Ok(Out::new().finish(&account))
}

/// `avm.code_upgrade` (K2), checked against the state prefix only, so that an
/// upgrade never depends on decoding the rest of the state; the state is kept
/// and the migration payload is empty.
fn code_upgrade(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    let mut r = Reader::new(input.state);
    read_init(&mut r).map_err(|_| status::MALFORMED)?;
    if read_flags(&mut r).map_err(|_| status::MALFORMED)?.1 {
        return Err(status::UNAUTHORIZED);
    }
    common::from_dapp_root(input)?;
    let body = input.message.body();
    if body.len() != 72 || &body[..4] != b"ACUG" || body[68..] != [0; 4] {
        return Err(status::MALFORMED);
    }
    let target_selected_code_id = body[4..36].try_into().map_err(|_| status::MALFORMED)?;
    let expected_code_hash = body[36..68].try_into().map_err(|_| status::MALFORMED)?;
    if target_selected_code_id == [0; 32]
        || target_selected_code_id == input.selected_code_id
        || expected_code_hash == [0; 32]
    {
        return Err(status::MALFORMED);
    }
    let update = if input.required_state_output_mode == StateOutputMode::DataPatchList {
        StateUpdate::DataPatchList(Vec::new())
    } else {
        StateUpdate::FullReplace(input.state.to_vec())
    };
    let mut output = Out::new().finish_update(update);
    let intent = CodeUpgradeIntent {
        target_selected_code_id,
        expected_code_hash,
    };
    output.code_upgrade_intent = Some(intent.clone());
    output.event_intents.push(EventIntent {
        input_index: 0,
        kind: EventKind::External,
        event_class: u64::from_le_bytes(
            tee_market_api::blake3::hash(b"tee.code.selected")[..8]
                .try_into()
                .unwrap(),
        ),
        event_name: "tee.code.selected".into(),
        topics: vec![
            input.destination.dapp_id.to_vec(),
            input.destination.account_id.to_vec(),
        ],
        fields_binary: common::event_fields(&[
            ("code_hash", EventValue::Data(expected_code_hash.to_vec())),
            (
                "selected_code_id",
                EventValue::Data(target_selected_code_id.to_vec()),
            ),
        ]),
    });
    Ok(output)
}

/// K4: only the GOSH multisig can permanently stop code upgrades. The call
/// has an ABI-framed empty JSON object and is idempotent.
fn lock_code(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<()> {
    if internal_caller(input, status::UNAUTHORIZED)? != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    common::empty_json(input.message.body())?;
    if !s.code_locked {
        s.code_locked = true;
        out.event(
            "tee.code.locked",
            &[addr(input.destination)],
            &[(
                "selected_code_id",
                EventValue::Data(input.selected_code_id.to_vec()),
            )],
        );
    }
    Ok(())
}

/// The store state as read: the init, each publication left encoded, and
/// the next admission to send. Only publications being admitted are decoded,
/// so a call does not grow with the stored bytes.
struct Store<'a> {
    /// K3: the D1 serving module release and its generation, derived from the
    /// publications in their committed order.
    serving: Option<(Hash, u64)>,
    /// Offset of the daughter section, which follows the retired releases.
    tail: usize,
    daughters: daughter::Daughters,
    daughters_changed: bool,
    pending_inserted: Option<(usize, daughter::Pending)>,
    hot_daughters: Option<daughter::HotDaughters<'a>>,
    init: Shared,
    code_locked: bool,
    indexed: bool,
    /// Offset of the publication count.
    count: usize,
    releases: Vec<&'a [u8]>,
    /// Offset of the admission cursor, which the retired releases follow.
    cursor: usize,
    next_release: u32,
    next_item: u32,
    retired: Vec<(Hash, u64)>,
}

fn skip_data(r: &mut Reader<'_>) -> core::result::Result<(), DecodeError> {
    let len: u32 = r.get()?;
    r.bytes(len as usize).map(|_| ())
}

/// Moves past one encoded `AddArgs` without copying its bytes.
fn skip_add(r: &mut Reader<'_>) -> core::result::Result<(), DecodeError> {
    r.bytes(32)?;
    r.bytes(32)?;
    skip_data(r)?;
    let n: u32 = r.get()?;
    for _ in 0..n {
        r.bytes(1 + 32)?;
        skip_data(r)?;
    }
    skip_data(r)?;
    let n: u32 = r.get()?;
    for _ in 0..n {
        r.bytes(32)?;
    }
    Ok(())
}

#[cfg(test)]
fn read(raw: &[u8]) -> Result<Store<'_>> {
    read_mode(raw, false)
}

fn read_mode(raw: &[u8], borrow_daughters: bool) -> Result<Store<'_>> {
    let bad = |_| status::MALFORMED;
    if raw.len() > MAX_STATE {
        return Err(status::MALFORMED);
    }
    let mut r = Reader::new(raw);
    let init = read_init(&mut r).map_err(bad)?;
    let (indexed, code_locked) = read_flags(&mut r).map_err(bad)?;
    let count = r.position();
    let n: u32 = r.get().map_err(bad)?;
    let mut releases = Vec::new();
    let mut serving: Option<(Hash, u64)> = None;
    for _ in 0..n {
        let start = r.position();
        skip_add(&mut r).map_err(bad)?;
        releases.push(&raw[start..r.position()]);
        // C11.6: a publication that first names or changes the serving
        // module release increments the generation; a reannouncement does not.
        let module: Hash = raw[start + 32..start + 64]
            .try_into()
            .map_err(|_| status::MALFORMED)?;
        serving = match serving {
            Some((id, g)) if id == module => Some((id, g)),
            Some((_, g)) => Some((module, g.checked_add(1).ok_or(status::MALFORMED)?)),
            None => Some((module, 1)),
        };
    }
    let cursor = r.position();
    let next_release = r.get().map_err(bad)?;
    let next_item = r.get().map_err(bad)?;
    let retired = r.get().map_err(bad)?;
    let tail = r.position();
    let mut hot_daughters = None;
    let daughters = if indexed && borrow_daughters {
        hot_daughters = Some(daughter::HotDaughters::decode(&mut r).map_err(bad)?);
        daughter::Daughters::default()
    } else if indexed {
        r.get().map_err(bad)?
    } else {
        daughter::Daughters::decode_legacy(&mut r).map_err(bad)?
    };
    let store = Store {
        serving,
        tail,
        daughters,
        daughters_changed: false,
        pending_inserted: None,
        hot_daughters,
        init,
        code_locked,
        indexed,
        count,
        releases,
        cursor,
        next_release,
        next_item,
        retired,
    };
    if !r.is_empty() || store.next_release as usize > store.releases.len() {
        return Err(status::MALFORMED);
    }
    Ok(store)
}

fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    if input.message.is_deploy() {
        return Err(status::MALFORMED);
    }
    if input.message.method_id() == method::CODE_UPGRADE && !input.message.is_callback() {
        return code_upgrade(input);
    }
    common::shell_only(input.message.extra())?;
    if input.state.len() > MAX_STATE {
        return Err(status::MALFORMED);
    }
    let mut prefix = Reader::new(input.state);
    read_init(&mut prefix).map_err(|_| status::MALFORMED)?;
    let (indexed, _) = read_flags(&mut prefix).map_err(|_| status::MALFORMED)?;
    // Mandatory fixed sections below the flags: release count, cursor,
    // retired count and daughter release count (pending count is footer).
    let minimum = prefix.position() + 20;
    if indexed && input.message.is_callback() {
        return daughter::callback_indexed(input, minimum);
    }
    if indexed && input.message.method_id() == method::RECEIVE {
        // Ordinary top-up is a no-op on the indexed state. All ordinary
        // writers establish its canonical layout; the fixed header/footer
        // remains checked, but do not parse unrelated publications or pending
        // records just to credit value already handled by the runtime.
        daughter::pending_bounds(input.state, minimum).ok_or(status::MALFORMED)?;
        common::empty_json(input.message.body())?;
        let update = match input.required_state_output_mode {
            StateOutputMode::DataPatchList => StateUpdate::DataPatchList(Vec::new()),
            StateOutputMode::FullReplace => StateUpdate::FullReplace(input.state.to_vec()),
        };
        return Ok(Out::new().finish_update(update));
    }
    let mut s = read_mode(
        input.state,
        indexed
            && matches!(
                input.message.method_id(),
                ORDER_DAUGHTER_DELIVERED | ORDER_TRANSFER
            ),
    )?;
    let mut out = Out::new();
    let mut added = None;
    let mut retired_index = None;
    if input.message.is_callback() {
        daughter::callback(input, &mut s, &mut out)?;
        return finish(input, &s, None, None, out);
    }
    if !indexed {
        // Explicit one-time activation via an existing authenticated ordinary
        // receive. Do not start new certifications or administrative fan-out
        // while the prior layout is still active.
        if input.message.method_id() != method::RECEIVE {
            return Err(status::NOT_READY);
        }
        common::empty_json(input.message.body())?;
        common::from_dapp_root(input)?;
        return migrate_pending(input, &mut s);
    }
    match input.message.method_id() {
        method::LOCK_CODE => lock_code(input, &mut s, &mut out)?,
        method::CODE_STORE_ADD => {
            let unauthorized = status::UNAUTHORIZED;
            let sender = internal_caller(input, unauthorized)?;
            let me = addr(input.destination);
            let body = tee_market_api::codec::body_bytes(input.message.body())
                .map_err(|_| status::MALFORMED)?;
            // An empty add continues the admissions: the store's own free
            // call, or the multisig restarting them.
            if body.is_empty() {
                if sender != me && sender != common::dapp_root(input) {
                    return Err(unauthorized);
                }
            } else {
                if sender != common::dapp_root(input) {
                    return Err(unauthorized);
                }
                let a: AddArgs = common::args_raw(body)?;
                check(&a)?;
                // One class per release id: no daughter release is published again.
                let daughter = |id: &Hash| s.daughters.releases.iter().any(|d| d.release_id == *id);
                if daughter(&a.module.release_id)
                    || a.miner_releases
                        .iter()
                        .any(|r| daughter(&r.release.release_id))
                {
                    return Err(status::MALFORMED);
                }
                out.event(
                    event::RELEASE_ADDED,
                    &[me],
                    &[
                        (
                            "module_release_id",
                            EventValue::Data(a.module.release_id.to_vec()),
                        ),
                        ("snapshot_hash", EventValue::Data(a.snapshot_hash.to_vec())),
                    ],
                );
                added = Some(a);
            }
            let encoded = added.as_ref().map(Encode::to_bytes);
            if let Some(e) = &encoded {
                if input.state.len() + e.len() > MAX_STATE {
                    return Err(status::FULL);
                }
            }
            admit(input, &mut s, added, &mut out)?;
            return finish(input, &s, encoded.as_deref(), None, out);
        }
        method::CODE_STORE_RETIRE => retired_index = Some(retire(input, &mut s, &mut out)?),
        CODE_STORE_ADD_DAUGHTER => daughter::add(input, &mut s, &mut out)?,
        CODE_STORE_RETIRE_DAUGHTER => daughter::retire(input, &mut s, &mut out)?,
        CODE_STORE_ALLOW_DAUGHTER_ORDER => daughter::allow(input, &mut s, &mut out)?,
        ORDER_DAUGHTER_DELIVERED => daughter::delivered(input, &mut s, &mut out)?,
        ORDER_TRANSFER => daughter::turnover(input, &mut s, &mut out)?,
        _ => return Err(status::MALFORMED),
    }
    finish(input, &s, None, retired_index, out)
}

/// Owner-funded one-time v5→v6 migration. It preserves every old pending
/// identity, its digest and answer and every other byte of the saved state.
/// If an unusually large reordering does not fit the native patch cap,
/// reject without changing the format marker. Drain pending callbacks before
/// activation; operators may not silently lose these obligations.
fn migrate_pending(input: &MessageInput<'_>, s: &mut Store<'_>) -> Result<MessageOutput> {
    use daughter::{Pending, PENDING_BYTES};
    let raw = input.state;
    let count = s.daughters.pending.len();
    let old_count = raw
        .len()
        .checked_sub(4 + count.checked_mul(PENDING_BYTES).ok_or(status::MALFORMED)?)
        .ok_or(status::MALFORMED)?;
    if old_count < s.tail {
        return Err(status::MALFORMED);
    }
    s.daughters.pending.sort_unstable_by_key(Pending::key);
    if !s.daughters.sorted() {
        return Err(status::MALFORMED);
    }
    let marker = 2 | u8::from(s.code_locked);
    let footer = (count as u32).to_le_bytes();
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => {
            let mut b = Builder::new();
            b.replace(s.count - 1, 1, &[marker]);
            b.replace(old_count, 4, &[]);
            for (i, p) in s.daughters.pending.iter().enumerate() {
                let at = old_count + 4 + i * PENDING_BYTES;
                let next = p.to_bytes();
                if raw[at..at + PENDING_BYTES] != next {
                    b.replace(at, PENDING_BYTES, &next);
                }
            }
            b.replace(raw.len(), 0, &footer);
            StateUpdate::DataPatchList(b.finish(raw).ok_or(status::FULL)?)
        }
        StateOutputMode::FullReplace => {
            if raw.len() > 65_536 {
                return Err(status::MALFORMED);
            }
            let mut next = raw[..old_count].to_vec();
            next[s.count - 1] = marker;
            for p in &s.daughters.pending {
                p.encode(&mut next);
            }
            next.extend_from_slice(&footer);
            StateUpdate::FullReplace(next)
        }
    };
    Ok(Out::new().finish_update(update))
}

/// Above the full-replace cap, patch only the fields changed by the call.
fn finish(
    input: &MessageInput<'_>,
    s: &Store<'_>,
    added: Option<&[u8]>,
    retired_index: Option<usize>,
    out: Out,
) -> Result<MessageOutput> {
    // Administrative calls use the already funded CodeStore balance. Each
    // outgoing message keeps its own measured receiver reserve, delivery and
    // callback budget; a native refusal must not advance the admission cursor.
    let outgoing = out
        .outbound
        .iter()
        .try_fold(0u128, |total, message| {
            let value = message
                .extra
                .iter()
                .find(|x| x.currency_id == tee_market_api::SHELL_CURRENCY_ID)
                .map_or(0, |x| x.amount);
            total
                .checked_add(message.fuel_fee_shells)?
                .checked_add(tee_market_api::DELIVERY_FEE)?
                .checked_add(value)
        })
        .and_then(|total| {
            total.checked_add(
                (out.callbacks.len() as u128).checked_mul(tee_market_api::CALLBACK_FEE)?,
            )
        })
        .ok_or(status::FULL)?;
    if outgoing > common::amount_of(input.extra, tee_market_api::SHELL_CURRENCY_ID) {
        return Err(status::NOT_COVERED);
    }
    let count = (s.releases.len() + usize::from(added.is_some())) as u32;
    let cursor = s.cursor;
    // A sorted pending insertion is a record insertion plus its footer count,
    // not a rewrite of all later records. Preserve the existing state cap.
    let insert = s.pending_inserted;
    let daughters = (s.daughters_changed && insert.is_none()).then(|| {
        if s.indexed {
            s.daughters.to_bytes()
        } else {
            s.daughters.legacy_bytes()
        }
    });
    if insert.is_some()
        && input
            .state
            .len()
            .checked_add(daughter::PENDING_BYTES)
            .is_none_or(|n| n > MAX_STATE)
    {
        return Err(status::FULL);
    }
    let flags = (u8::from(s.indexed) << 1) | u8::from(s.code_locked);
    if let Some(d) = &daughters {
        if s.tail + d.len() > MAX_STATE {
            return Err(status::FULL);
        }
    }
    if input.required_state_output_mode != StateOutputMode::DataPatchList {
        let mut state = input.state[..s.count].to_vec();
        state[s.count - 1] = flags;
        count.encode(&mut state);
        state.extend_from_slice(&input.state[s.count + 4..cursor]);
        state.extend_from_slice(added.unwrap_or_default());
        s.next_release.encode(&mut state);
        s.next_item.encode(&mut state);
        s.retired.encode(&mut state);
        match &daughters {
            Some(d) => state.extend_from_slice(d),
            None => {
                if let Some((i, row)) = insert {
                    let (start, old_count) =
                        daughter::pending_bounds(input.state, s.tail).ok_or(status::MALFORMED)?;
                    if i > old_count {
                        return Err(status::MALFORMED);
                    }
                    let at = start + i * daughter::PENDING_BYTES;
                    state.extend_from_slice(&input.state[s.tail..at]);
                    row.encode(&mut state);
                    state.extend_from_slice(&input.state[at..input.state.len() - 4]);
                    ((old_count + 1) as u32).encode(&mut state);
                } else {
                    state.extend_from_slice(&input.state[s.tail..]);
                }
            }
        }
        return Ok(out.finish_raw(state));
    }
    let mut b = Builder::new();
    b.region(s.count - 1, &input.state[s.count - 1..s.count], &[flags]);
    b.region(
        s.count,
        &input.state[s.count..s.count + 4],
        &count.to_le_bytes(),
    );
    let mut tail = added.unwrap_or_default().to_vec();
    s.next_release.encode(&mut tail);
    s.next_item.encode(&mut tail);
    if added.is_some() {
        // Insert the publication and replace the cursor, preserving the
        // encoded retirement records without including them in the patch.
        b.replace(cursor, 8, &tail);
    } else {
        b.region(cursor, &input.state[cursor..cursor + 8], &tail);
    }
    if let Some(index) = retired_index {
        let count_offset = cursor + 8;
        let offset = count_offset + 4 + index * 40;
        let (id, date) = s.retired[index];
        if offset >= s.tail {
            b.region(
                count_offset,
                &input.state[count_offset..count_offset + 4],
                &(s.retired.len() as u32).to_le_bytes(),
            );
            let mut record = id.to_vec();
            record.extend_from_slice(&date.to_le_bytes());
            b.replace(s.tail, 0, &record);
        } else {
            b.region(
                offset + 32,
                &input.state[offset + 32..offset + 40],
                &date.to_le_bytes(),
            );
        }
    }
    if let Some(d) = &daughters {
        b.region(s.tail, &input.state[s.tail..], d);
    } else if let Some((i, row)) = insert {
        let (start, old_count) =
            daughter::pending_bounds(input.state, s.tail).ok_or(status::MALFORMED)?;
        if i > old_count {
            return Err(status::MALFORMED);
        }
        b.replace(start + i * daughter::PENDING_BYTES, 0, &row.to_bytes());
        b.replace(
            input.state.len() - 4,
            4,
            &((old_count + 1) as u32).to_le_bytes(),
        );
    }
    let p = b.finish(input.state).ok_or(status::FULL)?;
    Ok(out.finish_update(StateUpdate::DataPatchList(p)))
}

/// The CSP ids sent with an SNP admission, in compact form.
fn csp_ids(a: &AddArgs) -> Result<Vec<u8>> {
    if a.csp_ids.is_empty() {
        return Ok(b"[]".to_vec());
    }
    let v = json::parse(&a.csp_ids).ok_or(status::MALFORMED)?;
    v.strings().ok_or(status::MALFORMED)?;
    Ok(v.compact())
}

/// The K1 addresses admissions go to, derived once per call.
struct Targets {
    shared: Shared,
    verifiers: [Option<tee_market_api::Address>; 3],
    order: Option<tee_market_api::Address>,
}

impl Targets {
    fn verifier(&mut self, p: u8) -> Result<tee_market_api::Address> {
        let i = [platform::NITRO, platform::SNP, platform::TDX]
            .iter()
            .position(|&x| x == p)
            .ok_or(status::MALFORMED)?;
        if self.verifiers[i].is_none() {
            self.verifiers[i] = k1::verifier(&self.shared, p);
        }
        self.verifiers[i].ok_or(status::MALFORMED)
    }

    fn order(&mut self) -> tee_market_api::Address {
        *self.order.get_or_insert_with(|| k1::order(&self.shared))
    }
}

/// Owner decision of 24.11.2026: a publication of any number of miner
/// releases is admitted as far as one call's output allows, and the store
/// calls itself (free, same DApp) for the rest. `added`, when given, is the
/// publication this call appends, already decoded. A module goes to the
/// Nitro verifier, a miner release to its verifier and the order contract.
fn admit(
    input: &MessageInput<'_>,
    s: &mut Store<'_>,
    mut added: Option<AddArgs>,
    out: &mut Out,
) -> Result<()> {
    let me = addr(input.destination);
    let total = s.releases.len() + usize::from(added.is_some());
    let mut t = Targets {
        shared: s.init,
        verifiers: [None; 3],
        order: None,
    };
    let mut current: Option<(usize, AddArgs, Vec<u8>)> = None;
    let (mut count, mut bytes) = (0usize, 0usize);
    while (s.next_release as usize) < total && count < ADMIT_BATCH {
        let index = s.next_release as usize;
        if current.as_ref().is_none_or(|c| c.0 != index) {
            let a = match s.releases.get(index) {
                Some(raw) => AddArgs::from_bytes(raw).map_err(|_| status::MALFORMED)?,
                None => added.take().ok_or(status::MALFORMED)?,
            };
            let csp = csp_ids(&a)?;
            current = Some((index, a, csp));
        }
        let Some((_, a, csp)) = &current else {
            return Err(status::MALFORMED);
        };
        let item = s.next_item as usize;
        let (release, p, module) = match item.checked_sub(1) {
            None => (&a.module, platform::NITRO, true),
            Some(i) => {
                let r = a.miner_releases.get(i).ok_or(status::MALFORMED)?;
                (&r.release, r.platform, false)
            }
        };
        let csp: &[u8] = if p == platform::SNP { csp } else { b"[]" };
        let admit = wire::admit_body(&release.release_id, &release.measurements, csp, module);
        let order = (!module).then(|| order_admit_body(&release.release_id));
        // ACMO outbound header, with no attached currencies, plus its body.
        let size = 98 + admit.len() + order.as_ref().map_or(0, |o| 98 + o.len());
        // A release ID can be admitted again in another publication during
        // this same call. The ordinal, local to this execution only, prevents
        // joining that release's two independent numbered openings.
        let admission = (count + 1) as u64;
        let repeated = [
            ("admission", EventValue::U64(admission)),
            ("release_id", EventValue::Data(release.release_id.to_vec())),
        ];
        let cap = common::part_capacity("tee.release.body", "data", &repeated, 1);
        let admission_json =
            tee_market_api::codec::body_bytes(&admit).map_err(|_| status::MALFORMED)?;
        let n_events = 1 + admission_json.len().div_ceil(cap);
        if count > 0
            && (bytes + size > ADMIT_BYTES
                || out.events.len() + n_events > common::MAX_EVENTS_PER_CALL)
        {
            break;
        }
        if out.events.len() + n_events > common::MAX_EVENTS_PER_CALL {
            return Err(status::FULL);
        }
        out.event(
            event::RELEASE_ADMITTED,
            &[me],
            &[
                ("admission", EventValue::U64(admission)),
                (
                    "measurements_sha256",
                    EventValue::Data(common::crypto::sha256(&release.measurements).to_vec()),
                ),
                (
                    "platform",
                    EventValue::Data(platform::name(p).ok_or(status::MALFORMED)?.to_vec()),
                ),
                ("release_id", EventValue::Data(release.release_id.to_vec())),
            ],
        );
        out.numbered("tee.release.body", me, "data", admission_json, &repeated, 1)?;
        out.send_with_fuel(
            t.verifier(p)?,
            method::TEE_ADMIT,
            Vec::new(),
            admit,
            tee_market_api::CODE_STORE_VERIFIER_ADMIN_FUEL,
        );
        if let Some(body) = order {
            out.send_with_fuel(
                t.order(),
                method::ORDER_ADMIT,
                Vec::new(),
                body,
                tee_market_api::CODE_STORE_ORDER_ADMIN_FUEL,
            );
        }
        count += 1;
        bytes += size;
        if item == a.miner_releases.len() {
            s.next_release += 1;
            s.next_item = 0;
        } else {
            s.next_item += 1;
        }
    }
    if (s.next_release as usize) < total {
        out.send_with_fuel(
            me,
            method::CODE_STORE_ADD,
            Vec::new(),
            k1::abi_bytes(&[]),
            FUEL,
        );
    }
    Ok(())
}

/// The platform of an admitted miner release: one whose admission the store
/// has sent (before the cursor). Reads the stored publications in place.
fn admitted_platform(s: &Store<'_>, release_id: &Hash) -> Option<u8> {
    for (index, raw) in s.releases.iter().enumerate() {
        let mut r = Reader::new(raw);
        r.bytes(32).ok()?;
        r.bytes(32).ok()?;
        skip_data(&mut r).ok()?;
        let n: u32 = r.get().ok()?;
        for item in 1..=n {
            let p: u8 = r.get().ok()?;
            let id = r.bytes(32).ok()?;
            skip_data(&mut r).ok()?;
            let sent = (index as u32, item) < (s.next_release, s.next_item);
            if sent && id == release_id.as_slice() {
                return Some(p);
            }
        }
    }
    None
}

/// K3: `retire{release_id, retire_at}` (#38) only from the GOSH multisig;
/// `release_id` is an admitted miner release, else `malformed`. Records
/// `retire_at`, emits `tee.release.retiring` and sends `retire` (#40) to the
/// release's verifier contract and the GOSH multisig's order contract.
fn retire(input: &MessageInput<'_>, s: &mut Store<'_>, out: &mut Out) -> Result<usize> {
    if internal_caller(input, status::UNAUTHORIZED)? != common::dapp_root(input) {
        return Err(status::UNAUTHORIZED);
    }
    let a: RetireArgs = args(input.message.body())?;
    let p = admitted_platform(s, &a.release_id).ok_or(status::MALFORMED)?;
    let now = u64::from(input.context.block_time);
    let room = input.state.len() + 40 <= MAX_STATE;
    let index = match s.retired.iter().position(|(id, _)| *id == a.release_id) {
        Some(index) if s.retired[index].1 <= now => return Err(status::MALFORMED),
        Some(index) => {
            s.retired[index].1 = a.retire_at;
            index
        }
        None if room => {
            let index = s.retired.len();
            s.retired.push((a.release_id, a.retire_at));
            index
        }
        None => return Err(status::FULL),
    };
    let me = addr(input.destination);
    let shared = s.init;
    let verifier = k1::verifier(&shared, p).ok_or(status::MALFORMED)?;
    out.event(
        event::RELEASE_RETIRING,
        &[me],
        &[
            ("release_id", EventValue::Data(a.release_id.to_vec())),
            ("retire_at", EventValue::U64(a.retire_at)),
        ],
    );
    let body = retire_body(&a);
    out.send_with_fuel(
        verifier,
        method::TEE_RETIRE,
        Vec::new(),
        body.clone(),
        tee_market_api::CODE_STORE_VERIFIER_ADMIN_FUEL,
    );
    out.send_with_fuel(
        k1::order(&shared),
        method::ORDER_RETIRE,
        Vec::new(),
        body,
        tee_market_api::CODE_STORE_ORDER_ADMIN_FUEL,
    );
    Ok(index)
}

/// Every admission body of `a` is checked before anything is stored, so a
/// stored publication can always be admitted.
fn check(a: &AddArgs) -> Result<()> {
    let malformed = status::MALFORMED;
    if a.miner_releases
        .iter()
        .any(|r| platform::name(r.platform).is_none())
    {
        return Err(malformed);
    }
    let object = |raw: &[u8]| -> Result<()> {
        let v = json::parse_ordered(raw).ok_or(malformed)?;
        matches!(v.kind, json::Kind::Obj(_))
            .then_some(())
            .ok_or(malformed)
    };
    let csp = csp_ids(a)?;
    // K3: the adapter digests are unique and byte-sorted.
    if a.adapter_digests.windows(2).any(|w| w[0] >= w[1]) {
        return Err(malformed);
    }
    let fits = |body: Vec<u8>| -> Result<()> {
        (body.len() <= MAX_MESSAGE_BODY)
            .then_some(())
            .ok_or(malformed)
    };
    object(&a.module.measurements)?;
    fits(wire::admit_body(
        &a.module.release_id,
        &a.module.measurements,
        b"[]",
        true,
    ))?;
    for r in &a.miner_releases {
        object(&r.release.measurements)?;
        let csp: &[u8] = if r.platform == platform::SNP {
            &csp
        } else {
            b"[]"
        };
        fits(wire::admit_body(
            &r.release.release_id,
            &r.release.measurements,
            csp,
            false,
        ))?;
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
// The arena holds the live input and output during execution.
avm_contract_sdk::export_message_contract!(CodeStore);

mod daughter;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tests_daughter;

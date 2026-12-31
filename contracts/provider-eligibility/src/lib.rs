#![forbid(unsafe_code)]
//! Local prototype only: binary admission status is published at the actual
//! native transition, not the original Root decision's projected epoch.
extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;
use avm_contract_sdk::{
    decode_event_fields, Caller, Contract, EventField, EventIntent, EventKind, EventValue,
    MessageInput, MessageOutput, StateOutputMode, StatePatch, StateUpdate,
};
use common::{addr, respond, Out, Result};
use tee_market_api::{
    codec::body_bytes,
    k1,
    provider_admission::{self, Admission},
    status, Address, Encode, Hash, Reader, ACTION_ADMIT, ACTION_REMOVE,
};

pub const APPLY: u64 = 0xba3f38f985ad4b24;
pub const PUBLICATION_SALT: &[u8] = b"provider.publication";
const PUBLICATION: &[u8] = b"PEP0";
const MAGIC: &[u8] = b"PE03";
const MUTABLE_OFFSET: usize = 4 + 64 + 32 + 32;
const HEADER_BYTES: usize = MUTABLE_OFFSET + 8 + 4;
const ROW_BYTES: usize = 8; // native transition block:u32, time:u32; status by ordinal parity

pub struct ProviderEligibility;
impl Contract for ProviderEligibility {
    fn init(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, initialize(&input))
    }
    fn process_message(input: MessageInput<'_>) -> MessageOutput {
        respond(&input, process(&input))
    }
}

/// The compact append-only history is created exclusively by this contract.
/// Borrow its header and last native transition: no full history traversal.
struct State {
    root: Address,
    package: Hash,
    provider: Hash,
    governance_revision: u64,
    count: u32,
    last_block: u32,
    last_time: u32,
}
impl State {
    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > common::MAX_STATE_BYTES {
            return Err(status::FULL);
        }
        let mut r = Reader::new(raw);
        if r.bytes(4).map_err(|_| status::MALFORMED)? != MAGIC {
            return Err(status::MALFORMED);
        }
        let read = |_| status::MALFORMED;
        let root = r.get().map_err(read)?;
        let package = r.get().map_err(read)?;
        let provider = r.get().map_err(read)?;
        let governance_revision = r.get().map_err(read)?;
        let count: u32 = r.get().map_err(read)?;
        if count == 0
            || u64::from(count) > governance_revision
            || (count as usize).checked_mul(ROW_BYTES) != Some(r.remaining())
        {
            return Err(status::MALFORMED);
        }
        let mut last = Reader::new(&raw[raw.len() - ROW_BYTES..]);
        let last_block = last.get().map_err(read)?;
        let last_time = last.get().map_err(read)?;
        Ok(Self {
            root,
            package,
            provider,
            governance_revision,
            count,
            last_block,
            last_time,
        })
    }
    fn canonical(&self, destination: Address) -> bool {
        destination == k1::provider_eligibility(&self.root, &self.package, &self.provider)
    }
    fn admitted(&self) -> bool {
        !self.count.is_multiple_of(2)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub revision: u64,
    pub action: u8,
}
impl Observation {
    pub fn body(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(9);
        self.revision.encode(&mut data);
        self.action.encode(&mut data);
        k1::abi_bytes(&data)
    }
    fn decode(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body_bytes(body).map_err(|_| status::MALFORMED)?);
        let read = |_| status::MALFORMED;
        let out = Self {
            revision: r.get().map_err(read)?,
            action: r.get().map_err(read)?,
        };
        if !r.is_empty() || !matches!(out.action, ACTION_ADMIT | ACTION_REMOVE) {
            return Err(status::MALFORMED);
        }
        Ok(out)
    }
}
fn initialize(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if !input.state.is_empty() || input.message.method_id() != 0 || input.message.is_callback() {
        return Err(status::MALFORMED);
    }
    let deploy = input.deploy().map_err(|_| status::MALFORMED)?;
    if matches!(input.caller, Caller::External(_)) {
        // Inert K2 publication copy for a one-time local package registration.
        // It can never become, update or publish a provider authority.
        return if deploy.init_data().is_empty()
            && deploy.salt() == PUBLICATION_SALT
            && metadata_length(input.message.body())? == 0
        {
            Ok(Out::new().finish_raw(PUBLICATION.to_vec()))
        } else {
            Err(status::UNAUTHORIZED)
        };
    }
    let source = common::internal_caller(input, status::UNAUTHORIZED)?;
    let mut r = Reader::new(deploy.init_data());
    let root: Address = r.get().map_err(|_| status::MALFORMED)?;
    let provider: Hash = r.get().map_err(|_| status::MALFORMED)?;
    if !r.is_empty() {
        return Err(status::MALFORMED);
    }
    let package = deploy.package_id();
    if source != root
        || deploy.owner_id() != root.account_id()
        || deploy.salt() != k1::provider_eligibility_salt(&provider).as_slice()
        || deploy.init_data() != k1::provider_eligibility_init(&root, &provider).as_slice()
        || addr(input.destination) != k1::provider_eligibility(&root, &package, &provider)
    {
        return Err(status::UNAUTHORIZED);
    }
    // Native selected-code deploy metadata is outside the immutable K1
    // preimage. Exactly the first Root admission accompanies creation, so a
    // second governance message is not needed to make the new account useful.
    let observation = constructor_observation(input.message.body())?;
    if observation.revision != 1 || observation.action != ACTION_ADMIT {
        return Err(status::MALFORMED);
    }
    let mut raw = Vec::with_capacity(HEADER_BYTES + ROW_BYTES);
    raw.extend_from_slice(MAGIC);
    root.encode(&mut raw);
    package.encode(&mut raw);
    provider.encode(&mut raw);
    observation.revision.encode(&mut raw);
    1u32.encode(&mut raw);
    raw.extend_from_slice(&transition(input));
    let mut out = Out::new();
    emit(&mut out, input, provider, 1, true);
    Ok(out.finish_raw(raw))
}
/// `input.deploy()` has already validated the full ACDP envelope. The SDK
/// does not expose deploy_meta separately; follow the existing Boosts native
/// constructor field-list parsing and accept exactly one canonical field.
fn metadata_length(body: &[u8]) -> Result<usize> {
    Ok(u16::from_le_bytes(
        body.get(284..286)
            .ok_or(status::MALFORMED)?
            .try_into()
            .map_err(|_| status::MALFORMED)?,
    ) as usize)
}
fn constructor_observation(body: &[u8]) -> Result<Observation> {
    if body.get(4..6) != Some(&[0, 0]) {
        return Err(status::MALFORMED);
    }
    let len = metadata_length(body)?;
    let metadata = body
        .get(body.len().checked_sub(len).ok_or(status::MALFORMED)?..)
        .ok_or(status::MALFORMED)?;
    let fields = decode_event_fields(metadata).map_err(|_| status::MALFORMED)?;
    let [EventField {
        name,
        value: EventValue::Data(bytes),
    }] = fields.as_slice()
    else {
        return Err(status::MALFORMED);
    };
    if name != "observation"
        || metadata != common::event_fields(&[("observation", EventValue::Data(bytes.clone()))])
    {
        return Err(status::MALFORMED);
    }
    Observation::decode(bytes)
}
fn transition(input: &MessageInput<'_>) -> [u8; ROW_BYTES] {
    let mut row = [0; ROW_BYTES];
    row[..4].copy_from_slice(&input.context.block_seq_no.to_le_bytes());
    row[4..].copy_from_slice(&input.context.block_time.to_le_bytes());
    row
}
fn emit(out: &mut Out, input: &MessageInput<'_>, provider: Hash, revision: u64, admitted: bool) {
    let admission = Admission {
        provider,
        revision,
        admitted,
    };
    out.events.push(EventIntent {
        input_index: 0,
        kind: EventKind::Internal,
        event_class: provider_admission::EVENT_CLASS,
        event_name: provider_admission::EVENT_NAME.into(),
        topics: vec![addr(input.destination).0.to_vec()],
        fields_binary: common::event_fields(&[(
            provider_admission::FIELD_NAME,
            EventValue::Data(admission.to_bytes()),
        )]),
    });
}
fn process(input: &MessageInput<'_>) -> Result<MessageOutput> {
    common::shell_only(input.message.extra())?;
    if input.message.is_deploy() || input.message.is_callback() || input.state == PUBLICATION {
        return Err(status::UNAUTHORIZED);
    }
    let state = State::decode(input.state)?;
    if !state.canonical(addr(input.destination))
        || common::internal_caller(input, status::UNAUTHORIZED)? != state.root
    {
        return Err(status::UNAUTHORIZED);
    }
    if input.message.method_id() != APPLY {
        return Err(status::MALFORMED);
    }
    let obs = Observation::decode(input.message.body())?;
    if state.governance_revision.checked_add(1) != Some(obs.revision) {
        return Err(status::MALFORMED);
    }
    let changed = (obs.action == ACTION_ADMIT) != state.admitted();
    // Native publication time is authoritative. Do not copy the original
    // Root decision timestamp or substitute its effective epoch.
    if changed
        && (input.context.block_time < state.last_time
            || input.context.block_seq_no < state.last_block)
    {
        return Err(status::MALFORMED);
    }
    let count = if changed {
        state.count.checked_add(1).ok_or(status::FULL)?
    } else {
        state.count
    };
    if changed && input.state.len() + ROW_BYTES > common::MAX_STATE_BYTES {
        return Err(status::FULL);
    }
    let mut out = Out::new();
    if changed {
        emit(
            &mut out,
            input,
            state.provider,
            u64::from(count),
            obs.action == ACTION_ADMIT,
        );
    }
    let mut header = Vec::with_capacity(12);
    obs.revision.encode(&mut header);
    count.encode(&mut header);
    let update = match input.required_state_output_mode {
        StateOutputMode::DataPatchList => {
            let mut patches = Vec::new();
            if input.state[MUTABLE_OFFSET..HEADER_BYTES] != header {
                patches.push(StatePatch {
                    offset: MUTABLE_OFFSET as u32,
                    old_len: header.len() as u32,
                    new_bytes: header,
                });
            }
            if changed {
                patches.push(StatePatch {
                    offset: input.state.len() as u32,
                    old_len: 0,
                    new_bytes: transition(input).to_vec(),
                });
            }
            StateUpdate::DataPatchList(patches)
        }
        StateOutputMode::FullReplace => {
            let mut raw = input.state.to_vec();
            raw[MUTABLE_OFFSET..HEADER_BYTES].copy_from_slice(&header);
            if changed {
                raw.extend_from_slice(&transition(input));
            }
            StateUpdate::FullReplace(raw)
        }
    };
    Ok(out.finish_update(update))
}
avm_contract_sdk::export_message_contract!(ProviderEligibility);

#[cfg(test)]
mod tests;

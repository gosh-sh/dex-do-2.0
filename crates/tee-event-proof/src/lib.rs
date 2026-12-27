//! The check of one AVM event in its block, both read from a Block Manager (`TEE_Market.md`
//! section 3.1), which serves the events of finalized blocks only.
//!
//! From the `avm_events` row and the `block(hash)` of its block it checks by the AVM's
//! definitions that the 16 leaves give the block's `block_id`, that leaf 9 commits the AVM
//! block part in `data` and that this part holds the row's event. It returns the event's exact
//! record or the event with the inbound message of its transaction, from the block's bytes.
//!
//! Source lines cite acki-nacki `bce992d7749e920858e700c237393818362cdcf8`; the AVM
//! crates it calls are the host crates of the AVM SDK.
#![forbid(unsafe_code)]

use avm_block::AvmBlockCommitment;
pub use avm_config::SystemMinter;
use avm_event_binary_codec::EventKind;
use avm_event_binary_codec::OwnedEventValue;
use avm_event_capnp_codec::DecodedCapnpEvent;
use base64::Engine;
use bincode::Options;
use serde::Deserialize;
use serde_json::Value;

/// Why an event is not proven; the event is then not acted on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// An input does not have the form the Block Manager serves; names the input.
    Malformed(&'static str),
    /// The 16 leaves do not give the block's `block_id`.
    LeavesMismatch,
    /// The AVM block part in `data` is not the one leaf 9 commits.
    AvmPartMismatch,
    /// The block's AVM block part holds no event equal to the row.
    EventNotInBlock,
    /// The block part holds no message to the event's account whose hash is the event's
    /// `tx_hash`.
    MessageNotInBlock,
}

/// The AVM config of the network whose events are proven.
pub struct Network {
    snapshot: avm_config::ConfigSnapshot,
    retired: Vec<avm_config::ConfigSnapshot>,
}

/// `node/src/config/avm_snapshot.rs:8-11`: the profile of the node version that the network runs,
/// acki-nacki `696d261e455c5488902abec38f995070b36e8a0e` for Shellnet. A block header commits to its
/// hash, so a node with another profile needs another file here.
const WASMTIME_RELEASE_PROFILE: &[u8] = include_bytes!("wasmtime-release-profile.v1");

impl Network {
    /// The canonical AVM config of the network with this AVM network id (`None` is the
    /// default id) and these system minters: `node/src/config/avm_snapshot.rs:52-67`.
    pub fn new(
        network_id: Option<[u8; 32]>,
        system_minters: &[SystemMinter],
    ) -> Result<Self, Refusal> {
        let mut config = avm_config::network_execution_config(avm_canonical::hash_domain(
            avm_canonical::HashDomain::WasmtimeProfile,
            WASMTIME_RELEASE_PROFILE,
        ));
        if let Some(network_id) = network_id {
            config.system.network_id = network_id;
        }
        config.system.system_minters = system_minters.to_vec();
        let schema = avm_config::fixtures::active_event_schema_profile();
        let snapshot = avm_config::snapshot(config, schema.clone(), schema.schema_hash)
            .map_err(|_| Refusal::Malformed("network config"))?;
        Ok(Self {
            snapshot,
            retired: Vec::new(),
        })
    }

    /// Historical configurations are trusted network inputs for archived blocks only.
    pub fn with_retired(
        mut self,
        network_id: Option<[u8; 32]>,
        lists: &[Vec<SystemMinter>],
    ) -> Result<Self, Refusal> {
        for list in lists {
            self.retired.push(Self::new(network_id, list)?.snapshot);
        }
        Ok(self)
    }
}

impl Network {
    /// The inbound message of a transaction from its canonical bytes, with the message's hash
    /// (`avm_message_codec::message_hash`); `event_index` is 0.
    pub fn inbound(&self, bytes: &[u8]) -> Result<Inbound, Refusal> {
        self.inbound_with_handler(bytes).map(|(input, _)| input)
    }

    /// The inbound message and its native callback request handler, if present. Both are decoded
    /// from the same canonical bytes; for Wallet sends this handler is the original ingress nonce.
    pub fn inbound_with_handler(&self, bytes: &[u8]) -> Result<(Inbound, Option<u64>), Refusal> {
        let view = avm_message_codec::parse_message_view(bytes, &self.snapshot.config)
            .map_err(|_| Refusal::Malformed("message"))?;
        let hash = avm_message_codec::message_hash(&view);
        let pair = |address: avm_types::AccountAddress| (address.dapp_id, address.account_id);
        Ok(match view {
            avm_message_codec::MessageView::Internal(message) => (
                Inbound {
                    hash,
                    source: Some(pair(message.source_account_address())),
                    destination: pair(message.dst_account_address()),
                    signer: None,
                    method_id: message.method_id(),
                    deploy: message.is_deploy(),
                    body: message.body().to_vec(),
                    event_index: 0,
                },
                message
                    .callback_request()
                    .map(|view| view.request.handler_method_id),
            ),
            avm_message_codec::MessageView::External(message) => (
                Inbound {
                    hash,
                    source: None,
                    destination: pair(message.dst_account_address()),
                    signer: Some(message.pubkey()),
                    method_id: message.method_id(),
                    deploy: message.is_deploy(),
                    body: message.body().to_vec(),
                    event_index: 0,
                },
                None,
            ),
        })
    }

    /// The row of one canonical event frame as the Block Manager makes it (`event_row`), with
    /// `block_id`; no proof.
    pub fn event_of_frame(&self, block_id: &[u8; 32], frame: &[u8]) -> Result<Event, Refusal> {
        let decoded = avm_event_capnp_codec::decode_capnp_event(
            frame,
            &self.snapshot.event_schema_profile,
            &self.snapshot.config,
        )
        .map_err(|_| Refusal::Malformed("AVM event"))?;
        Ok(event_row(block_id, decoded))
    }
}

/// An AVM event in the form of an `avm_events` row, without its `chain_order`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Event {
    pub block_id: String,
    pub src_dapp_id: String,
    pub src_account: String,
    pub tx_hash: String,
    pub lt: String,
    pub time: u64,
    pub seq: u32,
    pub kind: String,
    pub event_class: String,
    pub event_name: String,
    pub topics: Vec<String>,
    pub fields: Vec<EventField>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct EventField {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: Option<String>,
}

/// The inbound message whose execution is a proven event's transaction: the event's `tx_hash`
/// is that message's hash (acki-nacki bce992d7
/// `specs/avm-vm/modules/avm-effect-materializer.md:370,550`), read from the same block part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inbound {
    pub hash: [u8; 32],
    /// The sender's DApp id and account id; `None` for an external message.
    pub source: Option<([u8; 32], [u8; 32])>,
    pub destination: ([u8; 32], [u8; 32]),
    /// The signer's key of an external message.
    pub signer: Option<[u8; 32]>,
    pub method_id: u64,
    /// A deploy message (`MessageView::is_deploy`).
    pub deploy: bool,
    pub body: Vec<u8>,
    /// The proven event's position in the block's `AvmEventLog.events`, the index of its event
    /// commitment (acki-nacki bce992d7 `specs/avm-vm/avm-block.md:1094-1100`); not its `seq`,
    /// which restarts at 0 for each execution.
    pub event_index: u32,
}

/// Checks that the block holds the event of `row` and returns its exact canonical event record
/// from the block part, the frame that the event log encodes.
pub fn prove_event_record(
    network: &Network,
    block: &Value,
    row: &Value,
) -> Result<Vec<u8>, Refusal> {
    prove_with(network, block, &parse(row, "row")?, |_, _| Ok(())).map(|(.., record)| record)
}

/// Checks that the block holds the event of `row` and returns it, decoded from the block's own
/// bytes, with the inbound message of its transaction from the same block part.
pub fn prove_event_message(
    network: &Network,
    block: &Value,
    row: &Value,
) -> Result<(Event, Inbound), Refusal> {
    prove_event_message_with_handler(network, block, row).map(|(event, input, _)| (event, input))
}

/// The same transaction link, preserving its authenticated native callback request handler.
pub fn prove_event_message_with_handler(
    network: &Network,
    block: &Value,
    row: &Value,
) -> Result<(Event, Inbound, Option<u64>), Refusal> {
    linked_event(network, block, &parse(row, "row")?)
}

/// The inbound message of the decoded event `row`, with the same checks: image builds open the
/// inputs of archived events with it.
pub fn archived_event_input(
    network: &Network,
    block: &Value,
    row: &Event,
) -> Result<Inbound, Refusal> {
    linked_event(network, block, row).map(|(_, input, _)| input)
}

fn linked_event(
    network: &Network,
    block: &Value,
    row: &Event,
) -> Result<(Event, Inbound, Option<u64>), Refusal> {
    let (event, index, (mut inbound, handler), _) =
        prove_with(network, block, row, |segment, event| {
            let account = avm_types::AccountAddress {
                dapp_id: hex32(&event.src_dapp_id, "row")?,
                account_id: hex32(&event.src_account, "row")?,
            };
            linked_message(segment, network, account, hex32(&event.tx_hash, "row")?)
        })?;
    inbound.event_index = index;
    Ok((event, inbound, handler))
}

/// The event of `row` in `block`, its position in the block's event log, what `link` gives of it
/// and its canonical record.
fn prove_with<T>(
    network: &Network,
    block: &Value,
    row: &Event,
    link: impl FnOnce(&avm_block::AvmApplySegment<'_>, &Event) -> Result<T, Refusal>,
) -> Result<(Event, u32, T, Vec<u8>), Refusal> {
    let block: Block = parse(block, "block")?;
    let (block_id, leaves) = checked_leaves(&block)?;
    let image = block_image(block.data.as_deref().ok_or(Refusal::Malformed("data"))?)?;
    let part = avm_part(&image)?;
    if avm_block::verify_avm_block_commitment(part, AvmBlockCommitment(leaves[9])).is_err() {
        return Err(Refusal::AvmPartMismatch);
    }
    // AVM wire header v1: bytes 8..40 name the config. The SDK checks it
    // again together with the rest of the header and the entire block part.
    let snapshot = std::iter::once(&network.snapshot)
        .chain(&network.retired)
        .find(|snapshot| part.get(8..40) == Some(snapshot.config_hash.as_slice()))
        .ok_or(Refusal::Malformed("AVM block part"))?;
    let parsed = avm_block::parse_avm_block_part(part, snapshot)
        .map_err(|_| Refusal::Malformed("AVM block part"))?;
    let records = parsed
        .apply_segment
        .event_records()
        .ok_or(Refusal::EventNotInBlock)?;
    let mut proven = None;
    for (index, record) in records.iter().enumerate() {
        let decoded = avm_event_capnp_codec::decode_capnp_event(
            record,
            &snapshot.event_schema_profile,
            &snapshot.config,
        )
        .map_err(|_| Refusal::Malformed("AVM event"))?;
        let event = event_row(&block_id, decoded);
        if &event == row {
            let index = u32::try_from(index).map_err(|_| Refusal::Malformed("AVM event"))?;
            proven = Some((event, index, record.to_vec()));
            break;
        }
    }
    let (event, index, record) = proven.ok_or(Refusal::EventNotInBlock)?;
    let linked = link(&parsed.apply_segment, &event)?;

    Ok((event, index, linked, record))
}

/// The message to `account` with hash `tx_hash` among the messages that the block part's queue
/// delta consumes: the consumed incoming ranges and the same-block local messages.
fn linked_message(
    segment: &avm_block::AvmApplySegment<'_>,
    network: &Network,
    account: avm_types::AccountAddress,
    tx_hash: [u8; 32],
) -> Result<(Inbound, Option<u64>), Refusal> {
    let queue = segment.message_queue_delta();
    let consumed = queue
        .consumed_ranges
        .iter()
        .filter(|range| range.account_address == account)
        .flat_map(|range| {
            range.payload.records.iter().map(move |record| {
                (
                    range.payload.message_bytes_blob,
                    record.byte_offset,
                    record.byte_len,
                )
            })
        });
    let local = &queue.same_block_local_messages;
    let local = local
        .records
        .iter()
        .filter(|record| record.dst_account_address == account)
        .map(|record| {
            (
                local.message_bytes_blob,
                record.byte_offset,
                record.byte_len,
            )
        });
    for (blob, offset, len) in consumed.chain(local) {
        let start = usize::try_from(offset).map_err(|_| Refusal::Malformed("message"))?;
        let len = usize::try_from(len).map_err(|_| Refusal::Malformed("message"))?;
        let bytes = start
            .checked_add(len)
            .and_then(|end| blob.get(start..end))
            .ok_or(Refusal::Malformed("message"))?;
        let (inbound, handler) = network.inbound_with_handler(bytes)?;
        if inbound.hash != tx_hash {
            continue;
        }
        let pair = |address: avm_types::AccountAddress| (address.dapp_id, address.account_id);
        if inbound.destination != pair(account) {
            return Err(Refusal::MessageNotInBlock);
        }
        return Ok((inbound, handler));
    }
    Err(Refusal::MessageNotInBlock)
}

fn parse<T: serde::de::DeserializeOwned>(value: &Value, what: &'static str) -> Result<T, Refusal> {
    T::deserialize(value).map_err(|_| Refusal::Malformed(what))
}

/// The block's id and its 16 leaves, whose SHA-256 Merkle root it is
/// (`node/src/types/ackinacki_block/mod.rs:517-609`; `proof-data` `merkle_root`).
fn checked_leaves(block: &Block) -> Result<([u8; 32], [[u8; 32]; 16]), Refusal> {
    let block_id = hex32(&block.block_id, "block_id")?;
    let values = &block.block_merkle_tree_leaves;
    let mut leaves = [[0u8; 32]; 16];
    if values.len() != leaves.len() {
        return Err(Refusal::Malformed("block_merkle_tree_leaves"));
    }
    for (leaf, text) in leaves.iter_mut().zip(values) {
        *leaf = hex32(text, "block_merkle_tree_leaves")?;
    }
    if proof_data::merkle::merkle_root(&leaves) != block_id {
        return Err(Refusal::LeavesMismatch);
    }
    Ok((block_id, leaves))
}

fn bincode_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

/// `Block.data`: base64 of the bincode block, zstd or raw
/// (`gql-server/src/schema/graphql_shared/block/mod.rs:193-209`); returns the block image.
fn block_image(data: &str) -> Result<Vec<u8>, Refusal> {
    let served = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|_| Refusal::Malformed("data"))?;
    let encoded = zstd::decode_all(served.as_slice()).unwrap_or(served);
    bincode_options()
        .deserialize(&encoded)
        .map_err(|_| Refusal::Malformed("data"))
}

/// `node/src/types/ackinacki_block/serialize.rs:30-42`.
const MULTI_DAPP_SENTINEL: u64 = u64::MAX;
const EMPTY_BLOCK_SENTINEL: u64 = u64::MAX - 1;
const AVM_BLOCK_PART_MARKER: &[u8] = b"AVMP";
const HASH_LEN: usize = 32;

/// The AVM block part of a block image, found by its framing
/// (`node/src/types/ackinacki_block/serialize.rs:159-390`).
fn avm_part(image: &[u8]) -> Result<&[u8], Refusal> {
    let mut rest = image;
    let len = take_u64(&mut rest)?;
    take(&mut rest, len)?; // common section
    match take_u64(&mut rest)? {
        EMPTY_BLOCK_SENTINEL => {
            let len = take_u64(&mut rest)?;
            take(&mut rest, len)?;
        }
        MULTI_DAPP_SENTINEL => {
            let count =
                u32::from_be_bytes(take(&mut rest, 4)?.try_into().map_err(|_| truncated())?);
            for _ in 0..count {
                take(&mut rest, 32)?;
                let len = take_u64(&mut rest)?;
                take(&mut rest, len)?;
            }
        }
        len => {
            take(&mut rest, len)?;
        }
    }
    take(&mut rest, 8)?; // transaction count
    if rest.len() != HASH_LEN {
        let len = take_u64(&mut rest)?;
        take(&mut rest, len)?; // durable state diff
    }
    if rest.len() == HASH_LEN {
        return Err(Refusal::EventNotInBlock); // a block without an AVM block part
    }
    if take(&mut rest, AVM_BLOCK_PART_MARKER.len())? != AVM_BLOCK_PART_MARKER {
        return Err(truncated());
    }
    take(&mut rest, HASH_LEN)?; // the embedded commitment; leaf 9 binds the bytes
    let len = take_u64(&mut rest)?;
    let part = take(&mut rest, len)?;
    if rest.len() != HASH_LEN {
        return Err(truncated());
    }
    Ok(part)
}

fn truncated() -> Refusal {
    Refusal::Malformed("data")
}

fn take<'a>(rest: &mut &'a [u8], len: impl TryInto<usize>) -> Result<&'a [u8], Refusal> {
    let len = len.try_into().map_err(|_| truncated())?;
    let (head, tail) = rest.split_at_checked(len).ok_or_else(truncated)?;
    *rest = tail;
    Ok(head)
}

fn take_u64(rest: &mut &[u8]) -> Result<u64, Refusal> {
    Ok(u64::from_be_bytes(
        take(rest, 8usize)?.try_into().map_err(|_| truncated())?,
    ))
}

/// The row the Block Manager makes of a decoded event: `node/src/database/avm_events.rs:109-235`,
/// with the kinds of `gql-server/src/schema/graphql_ext/blockchain_api/avm_events.rs`.
fn event_row(block_id: &[u8; 32], decoded: DecodedCapnpEvent) -> Event {
    let DecodedCapnpEvent { src, kind, event } = decoded;
    Event {
        block_id: hex::encode(block_id),
        src_dapp_id: hex::encode(src.dapp_id),
        src_account: hex::encode(src.account_id),
        tx_hash: hex::encode(event.tx_hash),
        lt: event.lt.to_string(),
        time: u64::from(event.time),
        seq: event.seq,
        kind: match kind {
            EventKind::ExternalEvent => "EXTERNAL",
            EventKind::InternalEvent => "INTERNAL",
        }
        .to_owned(),
        event_class: event.event_class.to_string(),
        event_name: event.event_name,
        topics: event.topics.iter().map(hex::encode).collect(),
        fields: event
            .fields
            .into_iter()
            .map(|field| {
                let (kind, value) = match field.value {
                    OwnedEventValue::Null => ("null", None),
                    OwnedEventValue::Bool(value) => ("bool", Some(value.to_string())),
                    OwnedEventValue::U64(value) => ("u64", Some(value.to_string())),
                    OwnedEventValue::I64(value) => ("i64", Some(value.to_string())),
                    OwnedEventValue::U128(value) => ("u128", Some(value.to_string())),
                    OwnedEventValue::I128(value) => ("i128", Some(value.to_string())),
                    OwnedEventValue::Text(value) => ("text", Some(value)),
                    OwnedEventValue::Data(value) => ("data", Some(hex::encode(value))),
                    OwnedEventValue::Address(value) => (
                        "address",
                        Some(format!(
                            "{}:{}",
                            hex::encode(value.dapp_id),
                            hex::encode(value.account_id)
                        )),
                    ),
                };
                EventField {
                    name: field.name,
                    kind: kind.to_owned(),
                    value,
                }
            })
            .collect(),
    }
}

#[derive(Deserialize)]
pub(crate) struct Block {
    pub(crate) block_id: String,
    pub(crate) data: Option<String>,
    pub(crate) block_merkle_tree_leaves: Vec<String>,
}

pub(crate) fn hex32(value: &str, what: &'static str) -> Result<[u8; 32], Refusal> {
    let bytes = hex::decode(value).map_err(|_| Refusal::Malformed(what))?;
    bytes.try_into().map_err(|_| Refusal::Malformed(what))
}

#[cfg(test)]
mod tests;

//! The proof of one AVM event read from a Block Manager (`TEE_Market.md` section 3.1).
//!
//! From the `avm_events` row, the `block(hash)` of its block, the `bkSetUpdates` rows
//! since the BK set the caller holds and the blocks of those rows, it checks by the
//! AVM's definitions that the 16 leaves give the block's `block_id`, that leaf 9 commits
//! the AVM block part in `data` and that this part holds the row's event, and that the
//! attestations carry the quorum of the BK set that signs the block, the set before its own
//! change, followed from the held set through each change. It returns the event decoded
//! from the block's bytes.
//!
//! Source lines cite acki-nacki `bce992d7749e920858e700c237393818362cdcf8`; the AVM
//! crates it calls are the host crates of the AVM SDK.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::sync::Mutex;

use avm_block::AvmBlockCommitment;
pub use avm_config::SystemMinter;
use avm_event_binary_codec::EventKind;
use avm_event_binary_codec::OwnedEventValue;
use avm_event_capnp_codec::DecodedCapnpEvent;
use base64::Engine;
use bincode::Options;
use gosh_blst::min_pk::AggregatePublicKey;
use gosh_blst::min_pk::PublicKey;
use gosh_blst::min_pk::Signature;
use halo2curves_axiom::bn256::Fr;
use halo2curves_axiom::group::ff::PrimeField;
use num_bigint::BigUint;
use serde::Deserialize;
use serde::Serialize;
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
    /// Leaf 2 of a block is not the commitment of the BK set followed to it.
    BkSetMismatch,
    /// Leaf 3 of a BK set change block is not the commitment of the set after its change.
    BkSetChangeMismatch,
    /// An attestation counts a signer that the BK set does not have.
    UnknownSigner,
    /// An attestation's aggregated signature does not verify.
    BadSignature,
    /// The attestations do not carry the quorum of the BK set.
    NoQuorum,
    /// The block part holds no message to the event's account whose hash is the event's
    /// `tx_hash`.
    MessageNotInBlock,
}

/// The AVM config of the network whose events are proven.
pub struct Network {
    snapshot: avm_config::ConfigSnapshot,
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
        Ok(Self { snapshot })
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

#[derive(Clone, Debug)]
struct Signer {
    pubkey: PublicKey,
    node_id: [u8; 32],
}

/// A BK set: each signer's index, BLS public key and node id (`owner_address`).
#[derive(Clone, Debug)]
pub struct BkSet {
    signers: BTreeMap<u16, Signer>,
}

/// Signer slots of the BK set commitment: `node/src/block_keeper_system/mod.rs:335-338`.
const MAX_SIGNERS: usize = 300;
const PADDING_SIGNER_INDEX: u16 = 0xFFFF;
const LIMB_BITS: usize = 104;
const NUM_LIMBS: usize = 5;

impl BkSet {
    pub fn new(
        signers: impl IntoIterator<Item = (u16, [u8; 48], [u8; 32])>,
    ) -> Result<Self, Refusal> {
        let mut set = BTreeMap::new();
        for (index, pubkey, node_id) in signers {
            let signer = Signer {
                pubkey: public_key(&pubkey)?,
                node_id,
            };
            if set.insert(index, signer).is_some() {
                return Err(Refusal::Malformed("BK set"));
            }
        }
        Ok(Self { signers: set })
    }

    /// The Poseidon commitment of leaves 2 and 3: `node/src/block_keeper_system/mod.rs:340-419`.
    /// A set past the slots has none: its extra signers would not be committed.
    fn commitment(&self) -> Option<[u8; 32]> {
        if self.signers.len() > MAX_SIGNERS {
            return None;
        }
        let limb_mask = (BigUint::from(1u64) << LIMB_BITS) - 1u64;
        let mut elements = Vec::with_capacity(MAX_SIGNERS * (1 + NUM_LIMBS));
        for (index, signer) in &self.signers {
            elements.push(field(&index.to_le_bytes())?);
            let mut x = signer.pubkey.compress();
            x[0] &= 0x1F;
            let x = BigUint::from_bytes_be(&x);
            for limb in 0..NUM_LIMBS {
                elements.push(field(
                    &((&x >> (limb * LIMB_BITS)) & &limb_mask).to_bytes_le(),
                )?);
            }
        }
        for _ in self.signers.len()..MAX_SIGNERS {
            elements.push(field(&PADDING_SIGNER_INDEX.to_le_bytes())?);
            for _ in 0..NUM_LIMBS {
                elements.push(field(&[])?);
            }
        }
        // `tvm_vm` `PoseidonSponge::hash_bytes_axiom`: T = 3, RATE = 2, R_F = 8, R_P = 57.
        let mut sponge = pse_poseidon::Poseidon::<Fr, 3, 2>::new(8, 57);
        sponge.update(&elements);
        Some(sponge.squeeze().to_repr())
    }

    /// The change of the current set: `node/src/block_keeper_system/bk_set.rs:8-100`.
    fn apply(&self, changes: &[BlockKeeperSetChange]) -> Result<Self, Refusal> {
        let mut next = self.clone();
        for change in changes {
            if let BlockKeeperSetChangeData::BlockKeeperRemoved((index, _)) = &change.change {
                next.signers.remove(index);
            }
        }
        for change in changes {
            if let BlockKeeperSetChangeData::BlockKeeperAdded((index, data)) = &change.change {
                // A keeper that comes back under a new index leaves its old one.
                next.signers
                    .retain(|_, signer| signer.node_id != data.owner_address);
                let pubkey = PublicKey::key_validate(&data.pubkey)
                    .map_err(|_| Refusal::Malformed("bk_set_update"))?;
                next.signers.insert(
                    *index,
                    Signer {
                        pubkey,
                        node_id: data.owner_address,
                    },
                );
            }
        }
        Ok(next)
    }
}

/// The pinned BK set with its height and the sets proven after it, in memory only. A set held at
/// a height signs the block of that height of its thread, before the block's own change.
pub struct HeldSets {
    pinned: BkSet,
    pinned_commitment: Option<[u8; 32]>,
    height: u64,
    proven: Mutex<ProvenSets>,
}

/// The sets by the thread and height of the block they sign.
type ProvenSets = BTreeMap<(String, u64), ([u8; 32], BkSet)>;

/// The held set and inclusive starting height selected for one event read.
pub struct Checkpoint {
    thread: String,
    event_height: u64,
    height: u64,
    commitment: Option<[u8; 32]>,
    set: BkSet,
}

impl Checkpoint {
    pub fn height(&self) -> u64 {
        self.height
    }
}

impl HeldSets {
    pub fn new(pinned: BkSet, height: u64) -> Self {
        Self {
            pinned_commitment: pinned.commitment(),
            pinned,
            height,
            proven: Mutex::default(),
        }
    }

    /// The height of the pinned set.
    pub fn pinned_height(&self) -> u64 {
        self.height
    }

    /// Selects the nearest proven set at or below the event in its thread, or the pinned set.
    pub fn checkpoint(&self, thread: &str, event_height: u64) -> Checkpoint {
        let proven = self.proven.lock().unwrap_or_else(|e| e.into_inner());
        let (height, commitment, set) = proven
            .range((thread.to_owned(), 0)..=(thread.to_owned(), event_height))
            .next_back()
            .map_or(
                (self.height, self.pinned_commitment, &self.pinned),
                |((_, height), (commitment, set))| (*height, Some(*commitment), set),
            );
        Checkpoint {
            thread: thread.to_owned(),
            event_height,
            height,
            commitment,
            set: set.clone(),
        }
    }

    /// Runs `prove` with the BK set that signs the event block `block`, followed through
    /// `changes`, and with that block's own change if it has one. The set is kept only when the
    /// proof holds. The first block to check commits the set from which its changes were read.
    pub fn prove<T>(
        &self,
        checkpoint: Checkpoint,
        changes: &[BkSetChange<'_>],
        block: &Value,
        prove: impl FnOnce(&BkSet, &[BkSetChange<'_>]) -> Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        let Checkpoint {
            thread,
            event_height,
            height,
            commitment,
            mut set,
        } = checkpoint;
        if block["thread_id"].as_str() != Some(thread.as_str())
            || block["height"].as_u64() != Some(event_height)
            || height > event_height
        {
            return Err(Refusal::Malformed("event block checkpoint"));
        }

        let mut previous = None;
        for change in changes {
            let update_height = change.update["height"]
                .as_u64()
                .ok_or(Refusal::Malformed("BK set update height"))?;
            if change.update["thread_id"].as_str() != Some(thread.as_str())
                || change.block["thread_id"].as_str() != Some(thread.as_str())
                || change.block["height"].as_u64() != Some(update_height)
                || !(height..=event_height).contains(&update_height)
                || previous.is_some_and(|previous| update_height <= previous)
                || (update_height == event_height)
                    != (change.block["block_id"] == block["block_id"])
            {
                return Err(Refusal::Malformed("BK set update position"));
            }
            previous = Some(update_height);
        }

        let first = changes.first().map_or(block, |change| change.block);
        let leaf = |block: &Value, index: usize| {
            let text = block["block_merkle_tree_leaves"][index]
                .as_str()
                .ok_or(Refusal::Malformed("block_merkle_tree_leaves"))?;
            hex32(text, "block_merkle_tree_leaves")
        };
        if commitment != Some(leaf(first, 2)?) {
            return Err(Refusal::BkSetMismatch);
        }
        let own = previous == Some(event_height);
        if !own && leaf(block, 2)? != leaf(block, 3)? {
            return Err(Refusal::BkSetChangeMismatch);
        }
        let (before, own) = changes.split_at(changes.len() - usize::from(own));
        for change in before {
            set = follow(&set, change)?.1;
        }
        let proved = prove(&set, own)?;
        if let (false, Some(commitment)) = (before.is_empty(), set.commitment()) {
            self.proven
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((thread, event_height), (commitment, set));
        }
        Ok(proved)
    }
}

/// A 32-byte little-endian field element: `halo2-base` `ScalarField::from_bytes_le`.
fn field(le: &[u8]) -> Option<Fr> {
    let mut repr = [0u8; 32];
    repr.get_mut(..le.len())?.copy_from_slice(le);
    Fr::from_repr(repr).into()
}

fn public_key(bytes: &[u8]) -> Result<PublicKey, Refusal> {
    PublicKey::key_validate(bytes).map_err(|_| Refusal::Malformed("BLS public key"))
}

/// One BK set change: its `bkSetUpdates` row and the `block(hash)` of its block.
pub struct BkSetChange<'a> {
    pub update: &'a Value,
    pub block: &'a Value,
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

/// Proves the event of `row` from its block and returns it decoded from the block's own bytes.
pub fn prove_event(
    network: &Network,
    held: &BkSet,
    changes: &[BkSetChange<'_>],
    block: &Value,
    row: &Value,
) -> Result<Event, Refusal> {
    prove_with(network, held, changes, block, row, |_, _| Ok(())).map(|(event, ..)| event)
}

/// Proves the event of `row` as `prove_event` does and returns its exact canonical event record
/// from the block part, the frame that the event log encodes.
pub fn prove_event_record(
    network: &Network,
    held: &BkSet,
    changes: &[BkSetChange<'_>],
    block: &Value,
    row: &Value,
) -> Result<Vec<u8>, Refusal> {
    prove_with(network, held, changes, block, row, |_, _| Ok(())).map(|(.., record)| record)
}

/// Proves the event of `row` as `prove_event` does and returns with it the inbound message of
/// its transaction from the same block part.
pub fn prove_event_message(
    network: &Network,
    held: &BkSet,
    changes: &[BkSetChange<'_>],
    block: &Value,
    row: &Value,
) -> Result<(Event, Inbound), Refusal> {
    prove_event_message_with_handler(network, held, changes, block, row)
        .map(|(event, input, _)| (event, input))
}

/// The same transaction link, preserving its authenticated native callback request handler.
pub fn prove_event_message_with_handler(
    network: &Network,
    held: &BkSet,
    changes: &[BkSetChange<'_>],
    block: &Value,
    row: &Value,
) -> Result<(Event, Inbound, Option<u64>), Refusal> {
    let (event, index, (mut inbound, handler), _) =
        prove_with(network, held, changes, block, row, |segment, event| {
            let account = avm_types::AccountAddress {
                dapp_id: hex32(&event.src_dapp_id, "row")?,
                account_id: hex32(&event.src_account, "row")?,
            };
            linked_message(segment, network, account, hex32(&event.tx_hash, "row")?)
        })?;
    inbound.event_index = index;
    Ok((event, inbound, handler))
}

fn prove_with<T>(
    network: &Network,
    held: &BkSet,
    changes: &[BkSetChange<'_>],
    block: &Value,
    row: &Value,
    link: impl FnOnce(&avm_block::AvmApplySegment<'_>, &Event) -> Result<T, Refusal>,
) -> Result<(Event, u32, T, Vec<u8>), Refusal> {
    let row: Event = parse(row, "row")?;
    let block: Block = parse(block, "block")?;
    let (block_id, leaves) = checked_leaves(&block)?;

    let matched = committed_event(
        network,
        block.data.as_deref(),
        &block_id,
        leaves[9],
        &row,
        link,
    )?;

    // A block is signed by the set before its own change, which gives the set of the next
    // block (`specs/consensus-protocol.md:22`). The inclusive `bkSetUpdates` range ends with
    // the event block's own change (`specs/block-manager/latest_bk_set.md:69-75`); following
    // it checks the block of the event's `block_id` with the set before that change.
    let mut set = held.clone();
    let mut signed = false;
    for change in changes {
        let (changed, next) = follow(&set, change)?;
        signed = changed == block_id;
        set = next;
    }
    if !signed {
        check_signed(&block_id, &block, &leaves, &set)?;
    }
    Ok(matched)
}

/// Open the exact input of an event in a block from a trusted archive, checking the block and
/// message commitments. Image builds trust their configured Block Manager for finality.
pub fn archived_event_input(
    network: &Network,
    block: &Value,
    row: &Event,
) -> Result<Inbound, Refusal> {
    let block_id = block["block_id"]
        .as_str()
        .ok_or(Refusal::Malformed("block_id"))?;
    let leaves: Vec<String> = parse(
        &block["block_merkle_tree_leaves"],
        "block_merkle_tree_leaves",
    )?;
    let (block_id, leaves) = checked_block_leaves(block_id, &leaves)?;
    let (_, _, input, _) = committed_event(
        network,
        block["data"].as_str(),
        &block_id,
        leaves[9],
        row,
        |segment, event| {
            let account = avm_types::AccountAddress {
                dapp_id: hex32(&event.src_dapp_id, "row")?,
                account_id: hex32(&event.src_account, "row")?,
            };
            linked_message(segment, network, account, hex32(&event.tx_hash, "row")?)
                .map(|(input, _)| input)
        },
    )?;
    Ok(input)
}

fn committed_event<T>(
    network: &Network,
    data: Option<&str>,
    block_id: &[u8; 32],
    commitment: [u8; 32],
    row: &Event,
    link: impl FnOnce(&avm_block::AvmApplySegment<'_>, &Event) -> Result<T, Refusal>,
) -> Result<(Event, u32, T, Vec<u8>), Refusal> {
    let image = block_image(data.ok_or(Refusal::Malformed("data"))?)?;
    let part = avm_part(&image)?;
    if avm_block::verify_avm_block_commitment(part, AvmBlockCommitment(commitment)).is_err() {
        return Err(Refusal::AvmPartMismatch);
    }
    let parsed = avm_block::parse_avm_block_part(part, &network.snapshot)
        .map_err(|_| Refusal::Malformed("AVM block part"))?;
    let records = parsed
        .apply_segment
        .event_records()
        .ok_or(Refusal::EventNotInBlock)?;
    let mut proven = None;
    for (index, record) in records.iter().enumerate() {
        let decoded = avm_event_capnp_codec::decode_capnp_event(
            record,
            &network.snapshot.event_schema_profile,
            &network.snapshot.config,
        )
        .map_err(|_| Refusal::Malformed("AVM event"))?;
        let event = event_row(block_id, decoded);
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

/// One BK set change: the outgoing set signs its block, leaf 3 commits the incoming set
/// (`specs/block-manager/latest_bk_set.md:69-79`). Returns the block's id and the incoming set.
fn follow(set: &BkSet, change: &BkSetChange<'_>) -> Result<([u8; 32], BkSet), Refusal> {
    let update: BkSetUpdate = parse(change.update, "bkSetUpdates row")?;
    let block: Block = parse(change.block, "block")?;
    let (block_id, leaves) = checked_leaves(&block)?;
    if hex32(&update.block_id, "bkSetUpdates row")? != block_id {
        return Err(Refusal::Malformed("bkSetUpdates row"));
    }
    check_signed(&block_id, &block, &leaves, set)?;
    let bytes =
        hex::decode(&update.bk_set_update).map_err(|_| Refusal::Malformed("bk_set_update"))?;
    // `node/src/database/serialize_block.rs:450`: bincode of the block's changes.
    let changes: Vec<BlockKeeperSetChange> = bincode_options()
        .deserialize(&bytes)
        .map_err(|_| Refusal::Malformed("bk_set_update"))?;
    let next = set.apply(&changes)?;
    if next.commitment() != Some(leaves[3]) {
        return Err(Refusal::BkSetChangeMismatch);
    }
    Ok((block_id, next))
}

/// Leaf 2 commits `set` and the block's attestations carry its quorum.
fn check_signed(
    block_id: &[u8; 32],
    block: &Block,
    leaves: &[[u8; 32]; 16],
    set: &BkSet,
) -> Result<(), Refusal> {
    if set.commitment() != Some(leaves[2]) {
        return Err(Refusal::BkSetMismatch);
    }
    verify_attestations(block_id, block.seq_no, &block.attestations, set)
}

/// The block's id and its 16 leaves, whose SHA-256 Merkle root it is
/// (`node/src/types/ackinacki_block/mod.rs:517-609`; `proof-data` `merkle_root`).
fn checked_leaves(block: &Block) -> Result<([u8; 32], [[u8; 32]; 16]), Refusal> {
    checked_block_leaves(&block.block_id, &block.block_merkle_tree_leaves)
}

fn checked_block_leaves(
    id: &str,
    values: &[String],
) -> Result<([u8; 32], [[u8; 32]; 16]), Refusal> {
    let block_id = hex32(id, "block_id")?;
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
    pub(crate) seq_no: u32,
    pub(crate) data: Option<String>,
    pub(crate) block_merkle_tree_leaves: Vec<String>,
    pub(crate) attestations: Vec<Attestation>,
}

#[derive(Clone, Deserialize)]
pub(crate) struct Attestation {
    pub(crate) parent_block_id: String,
    pub(crate) envelope_hash: String,
    pub(crate) target_type: String,
    pub(crate) aggregated_signature: String,
    pub(crate) signature_occurrences: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct BkSetUpdate {
    block_id: String,
    bk_set_update: String,
}

/// `node/src/node/associated_types.rs:312-326`.
#[derive(Clone, Copy, Serialize)]
pub(crate) enum TargetType {
    Primary,
    Fallback,
}

/// The signed `AttestationData`, `bincode` as `node/src/bls/mod.rs:15-20` signs it; a
/// `BlockIdentifier` is serde bytes (`node/libs/node-types/src/types.rs:75`).
#[derive(Serialize)]
struct AttestationData {
    parent_block_id: Vec<u8>,
    block_id: Vec<u8>,
    block_seq_no: u32,
    envelope_hash: [u8; 32],
    target_type: TargetType,
}

pub(crate) fn attestation_message(
    parent_block_id: [u8; 32],
    block_id: [u8; 32],
    block_seq_no: u32,
    envelope_hash: [u8; 32],
    target_type: TargetType,
) -> Vec<u8> {
    let data = AttestationData {
        parent_block_id: parent_block_id.to_vec(),
        block_id: block_id.to_vec(),
        block_seq_no,
        envelope_hash,
        target_type,
    };
    bincode::serialize(&data).expect("bincode of fixed-size fields")
}

/// `node/src/bls/gosh_bls.rs:21`.
pub(crate) const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

/// Each attestation's aggregated signature over the block's `AttestationData`
/// (`node/src/bls/envelope.rs:120-165`, `node/src/bls/gosh_bls.rs:272-312`) and the quorum of
/// the signers (`node/src/block/verify.rs:485-519`; `specs/consensus-protocol.md:48-69`).
pub(crate) fn verify_attestations(
    block_id: &[u8; 32],
    seq_no: u32,
    attestations: &[Attestation],
    set: &BkSet,
) -> Result<(), Refusal> {
    // An empty set has no quorum: its thresholds would pass a block without attestations.
    if set.signers.is_empty() {
        return Err(Refusal::NoQuorum);
    }
    let mut primary = BTreeSet::new();
    let mut fallback = BTreeSet::new();
    for attestation in attestations {
        let target_type = match attestation.target_type.as_str() {
            "PRIMARY" => TargetType::Primary,
            "FALLBACK" => TargetType::Fallback,
            _ => return Err(Refusal::Malformed("target_type")),
        };
        let message = attestation_message(
            hex32(&attestation.parent_block_id, "parent_block_id")?,
            *block_id,
            seq_no,
            hex32(&attestation.envelope_hash, "envelope_hash")?,
            target_type,
        );
        let signature = hex::decode(&attestation.aggregated_signature)
            .ok()
            .and_then(|bytes| bincode_options().deserialize::<Signature>(&bytes).ok())
            .ok_or(Refusal::Malformed("aggregated_signature"))?;
        let mut keys = Vec::new();
        let mut signers = Vec::new();
        for (index, count) in &attestation.signature_occurrences {
            let index: u16 = index
                .parse()
                .map_err(|_| Refusal::Malformed("signature_occurrences"))?;
            let count = occurrence_count(count)?;
            if count == 0 {
                continue;
            }
            let key = &set
                .signers
                .get(&index)
                .ok_or(Refusal::UnknownSigner)?
                .pubkey;
            keys.extend(std::iter::repeat_n(key, usize::from(count)));
            signers.push(index);
        }
        if keys.is_empty() {
            return Err(Refusal::BadSignature);
        }
        let key = AggregatePublicKey::aggregate(&keys, false).map_err(|_| Refusal::BadSignature)?;
        if signature.verify(true, &message, DST, &[], &key.to_public_key(), false)
            != gosh_blst::BLST_ERROR::BLST_SUCCESS
        {
            return Err(Refusal::BadSignature);
        }
        match target_type {
            TargetType::Primary => primary.extend(signers),
            TargetType::Fallback => fallback.extend(signers),
        }
    }
    let size = set.signers.len();
    let primary_threshold = (2 * size).div_ceil(3);
    let fallback_threshold = size / 2 + 1;
    if primary.len() >= primary_threshold
        || (primary.len() >= fallback_threshold && fallback.len() >= fallback_threshold)
    {
        Ok(())
    } else {
        Err(Refusal::NoQuorum)
    }
}

/// A count of `signature_occurrences`: a JSON number, which the Block Manager also serves in
/// `serde_json`'s arbitrary-precision wrapper (`gql-server/.../blockchain_api/attestations.rs:44-51`).
fn occurrence_count(value: &Value) -> Result<u16, Refusal> {
    let number = match value {
        Value::Object(map) if map.len() == 1 => map
            .get("$serde_json::private::Number")
            .and_then(Value::as_str)
            .and_then(|text| text.parse().ok()),
        value => value.as_u64(),
    };
    number
        .and_then(|number| u16::try_from(number).ok())
        .ok_or(Refusal::Malformed("signature_occurrences"))
}

pub(crate) fn hex32(value: &str, what: &'static str) -> Result<[u8; 32], Refusal> {
    let bytes = hex::decode(value).map_err(|_| Refusal::Malformed(what))?;
    bytes.try_into().map_err(|_| Refusal::Malformed(what))
}

/// The serde shapes of a BK set change for its bincode:
/// `node/src/block_keeper_system/mod.rs:40-68,131-153`. Serde bytes (`BlockIdentifier`, the
/// public key) have the bincode of a `Vec<u8>`, a `BigUint` that of its `u32` digits, and
/// `ProtocolVersionSupport` is its string.
#[derive(Serialize, Deserialize)]
pub(crate) struct BlockKeeperSetChange {
    pub(crate) source_block_id: Option<Vec<u8>>,
    pub(crate) change: BlockKeeperSetChangeData,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum BlockKeeperSetChangeData {
    BlockKeeperAdded((u16, BlockKeeperData)),
    BlockKeeperRemoved((u16, BlockKeeperData)),
    FutureBlockKeeperAdded((u16, BlockKeeperData)),
    FutureBlockKeeperRemoved((u16, BlockKeeperData)),
}

#[derive(Serialize, Deserialize)]
pub(crate) struct BlockKeeperData {
    pub(crate) pubkey: Vec<u8>,
    pub(crate) epoch_finish_seq_no: Option<u64>,
    pub(crate) wait_step: u64,
    pub(crate) status: BlockKeeperStatus,
    pub(crate) address: String,
    pub(crate) stake: Vec<u32>,
    pub(crate) owner_address: [u8; 32],
    pub(crate) signer_index: u16,
    pub(crate) owner_pubkey: [u8; 32],
    pub(crate) protocol_support: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) enum BlockKeeperStatus {
    PreEpoch,
    Active,
    CalledToFinish,
    Expired,
}

#[cfg(test)]
mod tests;

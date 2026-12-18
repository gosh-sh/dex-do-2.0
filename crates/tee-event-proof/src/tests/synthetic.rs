//! The generator of `tests/fixtures/event-proof.json` (`tests/fixtures/PROVENANCE.md`): a
//! deterministic block of the current AVM format with two events, the Block Manager row of one of
//! them and the BK set whose five keepers sign the block.
//!
//! The AVM block part comes from the AVM SDK 0.7.4 host crates (`host/PROVENANCE.md`) under the
//! network config of `shellnet()`; the block around it (its framing, 16 leaves, attestations and
//! BK set commitment) is the form that this crate reads, with the definitions that `lib.rs` cites.

use std::collections::BTreeMap;
use std::sync::Arc;

use avm_block::ConsumedIncomingMessageRange;
use avm_block::ConsumedIncomingMessageRangePayload;
use avm_block::ConsumedIncomingMessageRecord;
use avm_block::EconomicsDelta;
use avm_block::MessageQueueDelta;
use avm_canonical::MultiMapEntry;
use avm_canonical::MultiMapNodeSource;
use avm_canonical::MultiMapNodeView;
use avm_event_binary_codec::EventFieldView;
use avm_event_binary_codec::EventIntentView;
use avm_event_binary_codec::EventValueView;
use avm_event_capnp_codec::EventEnvelope;
use avm_message_codec::ExtraCurrencyCollectionView;
use avm_message_codec::InternalEventReadSectionView;
use avm_message_codec::InternalMessageBuildContext;
use avm_message_codec::OutboundIntentView;
use avm_state_index::AvmRoutingView;
use avm_state_index::AvmStateCommitment;
use avm_state_index::AvmStateSnapshot;
use avm_types::AccountAddress;
use base64::Engine;
use bincode::Options;

use super::*;

/// The account whose event the row is: its DApp id and account id.
const EMITTER: ([u8; 32], [u8; 32]) = ([0xa1; 32], [0xa2; 32]);
/// Another account whose event is in the same block, before the row's.
const OTHER: [u8; 32] = [0xb1; 32];
/// The sender of the inbound message whose execution emits the row's event.
const SENDER: AccountAddress = AccountAddress {
    dapp_id: [0xc1; 32],
    account_id: [0xc2; 32],
};
const SEQ_NO: u32 = 1_000;
const TIME: u32 = 1_800_000_000;
const EVENT_CLASS: u64 = 11_220_642_207_492_267_559;
const TOPIC: [u8; 32] = [0xe1; 32];

/// The BK set that signs the block: keeper `n` has index `n` and the key of seed `10 + n` and the
/// node id `[0x40 + n; 32]`.
fn bk_keepers() -> Vec<Keeper> {
    (0..5u8)
        .map(|n| (u16::from(n), generated_key(10 + n), [0x40 + n; 32]))
        .collect()
}

struct NoNodes;

impl MultiMapNodeSource for NoNodes {
    fn load_node(&self, _hash: [u8; 32]) -> Option<MultiMapNodeView<'_>> {
        None
    }
}

fn address((dapp_id, account_id): ([u8; 32], [u8; 32])) -> AccountAddress {
    AccountAddress {
        dapp_id,
        account_id,
    }
}

/// One external event of `src` at logical time `lt`, the first of its execution.
fn event(
    network: &Network,
    src: AccountAddress,
    tx_hash: [u8; 32],
    lt: u64,
    intent: &EventIntentView<'_>,
) -> Vec<u8> {
    let envelope = EventEnvelope {
        src,
        tx_hash,
        lt,
        time: TIME,
        seq: 0,
        kind: EventKind::ExternalEvent,
    };
    avm_event_capnp_codec::build_capnp_event(
        envelope,
        intent,
        &network.snapshot.event_schema_profile,
        &network.snapshot.config,
    )
    .expect("event")
}

/// An external event intent.
fn intent<'a>(
    name: &'a str,
    class: u64,
    topics: Vec<&'a [u8]>,
    fields: Vec<EventFieldView<'a>>,
) -> EventIntentView<'a> {
    EventIntentView {
        input_index: 0,
        event_name: name,
        event_class: class,
        kind: EventKind::ExternalEvent,
        topics,
        parsed_fields: fields,
    }
}

/// The AVM block part: the queue delta consumes one internal message to `EMITTER`, and the event
/// log holds an event of `OTHER` and then `EMITTER`'s `wallet.callback` of that message's
/// execution. Returns the part and the message's hash.
fn avm_block_part(network: &Network) -> (avm_block::AvmBlockPart, [u8; 32]) {
    let snapshot = &network.snapshot;
    let config = &snapshot.config;
    let message = avm_message_codec::build_internal_message(
        &OutboundIntentView {
            input_index: 0,
            is_deploy: false,
            dst_account_address: address(EMITTER),
            fuel_fee_shells: 1,
            extra_currencies: ExtraCurrencyCollectionView {
                canonical_bytes: &[],
                count: 0,
                offset: 0,
            },
            internal_event_reads: InternalEventReadSectionView {
                canonical_bytes: &[],
                count: 0,
                offset: None,
            },
            method_id: 7,
            body: b"callback",
        },
        &InternalMessageBuildContext {
            source_account_address: SENDER,
            created_lt: 1_000,
            created_at: TIME,
            callback_header: None,
        },
        None,
        config,
    )
    .expect("message");
    let events = [
        event(
            network,
            address((OTHER, OTHER)),
            [0xd1; 32],
            1_001,
            &intent(
                "market.listed",
                1,
                Vec::new(),
                vec![EventFieldView {
                    name: "amount",
                    value: EventValueView::U64(5),
                }],
            ),
        ),
        event(
            network,
            address(EMITTER),
            message.message_hash,
            1_002,
            &intent(
                "wallet.callback",
                EVENT_CLASS,
                vec![&TOPIC],
                vec![
                    EventFieldView {
                        name: "extra",
                        value: EventValueView::Data(&[]),
                    },
                    EventFieldView {
                        name: "status_code",
                        value: EventValueView::U64(0),
                    },
                ],
            ),
        ),
    ];
    let event_log =
        avm_event_capnp_codec::build_event_log(&events, &snapshot.event_schema_profile, config)
            .expect("event log");

    // No account changes, no code registry change and no internal events: the empty state
    // before and after, under the network config.
    let entries: [MultiMapEntry<'_>; 0] = [];
    let ring_root = avm_canonical::compact_multi_map_root(&entries, 32).expect("empty ring");
    let ring = avm_event_ring::apply_internal_event_delta(
        &[],
        &avm_event_ring::EventRingSnapshot::Raw {
            internal_event_ring_root: ring_root,
            records: BTreeMap::new(),
            ring_node_source: Arc::new(NoNodes),
        },
        &snapshot.event_schema_profile,
        config,
    )
    .expect("ring plan");
    let routing_view_id = [0x61; 32];
    let state = AvmStateSnapshot::try_from((
        Vec::new(),
        AvmStateCommitment {
            account_state_root: [0; 32],
            code_registry_root: [0x44; 32],
            internal_event_ring_root: ring.root_after,
        },
        AvmRoutingView::from((routing_view_id, [0; 34], 0, Vec::new())),
        snapshot,
    ))
    .expect("state");
    let previous = AvmStateCommitment::from(&state);
    let plan = avm_state_index::plan_state_updates(
        &[],
        previous.code_registry_root,
        ring.root_after,
        &state,
    )
    .expect("state plan");
    let next = avm_state_index::commit_state_update(plan.clone()).expect("state commit");
    let registry =
        avm_code_registry::parse_code_registry_delta(&[0; 4], 0, snapshot).expect("registry");
    let queue = MessageQueueDelta {
        routing_view_id,
        consumed_ranges: vec![ConsumedIncomingMessageRange {
            account_address: address(EMITTER),
            first_queue_seq: 0,
            count: 1,
            read_tail: 0,
            payload: ConsumedIncomingMessageRangePayload {
                records: vec![ConsumedIncomingMessageRecord {
                    message_kind: 1,
                    flags: 0,
                    byte_offset: 0,
                    byte_len: u32::try_from(message.bytes.len()).expect("u32"),
                }],
                message_bytes_blob: &message.bytes,
            },
        }],
        ..MessageQueueDelta::default()
    };
    let economics = EconomicsDelta::default();
    let segment = avm_block::build_apply_segment(
        &[],
        &plan,
        &queue,
        &registry,
        &ring,
        &economics,
        &[],
        &event_log,
        config,
    )
    .expect("apply segment");
    let part = avm_block::build_avm_block_part(&segment, &[], previous, next, snapshot)
        .expect("AVM block part");
    (part, message.message_hash)
}

/// `Block.data` of a block image that holds `part`, in the framing that `avm_part` reads: empty
/// common and DApp sections, no transactions, an empty durable state diff, the AVM block part
/// with its commitment, and a zero block hash; bincode, then zstd, then base64.
fn block_data(part: &avm_block::AvmBlockPart) -> String {
    let bytes = part.canonical_bytes.as_slice();
    let mut image = Vec::new();
    image.extend_from_slice(&0u64.to_be_bytes()); // common section
    image.extend_from_slice(&0u64.to_be_bytes()); // one DApp section, empty
    image.extend_from_slice(&0u64.to_be_bytes()); // transaction count
    image.extend_from_slice(&0u64.to_be_bytes()); // durable state diff
    image.extend_from_slice(AVM_BLOCK_PART_MARKER);
    image.extend_from_slice(&part.commitment.0);
    image.extend_from_slice(&u64::try_from(bytes.len()).expect("u64").to_be_bytes());
    image.extend_from_slice(bytes);
    image.extend_from_slice(&[0; HASH_LEN]);
    let encoded = bincode_options().serialize(&image).expect("bincode");
    let compressed = zstd::encode_all(encoded.as_slice(), 3).expect("zstd");
    base64::engine::general_purpose::STANDARD.encode(compressed)
}

/// The fixture: `bk_set`, the signed `block` and the Block Manager `row` of `EMITTER`'s event,
/// written from the generator's inputs, not read back from the block.
pub(super) fn fixture() -> Value {
    let network = shellnet();
    let (part, tx_hash) = avm_block_part(&network);
    let keepers = bk_keepers();
    let mut leaves: [[u8; 32]; 16] = std::array::from_fn(|n| [0x80 + n as u8; 32]);
    // Leaf 2 commits the BK set that signs the block; leaf 3 the set after the block, the same
    // set (no change); leaf 9 commits the AVM block part.
    leaves[2] = commitment_of(&keepers);
    leaves[3] = leaves[2];
    leaves[9] = part.commitment.0;
    let block = signed_block(&leaves, SEQ_NO, json!(block_data(&part)), &keepers);
    let bk_set: Vec<Value> = keepers
        .iter()
        .map(|(index, key, node_id)| {
            json!({
                "signer_index": index,
                "pubkey": hex::encode(key.sk_to_pk().compress()),
                "owner_address": hex::encode(node_id),
            })
        })
        .collect();
    let row = json!({
        "chain_order": format!("{SEQ_NO:016x}{:08x}", 1),
        "block_id": block["block_id"],
        "tx_hash": hex::encode(tx_hash),
        "lt": "1002",
        "time": TIME,
        "seq": 0,
        "kind": "EXTERNAL",
        "event_class": EVENT_CLASS.to_string(),
        "event_name": "wallet.callback",
        "src_dapp_id": hex::encode(EMITTER.0),
        "src_account": hex::encode(EMITTER.1),
        "topics": [hex::encode(TOPIC)],
        "fields": [
            {"name": "extra", "type": "data", "value": ""},
            {"name": "status_code", "type": "u64", "value": "0"},
        ],
    });
    json!({"bk_set": bk_set, "block": block, "row": row})
}

/// Writes `tests/fixtures/event-proof.json`, the generator's output; run with `--ignored`.
#[test]
#[ignore = "writes the committed fixture"]
fn write_the_fixture() {
    let path = format!(
        "{}/tests/fixtures/event-proof.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = serde_json::to_string_pretty(&fixture()).expect("JSON") + "\n";
    std::fs::write(path, text).expect("write");
}

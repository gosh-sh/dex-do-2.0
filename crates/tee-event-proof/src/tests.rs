//! The event proof on one real shellnet block (`tests/fixtures/SOURCES.md`): the proof
//! passes, and each change of one proof input is refused by its own check.

use base64::Engine;
use serde_json::json;
use serde_json::Value;

use super::*;

/// Another shellnet account that emits events, in its own DApp.
const OTHER_ACCOUNT: &str = "39bfa9bf71bfe694cfee29421b869531462876838b0fe1dc1db7b0d5dc325438";

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("fixture JSON")
}

fn h32(text: &str) -> [u8; 32] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

/// Shellnet: the default AVM network id and its system minters in the canonical order
/// (`tests/fixtures/SOURCES.md`).
fn shellnet() -> Network {
    let minter = |(account, code): (&str, &str), currency_id| SystemMinter {
        address: (h32(account), h32(account)),
        selected_code_id: h32(code),
        currency_id,
    };
    let nackl = (
        "0c645e8bb3606e494feaabc3c5b185afd572c0b60936030477fcc84cf5d2f812",
        "117bed0a830b586bcbe587f7ed0258975f2bb5a430a97c0fe7306189ac5829df",
    );
    let shell = (
        "51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896",
        "b622006f9a5c603b49fb08335cc543d3a4dea1eb4edd4e84cc704a6a804c8bb8",
    );
    let bridge = (
        "863252081c38419430f4b7d2121517f31371f448ff884b2d12d0338513b6a01a",
        "dc34771d0753d1e61bde9ec805bf92e26444e0d5841933632a041770df6cff69",
    );
    let ecc = (
        "f722f0ad15ae9cca1e32dd9bb34cd0b89617d3554d0813d6651c8321169ffdd7",
        "a0d6e3d23ae6ac584873a54789a901226bbd9d67f2cdebbe555acdebf239b2e1",
    );
    Network::new(
        None,
        &[
            minter(nackl, 1),
            minter(shell, 2),
            minter(bridge, 1),
            minter(bridge, 2),
            minter(bridge, 3),
            minter(ecc, 1),
            minter(ecc, 2),
            minter(ecc, 3),
        ],
    )
    .expect("shellnet AVM config")
}

fn block() -> Value {
    fixture("shellnet-event-block.json")["data"]["blockchain"]["block"].clone()
}

fn row() -> Value {
    fixture("shellnet-event-row.json")["data"]["blockchain"]["avm_events"]["edges"][0]["node"]
        .clone()
}

fn prove(block: &Value, row: &Value) -> Result<Event, Refusal> {
    prove_event_message(&shellnet(), block, row).map(|(event, _)| event)
}

#[test]
fn proves_the_shellnet_event_from_its_block() {
    let expected: Event = serde_json::from_value(row()).expect("row");
    assert_eq!(prove(&block(), &row()), Ok(expected));
}

#[test]
fn the_proved_record_is_the_blocks_canonical_event_of_the_row() {
    let network = shellnet();
    let record = prove_event_record(&network, &block(), &row()).expect("proof");
    let decoded = avm_event_capnp_codec::decode_capnp_event(
        &record,
        &network.snapshot.event_schema_profile,
        &network.snapshot.config,
    )
    .expect("canonical event record");
    let expected: Event = serde_json::from_value(row()).expect("row");
    let block_id = h32(block()["block_id"].as_str().expect("block id"));
    assert_eq!(event_row(&block_id, decoded), expected);
    let mut other = row();
    other["seq"] = json!(other["seq"].as_u64().expect("seq") + 1);
    assert!(prove_event_record(&network, &block(), &other).is_err());
}

/// BLAKE3 over the concatenated parts.
fn blake3_of(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// The root of the event proof tree over `leaves`, written here from the native rule and not
/// taken from the verifier: one leaf is the root; otherwise each node hashes `arity` children
/// under the domain `AVM_EVENT_PROOF_NODE`, padded with the node hash of the empty input.
fn event_proof_root(leaves: Vec<[u8; 32]>, arity: usize) -> [u8; 32] {
    let zero = blake3_of(&[b"AVM_EVENT_PROOF_NODE"]);
    let mut level = leaves;
    while level.len() > 1 {
        level = level
            .chunks(arity)
            .map(|children| {
                let mut node = b"AVM_EVENT_PROOF_NODE".to_vec();
                for index in 0..arity {
                    node.extend_from_slice(children.get(index).unwrap_or(&zero));
                }
                blake3_of(&[&node])
            })
            .collect();
    }
    level[0]
}

/// EP-01 (test specification line 180; the native event row of `Native_SSSC_Transparency.md`
/// line 73): the block's event proof root commits the event record as BLAKE3 over the domain
/// `AVM_EVENT_RECORD`, the record's u32 block-log index and its canonical bytes. The root is
/// recomputed here from the block's records, not by the verifier; another domain, no index or
/// another index gives another root. The recorded block holds one event at index 0, so the byte
/// order of the index is not exercised here.
#[test]
fn the_event_proof_root_commits_the_record_under_the_avm_event_record_domain() {
    let network = shellnet();
    let block = block();
    let record = prove_event_record(&network, &block, &row()).expect("proof");
    let image = block_image(block["data"].as_str().expect("data")).expect("block image");
    let part = avm_part(&image).expect("AVM block part");
    let parsed = avm_block::parse_avm_block_part(part, &network.snapshot).expect("parsed part");
    let records = parsed.apply_segment.event_records().expect("event log");
    assert_eq!(
        records,
        [record.as_slice()],
        "the block's one event is the proved record"
    );
    let arity = usize::from(network.snapshot.config.system.event_proof_tree_arity);
    let root = |domain: &[u8], index: &[u8]| {
        event_proof_root(vec![blake3_of(&[domain, index, &record])], arity)
    };
    let committed = parsed.header.event_proof_root;
    assert_eq!(committed, root(b"AVM_EVENT_RECORD", &0u32.to_le_bytes()));
    assert_ne!(
        committed,
        root(b"AVM_EVENT_PROOF_NODE", &0u32.to_le_bytes())
    );
    assert_ne!(committed, root(b"", &0u32.to_le_bytes()));
    assert_ne!(committed, root(b"AVM_EVENT_RECORD", b""));
    assert_ne!(committed, root(b"AVM_EVENT_RECORD", &1u32.to_le_bytes()));
}

#[test]
fn refuses_a_changed_leaf() {
    let mut block = block();
    let mut leaf =
        hex::decode(block["block_merkle_tree_leaves"][9].as_str().expect("leaf")).expect("hex");
    leaf[0] ^= 1;
    block["block_merkle_tree_leaves"][9] = json!(hex::encode(leaf));
    assert_eq!(prove(&block, &row()), Err(Refusal::LeavesMismatch));
}

#[test]
fn refuses_a_changed_data_byte() {
    let mut block = block();
    let engine = base64::engine::general_purpose::STANDARD;
    let served = engine
        .decode(block["data"].as_str().expect("data"))
        .expect("base64");
    let mut raw = zstd::decode_all(served.as_slice()).expect("zstd");
    // The last byte of the AVM block part, just before the 32-byte block hash; sent raw.
    let index = raw.len() - 33;
    raw[index] ^= 1;
    block["data"] = json!(engine.encode(&raw));
    assert_eq!(prove(&block, &row()), Err(Refusal::AvmPartMismatch));
}

#[test]
fn refuses_a_row_whose_field_differs_from_the_blocks_event() {
    let mut row = row();
    assert_eq!(row["fields"][1]["name"], json!("order"));
    row["fields"][1]["value"] = json!("2");
    assert_eq!(prove(&block(), &row), Err(Refusal::EventNotInBlock));
}

#[test]
fn refuses_an_event_of_another_account() {
    let mut row = row();
    row["src_dapp_id"] = json!(OTHER_ACCOUNT);
    row["src_account"] = json!(OTHER_ACCOUNT);
    assert_eq!(prove(&block(), &row), Err(Refusal::EventNotInBlock));
}

/// GOSH Sandbox §§2, 4: the transaction of a proven event is the execution of the inbound message
/// whose hash is the event's `tx_hash` (acki-nacki bce992d7
/// `specs/avm-vm/modules/avm-effect-materializer.md:370`); that message is in the same block part.
#[test]
fn proves_the_inbound_message_of_the_shellnet_event() {
    let expected: Event = serde_json::from_value(row()).expect("row");
    let (event, inbound) = prove_event_message(&shellnet(), &block(), &row()).expect("proven");
    assert_eq!(event, expected);
    assert_eq!(hex::encode(inbound.hash), expected.tx_hash);
    assert_eq!(hex::encode(inbound.destination.0), expected.src_dapp_id);
    assert_eq!(hex::encode(inbound.destination.1), expected.src_account);
    // `deploy.order` is emitted on a wallet's paid order: an internal message.
    assert!(inbound.source.is_some() && inbound.signer.is_none() && !inbound.deploy);
}

#[test]
fn refuses_a_transaction_whose_message_is_not_in_the_block() {
    let served: Block = parse(&block(), "block").expect("block");
    let image = block_image(served.data.as_deref().expect("data")).expect("image");
    let part = avm_part(&image).expect("part");
    let network = shellnet();
    let parsed = avm_block::parse_avm_block_part(part, &network.snapshot).expect("parsed");
    let row: Event = serde_json::from_value(row()).expect("row");
    let src = avm_types::AccountAddress {
        dapp_id: h32(&row.src_dapp_id),
        account_id: h32(&row.src_account),
    };
    let found = linked_message(&parsed.apply_segment, &network, src, h32(&row.tx_hash));
    assert!(found.is_ok());
    assert_eq!(
        linked_message(&parsed.apply_segment, &network, src, [0; 32]).map(|_| ()),
        Err(Refusal::MessageNotInBlock)
    );
    let other = avm_types::AccountAddress {
        dapp_id: h32(OTHER_ACCOUNT),
        account_id: h32(OTHER_ACCOUNT),
    };
    assert_eq!(
        linked_message(&parsed.apply_segment, &network, other, h32(&row.tx_hash)).map(|_| ()),
        Err(Refusal::MessageNotInBlock)
    );
}

/// Interfaces §2 Checkpoint `event_index`: the proven event's position in the block's
/// `AvmEventLog.events` (acki-nacki bce992d7 `specs/avm-vm/avm-block.md:1094-1100`), not its
/// per-execution `seq`.
#[test]
fn the_inbound_carries_the_events_block_log_index() {
    let served: Block = parse(&block(), "block").expect("block");
    let image = block_image(served.data.as_deref().expect("data")).expect("image");
    let network = shellnet();
    let parsed =
        avm_block::parse_avm_block_part(avm_part(&image).expect("part"), &network.snapshot)
            .expect("parsed");
    let log: Vec<Event> = parsed
        .apply_segment
        .event_records()
        .expect("records")
        .iter()
        .map(|record| {
            let decoded = avm_event_capnp_codec::decode_capnp_event(
                record,
                &network.snapshot.event_schema_profile,
                &network.snapshot.config,
            )
            .expect("event");
            event_row(&h32(&served.block_id), decoded)
        })
        .collect();
    let row: Event = serde_json::from_value(row()).expect("row");
    let position = log.iter().position(|e| *e == row).expect("in the log");
    let (_, inbound) = prove_event_message(&network, &block(), &self::row()).expect("proven");
    assert_eq!(usize::try_from(inbound.event_index), Ok(position));
}

/// Formal case SSSC-02.N10: a proof binds every identity of the row, not only its account and
/// data. The row of the real shellnet event with one field changed at a time (name, class,
/// topic, transaction hash, logical time, time, sequence, kind, block id or source DApp alone)
/// is never proved, so an unrelated valid event of the block or another position cannot stand
/// in for it. The unchanged row is proved (the control). The indexer's `chain_order` is not a
/// proved field: the proved `Event` drops it.
#[test]
fn refuses_a_row_with_any_one_identity_field_changed() {
    assert!(prove(&block(), &row()).is_ok());
    // Another hex digit in the first place.
    let flip = |text: &str| {
        let first = if text.starts_with('0') { '1' } else { '0' };
        format!("{first}{}", &text[1..])
    };
    let original = row();
    let text = |key: &str| original[key].as_str().expect("text").to_owned();
    let changes: Vec<(&str, Value)> = vec![
        ("event_name", json!("deploy.ordeR")),
        ("event_class", json!("4381520868869023416")),
        ("tx_hash", json!(flip(&text("tx_hash")))),
        ("lt", json!("279997")),
        ("time", json!(original["time"].as_u64().expect("time") + 1)),
        ("seq", json!(original["seq"].as_u64().expect("seq") + 1)),
        ("kind", json!("INTERNAL")),
        ("block_id", json!(flip(&text("block_id")))),
        ("src_dapp_id", json!(OTHER_ACCOUNT)),
        (
            "topics",
            json!([flip(original["topics"][0].as_str().expect("topic"))]),
        ),
    ];
    for (key, value) in changes {
        let mut changed = original.clone();
        changed[key] = value;
        assert_eq!(
            prove(&block(), &changed),
            Err(Refusal::EventNotInBlock),
            "{key}"
        );
    }
}

#[test]
fn archived_input_opens_only_the_transaction_of_the_exact_event() {
    let mut block = block();
    block.as_object_mut().unwrap().remove("attestations");
    let mut event = serde_json::from_value::<Event>(row()).unwrap();
    let input = archived_event_input(&shellnet(), &block, &event).expect("archived input");
    assert_eq!(hex::encode(input.hash), event.tx_hash);
    event.tx_hash = "00".repeat(32);
    assert_eq!(
        archived_event_input(&shellnet(), &block, &event),
        Err(Refusal::EventNotInBlock)
    );
}

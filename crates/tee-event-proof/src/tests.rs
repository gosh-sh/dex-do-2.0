//! The event proof on one synthetic block of the current AVM format
//! (`tests/fixtures/PROVENANCE.md`): the proof passes, and each change of one proof input is
//! refused by its own check.

use base64::Engine;
use gosh_blst::min_pk::AggregateSignature;
use gosh_blst::min_pk::SecretKey;
use gosh_blst::min_pk::Signature;
use serde_json::json;
use serde_json::Value;

use super::*;

mod synthetic;

/// Another account that emits an event in the block, in its own DApp (`synthetic::OTHER`).
const OTHER_ACCOUNT: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";

/// `tests/fixtures/event-proof.json`, the output of `synthetic::fixture`.
fn fixture() -> Value {
    let path = format!(
        "{}/tests/fixtures/event-proof.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("fixture JSON")
}

fn h32(text: &str) -> [u8; 32] {
    hex::decode(text)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

/// Shellnet: the default AVM network id and its system minters, NACKL then SHELL, with their
/// selected code ids, as AVM SDK 0.7.4 (`54ec2332`) publishes them (`docs/network.md:220-226`,
/// `host/verification-tests/fixtures/shellnet/system-minters.txt`); `Network::new` derives the
/// rest of the config from the SDK's `network_execution_config` and Wasmtime release profile.
fn shellnet() -> Network {
    let minter = |account: &str, code: &str, currency_id| SystemMinter {
        address: (h32(account), h32(account)),
        selected_code_id: h32(code),
        currency_id,
    };
    Network::new(
        None,
        &[
            minter(
                "0c645e8bb3606e494feaabc3c5b185afd572c0b60936030477fcc84cf5d2f812",
                "117bed0a830b586bcbe587f7ed0258975f2bb5a430a97c0fe7306189ac5829df",
                1,
            ),
            minter(
                "51f87c509122d9596d67f96e05f84bfdeb506ffa7cd70426a2d9109be3409896",
                "b622006f9a5c603b49fb08335cc543d3a4dea1eb4edd4e84cc704a6a804c8bb8",
                2,
            ),
        ],
    )
    .expect("shellnet AVM config")
}

/// The BK set that signs the fixture's block: each signer's index, BLS key and node id.
fn bk_signers() -> Vec<(u16, [u8; 48], [u8; 32])> {
    fixture()["bk_set"]
        .as_array()
        .expect("signers")
        .iter()
        .map(|signer| {
            let index =
                u16::try_from(signer["signer_index"].as_u64().expect("index")).expect("u16");
            let pubkey = hex::decode(signer["pubkey"].as_str().expect("pubkey")).expect("hex");
            let node_id = h32(signer["owner_address"].as_str().expect("owner_address"));
            (index, pubkey.try_into().expect("48 bytes"), node_id)
        })
        .collect()
}

fn held_set() -> BkSet {
    BkSet::new(bk_signers()).expect("BK set")
}

fn generated_key(seed: u8) -> SecretKey {
    SecretKey::key_gen(&[seed; 32], &[]).expect("key")
}

fn block() -> Value {
    fixture()["block"].clone()
}

fn row() -> Value {
    fixture()["row"].clone()
}

fn prove(block: &Value, row: &Value) -> Result<Event, Refusal> {
    prove_event(&shellnet(), &held_set(), &[], block, row)
}

/// The committed fixture is the generator's output.
#[test]
fn the_fixture_is_the_output_of_its_generator() {
    assert_eq!(fixture(), synthetic::fixture());
}

#[test]
fn proves_the_shellnet_event_from_its_block() {
    // The block changes no BK set (leaf 3 is leaf 2), so the held set signs it directly.
    let leaves = &block()["block_merkle_tree_leaves"];
    assert_eq!(leaves[2], leaves[3]);
    let expected: Event = serde_json::from_value(row()).expect("row");
    assert_eq!(prove(&block(), &row()), Ok(expected));
}

#[test]
fn the_proved_record_is_the_blocks_canonical_event_of_the_row() {
    let network = shellnet();
    let record = prove_event_record(&network, &held_set(), &[], &block(), &row()).expect("proof");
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
    assert!(prove_event_record(&network, &held_set(), &[], &block(), &other).is_err());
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
/// recomputed here from the block's records, not by the verifier; another domain, no index,
/// another index or the other byte order of the index gives another root. The fixture's block
/// holds an event of another account at index 0 and the proved record at index 1.
#[test]
fn the_event_proof_root_commits_the_record_under_the_avm_event_record_domain() {
    let network = shellnet();
    let block = block();
    let record = prove_event_record(&network, &held_set(), &[], &block, &row()).expect("proof");
    let image = block_image(block["data"].as_str().expect("data")).expect("block image");
    let part = avm_part(&image).expect("AVM block part");
    let parsed = avm_block::parse_avm_block_part(part, &network.snapshot).expect("parsed part");
    let records = parsed.apply_segment.event_records().expect("event log");
    assert_eq!(records.len(), 2, "the block holds two events");
    assert_eq!(
        records[1],
        record.as_slice(),
        "the block's second event is the proved record"
    );
    let arity = usize::from(network.snapshot.config.system.event_proof_tree_arity);
    let first = blake3_of(&[b"AVM_EVENT_RECORD", &0u32.to_le_bytes(), records[0]]);
    let root = |domain: &[u8], index: &[u8]| {
        event_proof_root(vec![first, blake3_of(&[domain, index, &record])], arity)
    };
    let committed = parsed.header.event_proof_root;
    assert_eq!(committed, root(b"AVM_EVENT_RECORD", &1u32.to_le_bytes()));
    assert_ne!(
        committed,
        root(b"AVM_EVENT_PROOF_NODE", &1u32.to_le_bytes())
    );
    assert_ne!(committed, root(b"", &1u32.to_le_bytes()));
    assert_ne!(committed, root(b"AVM_EVENT_RECORD", b""));
    assert_ne!(committed, root(b"AVM_EVENT_RECORD", &0u32.to_le_bytes()));
    assert_ne!(committed, root(b"AVM_EVENT_RECORD", &1u32.to_be_bytes()));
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
    assert_eq!(row["fields"][1]["name"], json!("status_code"));
    row["fields"][1]["value"] = json!("1");
    assert_eq!(prove(&block(), &row), Err(Refusal::EventNotInBlock));
}

#[test]
fn refuses_an_event_of_another_account() {
    let mut row = row();
    row["src_dapp_id"] = json!(OTHER_ACCOUNT);
    row["src_account"] = json!(OTHER_ACCOUNT);
    assert_eq!(prove(&block(), &row), Err(Refusal::EventNotInBlock));
}

#[test]
fn refuses_attestations_below_the_quorum() {
    let block: Block = serde_json::from_value(block()).expect("block");
    let block_id = h32(&block.block_id);
    let with_generated = |count: u16| {
        let mut signers = bk_signers();
        for index in 5..5 + count {
            let seed = u8::try_from(index).expect("u8");
            signers.push((index, generated_key(seed).sk_to_pk().compress(), [seed; 32]));
        }
        BkSet::new(signers).expect("BK set")
    };
    // The five signers of the block are a quorum of 7 (2 * 7 / 3 rounded up is 5) and not of 8 (6).
    let verify =
        |set: &BkSet| verify_attestations(&block_id, block.seq_no, &block.attestations, set);
    assert_eq!(verify(&with_generated(2)), Ok(()));
    assert_eq!(verify(&with_generated(3)), Err(Refusal::NoQuorum));
}

#[test]
fn refuses_a_signature_by_a_key_outside_the_set() {
    let mut block = block();
    let attestation = block["attestations"][0].clone();
    let text = |key: &str| attestation[key].as_str().expect("field").to_owned();
    let message = attestation_message(
        h32(&text("parent_block_id")),
        h32(block["block_id"].as_str().expect("block_id")),
        u32::try_from(block["seq_no"].as_u64().expect("seq_no")).expect("u32"),
        h32(&text("envelope_hash")),
        TargetType::Primary,
    );
    let outsider = generated_key(5).sign(&message, DST, &[]);
    let served: Signature =
        bincode::deserialize(&hex::decode(text("aggregated_signature")).expect("hex"))
            .expect("signature");
    let mut aggregate = AggregateSignature::from_signature(&served);
    aggregate.add_signature(&outsider, true).expect("aggregate");
    let signature = bincode::serialize(&aggregate.to_signature()).expect("bincode");
    block["attestations"][0]["aggregated_signature"] = json!(hex::encode(signature));
    block["attestations"][0]["signature_occurrences"]["5"] = json!(1);
    assert_eq!(prove(&block, &row()), Err(Refusal::UnknownSigner));
}

#[test]
fn refuses_a_wrong_seq_no() {
    let mut block = block();
    block["seq_no"] = json!(block["seq_no"].as_u64().expect("seq_no") + 1);
    assert_eq!(prove(&block, &row()), Err(Refusal::BadSignature));
}

#[test]
fn refuses_a_bk_set_change_whose_leaves_do_not_match() {
    // A change that removes signer 4, served for the event block itself: the held set
    // attests that block and leaf 2 is its commitment, but leaf 3 is that same commitment,
    // not the one of the set without signer 4.
    let (index, pubkey, node_id) = bk_signers()[4];
    let data = keeper(index, pubkey.to_vec(), node_id);
    let change = vec![BlockKeeperSetChange {
        source_block_id: None,
        change: BlockKeeperSetChangeData::BlockKeeperRemoved((4, data)),
    }];
    let block = block();
    let update = json!({
        "block_id": block["block_id"],
        "bk_set_update": hex::encode(bincode::serialize(&change).expect("bincode")),
    });
    let changes = [BkSetChange {
        update: &update,
        block: &block,
    }];
    assert_eq!(
        prove_event(&shellnet(), &held_set(), &changes, &block, &row()),
        Err(Refusal::BkSetChangeMismatch)
    );
}

fn keeper(index: u16, pubkey: Vec<u8>, node_id: [u8; 32]) -> BlockKeeperData {
    BlockKeeperData {
        pubkey,
        epoch_finish_seq_no: None,
        wait_step: 0,
        status: BlockKeeperStatus::Active,
        address: String::new(),
        stake: Vec::new(),
        owner_address: node_id,
        signer_index: index,
        owner_pubkey: [0; 32],
        protocol_support: String::new(),
    }
}

/// A keeper's index, BLS key and node id.
type Keeper = (u16, SecretKey, [u8; 32]);

/// Generated keepers: keeper `n` has index `100 + n` and the key and node id of seed `200 + n`.
fn generated_keepers(count: u8) -> Vec<Keeper> {
    (0..count)
        .map(|n| (100 + u16::from(n), generated_key(200 + n), [200 + n; 32]))
        .collect()
}

fn set_of(keepers: &[Keeper]) -> BkSet {
    BkSet::new(
        keepers
            .iter()
            .map(|(index, key, node_id)| (*index, key.sk_to_pk().compress(), *node_id)),
    )
    .expect("BK set")
}

fn commitment_of(keepers: &[Keeper]) -> [u8; 32] {
    set_of(keepers).commitment().expect("commitment")
}

fn keeper_change(
    kind: fn((u16, BlockKeeperData)) -> BlockKeeperSetChangeData,
    (index, key, node_id): &Keeper,
) -> BlockKeeperSetChange {
    BlockKeeperSetChange {
        source_block_id: None,
        change: kind((
            *index,
            keeper(*index, key.sk_to_pk().compress().to_vec(), *node_id),
        )),
    }
}

/// A block of these leaves whose one primary attestation all `signers` sign; no signer, no
/// attestation.
fn signed_block(leaves: &[[u8; 32]; 16], seq_no: u32, data: Value, signers: &[Keeper]) -> Value {
    let block_id = proof_data::merkle::merkle_root(leaves);
    let (parent, envelope) = ([1u8; 32], [2u8; 32]);
    let message = attestation_message(parent, block_id, seq_no, envelope, TargetType::Primary);
    let mut attestations = Vec::new();
    if !signers.is_empty() {
        let signatures: Vec<Signature> = signers
            .iter()
            .map(|(_, key, _)| key.sign(&message, DST, &[]))
            .collect();
        let aggregate = AggregateSignature::aggregate(&signatures.iter().collect::<Vec<_>>(), true)
            .expect("aggregate");
        let occurrences: serde_json::Map<String, Value> = signers
            .iter()
            .map(|(index, _, _)| (index.to_string(), json!(1)))
            .collect();
        attestations.push(json!({
            "parent_block_id": hex::encode(parent),
            "envelope_hash": hex::encode(envelope),
            "target_type": "PRIMARY",
            "aggregated_signature":
                hex::encode(bincode::serialize(&aggregate.to_signature()).expect("bincode")),
            "signature_occurrences": occurrences,
        }));
    }
    json!({
        "block_id": hex::encode(block_id),
        "seq_no": seq_no,
        "data": data,
        "block_merkle_tree_leaves": leaves.iter().map(hex::encode).collect::<Vec<_>>(),
        "attestations": attestations,
    })
}

/// The `bkSetUpdates` row of `block` with these changes.
fn bk_set_update(block: &Value, changes: &[BlockKeeperSetChange]) -> Value {
    json!({
        "block_id": block["block_id"],
        "bk_set_update": hex::encode(bincode::serialize(changes).expect("bincode")),
    })
}

/// The fixture's event block with these leaves 2 and 3, signed by `signers`, and its event's row.
fn event_block(leaf_2: [u8; 32], leaf_3: [u8; 32], signers: &[Keeper]) -> (Value, Value) {
    let real = block();
    let mut leaves = [[0u8; 32]; 16];
    let served = real["block_merkle_tree_leaves"].as_array().expect("leaves");
    for (leaf, text) in leaves.iter_mut().zip(served) {
        *leaf = h32(text.as_str().expect("leaf"));
    }
    leaves[2] = leaf_2;
    leaves[3] = leaf_3;
    let seq_no = u32::try_from(real["seq_no"].as_u64().expect("seq_no")).expect("u32");
    let block = signed_block(&leaves, seq_no, real["data"].clone(), signers);
    let mut row = row();
    row["block_id"] = block["block_id"].clone();
    (block, row)
}

/// An event block whose own change removes keeper 100 and adds keeper 104: the generated
/// keepers 100 to 104, the event block signed by its outgoing keepers 100 to 103, its row and
/// its `bkSetUpdates` row.
fn event_block_with_its_own_change() -> (Vec<Keeper>, Value, Value, Value) {
    let keepers = generated_keepers(5);
    let change = [
        keeper_change(BlockKeeperSetChangeData::BlockKeeperRemoved, &keepers[0]),
        keeper_change(BlockKeeperSetChangeData::BlockKeeperAdded, &keepers[4]),
    ];
    let (outgoing, incoming) = (&keepers[..4], &keepers[1..]);
    let (block, row) = event_block(commitment_of(outgoing), commitment_of(incoming), outgoing);
    let update = bk_set_update(&block, &change);
    (keepers, block, row, update)
}

#[test]
fn proves_an_event_in_the_block_that_changes_the_bk_set() {
    // The inclusive `bkSetUpdates` range ends with the event block's own change; the set
    // before that change signs the event block.
    let (keepers, block, row, update) = event_block_with_its_own_change();
    let changes = [BkSetChange {
        update: &update,
        block: &block,
    }];
    let expected: Event = serde_json::from_value(row.clone()).expect("row");
    assert_eq!(
        prove_event(&shellnet(), &set_of(&keepers[..4]), &changes, &block, &row),
        Ok(expected)
    );
}

#[test]
fn refuses_the_outgoing_signatures_of_a_bk_set_change_under_its_incoming_set() {
    let (keepers, block, row, _) = event_block_with_its_own_change();
    let incoming = set_of(&keepers[1..]);
    assert_eq!(
        prove_event(&shellnet(), &incoming, &[], &block, &row),
        Err(Refusal::BkSetMismatch)
    );
    let parsed: Block = serde_json::from_value(block.clone()).expect("block");
    assert_eq!(
        verify_attestations(
            &h32(&parsed.block_id),
            parsed.seq_no,
            &parsed.attestations,
            &incoming
        ),
        Err(Refusal::UnknownSigner)
    );
}

#[test]
fn refuses_a_block_without_attestations_under_an_empty_bk_set() {
    let empty = commitment_of(&[]);
    let (block, row) = event_block(empty, empty, &[]);
    assert_eq!(
        prove_event(&shellnet(), &set_of(&[]), &[], &block, &row),
        Err(Refusal::NoQuorum)
    );

    // The same block after a change, signed by the held set, that removes every keeper.
    let keepers = generated_keepers(4);
    let removals: Vec<BlockKeeperSetChange> = keepers
        .iter()
        .map(|removed| keeper_change(BlockKeeperSetChangeData::BlockKeeperRemoved, removed))
        .collect();
    let mut leaves = [[0u8; 32]; 16];
    leaves[2] = commitment_of(&keepers);
    leaves[3] = empty;
    let seq_no = u32::try_from(block["seq_no"].as_u64().expect("seq_no") - 1).expect("u32");
    let rotation = signed_block(&leaves, seq_no, Value::Null, &keepers);
    let update = bk_set_update(&rotation, &removals);
    let changes = [BkSetChange {
        update: &update,
        block: &rotation,
    }];
    assert_eq!(
        prove_event(&shellnet(), &set_of(&keepers), &changes, &block, &row),
        Err(Refusal::NoQuorum)
    );
}

#[test]
fn proves_an_event_after_a_bk_set_rotation() {
    // The held set is four generated keepers; the last two have the node ids of the block's
    // keepers 0 and 1. Their rotation block, which all four sign, removes the first two and
    // adds the block's five keepers, whose additions also drop the last two by node id. The
    // incoming set is then the set that signs the fixture's event block.
    let incoming = bk_signers();
    let outgoing: Vec<(u16, SecretKey, [u8; 32])> = (0..4u8)
        .map(|n| {
            let node_id = if n < 2 {
                [200 + n; 32]
            } else {
                incoming[usize::from(n - 2)].2
            };
            (100 + u16::from(n), generated_key(200 + n), node_id)
        })
        .collect();
    let held = BkSet::new(
        outgoing
            .iter()
            .map(|(index, key, node_id)| (*index, key.sk_to_pk().compress(), *node_id)),
    )
    .expect("held set");
    let mut change: Vec<BlockKeeperSetChange> = outgoing[..2]
        .iter()
        .map(|(index, key, node_id)| BlockKeeperSetChange {
            source_block_id: None,
            change: BlockKeeperSetChangeData::BlockKeeperRemoved((
                *index,
                keeper(*index, key.sk_to_pk().compress().to_vec(), *node_id),
            )),
        })
        .collect();
    change.extend(
        incoming
            .iter()
            .map(|(index, pubkey, node_id)| BlockKeeperSetChange {
                source_block_id: None,
                change: BlockKeeperSetChangeData::BlockKeeperAdded((
                    *index,
                    keeper(*index, pubkey.to_vec(), *node_id),
                )),
            }),
    );

    let block = block();
    let mut leaves = [[0u8; 32]; 16];
    leaves[2] = held.commitment().expect("commitment");
    leaves[3] = held_set().commitment().expect("commitment");
    let event_leaf_2 = block["block_merkle_tree_leaves"][2].as_str().expect("leaf");
    assert_eq!(leaves[3], h32(event_leaf_2));
    let seq_no = u32::try_from(block["seq_no"].as_u64().expect("seq_no") - 1).expect("u32");
    let rotation = signed_block(&leaves, seq_no, Value::Null, &outgoing);
    let update = bk_set_update(&rotation, &change);
    let changes = [BkSetChange {
        update: &update,
        block: &rotation,
    }];
    let expected: Event = serde_json::from_value(row()).expect("row");
    assert_eq!(
        prove_event(&shellnet(), &held, &changes, &block, &row()),
        Ok(expected)
    );
}

#[test]
fn refuses_a_held_set_of_another_network() {
    let other = BkSet::new((0..5u8).map(|index| {
        (
            u16::from(index),
            generated_key(100 + index).sk_to_pk().compress(),
            [index; 32],
        )
    }))
    .expect("BK set");
    assert_eq!(
        prove_event(&shellnet(), &other, &[], &block(), &row()),
        Err(Refusal::BkSetMismatch)
    );
}

/// GOSH Sandbox §§2, 4: the transaction of a proven event is the execution of the inbound message
/// whose hash is the event's `tx_hash` (acki-nacki bce992d7
/// `specs/avm-vm/modules/avm-effect-materializer.md:370`); that message is in the same block part.
#[test]
fn proves_the_inbound_message_of_the_shellnet_event() {
    let expected: Event = serde_json::from_value(row()).expect("row");
    let (event, inbound) =
        prove_event_message(&shellnet(), &held_set(), &[], &block(), &row()).expect("proven");
    assert_eq!(event, expected);
    assert_eq!(hex::encode(inbound.hash), expected.tx_hash);
    assert_eq!(hex::encode(inbound.destination.0), expected.src_dapp_id);
    assert_eq!(hex::encode(inbound.destination.1), expected.src_account);
    // The event's transaction executes an internal message (`synthetic::avm_block_part`).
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
    // The log index differs from the event's per-execution `seq`: an event of another account
    // precedes it.
    assert_eq!((position, row.seq), (1, 0));
    let (_, inbound) =
        prove_event_message(&network, &held_set(), &[], &block(), &self::row()).expect("proven");
    assert_eq!(usize::try_from(inbound.event_index), Ok(position));
}

/// Formal case SSSC-02.N10: a proof binds every identity of the row, not only its account and
/// data. The row of the fixture's event with one field changed at a time (name, class,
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
        ("event_name", json!("wallet.callbacK")),
        ("event_class", json!("11220642207492267558")),
        ("tx_hash", json!(flip(&text("tx_hash")))),
        (
            "lt",
            json!((text("lt").parse::<u64>().expect("lt") + 1).to_string()),
        ),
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

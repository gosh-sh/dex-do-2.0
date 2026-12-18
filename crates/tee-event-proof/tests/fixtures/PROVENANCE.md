# Fixture of the event proof tests

`event-proof.json` is synthetic and deterministic: no network recorded it. It holds:

- `bk_set`: five Block Keepers, keeper `n` (0 to 4) with signer index `n`, the BLS key of
  `gosh_blst` `SecretKey::key_gen(&[10 + n; 32], &[])` and the node id (`owner_address`)
  `[0x40 + n; 32]`;
- `block`: a block in the form the Block Manager serves (`block_id`, `seq_no` 1000, `data`, the 16
  `block_merkle_tree_leaves`, `attestations`); leaf 2 and leaf 3 are the Poseidon commitment of
  `bk_set` (the block changes no BK set), leaf 9 the commitment of the AVM block part, leaf `n`
  otherwise `[0x80 + n; 32]`; one primary attestation that all five keepers sign;
- `row`: the `avm_events` row of the block's second event, written from the generator's inputs.

## Generator

`src/tests/synthetic.rs`, `fixture()`. The AVM block part is built only with the host crates of AVM
SDK 0.7.4 (`https://github.com/gosh-sh/avm-sdk`, rev `54ec233286adc07a53f33545bb41cd3f2a5305f2`,
`host/PROVENANCE.md`), under the network config of the tests' `shellnet()`: the SDK's
`network_execution_config` with its Wasmtime release profile and the shellnet system minters
that the SDK publishes (`docs/network.md`,
`host/verification-tests/fixtures/shellnet/system-minters.txt`).

- The inbound message: `avm_message_codec::build_internal_message`, from account
  `c1..c1:c2..c2` to the emitter `a1..a1:a2..a2`, method 7, body `callback`.
- The events: `avm_event_capnp_codec::build_capnp_event` and `build_event_log`; first an external
  `market.listed` of account `b1..b1:b1..b1`, then the emitter's external `wallet.callback`
  (`seq` 0) whose `tx_hash` is the message's hash.
- The state: the empty account state, code registry delta and internal event ring before and
  after (`avm_state_index::plan_state_updates`, `commit_state_update`,
  `avm_event_ring::apply_internal_event_delta`, `avm_code_registry::parse_code_registry_delta`);
  the queue delta consumes the one message.
- The part: `avm_block::build_apply_segment` and `build_avm_block_part`.

The block around the part (the image framing, the leaves, the BK set commitment and the BLS
attestation) is the form that `src/lib.rs` reads, with the definitions it cites; `data` is base64 of
zstd (level 3) of the bincode image.

## Regeneration

```sh
cargo test --locked --manifest-path crates/tee-event-proof/Cargo.toml -- --ignored write_the_fixture
```

The test `the_fixture_is_the_output_of_its_generator` fails when the committed file differs from the
generator's output.

## `event-proof.json`

- SHA-256: `be30eafcf223ca2a5689b7d9128a53cc43401e71baac82b213cf05b8493c4eb8`.
- Bytes: 5262.

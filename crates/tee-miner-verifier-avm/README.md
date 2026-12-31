
This library calls the shared TEE verifier from a native AVM contract. It uses
`avm-contract-sdk` from SDK 0.7.2 at revision
`5f7d218ca7d947fb60c00ca772c006674ea427f7`. The SDK bundle and runtime that
build and measure it are pinned in `contracts/avm-sdk.json`; the selected bundle is not an
integrated network guarantee. The guest crate version alone does not identify the ABI.

Both `snp` and `tdx` are enabled by default; `nitro` adds AWS Nitro Enclaves. For
a single backend, select `--no-default-features --features snp`,
`--no-default-features --features tdx` or `--no-default-features --features nitro`.
The adapter forwards those features to the core with its defaults disabled;
at least one backend is required. `wide-arithmetic` remains independent of the
backend selection. Public records and AVM error status mappings stay the same.

The embedding contract must authenticate its caller and load the approved policy
and issued, unused nonce from its own state. It must check chain association and
consume the nonce atomically with successful registration. Pass the runtime's
`MessageInput` to `verify_attestation`; its `context.block_time` supplies seconds.
Submitter message fields cannot select the policy, expected nonce or clock.

Map an error with
`MessageOutput::failure(tee_miner_verifier_avm::contract_status(error))`.
Successful calls must provide the SDK-required state update, including atomic
nonce consumption. Set a callback result body only when
`input.message.has_callback_request()` is true. The adapter does not deploy a
registry, change contract state or create outbound effects.

`prepare_collateral(input, evidence, collateral, policy)` authenticates issuer
material only. Store its cache bytes and hash in an active authenticated state
record. `verify_attestation_cached(input, evidence, cache, expected_cache_hash,
policy, expected_nonce)` performs the full fresh-evidence verification, using
the input's runtime block time. Load the expected hash, policy and nonce from
authorized state, reject missing/inactive records, and consume the challenge
only with successful registration. A preparation result alone cannot register
a miner. Evict or replace cached material when its authorization or revocation
inputs change; expiry and a change of the policy fixed in the contract's code
require new preparation, and admitting a release does not (`TEE_Market.md` V4).

Use the selected SDK's `avm-contract-build` with its exact Rust/Cargo 1.99.1,
profile and lockfile to build the embedding contract. From this workspace, the
library's target check is:

```sh
cargo +1.99.1 check --locked --package tee-miner-verifier-avm --target wasm32-unknown-unknown
```

Build the independent SNP, TDX or Nitro test caller with the matching SDK bundle's
builder through the [selected-contract procedure](../../tests/tee-verifier/runtime/README.md),
selecting `--contract snp`, `--contract tdx` or `--contract nitro` explicitly. Use its writable source
copy and keep build output outside the source tree. The caller's reviewed
lockfile is required. Its execution uses the
same bundle's `profiles/wasmtime-release-profile.v1`; mixing tools and profiles
does not establish compatibility. Qualify the final caller artifact through
the matching SDK's real admission and execution gates.

The resulting core WASM must pass the real SDK admission and execution gates.
A native Rust test does not establish runtime or TEE qualification. The
independent caller/runtime fixtures are under `tests/tee-verifier/runtime`.

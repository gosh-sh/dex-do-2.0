# Exchange multisig for AVM

Test support for the market stand: an m-of-n multisig of exchange wallets that
plays the GOSH multisig. It is not a market contract of the canon and is not
meant for deployment.

This contract is built with the SDK bundle pinned in
[`../../avm-sdk.json`](../../avm-sdk.json) and depends on the guest crate at Git
revision `5f7d218ca7d947fb60c00ca772c006674ea427f7`. The guest SDK retains its
upstream MIT license. The contract has its own Cargo workspace.

## Build and exercise

Install the pinned SDK using its [installation guide](https://github.com/gosh-sh/avm-sdk/blob/da280e8cb8c6ddebbba7b74f8bd3910403a9a6fc/docs/getting-started.md). Host commands require
Linux x86-64-v3 and glibc >= 2.39. Contract compilation requires exact Rust/Cargo
1.99.1, its `wasm32-unknown-unknown` target and rust-lld. Keep `Cargo.lock`.

Fetch dependencies from this directory:

```bash
cargo +1.99.1 fetch --locked
```

Run the checks and build:

```bash
cargo +1.99.1 test --locked
cargo +1.99.1 fmt -- --check
cargo +1.99.1 clippy --locked --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.99.1 avm-contract-build build --manifest-path "$PWD/Cargo.toml"
```

Outputs: `target/avm/contract.wasm`, `contract.acab`, `contract.descriptor`;
compiler/lock provenance: `target/avm-build-provenance.txt`.
The shipped builder performs two clean builds and compares their WASM bytes.
`avm-memory.json` is not shipped: the 0.5.1 measurement is invalid on 0.6.0, so
the build uses the default stack and memory limits until it is remeasured with
the SDK's `collect_contract_tests.py` and `measure_contract_resources.py`.

The custodians are contracts, so the stand test lives with the market:
`../../test_market_stand.py` deploys a 2-of-2 multisig whose custodians are two
market wallets and calls every method through `wallet.send`.

## Behavior

- Up to 32 unique custodians, each a full AVM address (DApp and account). The
  multisig keeps no key and declares no `owner_key_offset`, so the network
  refuses every external call to it with `AccountKeyNotAllowed`; custodians
  call it by internal messages, usually through their wallets. The contract
  also refuses any external input with `1100` as a second line.
- Separate nonzero payment and administration thresholds, each at most the
  number of custodians. Proposal creation includes the creator's first vote.
- One shared `uint64` payment nonce, initially zero. Submissions require a nonce
  greater than the executed nonce; execution requires **exactly current + 1**.
  A future proposal's final vote fails without consuming that vote, so it can
  be retried after its predecessor. A batch consumes one nonce for all items.
  Competing proposals for a consumed nonce are removed. Overflow is rejected.
- Batches contain 1..5 transfers. Each specifies the destination DApp/account,
  extra currencies (SHELL is currency 2), destination method, body and SHELL
  compute reserve. A transfer supports at most 16 sorted unique extra currencies
  with positive amounts and a body of at most 60 000 bytes. A call that would
  grow the encoded state above 250 000 bytes is refused with 1113, so a state
  patch never exceeds the runtime's 262 144-byte patch limit.
- Requests expire 3601 logical seconds after submission. Cleanup uses the AVM
  block time, not the host clock. A custodian can have at most five outstanding
  requests across all kinds; the global bound is 160. Expired/dead requests are
  removed on successful authenticated calls.
- Owner replacement uses the administration threshold, clears every pending
  request, and preserves the payment nonce and request-ID
  counter. IDs are monotonic `uint64` values starting at one.
- Payment execution checks aggregate available balances with checked arithmetic,
  conservatively reserving every proposed `fuel_fee_shells`, including currently
  free routes. Runtime materialization applies the actual routing/fee rules.
  State and outbound scheduling commit together. Recipient execution is
  asynchronous: consuming a nonce means **scheduled**, not successful delivery.
  Track runtime receipts for receiver failures; this port requests no callbacks.

## AVM methods and client encoding

`codec.py` accepts one JSON object on stdin and emits a JSON hex string ready
for `--init-json` or `--args-json`. Method arguments use the ACAB opaque input
(type ID 0), so the hex is the application bytes without an ABI length prefix.
State uses ACAB `bytes` and therefore has a `u32` length prefix in `raw_state`.

| Method | codec operation | Fields |
|---|---|---|
| deploy init data | `init` | `owners`, `payments`, `administration` |
| `exchange.submit` | `submit` | `nonce` and one transfer |
| `exchange.batch` | `batch` | `nonce`, `items` |
| `exchange.confirm` | `confirm` | `id` (all proposal kinds) |
| `exchange.owners` | `owners` | `owners`, `payments`, `administration` |
| `exchange.snapshot` | empty hex `"0x"` | custodian-only state inspection |
| `exchange.receive` | empty hex `"0x"` | internal deposits, no voting rights |

Owners are addresses `"<64 hex DApp>:<64 hex account>"`. Transfers use:

```json
{
  "nonce": 1,
  "destination": "<DApp hex>:<account hex>",
  "fuel_fee_shells": "1000",
  "method_id": "123",
  "extra": {"2": "100"},
  "body_hex": ""
}
```

Use `python3 codec.py submit < transfer.json` to encode it. Large integers may
be decimal strings. The destination method ID must belong to the receiver's
ABI; method IDs are little-endian first eight bytes of BLAKE3(name).
`dapp_id` is part of the destination. Bodies are canonical AVM method bytes.

The init handler extracts application data from the runtime's validated ACDP
deploy envelope; the deploy owner is not checked. `init_data` is bound into the
deployment address.

The `call` response contains `raw_state` and a decoded hex `state`.
`jq '.state' call.json | python3 codec.py decode-state` returns the nonce,
thresholds, custodians, request IDs, votes, expiry and full transfer
arguments. A request `n` is executed when `n != 0 && n <= nonce`.

The external event `exchange.operation` (class 1100) contains `id`, `nonce`,
`stage`. Stages: 0 initialized, 1 vote recorded, 2 executed/scheduled,
4 deposit received, 6 snapshot.
The nonce in a vote event is the currently executed nonce; retrieve the proposed
nonce and transfer details from state. A quorum-one request emits stage 2
immediately.

## No code upgrades

The fixture implements no upgrade handler. Its dispatch rejects the reserved
upgrade method. To move to new code, deploy a new multisig and transfer the
funds to it by a payment proposal. The current state magic is `EMAV\x02`.

## Errors

Errors: 1100 unauthorized, 1102 missing/expired request, 1103 already voted,
1113 queue full, 1125 zero destination, 1127 invalid nonce, 1128 invalid batch.
1200 malformed arguments/thresholds, 1201 malformed/exhausted state,
1202 unsupported method/context, 1203 insufficient/overflowed aggregate balance.
A nonzero contract status is in `raw_executor_output`; inspect it even when the
stand CLI accepts and records the external input successfully.

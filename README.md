# TEE Miner

The Rust TEE miner, the shared TEE attestation verifier with its AVM SDK library, the deployment
module and the market contracts. Every contract is written in Rust for WASM and is built, tested
and measured with the [AVM SDK](https://github.com/gosh-sh/avm-sdk).

**Try it on the test network:** [DEX.DO 2.0 on Shellnet](shellnet/README.md) has the current contract addresses,
their live status and the steps to get test SHELL, create a wallet and deploy a contract.

## Layout

- `crates/`: the miner, its init, the provider plugins, the verifier and its AVM adapter, the
  deployment module, the seller and buyer programs and the sandbox components.
- `clients/`: the local chat APIs over the buyer SDK, for programs that you already use.
- `contracts/`: the market contracts and the verifier contract, each its own Cargo package.
- `deploy/`: the release build inputs of the miner images.
- `vendor/`: patched third-party crates under their own licenses.
- `specs/`: the specifications.
- `shellnet/`: the page of the public test network and its tools.
- `tests/`: inputs that the published crates' tests read.
- `bench/`: the local HTTPS provider fixture and the inputs that the published crates' tests read.

## Build

The toolchain is pinned in `rust-toolchain.toml`.

```sh
export CARGO_TARGET_DIR="$PWD/target"
cargo build --workspace --locked --release
cargo build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$CARGO_TARGET_DIR"
cargo test --workspace --locked
```

The seller tests of `tee-miner` start the local HTTPS provider fixture `bench/src/bin/mock.rs` from
`$CARGO_TARGET_DIR/debug/mock`, so it is built first into the same target directory. Set
`CARGO_TARGET_DIR` to an absolute path whose parent directory is writable: the tests also create
their temporary files there.

Each contract is its own Cargo package with its own `Cargo.lock`; it builds and tests from its
manifest, for example:

```sh
cargo test --manifest-path contracts/miner-order/Cargo.toml --locked
```

The WASM artifacts of the contracts are built with `avm-contract-build` of the AVM SDK release
that the contract sources pin.

## License

The first-party sources are licensed under the Apache License, Version 2.0 (`LICENSE`). The
third-party sources listed in `NOTICE` keep their own licenses and notices.

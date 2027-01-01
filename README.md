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

## Workspace tests

```sh
./scripts/test-workspace.sh
```

This builds the local HTTPS provider fixture first, then runs the locked workspace
tests. The seller tests of `tee-miner` start that fixture from
`$CARGO_TARGET_DIR/debug/mock`. No live provider credentials are needed for the
fixture. The script defaults to `target/` under the repository root. A single
`--target-dir PATH` (or `--target-dir=PATH`) overrides `CARGO_TARGET_DIR` for
both compilation steps and the test process. Relative paths from either form are
resolved from the directory you invoke the script from. The target directory's parent must be writable: the
tests also create their temporary files there.

Arguments are forwarded to `cargo test`. The wrapper selects the whole workspace
by default, or respects an explicit package or workspace selection. For example,
to select only the miner's tests:

```sh
./scripts/test-workspace.sh -p tee-miner
```

If the pinned toolchain and dependencies for both manifests are already cached,
add `--offline` before any `--` separator to keep Cargo offline during both
fixture compilation and test preparation:

```sh
./scripts/test-workspace.sh --offline -p tee-miner
```

Setting `CARGO_NET_OFFLINE=true` also applies to both Cargo commands. This
controls Cargo's dependency resolution, not the tests' own network access.
The local HTTPS fixture still needs loopback networking. The seller-to-miner
end-to-end tests also need local Unix sockets. A failure to bind one prevents
that test from exercising the seller flow.

On Linux, optionally check the local socket prerequisites before compiling
the tests (requires Python 3; opens only local listeners):

```sh
python3 scripts/check-seller-test-env.py
```

A successful preflight only confirms that the listeners can start. It does
not run any Rust tests or verify a live provider.

The fixture is built by default. When running only a test target known not to
need it, set `DEXDO_TEST_SKIP_HTTPS_FIXTURE=1` explicitly. For example:

```sh
DEXDO_TEST_SKIP_HTTPS_FIXTURE=1 ./scripts/test-workspace.sh -p sandbox-client --test subscription \
  codex_api_key_login_is_not_a_subscription
```

This skips only the fixture build, not the selected tests or their Cargo
dependencies. Leave the override unset (or set to `0`) for fixture-dependent
tests and for ordinary workspace validation.

To check the wrapper itself without Rust or downloads, run:

```sh
./scripts/test-workspace-smoke.sh
```

This uses a temporary Cargo stub to check fixture ordering, target paths, argument
forwarding, and failure handling. It does not run Rust tests. The wrapper
always builds the fixture in the debug directory expected by the tests, even
when a test profile flag is forwarded. Only the default Rust test profile has
been validated end to end.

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

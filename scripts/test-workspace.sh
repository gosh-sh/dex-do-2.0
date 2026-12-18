#!/bin/sh
# Build the local HTTPS fixture required by tee-miner before running workspace tests.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
# Resolve a caller-supplied relative path before changing into the workspace.
case ${CARGO_TARGET_DIR:-} in
    '') CARGO_TARGET_DIR=$root/target ;;
    /*) ;;
    *) CARGO_TARGET_DIR=$(pwd -P)/$CARGO_TARGET_DIR ;;
esac
export CARGO_TARGET_DIR

cd "$root"
cargo build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$CARGO_TARGET_DIR"
exec cargo test --workspace --locked "$@"

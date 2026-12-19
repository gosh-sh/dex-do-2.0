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

# Inspect only Cargo arguments, not arguments forwarded to the test harness.
# An explicit package selector replaces the default workspace selection.
workspace=true
for arg in "$@"; do
    case $arg in
        --) break ;;
        --offline) export CARGO_NET_OFFLINE=true ;;
        --workspace|--all|-p|--package|--package=*|-p?*) workspace=false ;;
    esac
done

cd "$root"
case ${DEXDO_TEST_SKIP_HTTPS_FIXTURE:-0} in
    0) cargo build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$CARGO_TARGET_DIR" ;;
    1) ;;
    *) printf '%s\n' 'DEXDO_TEST_SKIP_HTTPS_FIXTURE must be 0 or 1' >&2; exit 2 ;;
esac
if [ "$workspace" = true ]; then
    set -- --workspace "$@"
fi
exec cargo test --locked "$@"

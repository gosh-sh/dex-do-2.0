#!/bin/sh
# Build the local HTTPS fixture required by tee-miner before running workspace tests.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
caller=$(pwd -P)

target_error() {
    printf '%s\n' "$1" >&2
    exit 2
}

# Rebuild the argument list without the wrapper-owned --target-dir option.
# The for-loop visits the original list; shift removes each visited argument.
workspace=true
parsing=true
need_target=false
explicit_target=false
target=${CARGO_TARGET_DIR:-}
for arg do
    shift
    if [ "$parsing" = true ]; then
        if [ "$need_target" = true ]; then
            case $arg in
                ''|-*) target_error '--target-dir requires a path (use --target-dir=PATH for paths starting with -)' ;;
            esac
            target=$arg
            need_target=false
            continue
        fi
        case $arg in
            --) parsing=false ;;
            --target-dir|--target-dir=*)
                [ "$explicit_target" = false ] || target_error '--target-dir may be specified only once'
                explicit_target=true
                case $arg in
                    --target-dir) need_target=true ;;
                    *)
                        target=${arg#--target-dir=}
                        [ -n "$target" ] || target_error '--target-dir requires a path'
                        ;;
                esac
                continue
                ;;
            --offline) export CARGO_NET_OFFLINE=true ;;
            --workspace|--all|-p|--package|--package=*|-p?*) workspace=false ;;
        esac
    fi
    set -- "$@" "$arg"
done
[ "$need_target" = false ] || target_error '--target-dir requires a path'

# Both Cargo invocations and the test harness must see the same absolute path.
case $target in
    '') CARGO_TARGET_DIR=$root/target ;;
    /*) CARGO_TARGET_DIR=$target ;;
    *) CARGO_TARGET_DIR=$caller/$target ;;
esac
export CARGO_TARGET_DIR

cd "$root"
case ${DEXDO_TEST_SKIP_HTTPS_FIXTURE:-0} in
    0) cargo build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$CARGO_TARGET_DIR" ;;
    1) ;;
    *) printf '%s\n' 'DEXDO_TEST_SKIP_HTTPS_FIXTURE must be 0 or 1' >&2; exit 2 ;;
esac
if [ "$workspace" = true ]; then
    set -- --workspace "$@"
fi
exec cargo test --locked --target-dir "$CARGO_TARGET_DIR" "$@"

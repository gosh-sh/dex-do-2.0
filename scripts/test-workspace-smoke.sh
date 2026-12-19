#!/bin/sh
# Exercise the workspace wrapper without Rust, network, or provider credentials.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
base=$(CDPATH= cd -- "$tmp" && pwd -P)
mkdir "$base/bin" "$base/caller dir"

cat > "$base/bin/cargo" <<'STUB'
#!/bin/sh
set -eu
printf '%s\n' call "$PWD" "$CARGO_TARGET_DIR" "${CARGO_NET_OFFLINE:-unset}" "$#" "$@" >> "$CARGO_STUB_LOG"
case "$1" in
    build) exit "${BUILD_EXIT:-0}" ;;
    test) exit "${TEST_EXIT:-0}" ;;
    *) exit 99 ;;
esac
STUB
chmod +x "$base/bin/cargo"

PATH="$base/bin:$PATH"
CARGO_STUB_LOG="$base/actual"
export PATH CARGO_STUB_LOG
unset CARGO_NET_OFFLINE DEXDO_TEST_SKIP_HTTPS_FIXTURE
cd "$base/caller dir"

expected_build() {
    printf '%s\n' call "$root" "$1" "$offline" 8 build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$1"
}

expected_test() {
    target=$1
    shift
    if [ "$selection" = workspace ]; then
        set -- --workspace "$@"
    fi
    printf '%s\n' call "$root" "$target" "$offline" "$((4 + $#))" test --locked --target-dir "$target" "$@"
}

run_case() {
    name=$1
    requested=$2
    expected=$3
    build_status=$4
    test_status=$5
    status=$6
    offline=$7
    selection=$8
    shift 8
    : > "$CARGO_STUB_LOG"
    result=0
    CARGO_TARGET_DIR="$requested" BUILD_EXIT="$build_status" TEST_EXIT="$test_status" \
        "$root/scripts/test-workspace.sh" "$@" || result=$?
    if [ "$result" -ne "$status" ]; then
        printf '%s: expected exit %s, got %s\n' "$name" "$status" "$result" >&2
        exit 1
    fi
    {
        if [ "${DEXDO_TEST_SKIP_HTTPS_FIXTURE:-0}" != 1 ]; then
            expected_build "$expected"
        fi
        if [ "${DEXDO_TEST_SKIP_HTTPS_FIXTURE:-0}" = 1 ] || [ "$build_status" -eq 0 ]; then
            expected_test "$expected" "$@"
        fi
    } > "$base/expected"
    diff -u "$base/expected" "$CARGO_STUB_LOG"
    printf 'ok - %s\n' "$name"
}

run_case default '' "$root/target" 0 0 0 unset workspace
run_case relative 'relative target' "$base/caller dir/relative target" 0 0 0 unset explicit -p tee-miner -- 'filter with spaces'
run_case absolute "$base/absolute target" "$base/absolute target" 0 0 0 unset workspace
run_case build-failure '' "$root/target" 19 0 19 unset workspace
run_case test-failure '' "$root/target" 0 23 23 unset workspace
run_case offline '' "$root/target" 0 0 0 true explicit -p tee-miner --offline -- 'filter with spaces'
run_case harness-offline '' "$root/target" 0 0 0 unset workspace -- --offline
CARGO_NET_OFFLINE=true run_case env-offline '' "$root/target" 0 0 0 true explicit -p tee-miner
run_case package-equals '' "$root/target" 0 0 0 unset explicit --package=tee-miner
run_case package-short-attached '' "$root/target" 0 0 0 unset explicit -ptee-miner
run_case explicit-workspace '' "$root/target" 0 0 0 unset explicit --workspace --exclude tee-miner
run_case harness-package '' "$root/target" 0 0 0 unset workspace -- -p tee-miner
run_case package-after-offline '' "$root/target" 0 0 0 true explicit --offline --package tee-miner

DEXDO_TEST_SKIP_HTTPS_FIXTURE=1 run_case skip-fixture '' "$root/target" 19 0 0 true explicit --offline -p sandbox-client
DEXDO_TEST_SKIP_HTTPS_FIXTURE=1 run_case skip-fixture-test-failure '' "$root/target" 0 23 23 unset explicit -p sandbox-client
DEXDO_TEST_SKIP_HTTPS_FIXTURE=0 run_case explicit-fixture '' "$root/target" 0 0 0 unset explicit -p sandbox-client

: > "$CARGO_STUB_LOG"
result=0
DEXDO_TEST_SKIP_HTTPS_FIXTURE=unexpected "$root/scripts/test-workspace.sh" \
    2>"$base/invalid.err" || result=$?
[ "$result" -eq 2 ]
[ ! -s "$CARGO_STUB_LOG" ]
grep -qx 'DEXDO_TEST_SKIP_HTTPS_FIXTURE must be 0 or 1' "$base/invalid.err"
printf '%s\n' 'ok - invalid-fixture-setting'

# Exercise wrapper-owned options using the same stub and log comparison.
run_target_case() {
    name=$1
    requested=$2
    expected=$3
    shift 3
    : > "$CARGO_STUB_LOG"
    CARGO_TARGET_DIR="$requested" "$root/scripts/test-workspace.sh" "$@"
    offline=unset
    selection=explicit
    {
        expected_build "$expected"
        expected_test "$expected" -p tee-miner -- --target-dir 'harness value'
    } > "$base/expected"
    diff -u "$base/expected" "$CARGO_STUB_LOG"
    printf 'ok - %s\n' "$name"
}
run_target_case target-separated 'ignored env' "$base/caller dir/relative target" \
    -p tee-miner --target-dir 'relative target' -- --target-dir 'harness value'
run_target_case target-equals 'ignored env' "$base/absolute target" \
    "--target-dir=$base/absolute target" -p tee-miner -- --target-dir 'harness value'

run_rejected_case() {
    name=$1
    shift
    : > "$CARGO_STUB_LOG"
    result=0
    "$root/scripts/test-workspace.sh" "$@" 2>"$base/invalid.err" || result=$?
    [ "$result" -eq 2 ]
    [ ! -s "$CARGO_STUB_LOG" ]
    grep -q -e '^--target-dir' "$base/invalid.err"
    printf 'ok - %s\n' "$name"
}
run_rejected_case target-missing --target-dir
run_rejected_case target-empty --target-dir=
run_rejected_case target-duplicate --target-dir=one --target-dir two
run_case harness-target '' "$root/target" 0 0 0 unset workspace -- --target-dir 'argument with spaces'
run_case release-forwarded '' "$root/target" 0 0 0 unset explicit -p tee-miner --release
run_case profile-forwarded '' "$root/target" 0 0 0 unset explicit -p tee-miner --profile=dev

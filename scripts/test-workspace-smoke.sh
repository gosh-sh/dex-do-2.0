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
printf '%s\n' call "$PWD" "$CARGO_TARGET_DIR" "$#" "$@" >> "$CARGO_STUB_LOG"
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
cd "$base/caller dir"

expected_build() {
    printf '%s\n' call "$root" "$1" 8 build --locked --manifest-path bench/Cargo.toml --bin mock --target-dir "$1"
}

expected_test() {
    target=$1
    shift
    printf '%s\n' call "$root" "$target" "$((3 + $#))" test --workspace --locked "$@"
}

run_case() {
    name=$1
    requested=$2
    expected=$3
    build_status=$4
    test_status=$5
    status=$6
    shift 6
    : > "$CARGO_STUB_LOG"
    result=0
    CARGO_TARGET_DIR="$requested" BUILD_EXIT="$build_status" TEST_EXIT="$test_status" \
        "$root/scripts/test-workspace.sh" "$@" || result=$?
    if [ "$result" -ne "$status" ]; then
        printf '%s: expected exit %s, got %s\n' "$name" "$status" "$result" >&2
        exit 1
    fi
    {
        expected_build "$expected"
        if [ "$build_status" -eq 0 ]; then
            expected_test "$expected" "$@"
        fi
    } > "$base/expected"
    diff -u "$base/expected" "$CARGO_STUB_LOG"
    printf 'ok - %s\n' "$name"
}

run_case default '' "$root/target" 0 0 0
run_case relative 'relative target' "$base/caller dir/relative target" 0 0 0 -p tee-miner -- 'filter with spaces'
run_case absolute "$base/absolute target" "$base/absolute target" 0 0 0
run_case build-failure '' "$root/target" 19 0 19
run_case test-failure '' "$root/target" 0 23 23

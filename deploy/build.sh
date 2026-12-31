#!/usr/bin/env bash
# One clean local build; run twice with distinct output paths and compare metadata.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
output=${1:?usage: SOURCE_DATE_EPOCH=... deploy/build.sh /absolute/output.tar}
: "${SOURCE_DATE_EPOCH:?set the release source timestamp}"
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ && $output == /* ]] || { echo 'numeric timestamp and absolute output path required' >&2; exit 2; }
[[ ! -e $output && ! -e $output.metadata.json ]] || { echo 'output already exists' >&2; exit 2; }
rust_toolchain=$(python3 - "$root/rust-toolchain.toml" <<'PY'
import re, sys, tomllib
with open(sys.argv[1], 'rb') as source:
    channel = tomllib.load(source)['toolchain']['channel']
if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', channel):
    raise SystemExit('rust-toolchain.toml must select an exact Rust release')
print(channel)
PY
)
rust_image=$(python3 - "$here/builder.json" "$rust_toolchain" <<'PYTHON'
import json, re, sys
with open(sys.argv[1]) as source:
    pin = json.load(source)
if (set(pin) != {'image', 'source_tag', 'index_digest', 'platform'} or
    not re.fullmatch(r'docker\.io/library/rust@sha256:[0-9a-f]{64}', pin['image']) or
    pin['source_tag'] != f'docker.io/library/rust:{sys.argv[2]}-alpine' or
    not re.fullmatch(r'sha256:[0-9a-f]{64}', pin['index_digest']) or pin['platform'] != 'linux/amd64'):
    raise SystemExit('invalid official Rust Alpine pin in deploy/builder.json')
print(pin['image'])
PYTHON
)
[[ ! ${RUST_IMAGE+x} || $RUST_IMAGE == "$rust_image" ]] || { echo 'RUST_IMAGE must match deploy/builder.json' >&2; exit 2; }
input_identity() {
  python3 - "$1" <<'PY'
from pathlib import Path
import hashlib, stat, sys
root = Path(sys.argv[1])
hasher = hashlib.sha256()
for path in sorted(root.rglob('*')):
    if path.is_symlink():
        raise SystemExit('offline Cargo inputs must not contain symlinks')
    if path.is_file():
        hasher.update(str(path.relative_to(root)).encode() + b'\0')
        hasher.update(str(stat.S_IMODE(path.stat().st_mode)).encode() + b'\0')
        hasher.update(hashlib.sha256(path.read_bytes()).digest())
print(hasher.hexdigest())
PY
}
cargo_inputs=$here
cargo_inputs_hash=
cargo_offline=0
build_network=default
if [[ -n ${CARGO_INPUTS:-} ]]; then
  [[ $CARGO_INPUTS == /* && -f $CARGO_INPUTS/config.toml ]] || { echo 'CARGO_INPUTS must be an absolute directory with config.toml' >&2; exit 2; }
  cargo_inputs=$CARGO_INPUTS
  cargo_inputs_hash=$(input_identity "$cargo_inputs")
  cargo_offline=1
  build_network=none
fi
context_identity() {
  python3 - "$root" <<'PY'
from pathlib import Path
import hashlib, sys
root = Path(sys.argv[1])
paths = [root / name for name in ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'deploy/Dockerfile', 'deploy/Dockerfile.dockerignore', 'deploy/build.sh', 'deploy/builder.json', 'deploy/image_metadata.py')]
for directory in ('crates', 'clients', 'contracts/book', 'contracts/boosts', 'contracts/code-store', 'contracts/common', 'contracts/mamaboard-catalog', 'contracts/mining-vote', 'contracts/stream', 'contracts/mining_root', 'contracts/provider-eligibility', 'contracts/tee-verifier', 'contracts/wallet', 'vendor/reqwest', 'vendor/sev-8.0.0', 'vendor/dcap-qvl-0.7.0', 'vendor/der-0.7.10', 'tests/provider-fixture'):
    paths.extend(path for path in (root / directory).rglob('*') if path.is_file())
hasher = hashlib.sha256()
for path in sorted(paths):
    hasher.update(str(path.relative_to(root)).encode() + b'\0' + hashlib.sha256(path.read_bytes()).digest())
print(hasher.hexdigest())
PY
}
source_head=$(git -C "$root" rev-parse HEAD)
source_context=$(context_identity)
docker buildx build --platform linux/amd64 --no-cache --provenance=false --sbom=false \
  --build-arg "RUST_IMAGE=$rust_image" --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
  --build-arg "RUST_TOOLCHAIN=$rust_toolchain" \
  --build-arg "CARGO_OFFLINE=$cargo_offline" --build-context "cargo-inputs=$cargo_inputs" --network "$build_network" \
  --output "type=oci,dest=$output,rewrite-timestamp=true" --file "$here/Dockerfile" "$root"
[[ $(context_identity) == "$source_context" ]] || { echo 'source context changed during build; repeat on a stable tree' >&2; exit 1; }
if [[ $cargo_offline == 1 ]]; then
  [[ $(input_identity "$cargo_inputs") == "$cargo_inputs_hash" ]] || { echo 'offline Cargo inputs changed during build; repeat on stable inputs' >&2; exit 1; }
fi
python3 "$here/image_metadata.py" "$output" "$source_head" "$source_context" "$rust_image" "$SOURCE_DATE_EPOCH" "$cargo_inputs_hash" "$build_network" "$rust_toolchain" "$here/builder.json"

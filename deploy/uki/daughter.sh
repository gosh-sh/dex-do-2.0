#!/usr/bin/env bash
# Builds the measured GOSH Sandbox daughter UKI of this checkout in one command: the wallet and
# book contracts with the pinned AVM SDK, the daughter's network/ (daughter_network.py), then the
# daughter UKI twice from the same inputs, whose UKI and release record must be byte-identical.
# The rootfs is the output of deploy/sandbox/build.sh; the verifiers are the platform and
# the Nitro verifier executables of the approved release. OUTPUT/first holds the result. Re-running with a new OUTPUT
# rebuilds every step from the current sources. Further arguments go to build.py, for example
# --test-certificates for a test build, which holds the test CA and orders no certificate.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
usage='usage: SOURCE_DATE_EPOCH=... deploy/uki/daughter.sh SDK ROOTFS FACTS VERIFIER NITRO_VERIFIER PACKAGES FIRMWARE MEASURE OUTPUT [build.py options]'
[ $# -ge 9 ] || { echo "$usage" >&2; exit 2; }
sdk=$(realpath -e "$1") rootfs=$(realpath -e "$2") facts=$(realpath -e "$3")
verifier=$(realpath -e "$4") nitro_verifier=$(realpath -e "$5") packages=$(realpath -e "$6")
firmware=$(realpath -e "$7") measure=$(realpath -e "$8") output=$9
shift 9
: "${SOURCE_DATE_EPOCH:?set the release source timestamp}"
[[ $output == /* && ! -e $output ]] || { echo 'OUTPUT must be a new absolute path' >&2; exit 2; }
mkdir -p "$output/input"
cd "$root"
# AVM deployable products are written next to their manifest. Copy the
# contracts with their path dependencies to leave the checkout clean.
git ls-files -z -- contracts/{wallet,book,common,stream} crates/{tee-market-api,sandbox-records} \
  | tar --null -T - -cf - | tar -C "$output" -xf -
for contract in wallet book; do
  CARGO_TARGET_DIR="$output/contracts/$contract/target" RUSTUP_TOOLCHAIN=1.99.1 \
    "$sdk/bin/avm-contract-build" build --manifest-path "$output/contracts/$contract/Cargo.toml"
done
cp "$rootfs" "$output/input/rootfs.tar"
python3 "$here/daughter_network.py" --facts "$facts" --sdk "$sdk" --wallet "$output/contracts/wallet/target/avm" \
  --book "$output/contracts/book/target/avm" --verifier "$verifier" --nitro-verifier "$nitro_verifier" \
  --output "$output/input/network"
for build in first second; do
  python3 "$here/build.py" --packages "$packages" --firmware-dir "$firmware" --measure "$measure" \
    --daughter "$output/input" --output "$output/$build" "$@"
done
cmp "$output/first/tee-miner.efi" "$output/second/tee-miner.efi"
cmp "$output/first/release.json" "$output/second/release.json"
sha256sum "$output/first/tee-miner.efi" "$output/input/network/"* "$output/input/rootfs.tar"

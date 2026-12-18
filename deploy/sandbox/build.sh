#!/usr/bin/env bash
# Builds the daughter workload rootfs tar; its SHA-256 is Session artifacts.rootfs_sha256.
# The fetched build inputs are retained in the evidence directory, and the rootfs is
# built from exactly that retained copy.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
usage='usage: SOURCE_DATE_EPOCH=... deploy/sandbox/build.sh /absolute/rootfs.tar /absolute/inputs-dir'
output=${1:?$usage}
inputs=${2:?$usage}
: "${SOURCE_DATE_EPOCH:?set the release source timestamp}"
[[ $SOURCE_DATE_EPOCH =~ ^[0-9]+$ && $output == /* && $inputs == /* ]] || { echo 'numeric timestamp and absolute output paths required' >&2; exit 2; }
[[ ! -e $output && ! -e $inputs ]] || { echo 'output already exists' >&2; exit 2; }
# The pinned upstream source is fetched by its full commit identity.
docker buildx build --platform linux/amd64 --no-cache --provenance=false --sbom=false \
  --build-context envd-source="https://github.com/e2b-dev/runtime.git#f32ee8a2a50052f32e3632ceb451111a98dd5104" \
  --target inputs --output type=local,dest="$inputs" --file "$here/Dockerfile" "$root"
docker buildx build --platform linux/amd64 --no-cache --provenance=false --sbom=false \
  --build-context inputs="$inputs" --build-context envd-source="$inputs/envd-source" \
  --build-arg SOURCE_DATE_EPOCH --output type=tar,dest=- --file "$here/Dockerfile" "$root" |
# One canonical tar: sorted names, fixed mtime, numeric ownership and modes kept.
python3 -I -c '
import io, sys, tarfile
target, mtime = sys.argv[1], int(sys.argv[2])
with tarfile.open(fileobj=io.BytesIO(sys.stdin.buffer.read())) as tar_in, \
        tarfile.open(target, "x", format=tarfile.PAX_FORMAT) as tar_out:
    for member in sorted(tar_in.getmembers(), key=lambda m: m.name):
        member.mtime = mtime
        member.uname = member.gname = ""
        member.pax_headers = {}
        tar_out.addfile(member, tar_in.extractfile(member) if member.isfile() else None)
' "$output" "$SOURCE_DATE_EPOCH"
sha256sum "$output"

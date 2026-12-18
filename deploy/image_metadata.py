#!/usr/bin/env python3
"""Inspect a release OCI archive and record its source and build identity."""
import hashlib, io, json, struct, sys, tarfile
from pathlib import Path
path, profiles = map(Path, sys.argv[1:3])
source_head, source_context, rust_image, source_epoch, cargo_inputs_hash, build_network, rust_toolchain, builder_pin_path = sys.argv[3:]
builder_pin_bytes = Path(builder_pin_path).read_bytes()
builder_pin = json.loads(builder_pin_bytes)
if builder_pin['image'] != rust_image:
    raise SystemExit('selected builder differs from deploy/builder.json')
with tarfile.open(path) as archive:
    def read(name):
        return archive.extractfile(name).read()
    def blob(digest):
        return read('blobs/' + digest.replace(':', '/'))
    index = json.loads(read('index.json'))
    if len(index['manifests']) != 1:
        raise SystemExit('expected exactly one image manifest')
    digest = index['manifests'][0]['digest']
    manifest = json.loads(blob(digest))
    config = json.loads(blob(manifest['config']['digest']))
    if config['config'].get('Entrypoint') != ['/tee-miner'] or config['config'].get('Env') not in (None, [], ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']):
        raise SystemExit('invalid scratch image entrypoint/environment')
    files = {}
    for layer in manifest['layers']:
        with tarfile.open(fileobj=io.BytesIO(blob(layer['digest']))) as filesystem:
            for member in filesystem:
                if member.isfile():
                    files[member.name.removeprefix('./').lstrip('/')] = filesystem.extractfile(member).read()
    if set(files) != {'tee-miner', 'etc/tee-miner/profiles.json'}:
        raise SystemExit('scratch image must contain only binary and profiles')
    if files['etc/tee-miner/profiles.json'] != profiles.read_bytes():
        raise SystemExit('image profiles differ from source')
    binary = files['tee-miner']
    if binary[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', binary, 18)[0] != 62:
        raise SystemExit('expected x86_64 ELF binary')
    offset = struct.unpack_from('<Q', binary, 32)[0]
    size, count = struct.unpack_from('<HH', binary, 54)
    if any(struct.unpack_from('<I', binary, offset + i * size)[0] == 3 for i in range(count)):
        raise SystemExit('binary requests a dynamic interpreter')
    for marker in (b'TEE_MINER_BENCH_', b'LOCAL_BENCH_KEY', b'LOCAL DUMMY ATTESTATION', b'LOCAL TEST CA - NOT TRUSTED'):
        if marker in binary:
            raise SystemExit('test-only marker found in production binary')
    result = {
        'image_digest': digest,
        'config_digest': manifest['config']['digest'],
        'binary_sha256': hashlib.sha256(binary).hexdigest(),
        'profiles_sha256': hashlib.sha256(files['etc/tee-miner/profiles.json']).hexdigest(),
        'platform': 'linux/amd64',
        'files': sorted(files),
        'local_build_only': True,
        'source_head': source_head,
        'source_context_sha256': source_context,
        'rust_image': rust_image,
        'rust_toolchain': rust_toolchain,
        'builder_pin': builder_pin,
        'builder_pin_sha256': hashlib.sha256(builder_pin_bytes).hexdigest(),
        'source_date_epoch': source_epoch,
        'offline_cargo_inputs_sha256': cargo_inputs_hash or None,
        'build_network': build_network,
    }
    metadata = json.dumps(result, sort_keys=True, indent=2) + '\n'
    Path(str(path) + '.metadata.json').write_text(metadata)
    print(metadata, end='')

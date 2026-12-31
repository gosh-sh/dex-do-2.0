#!/usr/bin/env python3
"""Build isolated test-policy SNP/TDX/Nitro artifacts; current market build is untouched."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from evidence import canonical, load, source_identity, source_snapshot


def build(work, sdk):
    work, sdk = Path(work).resolve(), Path(sdk).resolve()
    if work.is_relative_to(ROOT):
        raise ValueError('build work must be outside repository')
    work.mkdir(parents=True, exist_ok=True)
    for name in ('TMPDIR', 'TMP', 'TEMP'):
        os.environ[name] = str(work)
    os.environ['CARGO_TARGET_DIR'] = str(work / 'cargo-target')
    os.environ['AVM_SDK_HOME'] = str(sdk / 'home')
    os.environ['PATH'] = str(sdk / 'bin') + os.pathsep + os.environ['PATH']
    os.environ['RUSTUP_TOOLCHAIN'] = '1.99.1'
    os.environ['CARGO_NET_OFFLINE'] = 'true'
    sdk_manifest = json.loads((sdk / 'home/current/BUILD-MANIFEST.json').read_text())
    pin = json.loads((ROOT / 'contracts/avm-sdk.json').read_text())
    if any(sdk_manifest[name] != pin[name] for name in ('bundle_version', 'sdk_commit')):
        raise ValueError('requires the pinned AVM SDK bundle')
    prepare = load('tee_evidence_prepare', ROOT / 'contracts/tee-verifier/tests/runtime/prepare.py')
    artifacts = {}
    identity = source_identity()
    snapshot = source_snapshot()
    build_files = {name: digest for name, digest in snapshot['files_sha256'].items()
                   if not name.startswith('contracts/test-support/tee-evidence/')
                   or name.startswith('contracts/test-support/tee-evidence/sender/')
                   or name == 'contracts/test-support/tee-evidence/build.py'}
    fingerprint = hashlib.sha256(canonical(build_files)).hexdigest()
    output = work / 'builds' / fingerprint
    output.mkdir(parents=True, exist_ok=True)
    for platform in ('snp', 'tdx', 'nitro', 'sender'):
        projection = output / platform
        receipt = projection / 'evidence-build.json'
        if receipt.exists():
            saved = json.loads(receipt.read_text())
            art = Path(saved['artifacts'])
            if all(hashlib.sha256((art / name).read_bytes()).hexdigest() == digest
                   for name, digest in saved['sha256'].items()):
                artifacts[platform] = art
                continue
            raise ValueError('artifact changed after build: ' + str(art))
        if projection.exists():
            raise ValueError('incomplete projection; move it before retrying: ' + str(projection))
        # Reuse retained backend builds when only this test sender changes.
        def relevant(files):
            prefix = 'contracts/test-support/tee-evidence/sender/'
            return {name: digest for name, digest in files.items()
                    if name.startswith(prefix) == (platform == 'sender')}
        reused = False
        for previous in sorted((work / 'builds').glob('*/' + platform + '/evidence-build.json')):
            saved = json.loads(previous.read_text())
            if (not saved.get('source_files_sha256')
                    or relevant(saved['source_files_sha256']) != relevant(build_files)
                    or saved['sdk_commit'] != sdk_manifest['sdk_commit']):
                continue
            art = Path(saved['artifacts'])
            if not all((art / name).is_file() and hashlib.sha256((art / name).read_bytes()).hexdigest() == digest
                       for name, digest in saved['sha256'].items()):
                continue
            projection.mkdir(parents=True)
            receipt.write_text(json.dumps({**saved, 'reused_from': str(previous)}, indent=2)+'\n')
            artifacts[platform] = art
            reused = True
            break
        if reused:
            continue
        if platform == 'sender':
            shutil.copytree(HERE / 'sender', projection, ignore=shutil.ignore_patterns('target'))
            manifest = projection / 'Cargo.toml'
        else:
            manifest = prepare.project(ROOT, projection, platform)
            # The SDK needs a derived workspace lock; retain only committed dependency versions.
            with (projection / 'lock.log').open('w') as log:
                subprocess.run(['cargo', 'update', '--workspace', '--offline', '--manifest-path', str(manifest)],
                               stdout=log, stderr=subprocess.STDOUT, check=True)
            prepare.check_lock(projection / 'Cargo.lock', ROOT / 'contracts/tee-verifier/Cargo.lock')
        command = ['avm-contract-build', 'build', '--for-testing', '--manifest-path', str(manifest)]
        print('Building ' + platform + ' (synthetic TEST artifacts)', flush=True)
        with (projection / 'build.log').open('w') as log:
            result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise SystemExit('Build failed; log: ' + str(projection / 'build.log'))
        art = manifest.parent / 'target/avm'
        names = ('contract.wasm', 'contract.acab', 'contract.descriptor')
        helper_command = None
        if platform in ('snp', 'tdx'):
            helper_command = ['cargo', 'build', '--locked', '--offline', '--profile', 'acceptance',
                              '--manifest-path', str(manifest), '--example', 'prepare_collateral']
            with (projection / 'prepare-helper-build.log').open('w') as log:
                subprocess.run(helper_command, stdout=log, stderr=subprocess.STDOUT, check=True)
            helper = Path(os.environ['CARGO_TARGET_DIR']) / 'acceptance/examples/prepare_collateral'
            shutil.copy2(helper, art / 'prepare-collateral')
            names += ('prepare-collateral',)
        record = {'source': identity, 'platform': platform, 'test_policy': platform != 'sender',
                  'for_testing': True, 'command': command, 'prepare_helper_command': helper_command,
                  'sdk_commit': sdk_manifest['sdk_commit'],
                  'build_inputs_sha256': fingerprint, 'source_files_sha256': build_files,
                  'artifacts': str(art), 'sha256': {name: hashlib.sha256((art/name).read_bytes()).hexdigest() for name in names}}
        receipt.write_text(json.dumps(record, indent=2)+'\n')
        artifacts[platform] = art
    index = output / 'artifacts.json'
    index.write_text(json.dumps({p: str(a) for p,a in artifacts.items()}, indent=2)+'\n')
    (work / 'latest-artifacts.json').write_text(json.dumps({'index': str(index)})+'\n')
    return artifacts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, default=Path(tempfile.gettempdir()) / 'tee-evidence-work')
    parser.add_argument('--sdk', type=Path, default=Path(os.environ.get('MARKET_SDK', Path.home() / '.cache/avm-sdk')))
    args = parser.parse_args()
    for platform, artifact in build(args.work, args.sdk).items():
        print(platform + ': ' + str(artifact))

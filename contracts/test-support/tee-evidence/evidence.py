"""Offline synthetic TEST evidence for the real market verifier. Never production trust."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / 'tests/tee-verifier/fixtures'
CONTRACT = ROOT / 'contracts/tee-verifier'
PACKAGES = ('code_store', 'tee_verifier_snp', 'tee_verifier_tdx', 'tee_verifier_nitro', 'wallet')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tdx = load('tee_evidence_tdx', CONTRACT / 'tests/fixtures/tdx_fixture.py')
nitro = load('tee_evidence_nitro', CONTRACT / 'tests/fixtures/nitro_fixture.py')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def abi(value):
    body = canonical(value)
    return len(body).to_bytes(4, 'little') + body


def test_key(byte):
    """Deliberately public fixture seed, not a credential."""
    return Ed25519PrivateKey.from_private_bytes(bytes([byte]) * 32)


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fixed(value, size):
    raw = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    if len(raw) != size:
        raise ValueError(f'expected {size} bytes')
    return raw


def address(value):
    if isinstance(value, str):
        dapp, account = value.split(':')
        value = {'dapp_id': dapp, 'account_id': account}
    return {name: fixed(value[name], 32).hex() for name in ('dapp_id', 'account_id')}


def address_bytes(value):
    value = address(value)
    return bytes.fromhex(value['dapp_id'] + value['account_id'])


def manifest(miner_key, owner_key, *, seller_wallet_key, tls_spki_sha256=bytes([0x33])*32):
    return {'v': 2, 'kem': '55'*32, 'operator': public(owner_key).hex(), 'sign': public(miner_key).hex(),
            'tls_spki_sha256': fixed(tls_spki_sha256, 32).hex(),
            'tools': {'seller': {'wallet_ed25519': fixed(seller_wallet_key, 32).hex(),
                                 'tls_spki_sha256': fixed(tls_spki_sha256, 32).hex()}}}


def owner_binding(miner_key, owner_key, wallet, *, network=bytes([0x66])*32, nonce=bytes([0x77])*32):
    owner = address(wallet)
    network, nonce = fixed(network, 32), fixed(nonce, 32)
    digest = hashlib.sha256(b'tee-miner/v1/owner-binding\0\x01' + network + address_bytes(owner)
                            + public(owner_key) + public(miner_key) + nonce).digest()
    return {'v': 1, 'network': network.hex(), 'owner_contract': owner, 'owner_pubkey': public(owner_key).hex(),
            'miner_pubkey': public(miner_key).hex(), 'nonce': nonce.hex(), 'binding_hash': digest.hex(),
            'owner_sig': owner_key.sign(digest).hex(), 'miner_sig': miner_key.sign(digest).hex()}


def generate(platform, nonce, miner_key, wallet, key_manifest, *, owner_key, block_time=1_800_000_000,
             network=bytes([0x66])*32, binding_nonce=bytes([0x77])*32):
    """Return {admit, verify}; verify is the exact JSON value for ABI-bytes tee.verify.

    Keys are cryptography Ed25519PrivateKey objects; manifest is a JSON object or
    exact canonical UTF-8 bytes. No network, no output files, no policy authority.
    The caller must arrange trusted tee.admit and an unused issued nonce.
    """
    nonce = fixed(nonce, 32)
    if isinstance(key_manifest, bytes):
        raw = key_manifest
        key_manifest = json.loads(raw)
        if canonical(key_manifest) != raw:
            raise ValueError('manifest bytes must be canonical JSON')
    manifest_raw = canonical(key_manifest)
    if key_manifest['sign'] != public(miner_key).hex():
        raise ValueError('manifest sign differs from miner key')
    if platform == 'tdx':
        result = tdx.generate({'nonce': nonce.hex(), 'owner_contract': address(wallet),
                               'key_manifest': key_manifest})
        result.pop('policy')
    elif platform == 'nitro':
        ns = nitro.namespace
        fields = nitro.fields
        for name, value in (('nonce', nonce), ('user_data', hashlib.sha256(manifest_raw).digest()),
                            ('public_key', bytes.fromhex(key_manifest['kem'])), ('timestamp', block_time*1000)):
            fields = ns['put'](fields, name, value)
        document = ns['signed'](fields)
        pcr0 = ns['PCR0']
        result = {'admit': {'release_id': hashlib.sha256(pcr0).hexdigest(),
                            'measurements': {'pcr0': [pcr0.hex()]}, 'csp_ids': [], 'module': True},
                  'verify': {'evidence': {'v': 1, 'nonce': nonce.hex(),
                             'key_manifest': base64.b64encode(manifest_raw).decode(), 'attestation': document.hex()},
                             'collateral': {'kind': 'nitro', 'data': {}}}}
    elif platform == 'snp':
        report_data = hashlib.sha512(b'tee-miner/v1/attest\0' + nonce + hashlib.sha256(manifest_raw).digest()).digest()
        report = bytearray(1184)
        report[:4] = (2).to_bytes(4, 'little')
        report[8:16] = (131072).to_bytes(8, 'little')
        report[0x34:0x38] = (1).to_bytes(4, 'little')
        for offset in (0x38, 0x180, 0x1e0, 0x1f0):
            report[offset:offset+8] = bytes([1, 1, 0, 0, 0, 0, 1, 1])
        report[0x50:0x90], report[0x90:0xc0], report[0x1a0:0x1e0] = report_data, bytes([0x42])*48, bytes([0x63])*64
        signing = ec.derive_private_key(int.from_bytes(bytes([0x73])*48, 'big'), ec.SECP384R1())
        r, s = decode_dss_signature(signing.sign(bytes(report[:0x2a0]), ec.ECDSA(hashes.SHA384())))
        report[0x2a0:0x2d0], report[0x2e8:0x318] = r.to_bytes(48, 'little'), s.to_bytes(48, 'little')
        document = {'version': 1, 'platform': {'kind': 'sev-snp', 'data': {
                    'report': list(report), 'cert_chain': [], 'mr_config': '{}'}},
                    'stack': {'kind': 'uki', 'data': {'report_data': list(report_data)}}}
        encode = lambda name: base64.b64encode((FIXTURES / 'synthetic-https-v2' / name).read_bytes()).decode()
        release = 'ab'*32
        result = {'admit': {'release_id': release, 'measurements': {'os_images': [], 'uki': [{
                    'release_id': release, 'measurement': '42'*48, 'guest_policy': 131072,
                    'firmware_sha256': '81'*32, 'vcpus': 1, 'vcpu_type': 'EPYC-Genoa', 'guest_features': 0}]},
                    'csp_ids': [], 'module': False},
                  'verify': {'evidence': {'v': 1, 'nonce': nonce.hex(), 'key_manifest': base64.b64encode(manifest_raw).decode(),
                                          'attestation': tdx.pack(document).hex()},
                  'collateral': {'kind': 'snp', 'data': {'ark_der': encode('synthetic-ark.der'),
                    'intermediate_der': encode('synthetic-ask.der'), 'vek_der': encode('synthetic-vcek.der'),
                    'crls_der': [encode('synthetic-ark-crl.der')]}}}}
    else:
        raise ValueError('platform must be snp, tdx or nitro')
    # dev's verifier (#104): `verify` carries no DeployCert; a machine's DeployCert reaches its wallet in the
    # module's deployment answer (deploy.order.success, W6).
    result['verify']['binding'] = owner_binding(miner_key, owner_key, wallet, network=network, nonce=binding_nonce)
    return result


def deploy_certificate(module_key, release_id, hw_identity, *, block_time=1_800_000_000,
                       provider='dummy', machine_id='machine'):
    """TDC1, as independently encoded in tee-verifier/tests/nitro_market.rs."""
    kind = hw_identity['kind']
    raw = fixed(hw_identity['chip_id'], 64) if kind == 'snp' else fixed(hw_identity['ppid'], 16) if kind == 'tdx' else None
    if raw is None:
        raise ValueError('certificate requires SNP or TDX hardware')
    provider_raw = provider.encode('ascii')
    if not 1 <= len(provider_raw) <= 16 or b'\0' in provider_raw:
        raise ValueError('provider must contain 1..16 nonzero ASCII bytes')
    preimage = (b'TDC1' + public(module_key) + fixed(release_id, 32) + provider_raw.ljust(16, b'\0')
                + hashlib.sha256(machine_id.encode()).digest() + hashlib.sha256(raw).digest()
                + block_time.to_bytes(8, 'big'))
    assert len(preimage) == 156
    return {'preimage': preimage.hex(), 'sig': module_key.sign(hashlib.sha256(preimage).digest()).hex()}


def deployment_answer(module_key, release_id, wallet, certificate, *, order, attempt, machine_id,
                      image_id, endpoint, failed_ids=()):
    """Successful TDA1, signed over SHA-256(exact answer), ready for tee.deploy_answer."""
    def text(value):
        raw = value.encode()
        if not 1 <= len(raw) <= 255:
            raise ValueError('success fields require 1..255 UTF-8 bytes')
        return bytes([len(raw)]) + raw
    if len(failed_ids) > 16:
        raise ValueError('at most 16 failed deletions')
    failed = b''.join(bytes([{'machine': 0, 'image': 1}[kind]]) + text(value) for kind, value in failed_ids)
    answer = (b'TDA1' + public(module_key) + fixed(release_id, 32) + address_bytes(wallet)
              + order.to_bytes(8, 'big') + attempt.to_bytes(4, 'big') + bytes([len(failed_ids)]) + failed + b'\0'
              + fixed(certificate['preimage'], 156) + fixed(certificate['sig'], 64)
              + text(machine_id) + text(endpoint) + text(image_id))
    return {'answer': answer.hex(), 'answer_sig': module_key.sign(hashlib.sha256(answer).digest()).hex()}


def k1(package, owner, salt, constructor, own_dapp=False):
    sys.path.insert(0, str(ROOT / 'contracts'))
    from market_codec import blake3
    owner_raw = address_bytes(owner)
    preimage = (b'AVM_ACCOUNT_ID' + b'\0\0' + fixed(package, 32) + owner_raw[32:]
                + len(salt).to_bytes(2, 'little') + salt + blake3(constructor))
    account = blake3(preimage).hex()
    return (account if own_dapp else owner_raw[:32].hex()) + ':' + account


def challenge_from_state(raw, caller):
    """Read the challenge from the verifier's account state."""
    if int.from_bytes(raw[:4], 'little') != len(raw)-4 or raw[36:40] not in (b'TVS1', b'TVS2'):
        raise ValueError('not a verifier state')
    if raw[36:40] == b'TVS2':
        start = 4 + 32 + 4 + 64 + 10 * 32 + 1 + 4 + 4 + 8
        releases = int.from_bytes(raw[start:start + 4], 'little')
        release_bytes = int.from_bytes(raw[start + 4:start + 8], 'little')
        uki_start = start + 8 + 4 * releases
        uki = int.from_bytes(raw[uki_start:uki_start + 4], 'little')
        return _challenge(raw, caller, uki_start + 4 + 8 * uki + release_bytes, indexed=True)
    # TVS1 stores the multisig, ten K1 ids, lock flag, lifetimes and counter.
    # Retain the layout used by the legacy stand demo as a fallback.
    for at in (4 + 32 + 4 + 64 + 10 * 32 + 1 + 4 + 4 + 8,
               4 + 32 + 4 + 64 + 64 + 10 * 32 + 4 + 4 + 8 + 1,
               4 + 32 + 4 + 64 + 64 + 5 * 32 + 4 + 4 + 8 + 1):
        try:
            return _challenge(raw, caller, at)
        except IndexError as error:
            last = error
    raise last


def _challenge(raw, caller, at, indexed=False):
    for extra in ((40,) if indexed else (32, 40)):
        count = int.from_bytes(raw[at:at+4], 'little')
        at += 4
        for _ in range(count):
            at += extra
            size = int.from_bytes(raw[at:at+4], 'little')
            at += 4+size
    count = int.from_bytes(raw[at:at+4], 'little')
    at += 4
    if at + 116*count != len(raw):
        raise IndexError('not this layout')
    for _ in range(count):
        record = raw[at:at+116]
        if record[:64] == address_bytes(caller):
            if record[112:116] != b'\xff'*4:
                raise ValueError('challenge already consumed')
            return record[64:96]
        at += 116
    raise ValueError('caller has no challenge')


def received(raw):
    # Sender state is ABI bytes: key32, parent64, last callback JSON.
    return json.loads(raw[4+32+64:])


SNAPSHOT = ('Cargo.toml', 'crates', 'vendor', 'tests', 'contracts/tee-verifier',
            'contracts/common', 'contracts/miner-order', 'contracts/mining_root', 'contracts/mining-vote',
            'contracts/test-support/tee-evidence')


def git_checkout():
    return subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--show-toplevel'], capture_output=True,
                          text=True).stdout.strip() == str(ROOT)


def source_identity():
    if not git_checkout():
        return 'copy without git: ' + str(ROOT)
    return subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()


def source_snapshot():
    if git_checkout():
        paths = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-z', '--cached', '--others',
                                         '--exclude-standard', '--', *SNAPSHOT])
    else:
        # A source copy without git (an rsync of the checkout): every file but build output and caches.
        skip = {'target', '__pycache__', '.git'}
        found = [ROOT / SNAPSHOT[0]] + [p for d in SNAPSHOT[1:] for p in (ROOT / d).rglob('*')
                                        if not skip & set(p.relative_to(ROOT).parts)]
        paths = b'\0'.join(str(p.relative_to(ROOT)).encode() for p in found)
    files = {path.decode(): hashlib.sha256((ROOT / path.decode()).read_bytes()).hexdigest()
             for path in sorted(set(paths.split(b'\0')) - {b''}) if (ROOT / path.decode()).is_file()}
    return {'head': source_identity(), 'files_sha256': files,
            'sha256': hashlib.sha256(canonical(files)).hexdigest()}


def corrupt_signature(platform, submission):
    """Mutate actual signed report bytes without signing again (negative test)."""
    raw = bytearray.fromhex(submission['evidence']['attestation'])
    if platform == 'nitro':
        raw[-1] ^= 1
    else:
        document = tdx.unpack(bytes(raw))
        field, offset = ('report', 0x2a0) if platform == 'snp' else ('quote', 48+520)
        document['platform']['data'][field][offset] ^= 1
        raw = tdx.pack(document)
    submission['evidence']['attestation'] = raw.hex()

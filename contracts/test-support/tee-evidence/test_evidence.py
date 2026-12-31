"""Independent signature/binding checks; full backend acceptance is in demo_stand.py."""
import base64
import hashlib
import json
import unittest

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import evidence as e


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.miner, self.owner = e.test_key(0x41), e.test_key(0x42)
        self.wallet = '71'*32 + ':' + '72'*32
        self.nonce = bytes([0x12])*32
        self.manifest = e.manifest(self.miner, self.owner, seller_wallet_key=bytes([0x83])*32,
                                   tls_spki_sha256=bytes([0x84])*32)

    def sample(self, platform):
        return e.generate(platform, self.nonce, self.miner, self.wallet, self.manifest, owner_key=self.owner)

    def test_arbitrary_keys_and_manifest_are_bound_before_signing(self):
        for platform in ('snp', 'tdx', 'nitro'):
            with self.subTest(platform=platform):
                result = self.sample(platform)
                raw = base64.b64decode(result['verify']['evidence']['key_manifest'], validate=True)
                self.assertEqual(raw, e.canonical(self.manifest))
                binding = result['verify']['binding']
                digest = hashlib.sha256(b'tee-miner/v1/owner-binding\0\x01' + bytes.fromhex('66'*32)
                         + bytes.fromhex('71'*32+'72'*32) + e.public(self.owner) + e.public(self.miner)
                         + bytes.fromhex('77'*32)).digest()
                self.assertEqual(binding['binding_hash'], digest.hex())
                self.owner.public_key().verify(bytes.fromhex(binding['owner_sig']), digest)
                self.miner.public_key().verify(bytes.fromhex(binding['miner_sig']), digest)
                with self.assertRaises(InvalidSignature):
                    self.miner.public_key().verify(bytes.fromhex(binding['miner_sig']), bytes(32))
                if platform != 'nitro':
                    document = e.tdx.unpack(bytes.fromhex(result['verify']['evidence']['attestation']))
                    raw = bytes(document['platform']['data']['report' if platform == 'snp' else 'quote'])
                    offset = 0x50 if platform == 'snp' else 48+520
                    self.assertEqual(raw[offset:offset+64], hashlib.sha512(b'tee-miner/v1/attest\0'
                                     + self.nonce + hashlib.sha256(e.canonical(self.manifest)).digest()).digest())

    def test_current_tvs3_challenge_reader(self):
        def u32(value):
            return value.to_bytes(4, 'little')

        def u64(value):
            return value.to_bytes(8, 'little')

        def framed(body):
            return u32(len(body)) + body

        owner = bytes([0x42]) * 32
        packages = bytes(320) + bytes([1]) * 32
        header = (owner + b'TVS3' + owner * 2 + packages + b'\0'
                  + u32(60) + u32(3600) + u64(1))
        release = bytes([0x55]) * 32 + u32(2) + b'{}'
        admitted = u32(1) + u32(len(release)) + u32(0) + u32(0) + release
        cache = u32(1) + bytes([0x56]) * 32 + u64(42) + u32(3) + b'abc'
        caller = e.address_bytes(self.wallet)
        pending = caller + self.nonce + u64(1) + u64(100) + u32(0xffffffff)
        consumed = caller + self.nonce + u64(1) + u64(100) + u32(0)
        prefix = header + admitted + cache + u32(1)
        raw = framed(prefix + pending)
        self.assertEqual(e.challenge_from_state(raw, self.wallet), self.nonce)
        ticket_header = header[:32] + b'TVS4' + header[36:]
        self.assertEqual(e.challenge_from_state(framed(ticket_header + u64(3) + admitted + cache + u32(1) + pending), self.wallet), self.nonce)
        for invalid_sequence in (0, 1 << 56):
            with self.assertRaisesRegex(ValueError, 'invalid notification sequence'):
                e.challenge_from_state(framed(ticket_header + u64(invalid_sequence) + admitted + cache + u32(1) + pending), self.wallet)
        with self.assertRaisesRegex(ValueError, 'already consumed'):
            e.challenge_from_state(framed(prefix + consumed), self.wallet)
        with self.assertRaisesRegex(ValueError, 'no challenge'):
            e.challenge_from_state(raw, '11' * 32 + ':' + '22' * 32)
        for version in (b'TVS1', b'TVS2'):
            with self.assertRaises(ValueError):
                e.challenge_from_state(raw[:36] + version + raw[40:], self.wallet)
        for malformed in (raw[:-1], framed(prefix + pending[:-1]), framed(prefix + pending + b'\0'),
                          framed(header + u32(0xffffffff))):
            with self.assertRaises(ValueError):
                e.challenge_from_state(malformed, self.wallet)

    def test_snp_signature_uses_retained_test_vcek(self):
        sample = self.sample('snp')
        document = e.tdx.unpack(bytes.fromhex(sample['verify']['evidence']['attestation']))
        report = bytes(document['platform']['data']['report'])
        cert = x509.load_der_x509_certificate(base64.b64decode(sample['verify']['collateral']['data']['vek_der']))
        signature = encode_dss_signature(int.from_bytes(report[0x2a0:0x2d0], 'little'),
                                         int.from_bytes(report[0x2e8:0x318], 'little'))
        cert.public_key().verify(signature, report[:0x2a0], ec.ECDSA(hashes.SHA384()))
        with self.assertRaises(InvalidSignature):
            cert.public_key().verify(signature, b'wrong report', ec.ECDSA(hashes.SHA384()))

    def test_negative_reports_preserve_manifest_and_binding(self):
        for platform in ('snp', 'tdx', 'nitro'):
            with self.subTest(platform=platform):
                sample = self.sample(platform)['verify']
                manifest = sample['evidence']['key_manifest']
                binding = dict(sample['binding'])
                before = sample['evidence']['attestation']
                e.corrupt_signature(platform, sample)
                self.assertNotEqual(sample['evidence']['attestation'], before)
                self.assertEqual(sample['evidence']['key_manifest'], manifest)
                self.assertEqual(sample['binding'], binding)

    def test_tdx_attested_miner_matches_the_forwarded_owner_binding(self):
        sample = self.sample('tdx')['verify']
        raw = base64.b64decode(sample['evidence']['key_manifest'], validate=True)
        manifest = json.loads(raw)
        binding = sample['binding']
        self.assertNotEqual(e.public(self.miner).hex(), e.tdx.public(e.tdx.MODULE))
        self.assertEqual(manifest['sign'], binding['miner_pubkey'])
        self.assertEqual(manifest['tools']['seller']['wallet_ed25519'], '83'*32)
        self.assertEqual(manifest['tools']['seller']['tls_spki_sha256'], '84'*32)
        document = e.tdx.unpack(bytes.fromhex(sample['evidence']['attestation']))
        quote = bytes(document['platform']['data']['quote'])
        report_data = hashlib.sha512(b'tee-miner/v1/attest\0' + self.nonce
                                     + hashlib.sha256(raw).digest()).digest()
        self.assertEqual(quote[48+520:48+584], report_data)

    def test_rejects_inconsistent_inputs(self):
        with self.assertRaises(ValueError):
            e.generate('snp', b'short', self.miner, self.wallet, self.manifest, owner_key=self.owner)
        with self.assertRaises(ValueError):
            e.generate('tdx', self.nonce, self.owner, self.wallet, self.manifest, owner_key=self.owner)
        with self.assertRaises(ValueError):
            e.generate('nitro', self.nonce, self.miner, self.wallet,
                       b' '+e.canonical(self.manifest), owner_key=self.owner)

    def test_deploy_certificate_hardware_and_answer_signatures(self):
        for hardware in ({'kind': 'snp', 'chip_id': '63'*64}, {'kind': 'tdx', 'ppid': '71'*16}):
            cert = e.deploy_certificate(self.miner, 'ab'*32, hardware)
            raw = bytes.fromhex(cert['preimage'])
            self.assertEqual(len(raw), 156)
            identity = bytes.fromhex(hardware.get('chip_id', hardware.get('ppid')))
            self.assertEqual(raw[116:148], hashlib.sha256(identity).digest())
            self.miner.public_key().verify(bytes.fromhex(cert['sig']), hashlib.sha256(raw).digest())
            answer = e.deployment_answer(self.miner, 'ab'*32, self.wallet, cert, order=7, attempt=1,
                                         machine_id='machine', image_id='image', endpoint='8.8.8.8',
                                         failed_ids=[('machine', 'old-machine')])
            raw = bytes.fromhex(answer['answer'])
            self.assertEqual(raw[:4], b'TDA1')
            self.miner.public_key().verify(bytes.fromhex(answer['answer_sig']), hashlib.sha256(raw).digest())
            with self.assertRaises(InvalidSignature):
                self.miner.public_key().verify(bytes.fromhex(answer['answer_sig']), raw)


if __name__ == '__main__':
    unittest.main()

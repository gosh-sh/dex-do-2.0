#!/usr/bin/env python3
"""Regenerate local fixed vectors with independent PyHPKE and PyCA primitives.

Run in a disposable environment ($SCRATCH is a scratch directory outside the
repository), never in the miner or its release image:
  python3 -m venv "$SCRATCH/teeminer-hpke-reference-venv"
  "$SCRATCH/teeminer-hpke-reference-venv/bin/pip" install pyhpke==0.6.3 cryptography==46.0.7
  "$SCRATCH/teeminer-hpke-reference-venv/bin/python" path/to/reference_vectors.py
"""
import base64
import hashlib
import importlib.metadata
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey
from pyhpke.kem_key import KEMKeyPair


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


sign_seed = bytes([0x11]) * 32
operator_seed = bytes([0x66]) * 32
kem_secret = bytes([0x22]) * 32
ephemeral_secret = bytes([0x33]) * 32
signer = Ed25519PrivateKey.from_private_bytes(sign_seed)
operator = Ed25519PrivateKey.from_private_bytes(operator_seed)
sign = signer.public_key().public_bytes_raw()
recipient = X25519PrivateKey.from_private_bytes(kem_secret)
ephemeral = X25519PrivateKey.from_private_bytes(ephemeral_secret)
kem_public = recipient.public_key().public_bytes_raw()
suite = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.CHACHA20_POLY1305)
enc, context = suite.create_sender_context(
    KEMKey.from_pyca_cryptography_key(recipient.public_key()),
    info=b"tee-miner/v1/secret",
    eks=KEMKeyPair(KEMKey.from_pyca_cryptography_key(ephemeral),
                   KEMKey.from_pyca_cryptography_key(ephemeral.public_key())),
)
plaintext = b'{"token":"reference-secret"}'
ciphertext = context.seal(plaintext, b"")
kind, target, seq = b"provider_credential", b"dummy", 9
secret_preimage = (b"tee-miner/v1/secret\0" + sign + bytes([len(kind)]) + kind
                   + bytes([len(target)]) + target + seq.to_bytes(8, "big") + enc + ciphertext)
secret_digest = hashlib.sha256(secret_preimage).digest()
manifest = canonical({"v": 1, "sign": sign.hex(), "kem": kem_public.hex(),
    "operator": operator.public_key().public_bytes_raw().hex(),
    "tools": {"alpha": {"wallet_ed25519": (bytes([0x77]) * 32).hex()}, "beta": {}}})
manifest_hash = hashlib.sha256(manifest).digest()
nonce = bytes([0x55]) * 32
report_data = hashlib.sha512(b"tee-miner/v1/attest\0" + nonce + manifest_hash).digest()
receipt_payload = ('{"signer":"' + sign.hex()
    + '","type":"receipt","usage":{ "prompt_tokens":12, "completion_tokens":8 },"v":1}').encode()
purchase_payload = ('{"data":{ "usage":0.002 },"signer":"' + sign.hex()
    + '","type":"purchase","v":1}').encode()
vectors = {
    "reference": {"pyhpke": importlib.metadata.version("pyhpke"),
                  "cryptography": importlib.metadata.version("cryptography")},
    "sign_seed": sign_seed.hex(), "sign_public": sign.hex(),
    "operator_seed": operator_seed.hex(),
    "operator_public": operator.public_key().public_bytes_raw().hex(),
    "kem_secret": kem_secret.hex(), "kem_public": kem_public.hex(),
    "ephemeral_secret": ephemeral_secret.hex(), "enc": enc.hex(),
    "plaintext": plaintext.hex(), "ct": ciphertext.hex(),
    "secret_preimage": secret_preimage.hex(), "secret_digest": secret_digest.hex(),
    "secret_signature": operator.sign(secret_digest).hex(),
    "manifest": manifest.decode(), "manifest_hash": manifest_hash.hex(),
    "nonce": nonce.hex(), "report_data": report_data.hex(),
}
for label, prefix, payload in [("receipt", b"tee-miner/v1/receipt\0", receipt_payload),
                                ("purchase", b"tee-miner/v1/purchase\0", purchase_payload)]:
    digest = hashlib.sha256(prefix + payload).digest()
    vectors[label + "_payload"] = payload.decode()
    vectors[label + "_digest"] = digest.hex()
    vectors[label + "_envelope"] = {"payload": base64.b64encode(payload).decode(),
                                      "sig": signer.sign(digest).hex()}
Path(__file__).with_name("reference_vectors.json").write_text(json.dumps(vectors, indent=2) + "\n")

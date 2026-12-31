#!/usr/bin/env python3
"""Regenerate fixed TMU5 request certificate vectors with independent PyCA primitives.

Technical specification section 12.3: a preimage of 113 bytes and 6 more for each used line of the
price list, and sig = Ed25519(sign, SHA-256(preimage)). Run it with any PyCA cryptography
release in a disposable environment, never in the miner or its release image:
  python3 path/to/request_certificate_vectors.py
Ed25519 signatures are deterministic, so the output is the same for every
release; the JSON records the release that wrote it.
"""
import hashlib
import importlib.metadata
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

MAX = 2**32 - 1


def key(byte):
    seed = bytes([byte]) * 32
    signer = Ed25519PrivateKey.from_private_bytes(seed)
    return seed, signer, signer.public_key().public_bytes_raw()


def certified(signer, sign, context, model_hash, counts, first, total, status, code):
    preimage = (b"TMU5" + sign + context + model_hash
                + struct.pack(">IIBHH", first, total, status, code, len(counts))
                + b"".join(struct.pack(">HI", line, count) for line, count in counts))
    assert len(preimage) == 113 + 6 * len(counts)
    return {
        "context": context.hex(), "model_hash": model_hash.hex(), "counts": counts,
        "first_token_ms": first, "generation_ms": total, "status": status, "code": code,
        "preimage": preimage.hex(),
        "sig": signer.sign(hashlib.sha256(preimage).digest()).hex(),
    }


def write(name, document):
    output = Path(__file__).with_name(name)
    output.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")


seed, signer, public = key(0x11)
cases = [
    # context byte, model, used lines, first_token_ms, generation_ms, status, code
    (0x44, "canonical", [(0, 600), (1, 200), (2, 300), (3, 100), (4, 800)], 412, 4321, 1, 200),
    (0x00, "canonical", [(0, 9), (4, 1)], 380, 395, 2, 200),
    (0x45, "canonical", [], 0, 0, 3, 429),
    (0x46, "gpt-oss-120b", [], 0, 20000, 4, 504),
    (0x47, "gpt-oss-120b", [], 150, 20150, 5, 502),
    (0x48, "canonical", [(1, MAX), (4, 1)], 1, MAX, 6, 200),
    (0x49, "canonical", [(0, 1), (7, MAX), (65535, 2)], 1, MAX, 1, 200),
]
vectors = []
for context_byte, model, counts, first, total, status, code in cases:
    vectors.append({"model": model} | certified(
        signer, public, bytes([context_byte]) * 32, hashlib.sha256(model.encode()).digest(),
        counts, first, total, status, code))
write("request_certificate_vectors.json", {
    "reference": {"cryptography": importlib.metadata.version("cryptography")},
    "sign_seed": seed.hex(), "sign_public": public.hex(), "vectors": vectors,
})

# The certificate that the stream contract's tests check.
seed, signer, public = key(0x2A)
write("stream_certificate_vector.json", {
    "sign_seed": seed.hex(), "sign_public": public.hex(), "request": 1,
} | certified(
    signer, public,
    bytes.fromhex("2a19192239bcf7f0fc037067ef0da72450a068645b9a63f9272082cee3ed3bc8"),
    hashlib.sha256(b"model").digest(), cases[0][2], 412, 4321, 1, 200))

#!/usr/bin/env python3
"""Regenerate fixed TMU3 request certificate vectors with independent PyCA primitives.

Technical specification section 12.3: a 123-byte preimage and
sig = Ed25519(sign, SHA-256(preimage)). Run it with any PyCA cryptography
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

sign_seed = bytes([0x11]) * 32
signer = Ed25519PrivateKey.from_private_bytes(sign_seed)
sign = signer.public_key().public_bytes_raw()
MAX = 2**32 - 1
cases = [
    # context byte, model, input, output, cached, first_token_ms, generation_ms, status, code
    (0x44, "canonical", 1200, 800, 200, 412, 4321, 1, 200),
    (0x00, "canonical", 9, 1, 0, 380, 395, 2, 200),
    (0x45, "canonical", 0, 0, 0, 0, 0, 3, 429),
    (0x46, "gpt-oss-120b", 0, 0, 0, 0, 20000, 4, 504),
    (0x47, "gpt-oss-120b", 0, 0, 0, 150, 20150, 5, 502),
    (0x48, "canonical", MAX, 1, MAX, 1, MAX, 6, 200),
]
vectors = []
for context_byte, model, input_tokens, output_tokens, cached, first, generation, status, code in cases:
    context = bytes([context_byte]) * 32
    model_hash = hashlib.sha256(model.encode()).digest()
    preimage = (b"TMU3" + sign + context + model_hash
                + struct.pack(">IIIII", input_tokens, output_tokens, cached, first, generation)
                + bytes([status]) + struct.pack(">H", code))
    assert len(preimage) == 123
    vectors.append({
        "context": context.hex(), "model": model, "model_hash": model_hash.hex(),
        "input_tokens": input_tokens, "output_tokens": output_tokens,
        "cached_tokens": cached, "first_token_ms": first, "generation_ms": generation,
        "status": status, "code": code, "preimage": preimage.hex(),
        "sig": signer.sign(hashlib.sha256(preimage).digest()).hex(),
    })
document = {
    "reference": {"cryptography": importlib.metadata.version("cryptography")},
    "sign_seed": sign_seed.hex(), "sign_public": sign.hex(), "vectors": vectors,
}
output = Path(__file__).with_suffix(".json")
output.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n")

#!/usr/bin/env python3
"""Independent Python-hashlib unit vectors, never hardware attestations."""
import hashlib
import json
from pathlib import Path

base = {
    "kem": "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20",
    "operator": "34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746",
    "sign": "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737",
    "tools": {"alpha": {"wallet_ed25519": "77" * 32}, "beta": {}},
    "v": 1,
}
nonce = bytes.fromhex("55" * 32)
cases = []
for name in ["base", "operator_null", "eight_tools_eight_purposes", "max_identifier_lengths", "opaque_tool_key"]:
    manifest = json.loads(json.dumps(base))
    if name == "operator_null":
        manifest["operator"] = None
    elif name == "eight_tools_eight_purposes":
        manifest["tools"] = {f"tool{i}": {f"purpose{j}": "77" * 32 for j in range(8)} for i in range(8)}
    elif name == "max_identifier_lengths":
        manifest["tools"] = {"a" * 32: {"a" * 32: "77" * 32}}
    elif name == "opaque_tool_key":
        manifest["tools"] = {"alpha": {"opaque_bytes": "ff" * 32}}
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    digest = hashlib.sha256(raw).digest()
    cases.append({"name": name, "manifest": raw.decode(), "nonce": nonce.hex(),
        "manifest_hash": digest.hex(),
        "report_data": hashlib.sha512(b"tee-miner/v1/attest\0" + nonce + digest).hexdigest()})
Path(__file__).with_name("binding_vectors.json").write_text(json.dumps({
    "qualification": "Pure exact-byte binding vectors only; no hardware signature or platform admission", "reference": "Python standard-library hashlib", "cases": cases,
}, indent=2) + "\n")

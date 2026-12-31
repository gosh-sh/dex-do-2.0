#!/usr/bin/env python3
"""Deterministic synthetic TEST Nitro signing; never hardware evidence.

Stdin: {nonce, module_pubkey?, owner_contract?, block_time?, tools?, network?}.
Stdout: {policy, admit, verify, binding_digest}. The optional arbitrary
module key must replace the placeholder miner signature itself.
With --document, stdin: {nonce, user_data, public_key, block_time}, stdout:
the signed document with these values.
"""
import base64
import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[4]
FIXTURES = ROOT / "tests/tee-verifier/fixtures"
GENERATOR = FIXTURES / "aws-nitro-2026-11-07/generate.py"
namespace = {"__file__": str(GENERATOR), "__name__": "synthetic_fixture_primitives"}
# The prefix defines signing primitives without executing corpus generation.
exec(compile(GENERATOR.read_text().split("def case(", 1)[0], str(GENERATOR), "exec"), namespace)
specs = namespace["base_specs"]()
for spec in specs:
    spec["validity"] = (1767225600, 1893456000)
chain = namespace["build_chain"](specs)
fields = namespace["with_chain"](namespace["FIELDS"], chain)

def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

MODULE = Ed25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
OWNER = Ed25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)

def policy():
    snp_root = FIXTURES / "synthetic-https-v2/synthetic-ark.der"
    vlek_root = FIXTURES / "synthetic-vlek/synthetic-ark.der"
    platform = lambda key, root: {"product":"genoa", "key_type":key,
        "ark_sha256":hashlib.sha256(root.read_bytes()).hexdigest(), "allowed_report_versions":[2],
        "vmpl":0, "min_reported_tcb":{"bootloader":1,"tee":1,"snp":1,"microcode":1,"fmc":None},
        "up_to_date_tcb":{"bootloader":1,"tee":1,"snp":1,"microcode":1,"fmc":None}}
    return {"releases":[], "tdx":json.loads(Path(__file__).with_name("tdx_policy.json").read_text()),
        "snp":{"platforms":[platform("vcek", snp_root),platform("vlek",vlek_root)],"uki":[]},
        "tcb":{"rules":[]},
        "provider":{"level":"a"},
        "nitro":{"root_sha256":hashlib.sha256(chain[0]).hexdigest(),"pcr0":[]}}

def document(nonce, user_data, public_key, block_time):
    put = namespace["put"]
    document_fields = put(put(put(fields,"nonce",nonce),"user_data",user_data),"public_key",public_key)
    return namespace["signed"](put(document_fields,"timestamp",block_time*1000))

def generate(request):
    nonce = bytes.fromhex(request["nonce"])
    if len(nonce) != 32:
        raise ValueError("nonce must contain exactly 32 bytes")
    module = request.get("module_pubkey", public(MODULE))
    owner_contract = request.get("owner_contract", {"dapp_id":"11"*32,"account_id":"21"*32})
    manifest = json.dumps({"kem":"55"*32,"operator":public(OWNER),"sign":module,
        "tls_spki_sha256":"33"*32,"tools":request.get("tools",{}),"v":2},sort_keys=True,separators=(",", ":")).encode()
    attestation = document(nonce,hashlib.sha256(manifest).digest(),bytes([0x55])*32,request.get("block_time",1800000000))
    binding = {"v":1,"network":request.get("network","66"*32),"owner_contract":owner_contract,"owner_pubkey":public(OWNER),
        "miner_pubkey":module,"nonce":"77"*32}
    preimage = (b"tee-miner/v1/owner-binding\0\x01"+bytes.fromhex(binding["network"])
        +bytes.fromhex(owner_contract["dapp_id"])+bytes.fromhex(owner_contract["account_id"])
        +bytes.fromhex(public(OWNER))+bytes.fromhex(module)+bytes([0x77])*32)
    digest = hashlib.sha256(preimage).digest()
    binding["binding_hash"] = digest.hex()
    binding["owner_sig"] = OWNER.sign(digest).hex()
    binding["miner_sig"] = MODULE.sign(digest).hex() if module == public(MODULE) else "00"*64
    pcr0 = namespace["PCR0"]
    return {"policy":policy(),"binding_digest":digest.hex(),
        "admit":{"release_id":hashlib.sha256(pcr0).hexdigest(),"measurements":{"pcr0":[pcr0.hex()]},"csp_ids":[],"module":True},
        "verify":{"evidence":{"v":1,"nonce":nonce.hex(),"key_manifest":base64.b64encode(manifest).decode(),
            "attestation":attestation.hex()},"collateral":{"kind":"nitro","data":{}},"binding":binding}}

if __name__ == "__main__":
    if sys.argv[1:] == ["--policy"]:
        print(json.dumps(policy(),sort_keys=True,separators=(",", ":")))
    elif sys.argv[1:] == ["--document"]:
        request = json.load(sys.stdin)
        values = [bytes.fromhex(request[name]) for name in ["nonce","user_data","public_key"]]
        print(json.dumps(document(*values,request["block_time"]).hex()))
    else:
        print(json.dumps(generate(json.load(sys.stdin)),sort_keys=True,separators=(",", ":")))

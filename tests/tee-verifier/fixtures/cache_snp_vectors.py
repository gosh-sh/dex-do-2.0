"""Independent fixed SNP snapshot/cache bytes for the approved r7 SNP schema.

Run: python3 cache_snp_vectors.py output-directory
Authentic collateral preparation is not a miner/quote admission positive.
"""
import base64
import hashlib
import json
from pathlib import Path
import sys


def generate(destination):
    root = Path(__file__).resolve().parent
    call_raw = (root / "cache_preparation_call.json").read_bytes()
    public_raw = (root / "cache_hash_vectors.json").read_bytes()
    call, public = json.loads(call_raw), json.loads(public_raw)
    row = call["policy"]["snp"]["platforms"][0]
    collateral = call["submission"]["collateral"]["data"]
    ark_hash = hashlib.sha256(base64.b64decode(collateral["ark_der"])).hexdigest()
    assert ark_hash == row["ark_sha256"]
    compact = lambda value: json.dumps(value, separators=(",", ":"))
    snapshot = compact({
        "v": 1, "product": "milan", "key_type": "vcek", "ark_sha256": ark_hash,
        "intermediate_sha256": hashlib.sha256(base64.b64decode(collateral["intermediate_der"])).hexdigest(),
        "vek_der": collateral["vek_der"],
        "verified_at": public["now_seconds"], "expires_at": public["collateral_expires_at"],
    })
    cache = compact({
        "v": 1, "policy_hash": public["policy_hash"], "collateral_hash": public["collateral_hash"],
        "verified_at": public["now_seconds"], "expires_at": public["collateral_expires_at"],
        "backend": {"platform": "snp", "data": base64.b64encode(snapshot.encode()).decode()},
    })
    result = {
        "v": 1, "reference": "Python standard-library hashlib/base64; fixed approved SNP field order",
        "qualification": "Authenticated manufacturer-collateral stage only; genuine carrier is not miner-bound",
        "source_sha256": {"cache_preparation_call.json": hashlib.sha256(call_raw).hexdigest(),
                          "cache_hash_vectors.json": hashlib.sha256(public_raw).hexdigest()},
        "snapshot_utf8": snapshot, "snapshot_sha256": hashlib.sha256(snapshot.encode()).hexdigest(),
        "cache_utf8": cache,
        # TEE_Market.md V4: cache_key = SHA-256(policy_hash || collateral_hash).
        "cache_hash": hashlib.sha256(bytes.fromhex(public["policy_hash"])
                                     + bytes.fromhex(public["collateral_hash"])).hexdigest(),
        "now_seconds": public["now_seconds"], "collateral_expires_at": public["collateral_expires_at"],
    }
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "cache_snp_vectors.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: cache_snp_vectors.py output-directory")
    generate(Path(sys.argv[1]))

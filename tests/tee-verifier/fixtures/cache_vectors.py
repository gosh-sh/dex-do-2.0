"""Independent r7 wire/hash vectors; genuine input bytes remain unchanged.

Run: python3 cache_vectors.py "$SCRATCH/tee-verifier/cache-vectors"
($SCRATCH is a scratch directory outside the repository).
No generated cache here is an authenticated backend snapshot or miner positive.
"""
import base64
import hashlib
import json
from pathlib import Path
import sys


def generate(destination):
    root = Path(__file__).resolve().parent
    inputs = {}

    def read(name):
        raw = (root / name).read_bytes()
        inputs[name] = hashlib.sha256(raw).hexdigest()
        return raw

    def document(name):
        return json.loads(read(name))

    def binary(name):
        return base64.b64encode(read(name)).decode("ascii")

    def compact(value):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)

    binding = document("binding_vectors.json")["cases"][0]
    launch = document("dstack/snp_v3_launch_reference.json")
    tdx_source = document("dcap07/tdx_quote_policy.json")
    tdx = {name: tdx_source[name] for name in [
        "root_ca_der", "modules", "xfam", "mr_config_ids", "mr_owners", "mr_owner_configs"
    ]}
    tdx["modules"] = [{"mr_seam": row["mr_seam"], "tee_tcb_svn": row["tee_tcb_svn"]}
                      for row in tdx["modules"]]
    source = document("dstack/snp_v3_policy.json")["platforms"][0]
    row = {name: source[name] for name in [
        "product", "key_type", "ark_sha256", "allowed_report_versions", "vmpl"
    ]}
    for field in ["min_reported_tcb", "up_to_date_tcb"]:
        row[field] = {name: source[field][name] for name in [
            "bootloader", "tee", "snp", "microcode", "fmc"
        ]}
    # Technical specification section 20.2: the guest POLICY recorded for the platform. The
    # genuine report's observed 0x30000 (SMT allowed) is the current record, pending the
    # pre-release security audit.
    row["guest_policy"] = source["guest_policy"]
    policy = {
        "releases": [{"release_id": launch["compose_hash"], "os_images": [
            {"kind": "snp", "os_image_hash": launch["os_image_hash"]}
        ]}],
        "tdx": tdx,
        "snp": {"platforms": [row]},
        "tcb": {"rules": [{"status": "OutOfDate", "allowed_advisory_ids": [],
                            "valid_until_seconds": 1793318400 + 3600}]},
        "provider": {"level": "a"},
    }
    collateral = {"kind": "snp", "data": {
        "ark_der": binary("sev8/ark_milan.der"),
        "intermediate_der": binary("dstack/snp_v3_ask.der"),
        "vek_der": binary("dstack/snp_v3_vcek.der"),
        "crls_der": [binary("sev8/amd_milan_2026_10_27.crl.der")],
    }}
    evidence = {"v": 1, "nonce": binding["nonce"],
                "key_manifest": base64.b64encode(binding["manifest"].encode()).decode(),
                "attestation": read("dstack/snp_v3_current.msgpack").hex()}
    call = {"v": 1, "submission": {"v": 1, "evidence": evidence, "collateral": collateral},
            "policy": policy}

    def digest(domain, text):
        return hashlib.sha256(domain + text.encode("utf-8")).hexdigest()

    policy_text, collateral_text = compact(policy), compact(collateral)
    # TEE_Market.md V4: policy_hash covers the policy fixed in the code, with no
    # admitted release (`releases` and `snp.uki` empty; serde omits empty `uki`).
    policy_hash = digest(b"TEE_MINER_VERIFIER_POLICY_V1\0", compact(dict(policy, releases=[])))
    collateral_hash = digest(b"TEE_MINER_VERIFIER_COLLATERAL_INPUT_V1\0", collateral_text)
    # This deliberately opaque snapshot is only a codec/hash specimen. It must
    # never be used as a successfully authenticated cache for verification.
    cache = compact({"v": 1, "policy_hash": policy_hash, "collateral_hash": collateral_hash,
                     "verified_at": 1793318400, "expires_at": 1796778000,
                     "backend": {"platform": "snp", "data": "AAEC"}})
    vectors = {
        "v": 1, "reference": "Python standard-library hashlib; exact typed serde field order",
        "qualification": "Real unbound SNP carrier; synthetic cache is wire-only, not authenticated material",
        "source_sha256": inputs, "now_seconds": 1793318400,
        "collateral_expires_at": 1796778000,
        "policy_json_utf8": policy_text, "policy_hash": policy_hash,
        "collateral_json_utf8": collateral_text, "collateral_hash": collateral_hash,
        "codec_specimen_cache_utf8": cache,
        # TEE_Market.md V4: the entry's key, SHA-256(policy_hash || collateral_hash).
        "codec_specimen_cache_hash": hashlib.sha256(
            bytes.fromhex(policy_hash) + bytes.fromhex(collateral_hash)).hexdigest(),
        "codec_specimen_cache_base64": base64.b64encode(cache.encode()).decode(),
        "full_historical_evidence_error": 6,
    }
    destination.mkdir(parents=True, exist_ok=True)
    for name, value in [("cache_preparation_call.json", call), ("cache_hash_vectors.json", vectors)]:
        (destination / name).write_text(json.dumps(value, indent=2) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: cache_vectors.py output-directory")
    generate(Path(sys.argv[1]))

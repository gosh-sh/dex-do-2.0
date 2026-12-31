"""Check production and explicit test policy admission in a disposable projection."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

from prepare import check_lock, project


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--platform", required=True, choices=("snp", "tdx", "nitro"))
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    manifest = project(args.source, output / "source", args.platform, test_policy=False)
    subprocess.run(["cargo", "update", "--workspace", "--offline", "--manifest-path", str(manifest)], check=True)
    check_lock(output / "source/Cargo.lock", args.source / "contracts/tee-verifier/Cargo.lock")
    policy = manifest.parent / "tests/fixtures/synthetic_policy.json"
    digest = policy.with_suffix(".sha256")
    original = policy.read_bytes()
    original_digest = hashlib.sha256(original).hexdigest()
    parsed = json.loads(original)
    results = []

    def check_build(name, features, success=False, diagnostic=None):
        command = ["cargo", "check", "--locked", "--offline", "--manifest-path", str(manifest), "--lib"]
        if features is None:
            command.append("--release")
        else:
            command += ["--no-default-features", "--features", ",".join(features)]
        process = subprocess.run(command, capture_output=True)
        (output / (name + ".stdout")).write_bytes(process.stdout)
        (output / (name + ".stderr")).write_bytes(process.stderr)
        passed = (process.returncode == 0) == success
        if diagnostic is not None:
            passed = passed and diagnostic.encode() in process.stderr
        results.append({"case": name, "expected_success": success, "exit_code": process.returncode,
                        "passed": passed, "command": command})

    production = manifest.parent / "policy/production.json"
    production_digest = production.with_suffix(".sha256")
    approved = production.read_bytes() if production.exists() else None
    approved_pin = production_digest.read_bytes() if production_digest.exists() else None
    check_build("approved-production-policy", None, success=True)
    # K4: that build writes one canonical policy record, and its scope names every product and hosting.
    command = ["cargo", "check", "--locked", "--offline", "--manifest-path", str(manifest), "--lib", "--release",
               "--message-format=json"]
    messages = map(json.loads, subprocess.run(command, capture_output=True, check=True).stdout.splitlines())
    [built] = [message["out_dir"] for message in messages if message["reason"] == "build-script-executed"
               and message["package_id"].split("#")[-1].startswith("tee-verifier-contract")]
    record = Path(built, "verification-policy.record").read_bytes()
    opening = json.loads(record[len(b"tee.policy.v1\0") + 4:])
    canonical = json.dumps(opening, sort_keys=True, separators=(",", ":")).encode()
    results.append({"case": "released-policy-record", "expected_success": True, "exit_code": 0, "command": command,
                    "passed": record == b"tee.policy.v1\0" + len(canonical).to_bytes(4, "little") + canonical
                    and opening["scope"] == args.platform + ":*:*" and opening["current"] == json.loads(approved)})
    try:
        production.unlink(missing_ok=True)
        production_digest.unlink(missing_ok=True)
        check_build("missing-production-policy", None,
                    diagnostic="policy/production.json is required; no default policy is available")
        production.write_bytes(original)
        production_digest.write_text(original_digest + "\n")
        check_build("synthetic-policy-at-production-path", None,
                    diagnostic="production policy must match its approved SHA-256")
    finally:
        for path, data in ((production, approved), (production_digest, approved_pin)):
            if data is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(data)

    def case(name, raw=original, sha=None, features=None, success=False):
        if raw is None:
            policy.unlink(missing_ok=True)
        else:
            policy.write_bytes(raw)
        if sha is None:
            digest.unlink(missing_ok=True)
        else:
            digest.write_text(sha + "\n")
        if features is None:
            features = [args.platform, "test-policy"]
        check_build(name, features, success)

    case("valid-explicit-test-policy", sha=original_digest, success=True)
    case("missing-test-policy", raw=None, sha=original_digest)
    case("missing-test-digest")
    case("mismatched-digest", sha="00" * 32)
    case("uppercase-digest", sha=original_digest.upper())
    case("exact-byte-digest", raw=original + b"\n", sha=original_digest)
    case("no-platform", sha=original_digest, features=["test-policy"])
    case("multiple-platforms", sha=original_digest, features=["snp", "tdx", "test-policy"])
    mutations = {
        "provider-policy-b": ("provider", {"level": "b", "tdx_ppid_sha256": [], "snp_chip_ids": []}),
        "pre-admitted-release": ("releases", [{"release_id": "01" * 32, "os_images": []}]),
        "invalid-policy-type": ("provider", []),
    }
    for name, (key, value) in mutations.items():
        mutated = copy.deepcopy(parsed)
        mutated[key] = value
        raw = json.dumps(mutated, separators=(",", ":"), sort_keys=True).encode()
        case(name, raw=raw, sha=hashlib.sha256(raw).hexdigest())
    mutated = copy.deepcopy(parsed)
    mutated["snp"]["uki"] = [{"release_id": "01" * 32, "measurement": "02" * 48,
                                "guest_policy": 0, "firmware_sha256": "03" * 32,
                                "vcpus": 1, "vcpu_type": "EPYC-v4", "guest_features": 0}]
    raw = json.dumps(mutated, separators=(",", ":"), sort_keys=True).encode()
    case("pre-admitted-uki", raw=raw, sha=hashlib.sha256(raw).hexdigest())
    mutated = copy.deepcopy(parsed)
    mutated["nitro"]["pcr0"] = ["02" * 48]
    raw = json.dumps(mutated, separators=(",", ":"), sort_keys=True).encode()
    case("pre-admitted-pcr0", raw=raw, sha=hashlib.sha256(raw).hexdigest())
    # Proposed technical section 20.2: either every SNP row of a product names a CPU stepping or none does.
    rows = parsed["snp"]["platforms"]
    mutated = copy.deepcopy(parsed)
    mutated["snp"]["platforms"].append({**rows[0], "stepping": 1})
    raw = json.dumps(mutated, separators=(",", ":"), sort_keys=True).encode()
    case("mixed-stepping-rows", raw=raw, sha=hashlib.sha256(raw).hexdigest())
    mutated = copy.deepcopy(parsed)
    mutated["snp"]["platforms"] = [{**row, "stepping": 1} for row in rows] + [{**rows[0], "product": "milan"}]
    raw = json.dumps(mutated, separators=(",", ":"), sort_keys=True).encode()
    case("stepping-rows-beside-another-product", raw=raw, sha=hashlib.sha256(raw).hexdigest(),
         success=True)
    policy.write_bytes(original)
    digest.write_text(original_digest + "\n")
    settings = tomllib.loads((manifest.parent.parent.parent / "Cargo.toml").read_text())
    opt3 = settings["profile"]["release"]["opt-level"] == 3
    receipt = {"passed": opt3 and all(row["passed"] for row in results),
               "policy_sha256": original_digest, "opt_level_3": opt3, "cases": results,
               "scope": "build admission of the approved policy and explicit test policies"}
    (output / "build-policy-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    raise SystemExit(0 if receipt["passed"] else 1)


if __name__ == "__main__":
    main()

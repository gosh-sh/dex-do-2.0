"""Run the frozen assertions with every contract transition checked on WASM.

The enclosing offline command owns the Cargo lock. This runner deliberately
preserves the SDK collector's injected executable and observation variables.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def native_vector(row, code_hash):
    """Keep the native checker schema and original observation fields intact."""
    value = dict(row)
    for key in ("vm_status", "fuel_budget", "output_cap"):
        number = value[key]
        if isinstance(number, bool) or not (isinstance(number, int) or
                isinstance(number, str) and number.isascii() and number.isdigit()):
            raise ValueError("execution metadata must contain exact unsigned integers")
        value[key] = int(number)
        if not 0 <= value[key] <= (2 ** (64 if key == "fuel_budget" else 32) - 1):
            raise ValueError("execution metadata exceeds its SDK integer range")
    if value.get("result", "ok") != "ok" or value.get("code_hash", code_hash) != code_hash:
        raise ValueError("incomplete execution or mismatched code identity")
    value.update(code_hash=code_hash, direct=False)
    return value


def vector_identity(row):
    fields = ("entrypoint", "input", "output", "vm_status", "fuel_budget", "output_cap", "code_hash")
    identity = {key: row[key] for key in fields}
    if "fuel_used" in row:
        identity["fuel_used"] = row["fuel_used"]
    return (json.dumps(identity, sort_keys=True, separators=(",", ":")) + "\n").encode()


def export_native_file(source, destination, code_hash, *, tsv=False):
    source_digest, identity_digest = hashlib.sha256(), hashlib.sha256()
    count = 0
    with source.open("rb") as incoming, destination.open("x") as outgoing:
        for line in incoming:
            source_digest.update(line)
            row = (dict(field.split("=", 1) for field in line.decode().rstrip("\n").split("\t"))
                   if tsv else json.loads(line))
            value = native_vector(row, code_hash)
            identity_digest.update(vector_identity(value))
            outgoing.write(json.dumps(value, separators=(",", ":")) + "\n")
            count += 1
    # Verify the emitted schema independently before admitting it to selection.
    checked_digest, checked_count = hashlib.sha256(), 0
    with destination.open() as stream:
        for line in stream:
            checked_digest.update(vector_identity(json.loads(line)))
            checked_count += 1
    if checked_count != count or checked_digest.digest() != identity_digest.digest():
        raise ValueError("native vector export changed the exact execution corpus")
    return {"source": str(source), "source_sha256": source_digest.hexdigest(),
            "output": destination.name, "count": count,
            "execution_identity_sha256": identity_digest.hexdigest()}


def export_retained_corpus(capture, output, suite_receipt, profile):
    """Project retained raw traces into the released selector's native JSONL path."""
    import blake3
    import shutil
    capture = capture.resolve(strict=True)
    output = output.resolve()
    if output.is_relative_to(capture) or capture.is_relative_to(output):
        raise ValueError("native corpus must be a separate new directory")
    suite = json.loads(suite_receipt.read_text())
    if not all(suite.get(key) is True for key in ("passed", "native_assertions_passed", "all_vectors_replayed")):
        raise ValueError("a successful complete original suite receipt is required")
    if suite["recorded_counts"] != suite["checked_counts"]:
        raise ValueError("original suite recorded and replayed counts differ")
    if any((capture / "test-vectors").glob("direct-*.jsonl")):
        raise ValueError("retained conversion requires the original raw-only capture")
    if hashlib.sha256(profile.read_bytes()).hexdigest() != suite["profile_sha256"]:
        raise ValueError("profile differs from the original complete suite")
    output.mkdir(parents=True, exist_ok=False)
    for name in ("projects.json", "builds.jsonl"):
        shutil.copyfile(capture / name, output / name)
    if (capture / "optimizations.jsonl").exists():
        shutil.copyfile(capture / "optimizations.jsonl", output / "optimizations.jsonl")
    modules = output / "modules"
    modules.mkdir()
    known = {}
    for source in sorted((capture / "modules").glob("*.wasm")):
        raw = source.read_bytes()
        code_hash = blake3.blake3(raw).hexdigest()
        if source.stem != code_hash or hashlib.sha256(raw).hexdigest() != suite["wasm_sha256"]:
            raise ValueError("captured module differs from the successful original suite")
        shutil.copyfile(source, modules / source.name)
        known[code_hash] = hashlib.sha256(raw).hexdigest()
    if not known:
        raise ValueError("capture contains no authenticated module snapshot")
    vectors = output / "test-vectors"
    vectors.mkdir()
    exports = []
    for index, source in enumerate(sorted((capture / "test-vectors").glob("stand-*.tsv"))):
        with source.open() as stream:
            first = dict(field.split("=", 1) for field in next(stream).rstrip("\n").split("\t"))
        code_hash = first["code_hash"]
        if code_hash not in known:
            raise ValueError("raw capture names an unknown module")
        exports.append(export_native_file(source, vectors / f"direct-native-{index:06}.jsonl", code_hash, tsv=True))
    count = sum(row["count"] for row in exports)
    if not exports or count != sum(suite["checked_counts"].values()):
        raise ValueError("retained raw capture count differs from the complete suite")
    receipt = {"passed": True, "calls": count, "files": exports, "modules": known,
               "suite_receipt_sha256": hashlib.sha256(suite_receipt.read_bytes()).hexdigest(),
               "profile_sha256": suite["profile_sha256"],
               "scope": "exact native JSONL corpus projection; memory observations remain actual replay aggregates"}
    (output / "native-corpus-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")


def corpus_complete(batches, observed_counts, declared_counts):
    """A replay passes only on a corpus that is not empty: at least one batch, calls in every batch,
    and every call the native suite recorded replayed."""
    return bool(batches) and all(batch["count"] > 0 for batch in batches) and observed_counts == declared_counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-path", type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--for-testing", action="store_true")
    parser.add_argument("--release-wasm", type=Path,
                        help="with --for-testing: the release module (with its descriptor and ACAB beside it), "
                             "whose own-code initialization is recorded beside the testing build's")
    parser.add_argument("--export-native-corpus", type=Path)
    parser.add_argument("--suite-receipt", type=Path)
    args = parser.parse_args()
    if args.export_native_corpus:
        if not args.suite_receipt or args.manifest_path or args.for_testing:
            parser.error("native corpus export requires --suite-receipt and no build options")
        export_retained_corpus(args.export_native_corpus, args.output, args.suite_receipt, args.profile)
        return
    if not args.manifest_path:
        parser.error("--manifest-path is required for the complete suite")
    if args.release_wasm and not args.for_testing:
        parser.error("--release-wasm is only for the --for-testing capture")
    manifest = args.manifest_path.resolve(strict=True)
    output = args.output.resolve()
    if output.is_relative_to(manifest.parent):
        raise ValueError("test output must remain outside the projected contract")
    output.mkdir(parents=True, exist_ok=False)
    builder = os.environ.get("AVM_CONTRACT_BUILD", "avm-contract-build")
    command = [builder, "build", "--manifest-path", str(manifest)]
    if args.for_testing:
        command.append("--for-testing")
    commands = [command]

    def run(label, command, *, env=None):
        process = subprocess.run(command, capture_output=True, env=env)
        (output / (label + ".stdout")).write_bytes(process.stdout)
        (output / (label + ".stderr")).write_bytes(process.stderr)
        return process.returncode

    code = run("build", command)
    if code:
        raise SystemExit(code)
    wasm = manifest.parent / "target/avm/contract.wasm"
    if wasm.stat().st_size > 3_145_440:
        raise ValueError("compiled verifier exceeds the pinned runtime code cap")
    provenance = manifest.parent / "target/avm-build-provenance.txt"
    (output / "build-provenance.txt").write_bytes(provenance.read_bytes())
    config = manifest.parent / "tests/runtime/config.json"
    if config.exists():
        raise ValueError("runtime configuration already exists")
    runtime_config = {"wasm": str(wasm), "output": str(output / "transitions")}
    if args.release_wasm:
        runtime_config["release_wasm"] = str(args.release_wasm.resolve(strict=True))
    config.write_text(json.dumps(runtime_config) + "\n")
    command = ["cargo", "test", "--offline", "--manifest-path", str(manifest),
               "--profile", "acceptance", "--tests", "--", "--test-threads=1"]
    commands.append(command)
    try:
        native_code = run("acceptance", command)
    finally:
        config.unlink()
    stand = os.environ.get("AVM_LOCAL_STAND", "avm-local-stand")
    profile = os.environ.get("AVM_WASMTIME_PROFILE", str(args.profile.resolve(strict=True)))
    vectors = sorted((output / "transitions").glob("vectors-*.jsonl"))
    declared_counts = {path.stem.removeprefix("count-"): json.loads(path.read_text())
                       for path in (output / "transitions").glob("count-*.json")}
    observed_counts, batches = {}, []
    code = native_code
    for index, vector in enumerate(vectors):
        count = 0
        own_code = 0
        digest = hashlib.sha256()
        with vector.open("rb") as stream:
            for line in stream:
                digest.update(line)
                case = json.loads(line)
                count += 1
                own_code += int(case["case"] == "own-code-init")
        process_id = vector.stem.split("-")[1]
        observed_counts[process_id] = observed_counts.get(process_id, 0) + count
        command = [stand, "check-contract-tests", "--wasm", str(wasm), "--manifest-path", str(manifest),
                   "--tests", str(vector), "--wasmtime-profile", profile]
        commands.append(command)
        replay_env = os.environ.copy()
        # SDK 0.6.8's raw checker has aggregate memory reports and does not
        # emit the per-run sidecar expected by its stateful capture wrapper.
        # Keep registration and all other instrumentation; export this same
        # checked corpus through the selector's supported native JSONL branch.
        capture_vectors = replay_env.pop("AVM_MEMORY_TEST_VECTORS", None)
        result = run(f"replay-{index:06}", command, env=replay_env)
        report = json.loads((output / f"replay-{index:06}.stdout").read_text())
        passed = (result == 0 and report.get("passed") is True and report.get("test_calls") == count
                  and report.get("failed") == 0 and report.get("rejected_growths") == 0)
        code = code or (0 if passed else 1)
        if passed and capture_vectors:
            import blake3
            code_hash = blake3.blake3(wasm.read_bytes()).hexdigest()
            destination = Path(capture_vectors) / f"direct-native-{os.getpid()}-{index:06}.jsonl"
            destination.parent.mkdir(parents=True, exist_ok=True)
            export_native_file(vector, destination, code_hash)
        batches.append({"vector": vector.name, "sha256": digest.hexdigest(), "count": count,
                        "own_code_init_count": own_code, "passed": passed, "report": report})
    complete = corpus_complete(batches, observed_counts, declared_counts)
    if not complete:
        print("runtime replay corpus is empty or incomplete: "
              f"{len(batches)} batches, recorded {declared_counts}, replayed {observed_counts}", file=sys.stderr)
    code = code or (0 if complete else 1)
    receipt = {"passed": code == 0, "native_assertions_passed": native_code == 0,
               "all_vectors_replayed": complete, "recorded_counts": declared_counts,
               "checked_counts": observed_counts, "batches": batches, "commands": commands,
               "wasm_sha256": hashlib.sha256(wasm.read_bytes()).hexdigest(),
               "wasm_bytes": wasm.stat().st_size,
               "descriptor_sha256": hashlib.sha256(wasm.with_name("contract.descriptor").read_bytes()).hexdigest(),
               "acab_sha256": hashlib.sha256(wasm.with_name("contract.acab").read_bytes()).hexdigest(),
               "build_provenance_sha256": hashlib.sha256(provenance.read_bytes()).hexdigest(),
               "profile_sha256": hashlib.sha256(args.profile.read_bytes()).hexdigest(),
               "scope": "frozen native assertions; admitted inputs require exact native/WASM output equality; oversized inputs require pinned VM admission refusal"}
    projection = manifest.parent.parent.parent / "projection-receipt.json"
    receipt["projection_receipt_sha256"] = hashlib.sha256(projection.read_bytes()).hexdigest()
    receipt["source_head"] = json.loads(projection.read_text())["head"]
    receipt["policy_sha256"] = hashlib.sha256((manifest.parent / "tests/fixtures/synthetic_policy.json").read_bytes()).hexdigest()
    (output / "runtime-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    raise SystemExit(code)


if __name__ == "__main__":
    main()

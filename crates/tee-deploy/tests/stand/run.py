"""Build pinned WASM fixtures and execute the real local-stand deployment test.

All outputs live in a new scratch directory. This uses documented SDK commands,
local console doubles, relay receivers and the real synthetic-policy Nitro contract.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys

# The pinned SDK bundle of every stand and tool of the repository.
SDK = json.loads((Path(__file__).resolve().parents[4] / "contracts/avm-sdk.json").read_text())
SDK_PIN, RUNTIME_PIN, SDK_TAG = SDK["sdk_commit"], SDK["ackinacki_commit"], SDK["release_tag"]
BUNDLE_SHA256, TOOL_HASHES = SDK["archive_sha256"], SDK["files_sha256"]
CAPTURE_ENV = (
    "AVM_MEMORY_VECTOR_STATS", "AVM_GUEST_ARENA_BYTES", "AVM_MEMORY_REPORT",
    "AVM_MEMORY_TEST_PROJECTS", "AVM_MEMORY_TEST_BUILDS", "AVM_MEMORY_TEST_VECTORS",
    "AVM_MEMORY_TEST_BUILDER", "AVM_MEMORY_TEST_STAND", "AVM_CONTRACT_BUILD",
    "AVM_LOCAL_STAND", "AVM_WASMTIME_PROFILE", "AVM_MEMORY_TEST_DEPLOYMENT",
)
Q11_TEST = "tests::orders::stand_e2e::upgrade_flow::real_owner_contract_upgrade_keeps_k1_state_and_rejects_unauthorized"


def classify_q11_gate(completed, source):
    test = re.escape(Q11_TEST)
    timing = r"\d+(?:\.\d+)?s"
    summary = r"; 0 ignored; 0 measured; \d+ filtered out; finished in " + timing + r"\n\n"
    slow_warning = r"(?:test " + test + r" has been running for over 60 seconds\n)?"
    passed = r"\nrunning 1 test\n" + slow_warning + r"test " + test + r" \.\.\. ok\n\ntest result: ok\. 1 passed; 0 failed" + summary
    if completed.returncode != 0 or completed.stderr or not re.fullmatch(passed, completed.stdout.decode("utf-8")):
        raise ValueError(f"full owner-upgrade gate requires a one-test pass (exit {completed.returncode})")
    return {"gate": "Q11", "test": Q11_TEST, "executed": True, "status": "passed",
            "exit_code": completed.returncode, "source_sha256": sha256(source),
            "stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
            "stderr_sha256": hashlib.sha256(completed.stderr).hexdigest()}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def keep_path_dependencies(manifest, source):
    """A guest copy built outside the checkout names its path dependencies by absolute path in the checkout."""
    manifest.write_text(re.sub(r'path = "(\.\./[^"]+)"', lambda m: f'path = "{(source / m.group(1)).resolve()}"',
                               manifest.read_text()))


def pinned_build_env(env):
    env = dict(env)
    rustc = subprocess.check_output(["rustup", "which", "--toolchain", "1.99.1", "rustc"], env=env, text=True).strip()
    return {**env, "PATH": str(Path(rustc).parent) + os.pathsep + env["PATH"]}


def main():
    sys.dont_write_bytecode = True
    from deploy_boundaries import qualify

    here = Path(__file__).resolve().parent
    root = here.parents[3]
    capture = runpy.run_path(root / ".github/tee-verifier-capture.py")
    platforms = capture["ACTIVE_PLATFORMS"]
    capture["report_deferrals"]()
    parser = argparse.ArgumentParser()
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--q11-logs", type=Path,
                        help="retain the full Q11 gate streams outside replaceable stand output")
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--owner-memory", type=Path)
    parser.add_argument("--order-memory", type=Path)
    for platform in platforms:
        parser.add_argument(capture["runtime_memory_option"](platform), dest=platform + "_verifier_memory", type=Path)
        parser.add_argument("--" + platform + "-policy-b-memory", type=Path)
    receiver_resources = parser.add_mutually_exclusive_group()
    receiver_resources.add_argument("--receiver-memory", type=Path,
                        help="selected relay avm-memory.json copied into its disposable projection")
    receiver_resources.add_argument("--receiver-resource-bootstrap", action="store_true",
                        help="omit historical order, relay, owner and successor-policy memory for SDK collector testing builds")
    args = parser.parse_args()
    if args.receiver_resource_bootstrap and (args.order_memory or args.owner_memory or any(
            getattr(args, platform + "_policy_b_memory") for platform in platforms)):
        parser.error("bootstrap capture cannot use selected order, owner or successor-policy memory")
    args.sdk = args.sdk.resolve()
    policy_pin = root / "contracts/tee-verifier/tests/fixtures/synthetic_policy.sha256"
    test_policy_sha256 = policy_pin.read_text().strip()
    assert len(test_policy_sha256) == 64 and all(c in "0123456789abcdef" for c in test_policy_sha256), "invalid synthetic policy identity pin"
    assert sha256(policy_pin.with_name("synthetic_policy.json")) == test_policy_sha256, "checked-in synthetic policy differs from its identity pin"
    policy_b_pin = policy_pin.with_name("synthetic_policy_b.sha256")
    test_policy_b_sha256 = policy_b_pin.read_text().strip()
    assert len(test_policy_b_sha256) == 64 and all(c in "0123456789abcdef" for c in test_policy_b_sha256), "invalid successor synthetic policy identity pin"
    assert sha256(policy_b_pin.with_name("synthetic_policy_b.json")) == test_policy_b_sha256, "successor synthetic policy differs from identity pin"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    manifest = json.loads((args.sdk / "BUILD-MANIFEST.json").read_text())
    assert manifest["sdk_commit"] == SDK_PIN, "SDK source revision mismatch"
    assert manifest["ackinacki_commit"] == RUNTIME_PIN, "runtime source revision mismatch"
    for name, expected in TOOL_HASHES.items():
        assert sha256(args.sdk / name) == expected, "pinned SDK artifact differs: " + name
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "TMP", "TEMP")}
    env["CARGO_TARGET_DIR"] = str(args.target.resolve())
    serial = os.environ.get("TEE_VERIFIER_SERIAL") == "1"
    if serial:
        env.update(CARGO_BUILD_JOBS="4", CARGO_NET_OFFLINE="true", RUST_TEST_THREADS="1")
    env = pinned_build_env(env)
    # SDK capture supplies these wrappers after the outer environment is cleaned.
    for key in CAPTURE_ENV:
        if key in os.environ:
            env[key] = os.environ[key]
    builder = env.get("AVM_CONTRACT_BUILD", str(args.sdk / "bin/avm-contract-build"))
    stand_binary = env.get("AVM_LOCAL_STAND", str(args.sdk / "bin/avm-local-stand"))
    commands = []

    def start(command, name, cwd=root, command_env=None, stream_output=None):
        commands.append({"argv": list(map(str, command)), "cwd": str(cwd)})
        (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
        streams = output if stream_output is None else stream_output
        with (streams / (name + ".stdout")).open("w") as stdout, (streams / (name + ".stderr")).open("w") as stderr:
            if serial:
                return subprocess.run(command, cwd=cwd, env=env if command_env is None else command_env,
                                      stdout=stdout, stderr=stderr)
            return subprocess.Popen(command, cwd=cwd, env=env if command_env is None else command_env,
                                    stdout=stdout, stderr=stderr)

    def finish(process, name, check=True):
        result = process if isinstance(process, subprocess.CompletedProcess) else subprocess.CompletedProcess(process.args, process.wait())
        if result.returncode and check:
            # The output directory may be scratch that is removed; the caller's log keeps the failure.
            for stream in ("stdout", "stderr"):
                lines = (output / (name + "." + stream)).read_text(errors="replace").splitlines()
                print(f"{name}.{stream} (last {min(len(lines), 80)} lines):", *lines[-80:], sep="\n", file=sys.stderr)
            result.check_returncode()
        return result

    def run(command, name, cwd=root, command_env=None, check=True):
        return finish(start(command, name, cwd, command_env), name, check)

    def source_hashes():
        files = subprocess.check_output(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=root, env=env).decode().split("\0")
        return {name: sha256(root / name) for name in sorted(set(files)) if name and (root / name).is_file()}

    def guest_hashes(directory):
        return {str(path.relative_to(directory)): sha256(path) for path in sorted(directory.rglob("*"))
                if path.is_file() and not {"target", "__pycache__"}.intersection(path.relative_to(directory).parts)}

    guest_sources = {}
    artifacts_by_name = {}
    memory_inputs = {}
    policy_inputs = {}

    def selected_memory(name, supplied, project):
        if supplied is None:
            return
        supplied = supplied.resolve(strict=True)
        destination = project / "avm-memory.json"
        old_hash = sha256(destination) if destination.exists() else None
        selected = supplied.read_bytes()
        assert isinstance(json.loads(selected), dict), "selected memory must be a JSON object"
        destination.write_bytes(selected)
        assert sha256(destination) == sha256(supplied), "selected memory copy differs"
        memory_inputs[name] = {"source": str(supplied), "sha256": sha256(supplied),
                               "previous_sha256": old_hash, "project": str(project)}
        (output / "memory-inputs.json").write_text(json.dumps(memory_inputs, indent=2) + "\n")

    # The order contract includes the shared JSON reader at this relative path.
    shared_json = output / "common/src/json_order.rs"
    shared_json.parent.mkdir(parents=True)
    shutil.copyfile(root / "contracts/common/src/json_order.rs", shared_json)
    for source, name in [(root / "contracts/miner-order", "order"),
                         (here / "receiver", "receiver"), (here / "owner", "owner")]:
        destination = output / name
        original = guest_hashes(source)
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns("target", "__pycache__"))
        assert guest_hashes(destination) == original, "guest projection differs before build"
        keep_path_dependencies(destination / "Cargo.toml", source)
        if args.receiver_resource_bootstrap:
            memory = destination / "avm-memory.json"
            previous_hash = sha256(memory) if memory.exists() else None
            memory.unlink(missing_ok=True)
            memory_inputs[name] = {"resource_bootstrap": True,
                                   "previous_sha256": previous_hash,
                                   "omitted": "avm-memory.json", "project": str(destination)}
            (output / "memory-inputs.json").write_text(json.dumps(memory_inputs, indent=2) + "\n")
        else:
            selected_memory(name, getattr(args, name + "_memory"), destination)
        guest_sources[name] = guest_hashes(destination)
        run(["flock", str(args.lock), builder, "build", "--manifest-path", str(destination / "Cargo.toml")], "build-" + name)
        assert guest_hashes(source) == original, "guest source changed during build"
        assert guest_hashes(destination) == guest_sources[name], "builder changed projected guest source"
        artifacts_by_name[name] = destination / "target/avm"
    prepare_path = root / "contracts/tee-verifier/tests/runtime/prepare.py"
    spec = importlib.util.spec_from_file_location("verifier_projection", prepare_path)
    prepare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prepare)
    verifier_builds = {}
    for platform in platforms:
        for policy_b in (False, True):
            name = platform + ("-policy-b" if policy_b else "")
            projection = output / (name + "-source")
            manifest_path = prepare.project(root, projection, platform, stub_export=False)
            if policy_b:
                fixtures = manifest_path.parent / "tests/fixtures"
                assert sha256(fixtures / "synthetic_policy.json") == test_policy_sha256
                assert sha256(fixtures / "synthetic_policy_b.json") == test_policy_b_sha256
                # Keep both immutable policies. A later synthetic activation in the
                # embedded tee.policy.v1 record (K4) gives the successor a distinct
                # code identity for the upgrade.
                record = manifest_path.parent / "build.rs"
                original = record.read_text()
                previous = "1_850_000_000u64,"
                assert original.count(previous) == 1
                record.write_text(original.replace(previous, "1_850_000_001u64,"))
                policy_inputs[name] = {"sha256": test_policy_b_sha256,
                                       "initial_sha256": test_policy_sha256,
                                       "effective_at": 1_850_000_001,
                                       "source": "contracts/tee-verifier/tests/fixtures/synthetic_policy_b.json",
                                       "project": str(manifest_path.parent)}
                (output / "policy-inputs.json").write_text(json.dumps(policy_inputs, indent=2) + "\n")
                supplied_memory = getattr(args, platform + "_policy_b_memory")
            else:
                supplied_memory = getattr(args, platform + "_verifier_memory")
            if policy_b and args.receiver_resource_bootstrap:
                memory = manifest_path.parent / "avm-memory.json"
                previous_hash = sha256(memory) if memory.exists() else None
                memory.unlink(missing_ok=True)
                memory_inputs[name] = {"resource_bootstrap": True, "previous_sha256": previous_hash,
                                       "omitted": "avm-memory.json", "project": str(manifest_path.parent)}
                (output / "memory-inputs.json").write_text(json.dumps(memory_inputs, indent=2) + "\n")
            else:
                selected_memory(name, supplied_memory, manifest_path.parent)
            run(["flock", str(args.lock), "cargo", "update", "--workspace", "--offline", "--manifest-path", str(manifest_path)], "lock-" + name)
            prepare.check_lock(projection / "Cargo.lock", root / "contracts/tee-verifier/Cargo.lock")
            guest_sources[name] = guest_hashes(projection)
            verifier_builds[name] = (projection, manifest_path)
    # Each verifier build has its own Cargo target, so they need no lock.
    builds = {name: start([builder, "build", "--manifest-path", str(manifest_path)], "build-" + name,
                          command_env=dict(env, CARGO_TARGET_DIR=f"{args.target.resolve()}-{name}"))
              for name, (projection, manifest_path) in verifier_builds.items()}
    for name, process in builds.items():
        finish(process, "build-" + name)
    for name, (projection, manifest_path) in verifier_builds.items():
        assert guest_hashes(projection) == guest_sources[name], "builder changed verifier projection: " + name
        artifacts_by_name[name] = manifest_path.parent / "target/avm"
    policy_artifact = output / "nitro-source/contracts/tee-verifier/tests/fixtures/synthetic_policy.json"
    assert sha256(policy_artifact) == test_policy_sha256, "synthetic policy artifact differs"
    sources = source_hashes()
    qualify(Path(stand_binary), args.sdk / "profiles/wasmtime-release-profile.v1",
            output / "deploy-boundaries", {name: output / name / "target/avm" for name in ("order", "receiver")}, env)
    run(["flock", str(args.lock), "cargo", "test", "-p", "tee-deploy", "--locked", "--offline", "--lib", "--no-run", "--message-format=json"], "build-test")
    artifacts = [json.loads(line) for line in (output / "build-test.stdout").read_text().splitlines() if line.startswith("{")]
    executables = [item["executable"] for item in artifacts if item.get("reason") == "compiler-artifact" and item.get("executable") and item.get("profile", {}).get("test")]
    assert len(executables) == 1, executables
    config = {"binary": stand_binary, "profile": str(args.sdk / "profiles/wasmtime-release-profile.v1"),
              "order_artifacts": str(artifacts_by_name["order"]), "receiver_artifacts": str(artifacts_by_name["receiver"]),
              "module_wallet_artifacts": str(artifacts_by_name["receiver"]),
              "owner_artifacts": str(artifacts_by_name["owner"]),
              "nitro_fixture": ["python3", str(root / "contracts/tee-verifier/tests/fixtures/nitro_fixture.py")],
              "test_policy_artifact": str(policy_artifact), "test_policy_sha256": test_policy_sha256,
              "test_policy_b_sha256": test_policy_b_sha256}
    for platform in capture["DEFERRED_PLATFORMS"]:
        config[platform + "_artifacts"] = None
    for platform in platforms:
        config[platform + "_artifacts"] = str(artifacts_by_name[platform])
        config[platform + "_policy_b_artifacts"] = str(artifacts_by_name[platform + "-policy-b"])
    upgrade = "upgrade_flow::owner_contract_upgrades_for_configured_contracts"
    scenarios = [("legacy", "real_stand_order_without_installed_keys_gets_no_answer_and_an_underpaid_one_its_refund", {}),
                 ("nitro", "verifier_flow::real_nitro_v12_paid_order_module_answer_reaches_ordering_wallet", {}),
                 ("operator", "verifier_flow::an_operators_module_answers_its_order", {}),
                 *((f"upgrade-{contract}", upgrade, {"upgrade_contracts": [contract]})
                   for contract in ("order", *platforms)),
                 ("relay", "relay_doubles_forward_requests_at_the_message_body_limit", {})]
    # The scenarios and the full gate run in parallel, each on its own stand state.
    started = []
    for name, test, extra in scenarios:
        scenario = output / (name + "-scenario")
        scenario.mkdir()
        scenario_config = {**config, **extra, "state": str(scenario / "developer.state")}
        (scenario / "stand-e2e.json").write_text(json.dumps(scenario_config, sort_keys=True, separators=(",", ":")) + "\n")
        started.append((name, start([executables[0], "tests::orders::stand_e2e::" + test, "--ignored", "--exact", "--nocapture"], "e2e-" + name, scenario)))
    full_gate = {"gate": "Q11", "test": Q11_TEST, "executed": False,
                 "status": "pending-ordinary-replay"}
    if not args.receiver_resource_bootstrap:
        # Execute the full gate once, outside the captured principal corpus.
        q11_logs = output if args.q11_logs is None else args.q11_logs.resolve()
        if q11_logs != output:
            q11_logs.mkdir(parents=True, exist_ok=False)
        gate_directory = output / "owner-upgrade-full-gate"
        gate_directory.mkdir()
        gate_config = {**config, "binary": str(args.sdk / "bin/avm-local-stand"),
                       "state": str(gate_directory / "developer.state")}
        (gate_directory / "stand-e2e.json").write_text(json.dumps(gate_config, sort_keys=True, separators=(",", ":")) + "\n")
        gate_env = {key: env[key] for key in ("PATH", "HOME", "TMPDIR", "TMP", "TEMP", "CARGO_TARGET_DIR")}
        command = [executables[0], Q11_TEST, "--ignored", "--exact", "--nocapture"]
        gate = start(command, "e2e-upgrade-full-gate", gate_directory, command_env=gate_env,
                     stream_output=q11_logs)
    for name, process in started:
        finish(process, "e2e-" + name)
        assert "1 passed" in (output / ("e2e-" + name + ".stdout")).read_text(), "stand E2E did not execute: " + name
    if not args.receiver_resource_bootstrap:
        completed = finish(gate, "e2e-upgrade-full-gate", check=False)
        completed.stdout = (q11_logs / "e2e-upgrade-full-gate.stdout").read_bytes()
        completed.stderr = (q11_logs / "e2e-upgrade-full-gate.stderr").read_bytes()
        full_gate = classify_q11_gate(completed, here / "upgrade_flow.rs")
        full_gate.update(stdout=os.path.relpath(q11_logs / "e2e-upgrade-full-gate.stdout", output),
                         stderr=os.path.relpath(q11_logs / "e2e-upgrade-full-gate.stderr", output))
    (output / "owner-upgrade-full-gate.json").write_text(json.dumps(full_gate, indent=2) + "\n")
    assert source_hashes() == sources, "repository source changed during test build or execution"
    receipt = {"sdk": SDK_PIN, "runtime": RUNTIME_PIN, "sdk_tag": SDK_TAG, "bundle_sha256": BUNDLE_SHA256,
               "source_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, env=env, text=True).strip(),
               "active_platforms": list(platforms), "deferred_platforms": capture["DEFERRED_PLATFORMS"],
               "scope": "real stand orders, synthetic Nitro registration and real V12 failure/retry/success, owner-contract order and active verifier selection and policy upgrades with native refusal accounting; relay and ordering-wallet doubles; no standard-wallet, provider or hardware qualification",
               "principal_coverage_passed": True, "full_conformance": False, "known_open_gates": [],
               "principal_scenarios": [{"name": name, "test": "tests::orders::stand_e2e::" + test,
                                        "passed": True} for name, test, _ in scenarios],
               "owner_upgrade_full_gate": full_gate,
               "tool_sha256": TOOL_HASHES, "source_sha256": sources, "guest_source_sha256": guest_sources,
               "test_policy_sha256": test_policy_sha256, "test_policy_pin_sha256": sha256(policy_pin),
               "test_policy_b_sha256": test_policy_b_sha256, "test_policy_b_pin_sha256": sha256(policy_b_pin),
               "memory_inputs": memory_inputs, "policy_inputs": policy_inputs,
               "wasm_bytes": {name: (directory / "contract.wasm").stat().st_size for name, directory in artifacts_by_name.items()},
               "artifacts_sha256": {name + "/" + artifact: sha256(directory / artifact)
                                    for name, directory in artifacts_by_name.items() for artifact in ("contract.wasm", "contract.acab", "contract.descriptor")},
               "memory_sha256": {name: None if memory_inputs.get(name, {}).get("resource_bootstrap")
                                 else sha256(directory.parent.parent / "avm-memory.json")
                                 for name, directory in artifacts_by_name.items()}}
    (output / "result.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    main()

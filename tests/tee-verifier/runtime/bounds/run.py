#!/usr/bin/env python3
"""Build with the pinned SDK and measure synthetic core inputs.

CPU affinity, CARGO_BUILD_JOBS and disk capacity are the operator's. All
generated files, builder projections and Cargo outputs belong to the supplied
scratch directory, outside the source tree.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

import cases

SDK_REVISION = cases.SDK["sdk_commit"]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def command(argv, **kwargs):
    print("+ " + shlex.join(map(str, argv)), flush=True)
    subprocess.run(list(map(str, argv)), check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--guest-toolchain", type=Path, required=True)
    parser.add_argument("--host-toolchain", type=Path, required=True)
    parser.add_argument("--record", type=Path, required=True)
    args = parser.parse_args()
    sdk_manifest = json.loads((args.sdk / "BUILD-MANIFEST.json").read_text())
    if sdk_manifest["sdk_commit"] != SDK_REVISION:
        raise ValueError("SDK revision changed")
    if cases.sha((args.sdk / "bin/avm-contract-build").read_bytes()) != cases.BUILDER_SHA256:
        raise ValueError("SDK builder changed")
    versions = {}
    for kind, toolchain, expected in (("host", args.host_toolchain, "1.98.0"),
                                     ("guest", args.guest_toolchain, "1.99.1")):
        version = subprocess.check_output([toolchain / "bin/rustc", "--version"], text=True).strip()
        if not version.startswith(f"rustc {expected} "):
            raise ValueError(f"unexpected {kind} compiler: {version}")
        versions[kind] = version
        print(version, flush=True)
    scratch = args.scratch.resolve()
    if scratch.is_relative_to(cases.ROOT):
        raise ValueError("build scratch must be outside the source tree")
    scratch.mkdir(parents=True, exist_ok=True)
    (scratch / "tmp").mkdir(exist_ok=True)
    shared = dict(os.environ, TMPDIR=str(scratch / "tmp"), TMP=str(scratch / "tmp"), TEMP=str(scratch / "tmp"),
                  TEE_VERIFIER_SCRATCH=str(scratch), CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                  CARGO_PROFILE_TEST_DEBUG="0", CARGO_NET_OFFLINE="true")

    def compiler(toolchain, target):
        return dict(shared, CARGO=str(toolchain / "bin/cargo"), RUSTC=str(toolchain / "bin/rustc"),
                    RUSTDOC=str(toolchain / "bin/rustdoc"), CARGO_TARGET_DIR=str(target))

    native = compiler(args.host_toolchain, scratch / "target-native")
    baseline = scratch / "baselines"
    baseline.mkdir(exist_ok=True)
    tdx = cases.fixture_module().generate({"nonce": "77" * 32})
    (baseline / "tdx.json").write_bytes(cases.compact(tdx))
    command([native["CARGO"], "run", "--locked", "--offline", "-p", "tee-miner-verifier",
             "--example", "runtime-bounds-fixtures", "--", baseline / "tdx.json", baseline],
            cwd=cases.ROOT, env=native)
    cases.generate(baseline, scratch / "cases")
    command([native["CARGO"], "build", "--locked", "--offline", "--release", "--bin", "verifier-bounds-host",
             "--manifest-path", cases.ROOT / "bench/verifier/microbench/host/Cargo.toml"], env=native)
    profile = args.sdk / "profiles/wasmtime-release-profile.v1"
    if cases.sha(profile.read_bytes()) != cases.PROFILE_SHA256:
        raise ValueError("SDK profile changed")
    runtime = cases.ROOT / "tests/tee-verifier/runtime"
    snapshotter = module("bounds_snapshot", runtime / "prepare_snapshot.py")
    projector = module("bounds_projection", runtime / "prepare_caller_workspace.py")
    # These existing helpers enforce their scratch boundary from the environment.
    os.environ["TEE_VERIFIER_SCRATCH"] = str(scratch)
    records, modules = [], {}
    for platform in ("snp", "tdx", "nitro"):
        snapshot = snapshotter.prepare(cases.ROOT, scratch, platform)
        projected = projector.project(snapshot, scratch, platform)
        member = f"tests/tee-verifier/runtime/bounds-guest-{platform}"
        root = projected / "Cargo.toml"
        root.write_text(root.read_text().replace("members = [", f'members = ["{member}", ', 1))
        manifest = projected / member / "Cargo.toml"
        manifest.write_text(manifest.read_text().removeprefix("[workspace]\n"))
        guest = compiler(args.guest_toolchain, scratch / f"target-guest-{platform}")
        guest["RUSTUP_TOOLCHAIN"] = "1.99.1"
        # Resolve only the added local fixture against the retained lock/cache.
        command([guest["CARGO"], "metadata", "--offline", "--format-version", "1",
                 "--manifest-path", manifest], env=guest, stdout=subprocess.DEVNULL)
        command([args.sdk / "bin/avm-contract-build", "build", "--for-testing", "--manifest-path", manifest,
                 "--source-root", projected], env=guest)
        artifacts = list((projected / member / "target/avm").glob("**/contract.wasm"))
        if len(artifacts) != 1:
            raise ValueError(f"expected one SDK module, found {artifacts}")
        output = scratch / f"{platform}-measurement.json"
        command([scratch / "target-native/release/verifier-bounds-host", artifacts[0], profile,
                 scratch / f"cases/{platform}-cases.json", output], env=native)
        record = json.loads(output.read_text())
        records.append(record)
        modules[platform] = {k: record[k] for k in ("wasm_sha256", "wasm_bytes")}
    record = {
        "schema": "tee-verifier-core-bounds-v1", "scope": "synthetic raw SDK guest calls; no signed ingress or hardware qualification",
        "sdk_revision": SDK_REVISION,
        "guest_rust": "1.99.1", "host_rust": "1.98.0", "profile_sha256": cases.PROFILE_SHA256,
        "compiler_versions": versions,
        "builder_sha256": cases.sha((args.sdk / "bin/avm-contract-build").read_bytes()),
        "source_sha256": cases.source_hashes(), "bounds": cases.bound_values(), "modules": modules,
        "measurement": "fresh instance per case; fuel covers guest input allocation, process_message and freeing output/input, with a per-stage breakdown; compilation and instantiation excluded",
        "memory": "linear-memory capacity high-water mark including input allocation; no RSS or deployment memory qualification",
        "fuel_policy": "observations only; no fuel budget; refused-call fuel and exhausted-fuel result remain GAP-03",
        "not_applicable": {
            "verify-cached/collateral": "no raw collateral or CRL list input; authenticated cache measured instead",
            "tdx/MAX_CRLS": "two fixed CRL fields, no variable CRL list",
            "verify,prepare-collateral/MAX_CACHE_BYTES": "no cache input; prepared output size is recorded",
            "nitro/prepare-collateral,verify-cached": "no collateral and no cache; the document carries its whole chain",
            "nitro/MAX_ATTESTATION_BYTES": "the smaller MAX_NITRO_DOCUMENT_BYTES bounds the same field",
        },
        "calls": [row for r in records for row in r["calls"]],
    }
    for row in record["calls"]:
        expected = row["status"] == 0 if row["boundary"] == "baseline" else (
            row["status"] == 1202 if row["boundary"] == "over" else row["status"] != 1202)
        if row["vm_result"] != "returned" or not expected or row["rejected_memory_growths"]:
            raise AssertionError(f"unexpected boundary result: {row['name']}: {row['status']}")
        if row["boundary"] == "at" and row["bound"] in ("MAX_WIRE_BYTES", "MAX_CACHE_BYTES") and row["status"] != 0:
            raise AssertionError(f"content-preserving boundary failed: {row['name']}")
    args.record.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(f"bounds measurement: PASS ({len(record['calls'])} calls)", flush=True)


if __name__ == "__main__":
    main()

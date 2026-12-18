"""Synthetic per-field core bounds, independent of any message body cap.

Only the ordinary baselines are positive attestations. Boundary carriers are
structurally complete; signatures/bindings need not survive a field mutation.
At-limit means admitted by the size guard, not accepted as authentic evidence.
"""
import ast
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[4]
MEASUREMENT = ROOT / "bench/verifier/bounds-measurement.json"
PROFILE_SHA256 = "0e36e6ce01596e053766ce7ab04f3bdb0fdbb05f96db3da3ed6326be4422ae68"
NOW = 1_800_000_000
BUILDER_SHA256 = "c7e97d5a0387df19e378a820d72ea15f3b99c153084ab076a3a2e92e7b6457b1"
ENTRIES = {"verify": 0x62358d14c7b359ea, "prepare-collateral": 0xcf292f9224e5d70c,
           "verify-cached": 0xb2b281ac4aab23c3}


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bound_values():
    values = {}
    text = (ROOT / "crates/tee-miner-verifier/src/bounds.rs").read_text()

    def integer(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name):
            return values[node.id]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return integer(node.left) // integer(node.right)
        raise ValueError("unrecognized bound expression; update the measurement harness")

    for name, expr in re.findall(r"pub const (MAX_\w+): usize = ([^;]+);", text):
        values[name] = integer(ast.parse(expr, mode="eval").body)
    return values


def source_hashes():
    """Tracked measurement inputs only: documentation and the test do not change a measurement.

    Paths are part of each digest, so tracked additions/deletions invalidate the record.
    """
    groups = {
        "core": ["crates/tee-miner-verifier/src/**/*", "crates/tee-miner-verifier/Cargo.toml",
                 "crates/tee-miner-verifier/tests/limits_contract.rs"],
        "dependencies": ["Cargo.toml", "Cargo.lock", "vendor/dcap-qvl-0.7.0/**/*",
                         "vendor/sev-8.0.0/**/*", "vendor/der-0.7.10/**/*"],
        "harness": ["tests/tee-verifier/runtime/bounds/*", "tests/tee-verifier/runtime/bounds-guest-*/*",
                    "tests/tee-verifier/runtime/prepare_snapshot.py", "tests/tee-verifier/runtime/prepare_caller_workspace.py",
                    "bench/verifier/microbench/host/Cargo.*", "bench/verifier/microbench/host/src/engine.rs"],
        "fixtures": ["tests/tee-verifier/fixtures/**/*", "contracts/tee-verifier/tests/fixtures/tdx_fixture.py",
                     "contracts/tee-verifier/tests/fixtures/synthetic_policy.json"],
    }
    result = {}
    for group, patterns in groups.items():
        tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--",
                                  *(":(glob)" + pattern for pattern in patterns)],
                                 check=True, capture_output=True).stdout
        paths = sorted(p for p in tracked.decode().split("\0") if p and not p.endswith(".md"))
        result[group] = sha(b"".join(p.encode() + b"\0" + sha((ROOT / p).read_bytes()).encode() + b"\0"
                                     for p in paths))
    return result


def variants(platform, entry):
    result = {
        "wire": "MAX_WIRE_BYTES", "attestation": "MAX_ATTESTATION_BYTES",
        "manifest": "MAX_MANIFEST_BYTES", "quote": "MAX_QUOTE_BYTES",
        "config": "MAX_CONFIG_BYTES", "runtime-events": "MAX_EVENTS",
        "runtime-event-name": "MAX_EVENT_PAYLOAD_BYTES", "runtime-event-payload": "MAX_EVENT_PAYLOAD_BYTES",
        "policy-root": "MAX_CERT_BYTES",
    }
    if platform == "snp":
        result.update({"mr-config": "MAX_CONFIG_BYTES", "bundled-cert": "MAX_CERT_BYTES"})
    else:
        result.update({"tdx-events": "MAX_EVENTS", "tdx-event-name": "MAX_EVENT_PAYLOAD_BYTES",
                       "tdx-event-payload": "MAX_EVENT_PAYLOAD_BYTES"})
    if entry == "verify-cached":
        result["cache"] = "MAX_CACHE_BYTES"
    elif platform == "snp":
        result.update({"cert-ark_der": "MAX_CERT_BYTES", "cert-intermediate_der": "MAX_CERT_BYTES",
                       "cert-vek_der": "MAX_CERT_BYTES", "crl": "MAX_CRL_BYTES", "crls": "MAX_CRLS"})
    else:
        for field in ("pck_crl_issuer_chain", "tcb_info_issuer_chain", "tcb_info",
                      "qe_identity_issuer_chain", "qe_identity", "pck_certificate_chain"):
            result["collateral-" + field] = "MAX_CONFIG_BYTES"
        for field in ("root_ca_crl", "pck_crl"):
            result["collateral-" + field] = "MAX_CRL_BYTES"
        for field in ("tcb_info_signature", "qe_identity_signature"):
            result["collateral-" + field] = "MAX_CERT_BYTES"
    return result


def required_names():
    for platform in ("snp", "tdx"):
        for entry in ENTRIES:
            yield f"{platform}/{entry}/baseline"
            for field in variants(platform, entry):
                for boundary in ("at", "over"):
                    yield f"{platform}/{entry}/{field}/{boundary}"


def fixture_module():
    spec = importlib.util.spec_from_file_location(
        "tdx_fixture", ROOT / "contracts/tee-verifier/tests/fixtures/tdx_fixture.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def frame(payload, entry):
    """SDK ACMI/internal-message codec, deliberately unwrapped (no ingress).

    Oversize application JSON must reach the core, even above the SDK 0.6.8
    local stand's 65,536-byte `max_body_size` (network value TBD; M:1882-1883,
    SDK docs/runtime-limits.md). The SDK guest still decodes and validates
    this frame.
    """
    body = struct.pack("<I", len(payload)) + payload
    source, destination = bytes([0x21]) * 64, bytes([0x11]) * 64
    message = (struct.pack("<BBHIQ", 0, 0, 0, len(body), ENTRIES[entry]) + bytes(16)
               + struct.pack("<QI", 1, NOW) + bytes(4) + source + destination + body)
    context = struct.pack("<QII", 2, NOW, 1) + bytes(32)
    return (b"ACMI" + context + bytes(8) + source + bytes(32) + destination + bytes([0x41]) * 32
            + bytes(8) + bytes(2) + bytes(4) + struct.pack("<I", len(message)) + message + bytes(4))


def evidence_of(call):
    return call.get("submission", call)["evidence"]


def collateral_size(collateral):
    """Sum decoded binary and UTF-8 field bytes, excluding JSON framing."""
    if collateral is None:
        return 0
    data = collateral["data"]
    if collateral["kind"] == "snp":
        return sum(len(base64.b64decode(data[key])) for key in ("ark_der", "intermediate_der", "vek_der")) + sum(
            len(base64.b64decode(crl)) for crl in data["crls_der"])
    return sum(len(bytes.fromhex(value)) if key.endswith(("_crl", "_signature")) else len(value.encode())
               for key, value in data.items() if isinstance(value, str))


def mutate(call, platform, field, n, codec):
    """Return the independently decoded target field length after mutation."""
    evidence = evidence_of(call)
    b64 = lambda data: base64.b64encode(data).decode()
    if field == "manifest":
        evidence["key_manifest"] = b64(b"{}" + b" " * (n - 2))
        return len(base64.b64decode(evidence["key_manifest"]))
    if field == "policy-root":
        call["policy"]["tdx"]["root_ca_der"] = b64(bytes(n))
        return len(base64.b64decode(call["policy"]["tdx"]["root_ca_der"]))
    if field == "cache":
        # JSON whitespace preserves the prepared cache's authenticated content.
        cache = base64.b64decode(call["cache"])
        call["cache"] = b64(cache + b" " * (n - len(cache)))
        return len(base64.b64decode(call["cache"]))
    if field.startswith("cert-") or field in ("crl", "crls"):
        data = call["submission"]["collateral"]["data"]
        if field.startswith("cert-"):
            data[field[5:]] = b64(bytes(n))
            return len(base64.b64decode(data[field[5:]]))
        data["crls_der"] = [b64(bytes(n))] if field == "crl" else data["crls_der"][:1] * n
        return len(base64.b64decode(data["crls_der"][0])) if field == "crl" else len(data["crls_der"])
    if field.startswith("collateral-"):
        data, key = call["submission"]["collateral"]["data"], field[len("collateral-"):]
        if key.endswith("_crl") or key.endswith("_signature"):
            # dcap-qvl encodes byte vectors as hex in its JSON collateral.
            data[key] = bytes(n).hex()
            return len(bytes.fromhex(data[key]))
        data[key] = " " * n
        return len(data[key].encode())

    doc = codec.unpack(bytes.fromhex(evidence["attestation"]))
    data = doc["platform"]["data"]
    if field == "quote":
        key = "report" if platform == "snp" else "quote"
        data[key] = [0] * n
        size = len(data[key])
    elif field == "mr-config":
        data["mr_config"] = " " * n
        size = len(data["mr_config"].encode())
    elif field == "bundled-cert":
        data["cert_chain"] = [[0] * n]
        size = len(data["cert_chain"][0])
    elif field.startswith("tdx-"):
        event = {"imr": 3, "event_type": 0x08000001, "digest": bytes(48),
                 "event": "a", "event_payload": b""}
        if field == "tdx-events":
            data["event_log"] = [event] * n
            size = len(data["event_log"])
        else:
            key = "event" if field == "tdx-event-name" else "event_payload"
            event[key] = "a" * n if key == "event" else bytes(n)
            data["event_log"] = [event]
            size = len(event[key])
    else:
        if doc["stack"]["kind"] == "uki":
            doc["stack"]["kind"] = "dstack"
            doc["stack"]["data"].update(runtime_events=[], config="{}")
        stack = doc["stack"]["data"]
        event = {"event": "a", "payload": b""}
        if field == "config":
            stack["config"] = " " * n
            size = len(stack["config"].encode())
        elif field == "runtime-events":
            stack["runtime_events"] = [event] * n
            size = len(stack["runtime_events"])
        elif field in ("runtime-event-name", "runtime-event-payload"):
            key = "event" if field.endswith("-name") else "payload"
            event[key] = "a" * n if key == "event" else bytes(n)
            stack["runtime_events"] = [event]
            size = len(event[key])
        elif field == "attestation":
            # Fill several independently allowed fields, with a final binary
            # payload sized to make the complete MessagePack envelope exact.
            stack["config"] = " " * bound_values()["MAX_CONFIG_BYTES"]
            stack["runtime_events"] = [{"event": "a", "payload": bytes(8192)} for _ in range(14)]
            stack["runtime_events"].append({"event": "a", "payload": bytes(1024)})
            last = stack["runtime_events"][-1]
            for _ in range(4):
                length = len(last["payload"]) + n - len(codec.pack(doc))
                assert 256 <= length <= bound_values()["MAX_EVENT_PAYLOAD_BYTES"], length
                last["payload"] = bytes(length)
            size = len(codec.pack(doc))
            assert size == n
        else:
            raise ValueError(field)
    evidence["attestation"] = codec.pack(doc).hex()
    # Reparse the resulting MessagePack to catch malformed/trailing encodings.
    assert codec.pack(codec.unpack(bytes.fromhex(evidence["attestation"]))) == bytes.fromhex(evidence["attestation"])
    return size


def generate(baselines, output):
    codec, bounds = fixture_module(), bound_values()
    output.mkdir(parents=True, exist_ok=True)
    all_cases = []
    for platform in ("snp", "tdx"):
        for entry in ENTRIES:
            original = json.loads((baselines / f"{platform}-{entry}.json").read_text())
            targets = [(None, None, "baseline", None)]
            targets += [(field, bound, boundary, bounds[bound] + (boundary == "over"))
                        for field, bound in variants(platform, entry).items() for boundary in ("at", "over")]
            for field, bound, boundary, n in targets:
                call, size = copy.deepcopy(original), None
                if field not in (None, "wire"):
                    size = mutate(call, platform, field, n, codec)
                    assert size == n, (field, size, n)
                payload = compact(call)
                if field == "wire":
                    payload += b" " * (n - len(payload))
                    size = len(payload)
                    assert size == n
                assert len(payload) <= bounds["MAX_WIRE_BYTES"] + (field == "wire" and boundary == "over")
                name = f"{platform}/{entry}/" + ("baseline" if field is None else f"{field}/{boundary}")
                encoded = frame(payload, entry)
                filename = name.replace("/", "-") + ".acmi"
                (output / filename).write_bytes(encoded)
                evidence = evidence_of(call)
                data = call.get("submission", {}).get("collateral")
                all_cases.append({"name": name, "platform": platform, "entry": entry, "boundary": boundary,
                                  "bound": bound, "field_size": size, "input_file": filename,
                                  "input_sha256": sha(encoded), "input_bytes": len(encoded),
                                  "wire_bytes": len(payload), "attestation_bytes": len(bytes.fromhex(evidence["attestation"])),
                                  "manifest_bytes": len(base64.b64decode(evidence["key_manifest"])),
                                  "collateral_json_bytes": len(compact(data)) if data else 0,
                                  "collateral_field_bytes": collateral_size(data),
                                  "cache_bytes": len(base64.b64decode(call.get("cache", "")))})
    assert {row["name"] for row in all_cases} == set(required_names())
    for platform in ("snp", "tdx"):
        (output / f"{platform}-cases.json").write_bytes(compact([r for r in all_cases if r["platform"] == platform]))
    return all_cases

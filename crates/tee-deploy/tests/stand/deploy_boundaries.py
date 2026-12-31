"""Exercise the pinned SDK CLI's largest canonical constructor and deploy metadata.

The CLI bounds init data at 65536 bytes, of which one command-line argument holds
65533 in hex; an order contract's is always the 352 bytes of K1. A committed deploy
also includes its 288-byte header within the 65536-byte body. The mandatory init
event leaves 235 aggregate bytes for salt, UI name and deploy metadata; the CLI
exposes salt, so it uses all 235.
These are CLI bounds, not a claim about larger raw protocol constructors.
"""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "contracts"))
from market_codec import DEPLOY_FUEL  # noqa: E402


def qualify(binary, profile, output, artifacts, env):
    output = Path(output)
    output.mkdir()
    commands = []
    results = []
    for name, project in artifacts.items():
        state = output / (name + ".state")

        def run(command, args):
            argv = [str(binary), command, "--state", str(state),
                    "--wasmtime-profile", str(profile), "--avm-version", "1.2", *map(str, args)]
            completed = subprocess.run(argv, env=env, capture_output=True)
            index = len(commands)
            commands.append({"argv": argv, "exit": completed.returncode})
            (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
            (output / f"{index:03}-{name}-{command}.stdout").write_bytes(completed.stdout)
            (output / f"{index:03}-{name}-{command}.stderr").write_bytes(completed.stderr)
            value = json.loads(completed.stdout)
            return completed.returncode, value

        code, value = run("init", [])
        assert code == 0, value
        selection = None
        for form, length in (("with-code", 65533), ("committed", 65536 - 288 - 235)):
            payload = b"\xff" * 352 if name == "order" else b"x" * length
            args = ["--check-memory", "--salt-hex", (("a" if form == "with-code" else "b") * 235).encode().hex(),
                    "--init-json", json.dumps("0x" + payload.hex()),
                    "--owner-id", "ff" * 32,
                    "--block-time", "1800000000", "--created-at", "1800000000",
                    "--expire-at", "1800003600", "--fuel-fee-shells", str(DEPLOY_FUEL)]
            if selection:
                # This disposable state contains exactly one published package;
                # the SDK selects it when --package-id is omitted.
                args += ["--selected-code-id", selection]
            else:
                for flag, file in (("--wasm", "contract.wasm"), ("--acab", "contract.acab"), ("--descriptor", "contract.descriptor")):
                    args += [flag, str(Path(project) / file)]
            code, value = run("deploy", args)
            assert code != 0 and value.get("error") == "funding_required", value
            address = value["address"]
            code, value = run("fund-user", ["--address", address, "--shells", str(10**14)])
            assert code == 0, value
            code, value = run("deploy", args)
            assert code == 0 and value["memory_check"]["passed"], (name, form, value)
            assert value["memory_check"]["runs"], value
            results.append({"contract": name, "form": form, "salt_bytes": 235,
                            "init_bytes": len(payload), "result": value})
            code, inspected = run("inspect", [])
            assert code == 0, inspected
            if selection is None:
                assert len(inspected["prepared_selection_ids"]) == 1, inspected
                selection = inspected["prepared_selection_ids"][0]
    (output / "result.json").write_text(json.dumps(results, indent=2) + "\n")
    return results

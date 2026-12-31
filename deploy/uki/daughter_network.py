#!/usr/bin/env python3
"""Write the daughter image's `network/` input of `build.py --daughter`.

`network.json` is the seller program's network inputs (technical section 3.5,
`tee_seller::network::Start::read`): the given network facts, the `fees` that
the market's fixed constants define, which this program computes from
`contracts/market_codec.py` and nowhere else, and the storage funding `STORAGE`. The other files are copied byte for
byte: the AVM SDK's `avm-local-stand` and release wasmtime profile, the wallet and
book contract builds and the platform verifier executable.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
# The members of `network.json` other than `fees` and `STORAGE` (`tee_seller::network::Inputs`).
FACTS = {"block_managers", "roots", "nodes", "network_id", "time_to_produce_block_millis",
         "gosh", "packages", "platform"}
# Members of older facts, which the seller program accepts and does not read (market 3.1).
IGNORED = {"bk_set", "bk_set_height", "system_minters", "retired_system_minters"}
# GOSH Sandbox Security Protocol S8.4: the SHELL base units that the seller attaches for each started
# interval of unpaid storage of an ordering wallet or a CLOSED order, operational parameters.
STORAGE = {"storage_attachment": "1000000000", "storage_interval_s": 864_000}


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    loaded = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    return loaded


def fees(codec):
    """T §15 `FeeInputs` from the fixed market constants (G8): one day of a stream's storage
    rent, one payout route, one work delivery and the deploy with its callback."""
    amounts = {"rent_per_day": (codec.RENT_BYTES + codec.MINUTE_STREAM_STATE_BYTES) * 86_400, "payout": codec.PAYOUT_FEE,
               "work": codec.WORK_DELIVERY_COST, "deploy": codec.INIT_FEE + codec.CALLBACK_FEE}
    return {name: str(amount) for name, amount in amounts.items()}


def network_json(facts, codec):
    if not isinstance(facts, dict) or set(facts) - IGNORED != FACTS:
        raise ValueError("network facts must hold exactly " + ", ".join(sorted(FACTS)))
    for name in ("nodes", "block_managers"):
        if (not isinstance(facts[name], list) or not facts[name]
                or not all(isinstance(url, str) and url.strip() for url in facts[name])):
            raise ValueError(f"{name} must list the network's addresses")
    return json.dumps({**facts, "fees": fees(codec), **STORAGE}, sort_keys=True, separators=(",", ":")).encode()


def write(output, facts, sdk, wallet, book, verifier, codec, nitro_verifiers=()):
    """Writes the new directory `output` with exactly the daughter network files of build.py."""
    sources = {"avm-local-stand": sdk / "bin/avm-local-stand",
               "wasmtime-profile": sdk / "profiles/wasmtime-release-profile.v1",
               "verifier.wasm": verifier}
    for index, artifact in enumerate(nitro_verifiers):
        name = "nitro-verifier.wasm" if index == 0 else f"nitro-verifier-{index}.wasm"
        sources[name] = artifact
    for name, directory in [("wallet", wallet), ("book", book)]:
        for part in ["wasm", "acab", "descriptor"]:
            sources[f"{name}.{part}"] = directory / f"contract.{part}"
    if (wallet / "NOT-FOR-DEPLOYMENT").exists() or (book / "NOT-FOR-DEPLOYMENT").exists():
        raise ValueError("contract builds for testing are not release inputs")
    for name, source in sources.items():
        if not source.is_file():
            raise ValueError(f"missing {name}: {source}")
    data = network_json(facts, codec)
    output.mkdir()
    (output / "network.json").write_bytes(data)
    for name, source in sources.items():
        shutil.copyfile(source, output / name)
    (output / "avm-local-stand").chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--facts", type=Path, required=True,
                        help="JSON object of the network.json members other than fees and the storage funding: " + ", ".join(sorted(FACTS)))
    parser.add_argument("--sdk", type=Path, required=True, help="the pinned AVM SDK bundle")
    parser.add_argument("--wallet", type=Path, required=True, help="the wallet contract build (contract.wasm, .acab, .descriptor)")
    parser.add_argument("--book", type=Path, required=True, help="the book contract build (contract.wasm, .acab, .descriptor)")
    parser.add_argument("--verifier", type=Path, required=True, help="the platform verifier executable of the release")
    parser.add_argument("--nitro-verifier", type=Path, action="append", default=[],
                        help="approved Nitro verifier executable opening (repeat for historical selections)")
    parser.add_argument("--output", type=Path, required=True, help="the new network/ directory")
    args = parser.parse_args()
    codec = module("market_codec", REPO / "contracts/market_codec.py")
    write(args.output, json.loads(args.facts.read_bytes()), args.sdk, args.wallet, args.book, args.verifier, codec, args.nitro_verifier)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        print(f"daughter network failed: {error}", file=sys.stderr)
        sys.exit(1)

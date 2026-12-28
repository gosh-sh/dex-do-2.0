#!/usr/bin/env python3
"""Orders a miner on the shared Shellnet machine and waits for its address.

    python3 -I shellnet/order_miner.py [<work directory>]         # order, then wait
    python3 -I shellnet/order_miner.py --wait [<work directory>]  # only wait for the last order

The work directory is the one of create_wallet.sh: the wallet in it pays and
receives the machine. AVM_SDK names the unpacked AVM SDK bundle, 0.7.5 or
later, and AVM_ENDPOINT another node. An order stays open until the deployment
module answers it, so an interrupted wait loses nothing.
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
# wallet.send's ids: the method of the order contract and the currency SHELL.
ORDER_METHOD, SHELL = 0xE769209310A2AB61, 2
FUEL = 10_000
REFUSED = {"1801": ": the price is too low", "1802": ": the miner release is not admitted", "1803": ": no such provider"}
EVENTS = """query($dapp: String!, $account: String!) { blockchain { avm_events(src_dapp_id: $dapp,
src_account: $account, last: 50) { edges { node { time event_name fields { name value } } } } } }"""


def number(value, size):
    return value.to_bytes(size, "little")


def sized(raw):
    return number(len(raw), 4) + raw


def order_call(order_contract, release, provider=1, price=5_000_000):
    """The argument of wallet.send: the target, the method, the SHELL to attach, the fuel and the order."""
    body = json.dumps({"provider": provider, "release_id": release}, separators=(",", ":")).encode()
    value = number(1, 4) + number(SHELL, 4) + number(price, 16)
    target = bytes.fromhex(order_contract.replace(":", ""))
    return target + number(ORDER_METHOD, 8) + value + number(FUEL, 16) + sized(sized(body))


def events(api, address):
    """The last events of an account as (time, name, fields); None when the network does not answer."""
    dapp, account = address.split(":")
    request = urllib.request.Request(
        f"{api}/graphql", json.dumps(dict(query=EVENTS, variables=dict(dapp=dapp, account=account))).encode(),
        {"Content-Type": "application/json", "User-Agent": "dex-do-shellnet-order/1"})
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            edges = json.load(answer)["data"]["blockchain"]["avm_events"]["edges"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return [(int(edge["node"]["time"]), edge["node"]["event_name"],
             {field["name"]: field["value"] for field in edge["node"]["fields"]}) for edge in edges]


def newest(api):
    """The same Block Manager block fields as the operator wallet adapter."""
    query = "{ blockchain { blocks(last: 1) { edges { node { height gen_utime } } } } }"
    req = urllib.request.Request(f"{api}/graphql", json.dumps(dict(query=query)).encode(),
                                 {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as reply:
            row = json.load(reply)["data"]["blockchain"]["blocks"]["edges"][0]["node"]
            return int(row["height"]), int(row["gen_utime"])
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return None


def send_order(api, work, command):
    """P19: only a native refusal proves that a new ingress nonce is safe."""
    nonce = None
    while True:
        args = command if nonce is None else [*command, "--nonce", str(nonce)]
        sent = subprocess.run(args, stdout=subprocess.PIPE, check=False)
        (work / "order.json").write_bytes(sent.stdout)
        try:
            outcome = json.loads(sent.stdout)["outcome"]
            status = outcome["status"]
            reason = (outcome.get("error") or {}).get("message")
        except (ValueError, KeyError, TypeError, AttributeError):
            status = reason = None
        if status == "consumed" and not sent.returncode:
            return
        # A later nonce heals only these two; the seller programs repeat the same ones.
        if status not in ("refused", "failed") or reason not in ("NonceReplay", "MessageExpired"):
            sys.exit(f"the network did not take the order ({status}: {reason}); see {work / 'order.json'}")
        print("Order refused by the node, waiting for a newer block before retrying.", flush=True)
        height, _ = wait(lambda: newest(api))
        def advanced():
            block = newest(api)
            return block[1] if block and block[0] > height else None
        seconds = wait(advanced)
        nonce = max((nonce or 0) + 1, seconds * 1000, time.time_ns() // 1000000)


def wait(read):
    while (found := read()) is None:
        time.sleep(3)
    return found


def last_order(listed, wallet, after=0):
    """The newest order of the wallet above the order number `after`."""
    own = [int(fields["order"]) for _, name, fields in listed or []
           if name == "deploy.order" and fields["wallet"] == wallet.replace(":", "")]
    return max((order for order in own if order > after), default=None)


def refusals(listed, contract):
    """The calls of a wallet that `contract` refused: their nonces with the status that it answered."""
    return {fields["nonce"]: fields["status"] for _, name, fields in listed or []
            if name == "tee.call.failed" and fields["to"].replace(":", "") == contract.replace(":", "")}


def answers(listed, wallet, order):
    """The address of the order's machine, None before the success, and the failed attempts as text."""
    address, failed = None, []
    for _, name, fields in listed or []:
        if fields.get("order") != str(order) or fields.get("wallet") != wallet.replace(":", ""):
            continue
        if name == "deploy.success":
            address = bytes.fromhex(fields["address"]).decode()
        elif name == "deploy.result" and fields["kind"] == "1":
            code = bytes.fromhex(fields["code"]).rstrip(b"\0").decode()
            failed.append(f"attempt {fields['attempt']} failed at step {fields['step']}: {code}")
    return address, failed


def main():
    parser = argparse.ArgumentParser(description="Orders a miner on the shared Shellnet machine.")
    parser.add_argument("--wait", action="store_true", help="only wait for the answer to the last order")
    parser.add_argument("--provider", type=int, default=1, help="the entry of the hosting list, by default the shared machine")
    parser.add_argument("--price", type=int, default=5_000_000, help="the price of that entry in SHELL base units")
    parser.add_argument("work", nargs="?", type=Path, default=Path.home() / ".local/share/dex-do-shellnet")
    parser.add_argument("--unadmitted", action="store_true", help="Test refusal of an unknown release")
    options = parser.parse_args()
    listed = json.loads((HERE / "contracts.json").read_text())
    market = {entry["name"]: entry["address"] for entry in listed["market"]}
    contract, verifier, api = market["order contract"], market["Nitro verifier"], listed["api"]
    wallet = json.loads((options.work / "quote.json").read_text())["address"]

    before = last_order(wait(lambda: events(api, contract)), wallet) or 0
    if options.wait:
        order = before or sys.exit(f"{wallet} has no order")
    else:
        call = "0x" + order_call(contract, "00" * 32 if options.unadmitted else listed["miner_release"], options.provider, options.price).hex()
        sdk = Path(os.environ.get("AVM_SDK") or sys.exit("set AVM_SDK to the unpacked AVM SDK bundle"))
        refused = refusals(wait(lambda: events(api, wallet)), contract)
        send_order(api, options.work,
            [sdk / "bin/avm-local-stand", "network-call",
             "--endpoint", os.environ.get("AVM_ENDPOINT", "https://shellnet-3.testbk.ackinacki.org"),
             "--wasmtime-profile", sdk / "profiles/wasmtime-release-profile.v1", "--key", options.work / "wallet.key",
             "--address", wallet, "--acab", HERE.parent / "contracts/wallet/target/avm/contract.acab",
             "--method", "wallet.send", "--args-json", json.dumps(call),
             "--fuel-fee-shells", "100000"])
        print(f"the order is sent from {wallet}", flush=True)
        while (order := last_order(events(api, contract), wallet, before)) is None:
            for nonce, status in refusals(events(api, wallet), contract).items():
                if nonce not in refused:
                    sys.exit(f"the order is refused with the status {status}{REFUSED.get(status, '')}")
            time.sleep(3)
    print(f"order {order} is open; the module starts at most one deployment every 30 minutes", flush=True)
    shown = set()
    while True:
        address, failed = answers(events(api, verifier), wallet, order)
        for line in failed:
            if line not in shown:
                shown.add(line)
                print(f"order {order}: {line}; the order stays open", flush=True)
        if address:
            break
        time.sleep(3)
    print(f"order {order} is deployed: https://{address}:8700")


if __name__ == "__main__":
    main()

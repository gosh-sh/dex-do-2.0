#!/usr/bin/env python3
"""Live status of the DEX.DO 2.0 contracts and the nodes on Shellnet.

    python3 -I shellnet/status.py            # print the live status
    python3 -I shellnet/status.py --json     # the same as JSON
    python3 -I shellnet/status.py --write    # update the status block of shellnet/README.md
    python3 -I shellnet/status.py --refresh  # the same, only for a change or after six hours

The addresses come from contracts.json. The state, the code and the SHELL
balance of each account come from Shellnet's `GET /v2/account` and the state of
each node from `GET /v2/avm/messages/<hash>`, all read at the moment of the run.
The exit code is 1 when an account is not active or no node answers. Standard
library only. The Action supplies the seller's latest Book proof result.
"""

import argparse
import base64
import calendar
import json
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGE = HERE / "README.md"
BEGIN, END = "<!-- status:begin -->", "<!-- status:end -->"
# Shellnet's front refuses Python's default user agent.
HEADERS = {"Accept": "application/json", "User-Agent": "dex-do-shellnet-status/1"}
SHELL = 2
ATTEMPTS = 3
TIME = "%Y-%m-%d %H:%M UTC"
CHECKED = re.compile(r"^\*\*Checked at ([^*]*):\*\*.*$", re.M)
KEEP_S = 6 * 3600


def fetch(url):
    """(status, body). A network failure is retried, then reported as status 0."""
    status, body = 0, b""
    for attempt in range(ATTEMPTS):
        try:
            request = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(request, timeout=20) as answer:
                return answer.status, answer.read()
        except urllib.error.HTTPError as error:
            status, body = error.code, error.read()
            if status < 500:
                break
        except OSError as error:
            status, body = 0, str(error).encode()
        if attempt + 1 < ATTEMPTS:
            time.sleep(2)
    return status, body


def decode_account(payload):
    """The id, state, SHELL balance and code hash of an AVM account payload:
    fixed-width little-endian fields, an option is a 0 byte or a 1 byte and its
    value, a list is its u64 length and its items."""
    at = 0

    def take(size):
        nonlocal at
        if at + size > len(payload):
            raise ValueError("truncated account payload")
        at += size
        return payload[at - size:at]

    def number(size):
        return int.from_bytes(take(size), "little")

    def option(size):
        return take(size) if number(1) else None

    if take(4) != b"\x02\x00\x00\x00":
        raise ValueError("not an AVM account")
    take(32)  # the account hash
    account = take(32).hex()
    take(8)  # the storage size and the time of the last storage payment
    option(16)  # the storage payment due
    take(8)  # the logical time of the last transaction
    balances = {number(4): number(16) for _ in range(number(8))}
    option(32)  # the code hash at init
    state = {0: "no code", 1: "active", 2: "frozen"}[number(4)]
    if state == "frozen":
        take(32)
    code = option(32)
    return dict(account=account, state=state, shell=balances.get(SHELL, 0), code_hash=code.hex() if code else None)


def read_account(api, address):
    dapp, account = address.split(":")
    status, body = fetch(f"{api}/v2/account?account_id={account}&dapp_id={dapp}")
    if status == 404:
        return dict(state="absent", shell=0, code_hash=None)
    if status != 200:
        return dict(state=f"not read (HTTP {status})", shell=0, code_hash=None)
    try:
        read = decode_account(base64.b64decode(json.loads(body)["boc"], validate=True))
    except (KeyError, ValueError) as error:
        return dict(state=f"not read ({error})", shell=0, code_hash=None)
    if read.pop("account") != account:
        return dict(state="not read (another account)", shell=0, code_hash=None)
    return read


def read_node(url):
    """A live node answers 404 with a JSON error for a message it has not seen, or 429 to too many requests."""
    status, body = fetch(f"{url}/v2/avm/messages/{'0' * 64}")
    if status == 429:
        return "up"
    try:
        known = isinstance(json.loads(body), dict)
    except ValueError:
        known = False
    return "up" if known and status in (200, 404) else f"no answer (HTTP {status})"


def address(entry):
    """A contract's `dapp:account`; a contract of its own DApp gives one id."""
    return entry.get("address") or f"{entry['account']}:{entry['account']}"


def collect(listed, account=read_account, node=read_node):
    entries = [(group, entry) for group in ("system", "market", "contracts") for entry in listed.get(group, [])]
    with ThreadPoolExecutor(8) as pool:
        nodes = pool.map(node, listed["nodes"])
        accounts = pool.map(lambda item: account(listed["api"], address(item[1])), entries)
        status = dict(checked_at=time.strftime(TIME, time.gmtime()),
                      nodes=[dict(url=url, state=state) for url, state in zip(listed["nodes"], nodes)])
        for group in ("system", "market", "contracts"):
            status[group] = []
        for (group, entry), read in zip(entries, accounts):
            status[group].append({**entry, "address": address(entry), **read})
    return status


def healthy(status):
    accounts = [entry for group in ("system", "market", "contracts") for entry in status[group]]
    return (status.get("book", True) and all(entry["state"] == "active" for entry in accounts)
            and any(n["state"] == "up" for n in status["nodes"]))


def shown(entry):
    """The id that names the account: the whole address unless both halves are equal."""
    dapp, account = entry["address"].split(":")
    return account if dapp == account else entry["address"]


def render(status):
    accounts = [entry for group in ("system", "market", "contracts") for entry in status[group]]
    active = sum(entry["state"] == "active" for entry in accounts)
    up = sum(node["state"] == "up" for node in status["nodes"])
    lines = [f"**Checked at {status['checked_at']}:** {active} of {len(accounts)} accounts active, "
             f"{up} of {len(status['nodes'])} nodes up.", "",
             "### Nodes", "", "| Node | State |", "|---|---|",
             *(f"| `{node['url']}` | {node['state']} |" for node in status["nodes"]), "",
             "### System contracts", "", "| Contract | Account | State | Use |", "|---|---|---|---|",
             *(f"| {e['name']} | `{shown(e)}` | {e['state']} | {e['use']} |" for e in status["system"]), ""]
    if "book" in status:
        lines[0] += " Book proof verified." if status["book"] else " **Book proof failed.**"
    if status["market"]:
        lines += ["### The test market", "", "| Contract | Address | State | Use |", "|---|---|---|---|",
                  *(f"| {e['name']} | `{shown(e)}` | {e['state']} | {e['use']} |" for e in status["market"]), ""]
    lines += ["### Published contract code", "", "| Contract | Source | Account | State | Use |", "|---|---|---|---|---|",
              *(f"| {e['name']} | [`{e['source']}`](../{e['source']}) | `{shown(e)}` | {e['state']} | {e['use']} |"
                for e in status["contracts"]), "",
              "<details><summary>Package, code and WASM ids</summary>", "",
              "| Contract | Package id | Selected code id | WASM hash |", "|---|---|---|---|",
              *(f"| {e['name']} | `{e['package_id']}` | `{e['selected_code_id']}` | `{e['code_hash']}` |"
                for e in status["contracts"]), "", "</details>"]
    return "\n".join(lines)


def replace_block(page, block):
    if page.count(BEGIN) != 1 or page.count(END) != 1 or page.index(BEGIN) > page.index(END):
        raise ValueError("the page must hold one status block")
    return page[:page.index(BEGIN) + len(BEGIN)] + "\n" + block + "\n" + page[page.index(END):]


def current(page, block):
    """Whether the saved block says the same and its check is recent."""
    saved = page[page.index(BEGIN) + len(BEGIN):page.index(END)].strip()
    old, new = CHECKED.search(saved), CHECKED.search(block)
    if not old or CHECKED.sub("", saved) != CHECKED.sub("", block):
        return False
    old, new = (calendar.timegm(time.strptime(found[1], TIME)) for found in (old, new))
    return 0 <= new - old < KEEP_S


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print JSON")
    output.add_argument("--write", action="store_true", help="update the status block of the page")
    output.add_argument("--refresh", action="store_true", help="update the block for a change or after six hours")
    output.add_argument("--miner-status", type=argparse.FileType("r"),
                        help="print sale blockers from a miner status JSON file or stdin (-)")
    parser.add_argument("--book", choices=("success", "failure"), help="seller proof check outcome")
    args = parser.parse_args()
    if args.miner_status:
        blocked = json.load(args.miner_status).get("sale_blocked")
        if not isinstance(blocked, dict):
            parser.error("sale_blocked missing from miner status")
        print(json.dumps(blocked, ensure_ascii=True, sort_keys=True))
        return 0
    status = collect(json.loads((HERE / "contracts.json").read_text()))
    if args.book:
        status["book"] = args.book == "success"
    if args.write or args.refresh:
        page, block = PAGE.read_text(), render(status)
        updated = replace_block(page, block)
        if args.write or not current(page, block):
            PAGE.write_text(updated)
        print(f"{PAGE.name}: {status['checked_at']}")
    elif args.json:
        print(json.dumps(status, indent=2))
    else:
        print(render(status))
    return 0 if healthy(status) else 1


if __name__ == "__main__":
    sys.exit(main())

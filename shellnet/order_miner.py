#!/usr/bin/env python3
"""Orders a miner on the shared Shellnet machine and waits for its address.

    python3 -I shellnet/order_miner.py [<work directory>]         # order, then wait
    python3 -I shellnet/order_miner.py --wait [<work directory>]  # only wait for the last order
    python3 -I shellnet/order_miner.py --release                  # only print the release it would order

The work directory is the one of create_wallet.sh: the wallet in it pays and
receives the machine. AVM_SDK names the unpacked AVM SDK bundle of
contracts/avm-sdk.json, and AVM_ENDPOINT a single node instead of the listed nodes. The order names the miner release that the
network admitted last. An order stays open until the deployment module delivers the machine, so an interrupted
wait loses nothing; until then the wallet takes no other order. order.json in the work directory keeps the order:
while it is not known what became of it, the next start goes on with it and sends no new one. The address in the
answer is encrypted to the key of the wallet; the Python package pyhpke opens it.
"""

import argparse
import fcntl
import hashlib
import http.client
import ipaddress
import json
import math
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "contracts"))
from market_codec import FEE_UNIT, external_fuel, MINER_ORDER_ORDER_FUEL, SHARED_HOSTING_PRICE  # noqa: E402

# The miner release with which this program is published (M U4). The release step writes the file.
RELEASE = (HERE.parent / "crates/miner-release").read_text().strip()
OUTDATED = """the network has retired the release of this program, so it orders nothing: update your copy of this repository.
An open order goes on; --wait shows its machine."""
# wallet.send's ids: the method of the order contract and the currency SHELL.
ORDER_METHOD, SHELL = 0xE769209310A2AB61, 2
# P19: the seconds after its nonce in which a message can still run.
MESSAGE_LIFE_S = 300
REFUSED = {"1801": ": the price is too low", "1802": ": the miner release is not admitted", "1803": ": no such provider"}
NOT_FOUND = """order {}: the deployment module no longer has the ordered miner release, or it does not have the provider.
The order stays open, and this wallet cannot order again before a later module serves it; --wait shows that.
To order now, make a new wallet with another nonce and work directory ("Create a wallet" in shellnet/README.md) and order with that directory."""
EVENTS = """query($dapp: String!, $account: String!, $name: String, $after: String) { blockchain {
blocks(last: 1) { edges { node { gen_utime } } }
avm_events(src_dapp_id: $dapp, src_account: $account, event_name: $name, time_from: %d, first: 1000, after: $after) {
edges { node { chain_order time event_name fields { name value } } } pageInfo { endCursor hasNextPage }
gaps { after_chain_order before_chain_order } } } }"""


def number(value, size):
    return value.to_bytes(size, "little")


def sized(raw):
    return number(len(raw), 4) + raw


DEFAULT_PRICE = SHARED_HOSTING_PRICE


def machine_fuel(servers, contract):
    """G6: the receiver reserve of an order after the daughter admissions that the order contract keeps. Measured on
    AVM 1.2: 0.22 SHELL for each."""
    def read(servers):
        rows, gaps = lifetime(servers, contract, "tee.daughter_order.admitted")
        if gaps:
            return Unknown("Waiting for the order contract's complete admission events")
        return max(MINER_ORDER_ORDER_FUEL, 20 * FEE_UNIT + len(rows) * 300_000_000)
    return wait(servers, read)


def order_call(order_contract, release, provider=1, price=DEFAULT_PRICE, *, fuel=MINER_ORDER_ORDER_FUEL):
    """The argument of wallet.send: the target, the method, the SHELL to attach, the fuel and the order."""
    body = json.dumps({"provider": provider, "release_id": release}, separators=(",", ":")).encode()
    value = number(1, 4) + number(SHELL, 4) + number(price, 16)
    target = bytes.fromhex(order_contract.replace(":", ""))
    return target + number(ORDER_METHOD, 8) + value + number(fuel, 16) + sized(sized(body))


def connected(*args):
    """Enable keep-alive with the operating system defaults."""
    made = socket.create_connection(*args)
    made.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    return made


class Https(urllib.request.HTTPSHandler):
    def https_open(self, request):
        def connection(host, **options):
            made = http.client.HTTPSConnection(host, **options)
            made._create_connection = connected
            return made
        return self.do_open(connection, request, context=self._context)


urllib.request.install_opener(urllib.request.build_opener(Https))


quiet = set()


def heard(error=None, who="the network"):
    """Shows once from when on the network or one of its servers gives no answer, and when it answers again."""
    if bool(error) != (who in quiet):
        quiet.symmetric_difference_update([who])
        text = f"gives no answer ({error}), waiting for it" if error else "answers again"
        print(time.strftime("%FT%TZ", time.gmtime()), who, text, flush=True)


# The time in ns before which a Block Manager is not asked again: its `Retry-After`.
paused = {}


def graphql(server, query, read, **variables):
    """What `read` takes from the answer of a Block Manager; None when it gives no answer that is of use."""
    if time.time_ns() < paused.get(server, 0):
        return None
    request = urllib.request.Request(
        f"{server}/graphql", json.dumps(dict(query=query, variables=variables)).encode(),
        {"Content-Type": "application/json", "User-Agent": "dex-do-shellnet-order/1"})
    try:
        with urllib.request.urlopen(request) as answer:
            reply = json.load(answer)
        heard(who=server)
        return None if reply.get("errors") else read(reply["data"]["blockchain"])
    except (OSError, http.client.HTTPException, ValueError) as error:
        code = getattr(error, "code", None)
        if code != 429:
            heard(f"HTTP {code}" if code else type(error).__name__, server)
        elif (pause := str(error.headers.get("retry-after")).strip()).isascii() and pause.isdecimal():
            paused[server] = time.time_ns() + int(pause) * 1_000_000_000
    except (KeyError, TypeError, IndexError, AttributeError):
        pass
    return None


# 3.1: one outstanding read per Block Manager, even across rounds. An
# abandoned reader can finish only into its own round's queue.
reading = {}


def replies(servers, ask):
    answers = queue.SimpleQueue()

    def run(server, free):
        try:
            answer = ask(server)
        except Exception as error:
            answer = error
        free.release()
        answers.put(answer)

    pending = 0
    for server in servers:
        free = reading.setdefault(server, threading.Lock())
        if free.acquire(blocking=False):
            threading.Thread(target=run, args=(server, free), daemon=True).start()
            pending += 1
        while pending and not answers.empty():
            pending -= 1
            yield answers.get()
    for _ in range(pending):
        yield answers.get()


def events(servers, address, since, name=None, until=0, strict=False):
    """The events of an account since a time as (time, name, fields), and what is missing (3.1): the gaps that the
    Block Managers with a block after `until` have in common; none, unless `strict`, once every one of them answered."""
    dapp, account = address.split(":")
    rows, answered, missing = {}, 0, [("", "~")]

    def history(server):
        seen = {}

        def read(found):
            page = found["avm_events"]
            for node in (edge["node"] for edge in page["edges"]):
                fields = {field["name"]: field["value"] for field in node["fields"]}
                seen[node["chain_order"]] = int(node["time"]), node["event_name"], fields
            return (page["pageInfo"]["hasNextPage"] and page["pageInfo"]["endCursor"],
                    [(gap["after_chain_order"] or "", gap["before_chain_order"] or "~") for gap in page["gaps"]],
                    int(found["blocks"]["edges"][0]["node"]["gen_utime"]))

        after, gaps = None, []
        while page := graphql(server, EVENTS % since, read, dapp=dapp, account=account, name=name, after=after):
            after, gap, now = page
            gaps += gap
            if not after:
                break
        return seen, gaps if page and now > until else None

    for reply in replies(servers, history):
        if isinstance(reply, Exception):
            raise reply
        seen, gaps = reply
        rows.update(seen)
        if gaps is not None:
            answered += 1
            missing = [(max(a, c), min(b, d)) for a, b in missing for c, d in gaps if max(a, c) < min(b, d)]
            if answered == len(servers) and not strict:
                missing = []
            if not missing:
                break
    return [rows[order] for order in sorted(rows)], missing


def lifetime(servers, address, name, until=0, strict=True):
    """All events `name` of an account and what is missing of them. No event of an account is older than its Init (3.1), so
    a gap before it, such as the start that no Block Manager keeps, holds nothing back."""
    rows, missing = events(servers, address, 0, "avm.account.init", until, strict=strict)
    if missing and not rows:
        return rows, missing
    return events(servers, address, rows[0][0] if rows else 0, name, until, strict=strict)


def newest(servers):
    """The same Block Manager block fields as the operator wallet adapter."""
    query = "{ blockchain { blocks(last: 1) { edges { node { height gen_utime } } } } }"
    def read(found):
        row = found["blocks"]["edges"][0]["node"]
        return int(row["height"]), int(row["gen_utime"])
    for block in replies(servers, lambda server: graphql(server, query, read)):
        if isinstance(block, Exception):
            raise block
        if block:
            return block
    return None


class Unknown(str):
    """Why a read decides nothing yet."""


def unknown(what, missing, work):
    parts = ", ".join(f"from {after or 'the first one'} to {'the newest one' if before == '~' else before}"
                      for after, before in missing)
    return Unknown(f"{what}: no Block Manager that answers has the events {parts} (chain_order). Waiting for them. Do not "
                   f"place a second order because of this, the first one can be paid. See {work / 'order.json'}")


def wait(servers, read):
    """What `read` finds, however long that takes; the user sees each reason for the wait once. Each round begins at the
    next Block Manager, so none that is behind or gives no answer holds it up."""
    attempt, shown = 0, {None}
    while (found := read(servers[attempt % len(servers):] + servers[:attempt % len(servers)])) is None \
            or isinstance(found, Unknown):
        if found not in shown:
            shown.add(found)
            print(found, flush=True)
        attempt += 1
        time.sleep(attempt)
    return found


def sent_at(rows, nonce):
    """The time of the wallet's send of `nonce`."""
    return next((at for at, name, fields in rows if name == "tee.wallet.sent" and int(fields["nonce"]) == nonce), None)


def overtaken(servers, wallet, nonce):
    """W1: only a complete history can exclude our send before a later one."""
    rows, missing = lifetime(servers, wallet, "tee.wallet.sent")
    if missing or sent_at(rows, nonce) is not None:
        return None
    return max((int(data["nonce"]) for _, name, data in rows
                if name == "tee.wallet.sent" and int(data["nonce"]) > nonce), default=None)


def ran(servers, wallet, nonce, work):
    """W1, P19: whether the wallet sent the order of `nonce`. That it did not shows only a history without any gap, once
    the message can no longer run; until then the answer is waited for."""
    created = nonce // 1000
    def read(servers):
        rows, missing = events(servers, wallet, created - MESSAGE_LIFE_S, "tee.wallet.sent", created + MESSAGE_LIFE_S,
                               strict=True)
        if sent_at(rows, nonce) is not None:
            return True
        return missing and unknown(f"It is not known whether the order {nonce} was sent", missing, work)
    return wait(servers, read) is True


# The node's own codes for a message that it will not run. Any other code, such as "HTTP 403" of a front or an
# overflow of the queue, does not show what became of the message.
NOT_TAKEN = ("INVALID_MESSAGE", "MESSAGE_REJECTED", "MESSAGE_EXPIRED", "BM_TOKEN_REQUIRED", "INVALID_BM_TOKEN")


def keep(work, *, settled_nonce=None, **order):
    """Serialize writers across processes, including the read that decides settlement."""
    descriptor = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        if settled_nonce is not None:
            order = noted(work)
            if order.get("nonce") != settled_nonce:
                return
            order["settled"] = True
        else:
            previous = noted(work)
            if previous.get("nonce") == order.get("nonce") and "signer" in previous:
                order.setdefault("signer", previous["signer"])
        replace_order(work, order)
    finally:
        os.close(descriptor)


def replace_order(work, order):
    """Replaces order.json, which is on the disk before the order goes out."""
    new = work / "order.json.new"
    with new.open("w") as file:
        json.dump(order, file)
        file.flush()
        os.fsync(file.fileno())
    new.replace(work / "order.json")


def settle(work, nonce):
    """Notes that it is known what became of the order."""
    keep(work, settled_nonce=nonce)


def noted(work):
    """P19: the last order as order.json has it: its nonce, 0 when the file does not show it, and `settled`."""
    try:
        return {"nonce": 0, **json.loads((work / "order.json").read_bytes())}
    except FileNotFoundError:
        return {}
    except ValueError:
        return {"nonce": 0}


def order_signer(servers, work, wallet):
    """W1, R2: pin the operational seed before publishing an order. Rotation cannot erase its answer."""
    quote = json.loads((work / "quote.json").read_text())
    if quote["address"] != wallet or not re.fullmatch("[0-9a-f]{64}", quote["wallet_id"]):
        raise ValueError("the Wallet descriptor differs from the ordering Wallet")
    rows, gaps = lifetime(servers, wallet, "tee.wallet.operational_key", time.time_ns() // 1_000_000_000 - 1)
    if gaps or not rows:
        return Unknown("Waiting for the ordering Wallet's complete operational key history")
    current = max(rows, key=lambda row: int(row[2]["generation"]))[2]
    if current["wallet_id"] != quote["wallet_id"]:
        raise ValueError("the finalized Wallet ID differs from the descriptor")
    key = current["operational_key"]
    if key == "00" * 32:
        return Unknown("Wallet operational key cleared. Waiting for the owner to install a key")
    try:
        seed = bytes.fromhex((work / "wallet.key").read_text())
        public = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex()
    except (OSError, ValueError):
        return Unknown("Waiting for a readable operational key file")
    if public != key:
        return Unknown("Wallet operational key replaced. Waiting for the matching wallet.key")
    saved = work / (public + ".key")
    try:
        with os.fdopen(os.open(saved, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            file.write(seed.hex())
    except FileExistsError:
        if bytes.fromhex(saved.read_text()) != seed:
            raise ValueError("the saved address key differs from the installed key")
    return saved


def send_order(servers, work, command, wallet, nodes=None, *, signer=None):
    """P19: only a native refusal proves that a new ingress nonce is safe. A request that the node refuses for the
    limit of the address (HTTP 429) carried no message, so the order goes again with the same nonce. When only the
    read of the status is refused, the node has the message and is asked for its status again. A send without an
    answer may have reached the node: it goes again with its nonce, which runs at most once, and a refusal after it
    counts only when the wallet's events show that the first one did not run. Returns the nonce that ran."""
    order = noted(work)
    old = None if order.get("settled") else order.get("nonce")
    if old == 0:
        sys.exit(f"{work / 'order.json'} does not show whether its order was sent, and no new one is sent on that ground. "
                 "Look for it with --wait; remove the file once you know what became of this order")
    if old:
        print(f"It is not known what became of the order {old} in {work / 'order.json'}: this start goes on with it and "
              "sends no new one", flush=True)
    nonce = old or time.time_ns() // 1000000
    if os.environ.get("AVM_ENDPOINT"):
        nodes = [os.environ["AVM_ENDPOINT"]]
    elif nodes is None:
        nodes = json.loads((HERE / "contracts.json").read_text())["nodes"]
    index = 0
    asked, unclear = None, bool(old)
    attempt = 0
    while True:
        created = nonce // 1000
        if time.time_ns() // 1_000_000_000 >= created + MESSAGE_LIFE_S:
            # The node that has it may have forgotten it or be down: the wallet's events decide.
            if (asked or unclear) and ran(servers, wallet, nonce, work):
                return nonce
            nonce = time.time_ns() // 1_000_000
            asked, unclear, index, attempt = None, False, 0, 0
            continue
        if asked or unclear:
            later = overtaken(servers, wallet, nonce)
            if later is not None:
                nonce = max(later + 1, time.time_ns() // 1_000_000)
                asked, unclear, index, attempt = None, False, 0, 0
                continue
        key_file = None
        if not asked and signer:
            key_file = wait(servers, signer)
            if time.time_ns() // 1_000_000_000 >= created + MESSAGE_LIFE_S:
                continue
            command[command.index("--key") + 1] = key_file
        post = [*command[:2], "--endpoint", nodes[index], *command[2:],
                "--created-at", str(created), "--nonce", str(nonce)]
        if not asked:
            keep(work, nonce=nonce, **({"signer": key_file.stem} if key_file else {}))
        sent = subprocess.run(asked or post, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        keep(work, nonce=nonce, answer=sent.stdout.decode(errors="replace"))
        try:
            outcome = json.loads(sent.stdout)["outcome"]
            status = outcome["status"]
            error = outcome.get("error") or {}
            reason = error.get("message") if error.get("code") in NOT_TAKEN else None
        except (ValueError, KeyError, TypeError, AttributeError):
            outcome, status, reason = {}, None, None
        if status == "consumed":
            heard()
            return nonce
        code = outcome.get("http_status") or 0
        diagnostic = sent.stderr if isinstance(sent.stderr, bytes) else b""
        poll = re.search(rb"GET (https?://[^/\s]+)/v2/avm/messages/([0-9a-f]{64}):", diagnostic)
        if poll and not asked:
            asked = [command[0], "network-status", "--endpoint", poll[1].decode(),
                     "--message-hash", poll[2].decode()]
        if status == "queued" or (status == "failed" and (code == 429 or code >= 500) and outcome.get("message_hash")):
            asked = asked or [command[0], "network-status", "--endpoint", outcome["url"].split("/v2/")[0],
                              "--message-hash", outcome["message_hash"]]
            attempt += 1
            time.sleep(attempt)
            continue
        if status not in ("refused", "failed") or not reason or code in (404, 408, 429) or code >= 500:
            if not status or code == 408 or code >= 500:
                if not diagnostic.startswith(b"POST ") or not any(cause in diagnostic for cause in
                        (b"Connection refused", b"failed to lookup address", b"Network is unreachable")):
                    unclear = True
                heard(f"{status}: {error.get('code') or code}" if status else "the order was cut off")
            elif code != 429:
                unclear = True
            if not asked and (not status or code in (408, 429) or code >= 500):
                index = (index + 1) % len(nodes)
                if index:
                    continue
            attempt += 1
            if asked:
                time.sleep(attempt)
            else:
                remaining = created + MESSAGE_LIFE_S - time.time_ns() / 1e9
                time.sleep(min(attempt, max(0, remaining)))
            continue
        asked = None
        if unclear and ran(servers, wallet, nonce, work):
            return nonce
        unclear, index, attempt = False, 0, 0
        # A later nonce heals only these two; the seller programs repeat the same ones.
        if reason not in ("NonceReplay", "MessageExpired"):
            settle(work, nonce)
            sys.exit(f"the network did not take the order ({status}: {reason}); see {work / 'order.json'}")
        print("Order refused by the node, waiting for a newer block before retrying.", flush=True)
        height, _ = wait(servers, newest)
        def advanced(servers):
            block = newest(servers)
            return block[1] if block and block[0] > height else None
        seconds = wait(servers, advanced)
        nonce = max(nonce + 1, seconds * 1000, time.time_ns() // 1000000)


def miner_release(servers, code_store):
    """The miner release that the network admitted last and has not retired (K3); it waits until the network answers. A
    program whose own release is retired ends here (M U4)."""
    def read(servers):
        rows = []
        for name in ("tee.release.admitted", "tee.release.retiring"):
            found, missing = lifetime(servers, code_store, name, strict=False)
            if missing:
                return Unknown("It is not known which miner release the network admits: no answer has all events. Waiting")
            rows += found
        return rows
    listed, now = wait(servers, read), time.time_ns() // 1_000_000_000
    retired = {fields["release_id"]: int(fields["retire_at"]) for _, name, fields in listed if name == "tee.release.retiring"}
    if retired.get(RELEASE, math.inf) <= now:
        sys.exit(OUTDATED)
    admitted = [fields["release_id"] for _, name, fields in listed
                if name == "tee.release.admitted" and fields["platform"] == b"snp".hex()
                and retired.get(fields["release_id"], math.inf) > now]
    return admitted[-1] if admitted else sys.exit("the network admits no miner release")


def ordered(servers, contract, since, until=0, strict=False):
    """The events of the orders at the order contract. A Sandbox order that the wallet paid also emits `deploy.order`, and
    in the same call `deploy.daughter.ordered`, which is read later and so never lacks."""
    rows, missing = events(servers, contract, since, "deploy.order", until, strict=strict)
    daughters, lacking = events(servers, contract, since, "deploy.daughter.ordered", until, strict=strict)
    return rows + daughters, missing or lacking


def orders(rows, wallet):
    """The miner orders of the wallet: their numbers and times."""
    daughters = {fields["order"] for _, name, fields in rows if name == "deploy.daughter.ordered"}
    return [(int(fields["order"]), at) for at, name, fields in rows
            if name == "deploy.order" and fields["wallet"] == wallet.replace(":", "") and fields["order"] not in daughters]


def answers(rows, wallet, order):
    """The encrypted address of the order's machine, None before the success, and the failed attempts as text."""
    address, failed = None, []
    for _, name, fields in rows:
        if fields.get("order") != str(order) or fields.get("wallet") != wallet.replace(":", ""):
            continue
        if name == "deploy.success":
            address = bytes.fromhex(fields["address"])
        elif name == "deploy.result" and fields["kind"] == "1":
            code = bytes.fromhex(fields["code"]).rstrip(b"\0").decode()
            failed.append(f"attempt {fields['attempt']} failed at step {fields['step']}: {code}")
    return address, failed


def answered(servers, verifier, wallet, order, at):
    """The `answers` to the order of the time `at`, and whether no event is missing."""
    rows, whole = [], True
    for name in ("deploy.result", "deploy.success"):  # the success last: an attempt before it can have failed
        found, missing = events(servers, verifier, at, name)
        rows, whole = rows + found, whole and not missing
    return *answers(rows, wallet, order), whole


def gone(failed):
    """Whether the module that answered cannot serve the order at all."""
    return any(line.endswith(": not_found") for line in failed)


def machine(sealed, wallet, seed):
    """IP:port in the encrypted address of an answer, opened with the key of the wallet that placed the order."""
    key = X25519PrivateKey.from_private_bytes(hashlib.sha512(seed).digest()[:32])
    suite = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.CHACHA20_POLY1305)
    info = b"tee-market/v1/address\0" + bytes.fromhex(wallet.replace(":", ""))
    plain = suite.create_recipient_context(sealed[:32], KEMKey.from_pyca_cryptography_key(key), info).open(sealed[32:])
    address = ipaddress.IPv6Address(plain[:16])
    return f"{address.ipv4_mapped or f'[{address}]'}:{int.from_bytes(plain[16:], 'big')}"


def last_order(servers, contract, wallet, work):
    """The number and the time of the wallet's last miner order; both None without one."""
    started = time.time_ns() // 1_000_000_000
    def read(servers):
        # No event of the wallet is older than its Init (3.1).
        rows, missing = events(servers, wallet, 0, "avm.account.init", started - 1, strict=True)
        if rows:
            rows, missing = ordered(servers, contract, rows[0][0], started - 1, strict=True)
        last = max(orders(rows, wallet), default=(None, None))
        seen = f"the last one that is seen is {last[0]}" if last[0] else "none is seen"
        return unknown(f"It is not known which order of {wallet} is the last one, {seen}", missing, work) if missing else last
    return wait(servers, read)


def served(servers, contract, verifier, wallet, work):
    """Ends the program when the wallet's last order has no machine yet: until then the wallet cannot order again."""
    order, at = last_order(servers, contract, wallet, work)
    if order is None:
        return
    def read(servers):
        address, failed, whole = answered(servers, verifier, wallet, order, at)
        return (address, failed) if address is not None or whole else None
    address, failed = wait(servers, read)
    if address is None:
        sys.exit(NOT_FOUND.format(order) if gone(failed) else f"order {order} of this wallet has no machine yet, and "
                 "until then the wallet cannot order again; nothing is sent. Wait for that machine with --wait")


def place(options, listed, servers, contract, wallet, code_store):
    """Sends the order; its nonce."""
    call = "0x" + order_call(contract, "00" * 32 if options.unadmitted else miner_release(servers, code_store), options.provider, options.price,
                             fuel=machine_fuel(servers, contract)).hex()
    sdk = Path(os.environ.get("AVM_SDK") or sys.exit("set AVM_SDK to the unpacked AVM SDK bundle"))
    nonce = send_order(servers, options.work,
        [sdk / "bin/avm-local-stand", "network-call",
         "--wasmtime-profile", sdk / "profiles/wasmtime-release-profile.v1", "--key", options.work / "wallet.key",
         "--address", wallet, "--acab", HERE.parent / "contracts/wallet/target/avm/contract.acab",
         "--method", "wallet.send", "--args-json", json.dumps(call),
         "--fuel-fee-shells", str(external_fuel(len(bytes.fromhex(call[2:]))))], wallet, listed["nodes"],
        signer=lambda sources: order_signer(sources, options.work, wallet))
    print(f"the order is sent from {wallet}", flush=True)
    return nonce


def main():
    parser = argparse.ArgumentParser(description="Orders a miner on the shared Shellnet machine.")
    parser.add_argument("--wait", action="store_true", help="only wait for the answer to the last order")
    parser.add_argument("--release", action="store_true", help="only print the miner release that the network admitted last")
    parser.add_argument("--provider", type=int, default=1, help="the entry of the hosting list, by default the shared machine")
    parser.add_argument("--price", type=int, default=DEFAULT_PRICE, help="the price of that entry in SHELL base units")
    parser.add_argument("work", nargs="?", type=Path, default=Path.home() / ".local/share/dex-do-shellnet")
    parser.add_argument("--unadmitted", action="store_true", help="livee2e: test refusal of an unknown release")
    options = parser.parse_args()
    listed = json.loads((HERE / "contracts.json").read_text())
    market = {entry["name"]: entry["address"] for entry in listed["market"]}
    contract, verifier, servers = market["order contract"], market["Nitro verifier"], listed["block_managers"]
    if options.release:
        return print(miner_release(servers, market["code store"]))
    wallet = json.loads((options.work / "quote.json").read_text())["address"]

    nonce = noted(options.work).get("nonce") if options.wait else None
    if options.wait and not (nonce and ran(servers, wallet, nonce, options.work)):
        order, at = last_order(servers, contract, wallet, options.work)
        if order is None:
            sys.exit(f"{wallet} has no order")
        if nonce:
            settle(options.work, nonce)
    else:
        if not nonce:
            # An order whose outcome is not known goes on; its machine is not there yet.
            if noted(options.work).get("settled", not noted(options.work)):
                served(servers, contract, verifier, wallet, options.work)
            nonce = place(options, listed, servers, contract, wallet, market["code store"])
        waiting = Unknown("Waiting until the network shows the events of this order. Do not place a second one because "
                          f"of this. See {options.work / 'order.json'}")
        def opened(servers):
            rows, _ = events(servers, wallet, nonce // 1000 - MESSAGE_LIFE_S)
            for _, name, fields in rows:
                if name == "tee.call.failed" and int(fields["nonce"]) == nonce:
                    status = fields["status"]
                    settle(options.work, nonce)
                    if str(status) == "31" and fields.get("to") == contract:
                        sys.exit("release error: miner.order.order ran out of its receiver reserve of "
                                 f"{machine_fuel(servers, contract)} SHELL base units")
                    sys.exit(f"the order is refused with the status {status}{REFUSED.get(status, '')}")
            sent = sent_at(rows, nonce)
            if sent is None:
                return waiting
            # Its order is the wallet's first one since then, also when more follow.
            rows, missing = ordered(servers, contract, sent)
            return waiting if missing else min(orders(rows, wallet), default=waiting)
        order, at = wait(servers, opened)
        settle(options.work, nonce)
    print(f"order {order} is open; installation starts immediately on a free machine", flush=True)
    shown = set()
    def deployed(servers):
        address, failed, whole = answered(servers, verifier, wallet, order, at)
        for line in failed:
            if line not in shown:
                shown.add(line)
                print(f"order {order}: {line}; the order stays open", flush=True)
        if address is None and whole and gone(failed):
            sys.exit(NOT_FOUND.format(order))
        return address
    sealed = wait(servers, deployed)
    key = noted(options.work).get("signer")
    if not key:
        def original(readers):
            rows, gaps = lifetime(readers, wallet, "tee.wallet.operational_key", at)
            if gaps:
                return Unknown("Waiting for the original Wallet generation")
            installed = [row for row in rows if row[0] <= at]
            if not installed:
                return None
            return max(installed, key=lambda row: int(row[2]["generation"]))[2]["operational_key"]
        key = wait(servers, original)
    if not key or not re.fullmatch("[0-9a-f]{64}", key):
        sys.exit("the order record is missing the original address key reference")
    original_file = options.work / (key + ".key")
    if not original_file.exists():
        seed = bytes.fromhex((options.work / "wallet.key").read_text())
        if Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex() != key:
            sys.exit("restore the order generation's private seed in " + str(original_file))
    else:
        seed = bytes.fromhex(original_file.read_text())
    print(f"order {order} is deployed: https://{machine(sealed, wallet, seed)}")


if __name__ == "__main__":
    main()

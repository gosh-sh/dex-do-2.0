"""Offline tests of the Shellnet tools: python3 -m unittest discover -s shellnet -p 'test_*.py'"""
import base64
from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import http.client
import io
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import order_miner
import status

HERE = Path(__file__).resolve().parent
ACCOUNT, CODE = "ab" * 32, "cd" * 32


def payload(state=1, shell=7, account=ACCOUNT):
    u = lambda value, size: value.to_bytes(size, "little")
    code = b"\x01" + bytes.fromhex(CODE) if state else b"\x00"
    return (b"\x02\x00\x00\x00" + bytes(32) + bytes.fromhex(account) + u(500, 4) + u(9, 4) + b"\x00" + u(3, 8)
            + u(2, 8) + u(1, 4) + u(5, 16) + u(2, 4) + u(shell, 16) + code + u(state, 4)
            + (bytes(32) if state == 2 else b"") + code + b"\x01" + bytes(32) + b"\x01" + u(1, 8) + b"\x00")


def limited(retry_after):
    headers = {"retry-after": retry_after}
    return urllib.error.HTTPError("https://network", 429, "Too Many Requests", headers, io.BytesIO(b"slow down"))


def served(raw, code=200):
    body = json.dumps({"boc": base64.b64encode(raw).decode()}).encode()
    return mock.patch.object(status, "fetch", return_value=(code, body))


class Status(unittest.TestCase):
    def read(self):
        return status.read_account("https://api", f"{ACCOUNT}:{ACCOUNT}")

    def test_account_states(self):
        for state, name, code in ((0, "no code", None), (1, "active", CODE), (2, "frozen", CODE)):
            with served(payload(state)):
                self.assertEqual(self.read(), dict(state=name, shell=7, code_hash=code))

    def test_unreadable_accounts_are_never_active(self):
        for raw, code in ((payload(), 404), (payload(), 503), (payload(account="ef" * 32), 200), (b"", 200),
                          (payload()[:100], 200)):
            with served(raw, code):
                self.assertNotEqual(self.read()["state"], "active")

    def test_a_read_above_the_limit_is_repeated(self):
        class Answer(io.BytesIO):
            status = 200
        with mock.patch.object(status.urllib.request, "urlopen", side_effect=[limited("4")] * 5 + [Answer(b"x")]), \
                mock.patch.object(status.time, "sleep") as pause:
            self.assertEqual(status.fetch("https://api"), (200, b"x"))
        self.assertEqual([call.args[0] for call in pause.call_args_list], [4, 4, 4, 4, 5])
        with mock.patch.object(status.urllib.request, "urlopen", side_effect=limited("4")) as asked:
            self.assertEqual(status.fetch("https://node", limit_answers=True), (429, b"slow down"))
        asked.assert_called_once()

    def test_a_node_without_an_answer_is_shown(self):
        cut = mock.MagicMock(status=200)
        cut.__enter__.return_value = cut
        cut.read.side_effect = http.client.IncompleteRead(b"")
        refused = urllib.error.HTTPError("https://node", 503, "", {}, io.BytesIO(b"down"))
        for answer, code in ((OSError(), 0), ([cut], 0), (refused, 503)):
            with mock.patch.object(status.urllib.request, "urlopen", side_effect=answer) as asked:
                self.assertEqual(status.read_node("https://node"), f"no answer (HTTP {code})")
            asked.assert_called_once()

    def test_node_states(self):
        for code, body, state in ((404, b'{"error":{}}', "up"), (429, b"slow down", "up"),
                                  (404, b"<html>", "no answer (HTTP 404)"), (0, b"refused", "no answer (HTTP 0)")):
            with mock.patch.object(status, "fetch", return_value=(code, body)):
                self.assertEqual(status.read_node("https://node"), state)

    def collected(self, state="active", node="up"):
        listed = json.loads((HERE / "contracts.json").read_text())
        return status.collect(listed, lambda api, address: dict(state=state, shell=1, code_hash=CODE), lambda url: node)

    def test_health(self):
        self.assertTrue(status.healthy(self.collected()))
        self.assertFalse(status.healthy(self.collected(state="absent")))
        self.assertFalse(status.healthy(self.collected(node="no answer (HTTP 0)")))

    def test_block_is_replaced_once(self):
        block = status.render(self.collected())
        page = (HERE / "README.md").read_text()
        once = status.replace_block(page, block)
        self.assertEqual(status.replace_block(once, block), once)
        self.assertEqual(once.split(status.BEGIN)[0], page.split(status.BEGIN)[0])
        self.assertEqual(once.split(status.END)[1], page.split(status.END)[1])
        with self.assertRaises(ValueError):
            status.replace_block("no block", block)

    def test_refresh_keeps_an_unchanged_block(self):
        page = (HERE / "README.md").read_text()
        at = lambda when, **changed: status.render({**self.collected(**changed), "checked_at": when})
        saved = status.replace_block(page, at("2026-12-19 01:00 UTC"))
        self.assertTrue(status.current(saved, at("2026-12-19 06:59 UTC")))
        self.assertTrue(status.current(saved, at("2026-12-20 07:00 UTC")))
        self.assertFalse(status.current(saved, at("2026-12-19 01:30 UTC", state="absent")))
        self.assertFalse(status.current(saved, at("2026-12-19 01:30 UTC", node="no answer (HTTP 0)")))
        self.assertFalse(status.current(status.replace_block(page, ""), at("2026-12-19 01:30 UTC")))

    def test_listed_contracts_exist(self):
        listed = json.loads((HERE / "contracts.json").read_text())
        for entry in listed["contracts"]:
            self.assertTrue((HERE.parent / entry["source"]).is_dir(), entry["source"])
            for field in ("account", "package_id", "selected_code_id"):
                self.assertRegex(entry[field], r"\A[0-9a-f]{64}\Z")


def wallet_entry():
    listed = json.loads((HERE / "contracts.json").read_text())["contracts"]
    return next(entry for entry in listed if entry["name"] == "wallet")


def wallet_code():
    return wallet_entry()["selected_code_id"]


def wallet_command(script, work):
    return ["bash", script, f"{ACCOUNT}:{ACCOUNT}", CODE, "fresh", work]


def wallet_double(path, sdk):
    """The deploy command is the native sender. Calls and status still go to the SDK CLI."""
    path.symlink_to(sdk / "bin/avm-local-stand")


class WalletCode(unittest.TestCase):
    STAND = """#!/usr/bin/env bash
echo "$*" >>"$AVM_SDK/calls"
case $* in
  *--quote-address*) echo "$ENTRY" | jq --arg hash "$QUOTED" '. + {address:"new",selected_code_id:$hash}' ;;
  *) echo '{"outcome":{"status":"refused","http_status":400,"error":{"code":"INVALID_MESSAGE","message":"no"}}}' ;;
esac
"""

    def test_no_shell_is_minted_for_a_code_that_shellnet_does_not_have(self):
        listed = (HERE / "contracts.json").read_text()
        for quoted, mints, reason, address in ((CODE, 0, "another wallet code", "old"), (wallet_code(), 1, "mint.json", "new")):
            with self.subTest(quoted), tempfile.TemporaryDirectory() as directory:
                sdk, work = Path(directory) / "sdk", Path(directory) / "work"
                for name, text in {"root/shellnet/create_wallet.sh": (HERE / "create_wallet.sh").read_text(),
                                   "root/shellnet/contracts.json": listed, "root/contracts/wallet/target/avm/contract.wasm": "w",
                                   "sdk/bin/avm-local-stand": self.STAND, "sdk/profiles/wasmtime-release-profile.v1": "",
                                   "sdk/examples/wallet/shellnet_read.py": "print('{\"state\":\"absent\",\"balances\":{}}')",
                                   "work/quote.json": '{"address":"old"}'}.items():
                    path = Path(directory) / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text)
                (sdk / "bin/avm-local-stand").chmod(0o755)
                wallet_double(Path(directory) / "root/shellnet/shellnet_wallet", sdk)
                ended = subprocess.run(wallet_command(Path(directory) / "root/shellnet/create_wallet.sh", work), text=True,
                                       env=dict(os.environ, AVM_SDK=str(sdk), QUOTED=quoted, ENTRY=json.dumps(dict(wallet_entry(), wallet_id=CODE))), capture_output=True)
                self.assertEqual((ended.returncode, (sdk / "calls").read_text().count("shellnet.mint")), (1, mints), ended.stderr)
                self.assertIn(reason, ended.stderr)
                # The wallet that the directory already has stays its wallet.
                self.assertEqual(json.loads((work / "quote.json").read_text())["address"], address)
                if mints:
                    # The renter client takes only these canonical bytes.
                    call = wallet_command("", work)
                    owner, nonce = call[call.index("fresh") - 2:call.index("fresh")]
                    self.assertEqual((work / "funding-wallet.json").read_text(), json.dumps(
                        dict(deployment_nonce=nonce, migrate_boosts=False, owner=owner.replace(":", ""),
                             wallet_id=CODE), separators=(",", ":")))


def wallet_script(sdk):
    here = sdk / "release/shellnet"
    (sdk / "release/contracts/wallet").mkdir(parents=True)
    here.mkdir(parents=True)
    (here / "contracts.json").write_bytes((HERE / "contracts.json").read_bytes())
    script = here / "create_wallet.sh"
    script.write_bytes((HERE / "create_wallet.sh").read_bytes())
    wallet_double(here / "shellnet_wallet", sdk)
    return script


def init_funding():
    """`NetworkChain::wallet_init_funding` from the constants of crates/tee-market-api."""
    source = (HERE.parent / "crates/tee-market-api/src/lib.rs").read_text()

    def amount(name):
        value, = re.findall(rf"^pub const {name}: u128 = ([^;]+);", source, re.M)
        return sum(math.prod(int(part) if part[0].isdigit() else amount(part) for part in term.split(" * "))
                   for term in value.split(" + "))
    return sum(map(amount, ("DEPLOY_COST", "ACCOUNT_START", "WALLET_BOOSTS_FUNDING")))


class CreateWallet(unittest.TestCase):
    STAND = """#!/usr/bin/env bash
case " $* " in *" --verify "*) test ! -s "$DOUBLE/accounts"; exit ;; *" --quote-address "*) echo "$ENTRY" | jq '. + {address:"aa:bb"}'; exit ;; esac
echo "$*" >>"$DOUBLE/calls"
answer=$(head -n 1 "$DOUBLE/answers")
sed -i 1d "$DOUBLE/answers"
echo "$answer"
[[ "$answer" == *consumed* ]]
"""
    READER = """import os, sys
from pathlib import Path
at = Path(os.environ["DOUBLE"]) / "accounts"
first, *rest = at.read_text().splitlines()
at.write_text("\\n".join(rest))
if "HTTP" in first:
    sys.exit(first)
print(first)
"""

    # A network that keeps the wallet. Refuses request $AT of $KIND: before it runs, or ("late") only its answer.
    NETWORK = """import json, os, sys
from pathlib import Path
at = Path(os.environ["DOUBLE"]) / "state"
state = json.loads(at.read_text()) if at.exists() else dict(asked=0, balance=0, active=False, seen=[])
command = sys.argv[1]
if "--verify" in sys.argv:
    assert command == "network-deploy" and state["active"]
    sys.exit()
if "--quote-address" in sys.argv:
    print(json.dumps(dict(json.loads(os.environ["ENTRY"]), address="aa:bb", selected_code_id=os.environ["WALLET_CODE"])))
    sys.exit()
state["asked"] += 1
kind = os.environ["KIND"]
first = int(os.environ["AT"])
refused = first <= state["asked"] < first + int(os.environ["LONG"])
forgets = kind in ("dropped", "forgotten")
if command == "network-status" and forgets:
    print(json.dumps(dict(outcome=dict(status="failed", http_status=404, error=dict(code="HTTP 404", message="")))))
    sys.exit(2)
out = ""
if command == "account" and sys.argv[2] == os.environ.get("DEAD"):
    sys.exit("urllib.error.URLError: <urlopen error reset>")
if command == "account" and sys.argv[2] == os.environ.get("BEHIND"):
    print(json.dumps(dict(state="uninit", balances={})))
    sys.exit()
if not refused or kind in ("late", "forgotten"):
    if command == "account":
        name = "active" if state["active"] else "uninit"
        out = json.dumps(dict(state=name, code_hash="cc", balances={"2": str(state["balance"])}))
    elif command == "network-status":
        out = json.dumps(dict(outcome=dict(status="consumed", http_status=200)))
    else:
        nonce = sys.argv[-1] if command == "network-call" else ""
        if nonce in state["seen"] or command == "network-deploy" and state["active"]:
            error = dict(code="INVALID_MESSAGE", message="NonceReplay")
            out = json.dumps(dict(outcome=dict(status="refused", http_status=400, error=error)))
        else:
            state["seen"] += [nonce] * bool(nonce)
            if nonce:
                state["balance"] += json.loads(sys.argv[sys.argv.index("--args-json") + 1])["amount"]
            # The Init of a wallet, its start and its Boosts contract.
            state["active"] |= not nonce and state["balance"] >= int(os.environ["LEAST"])
            state["mints"] = state.get("mints", 0) + bool(nonce)
            out = json.dumps(dict(outcome=dict(status="consumed", http_status=200)))
at.write_text(json.dumps(state))
if refused and forgets:
    print(json.dumps(dict(outcome=dict(status="queued", http_status=202, message_hash="ab" * 32,
                                       url="https://node/v2/avm/messages"))))
    sys.exit()
if refused:
    code = dict(limit=429, front=502).get(kind)
    if command == "account":
        sys.exit(f"GET /v2/account: HTTP {code}" if code else "urllib.error.URLError: <urlopen error reset>")
    if code:
        failed = "failed" if command == "network-status" else "refused"
        print(json.dumps(dict(outcome=dict(status=failed, http_status=code, error=dict(code=f"HTTP {code}", message="")))))
    sys.exit("the connection broke")
print(out)
"""

    # The clock of the tool moves only while it sleeps; the chain has the same time.
    CLOCK = {"clock": "1800000000\n",
             "bin/sleep": '#!/bin/sh\nread -r now <"$DOUBLE/clock"\necho $((now + $1)) >"$DOUBLE/clock"\n',
             "bin/date": '#!/bin/sh\nread -r now <"$DOUBLE/clock"\ncase $1 in *3N) echo "${now}000" ;; *) echo "$now" ;; esac\n',
             "bin/curl": """#!/bin/sh
read -r now <"$DOUBLE/clock"
case "$*" in *"$DEAD/graphql"*) exit 7 ;; *"$BEHIND/graphql"*) now=1800000000 ;; esac
echo '{"data":{"blockchain":{"blocks":{"edges":[{"node":{"gen_utime":'"$now"'}}]}}}}'
"""}

    def test_the_least_amount_pays_the_init_of_the_wallet(self):
        least = init_funding()
        for amount, refused in ((least - 1, True), (least, False)):
            with self.subTest(amount), tempfile.TemporaryDirectory() as directory:
                ended = subprocess.run(wallet_command(HERE / "create_wallet.sh", Path(directory) / "work"), text=True, capture_output=True,
                                       env=dict(PATH=os.environ["PATH"], AVM_SDK=directory, SHELL_AMOUNT=str(amount)))
                self.assertEqual(ended.returncode, 1)
                self.assertEqual(f"SHELL_AMOUNT must be at least {least}" in ended.stderr, refused, ended.stderr)
                self.assertEqual("is not an AVM SDK bundle" in ended.stderr, not refused, ended.stderr)

    def test_a_wallet_is_made_whichever_request_has_no_answer(self):
        first = json.loads((HERE / "contracts.json").read_text())["block_managers"][0]

        def drive(at, kind, long=1, dead="none", behind="none"):
            with tempfile.TemporaryDirectory() as directory:
                sdk = Path(directory)
                for name, text in {"bin/avm-local-stand": f"#!/bin/sh\nexec '{sys.executable}' -I \"$DOUBLE/network.py\" \"$@\"\n",
                                   "bin/avm-contract-build": "#!/bin/sh\n", **self.CLOCK,
                                   "network.py": self.NETWORK, "profiles/wasmtime-release-profile.v1": "x",
                                   "examples/wallet/shellnet_read.py": self.NETWORK}.items():
                    (sdk / name).parent.mkdir(parents=True, exist_ok=True)
                    (sdk / name).write_text(text)
                    (sdk / name).chmod(0o755)
                done = subprocess.run(wallet_command(wallet_script(sdk), sdk / "work"),
                                      env=dict(PATH=os.environ["PATH"], AVM_SDK=directory, DOUBLE=directory, WALLET_CODE=wallet_code(), ENTRY=json.dumps(wallet_entry()),
                                               AT=str(at), KIND=kind, LONG=str(long), DEAD=dead, BEHIND=behind,
                                               LEAST=str(init_funding())),
                                      capture_output=True, text=True, timeout=60)
                state = json.loads((sdk / "state").read_text())
                return done.returncode, "state active" in done.stdout, state["mints"], state["asked"], done.stderr
        requests = drive(0, "front")[3]
        self.assertEqual(requests, 5)
        cases = [(at, kind) for at in range(1, requests + 1) for kind in ("front", "limit", "broken", "late")]
        # The node queues the mint or the deploy and never says what became of it.
        cases += [(at, kind) for at in (2, 4) for kind in ("dropped", "forgotten")]
        # The first Block Manager is dead or stopped at an old block from the start.
        cases += [(at, kind, 1, *state) for at, kind in ((0, "front"), (2, "forgotten"), (2, "dropped"), (4, "forgotten"))
                  for state in ((first, "none"), ("none", first))]
        with ThreadPoolExecutor(8) as pool:
            for case, row in zip([*cases, "outage"], pool.map(lambda c: drive(*c), [*cases, (2, "broken", 40)])):
                with self.subTest(case=case):
                    self.assertEqual(row[:3], (0, True, 1), row[4])

    def test_requests_above_the_limit_are_repeated(self):
        limit = dict(http_status=429, message_hash="ab" * 32, url="https://node/v2/avm/messages", error={})
        sends = [dict(limit, status="refused"), dict(limit, status="failed"), dict(status="consumed"),
                 dict(limit, status="refused"), dict(status="consumed")]
        limited = "GET /v2/account: HTTP 429: b''"
        accounts = [limited, limited.replace("429", "502"), '{"state":"absent"}', limited, '{"state":"uninit","balances":{"2":"200000000000"}}',
                    limited, '{"state":"active","code_hash":"cc","balances":{"2":"1"}}']
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory)
            for name, text in {"bin/avm-local-stand": self.STAND, "bin/avm-contract-build": "#!/bin/sh\n",
                               **self.CLOCK, "profiles/wasmtime-release-profile.v1": "x",
                               "examples/wallet/shellnet_read.py": self.READER,
                               "answers": "".join(json.dumps(dict(outcome=row)) + "\n" for row in sends),
                               "accounts": "\n".join(accounts)}.items():
                (sdk / name).parent.mkdir(parents=True, exist_ok=True)
                (sdk / name).write_text(text)
                (sdk / name).chmod(0o755)
            done = subprocess.run(wallet_command(wallet_script(sdk), sdk / "work"),
                                  env=dict(PATH=os.environ["PATH"], AVM_SDK=directory, DOUBLE=directory, WALLET_CODE=wallet_code(), ENTRY=json.dumps(wallet_entry()),
                                           DEAD="none", BEHIND="none"),
                                  capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("state active", done.stdout)
            mint, again, asked, deploy, last = (sdk / "calls").read_text().splitlines()
        self.assertEqual(mint.replace("shellnet-0.", "shellnet-1."), again)
        self.assertIn("shellnet-0.", mint)
        self.assertIn(" --nonce ", mint)
        self.assertEqual(json.loads(mint.split("--args-json ")[1].split(" --")[0])["amount"], 200_000_000_000)
        self.assertEqual(asked, "network-status --endpoint https://node --message-hash " + "ab" * 32)
        self.assertTrue(deploy.startswith("network-deploy ") and deploy.replace("shellnet-0.", "shellnet-1.") == last)


class OrderMiner(unittest.TestCase):
    WALLET, OTHER = f"{ACCOUNT}:{ACCOUNT}", f"{CODE}:{CODE}"

    # An address field has the form `<dapp>:<account>`.
    ORDERS, VERIFIER, STORE = (f"{ACCOUNT}:{byte * 32}" for byte in ("c1", "c2", "c3"))
    OLD, NEW = "e1" * 32, "e2" * 32
    # T 22.6: the vector of crates/tee-seller/src/address.rs, sealed to the key of RFC 8032 section 7.1, TEST 1.
    SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    SEALED = ("0f610df439a18a9d53cfb463d2570b743bef3a9e98b94cc748cf1061e4ddef76"
              "80d6901fef8de1f3797d57d5068f061bde1eff2f43cf4cfa3aba3e250fb6df6baf84")
    SEALED_FOR = ":".join(["43" * 32] * 2)

    def event(self, name, wallet=WALLET, **fields):
        return 0, name, dict(fields, wallet=wallet.replace(":", ""))

    def failed(self, order, code, wallet=WALLET):
        return self.event("deploy.result", wallet, order=str(order), kind="1", step="1", attempt="1",
                          code=code.encode().ljust(32, b"\0").hex())

    def admitted(self, release, platform="snp"):
        return 0, "tee.release.admitted", dict(release_id=release, platform=platform.encode().hex())

    def retiring(self, release, at):
        return 0, "tee.release.retiring", dict(release_id=release, retire_at=str(int(at)))

    def program(self, chain, *options, came=(), wallet=WALLET):
        """The words of the program and its calls, on the events of `chain` by account, None without an answer. A call adds
        the events `came`, where the nonce None is the one of the call; what the program would wait for never comes."""
        chain, calls = {self.STORE: [self.admitted(self.NEW)], **chain}, []
        chain[wallet] = [self.event("avm.account.init", wallet), *chain.get(wallet, [])]

        def events(servers, address, since, name=None, until=0, strict=False):
            listed = chain.get(address, [])
            return ([], [("", "~")]) if listed is None else (
                [event for event in listed if name in (None, event[1]) and event[0] >= since], [])

        def call(command, **_):
            self.assertEqual(command[command.index("--fuel-fee-shells") + 1], "2000000000")
            calls.append(bytes.fromhex(json.loads(command[command.index("--args-json") + 1])[2:]))
            nonce = str(command[-1])
            for address, (_, name, fields) in [(wallet, self.event("tee.wallet.sent", wallet, nonce=nonce)), *came]:
                fields = dict(fields, nonce=nonce) if fields.get("nonce", "") is None else fields
                chain[address] = [*chain.get(address, []), (int(nonce) // 1000, name, fields)]
            return mock.Mock(returncode=0, stdout=b'{"outcome":{"status":"consumed"}}')

        printed = io.StringIO()
        with tempfile.TemporaryDirectory() as work, mock.patch.dict(order_miner.os.environ, AVM_SDK=work), \
                mock.patch.object(order_miner, "events", events), \
                mock.patch.object(order_miner.subprocess, "run", side_effect=call), \
                mock.patch.object(order_miner.time, "sleep", side_effect=SystemExit("it waits")), \
                mock.patch.object(order_miner, "HERE", Path(work)), \
                mock.patch.object(order_miner.sys, "argv", ["order", *options, work]), contextlib.redirect_stdout(printed):
            authority = self.current_registration(Path(work), wallet)
            chain[wallet].append((0, "tee.wallet.operational_key", authority))
            (Path(work) / "contracts.json").write_text(json.dumps(dict(nodes=["node"], block_managers=["api"], market=[
                dict(name="order contract", address=self.ORDERS), dict(name="Nitro verifier", address=self.VERIFIER),
                dict(name="code store", address=self.STORE)])))
            try:
                order_miner.main()
            except SystemExit as ended:
                print(ended)
            self.settled = order_miner.noted(Path(work)).get("settled")
        return printed.getvalue(), calls

    def test_the_reserve_follows_the_admissions_of_the_order_contract(self):
        row = self.event("tee.daughter_order.admitted")
        init = [self.event("avm.account.init")], []
        replies = [([], [("", "~")]), init, ([], [("3", "7")]), init, ([], []), init, ([row] * 333, []), init, ([row] * 1000, [])]
        with mock.patch.object(order_miner, "events", side_effect=replies) as seen, \
                mock.patch.object(order_miner.time, "sleep"), mock.patch("builtins.print"):
            for shell in (120, 120, 320):
                self.assertEqual(order_miner.machine_fuel(["manager"], self.ORDERS), shell * 10**9)
        self.assertEqual(seen.call_count, 9)

    def test_a_gap_before_the_init_of_an_account_holds_nothing_back(self):
        def events(servers, address, since, name=None, until=0, strict=False):
            rows = [(50, "avm.account.init", {}), (60, "tee.wallet.sent", {"nonce": "7"}), (60, *self.admitted(self.NEW)[1:])]
            return [row for row in rows if row[0] >= since and row[1] == name], [("", "40")] if since < 40 else []
        with mock.patch.object(order_miner, "events", events), \
                mock.patch.object(order_miner.time, "sleep", side_effect=AssertionError("it waits")):
            self.assertEqual(order_miner.machine_fuel(["manager"], self.ORDERS), 120 * 10**9)
            self.assertEqual(order_miner.overtaken(["manager"], self.WALLET, 6), 7)
            self.assertEqual(order_miner.miner_release(["manager"], self.STORE), self.NEW)

    def current_registration(self, work, wallet):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(self.SEED)).public_key().public_bytes_raw().hex()
        identity = "77" * 32
        (work / "quote.json").write_text(json.dumps(dict(address=wallet, wallet_id=identity)))
        (work / "wallet.key").write_text(self.SEED)
        (work / (key + ".key")).write_text(self.SEED)
        return dict(wallet_id=identity, generation="1", operational_key=key)

    def test_working_key_clear_and_replacement_leave_the_order_key_readable(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            seed = bytes(range(32))
            key = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw().hex()
            identity = "77" * 32
            (work / "wallet.key").write_text(seed.hex())
            (work / "quote.json").write_text(json.dumps(dict(address=self.WALLET, wallet_id=identity)))
            def row(generation, public):
                return 1, "tee.wallet.operational_key", dict(wallet_id=identity, generation=str(generation),
                                                          operational_key=public)
            history = [row(3, key), row(2, "00"*32)]
            def events(servers, address, since, name=None, until=0, strict=False):
                rows = [(1, name, {})] if name == "avm.account.init" else history
                return rows, [] if since else [("", "1")]  # no Block Manager keeps the start of the network
            with mock.patch.object(order_miner, "events", events):
                saved = order_miner.order_signer(["reader"], work, self.WALLET)
                self.assertEqual(saved.name, key + ".key")
                history.append(row(4, "00"*32))
                self.assertIsInstance(order_miner.order_signer(["reader"], work, self.WALLET), order_miner.Unknown)
                (work / "wallet.key").write_text("55"*32)
                self.assertEqual(saved.read_text(), seed.hex())
                self.assertIsInstance(order_miner.order_signer(["reader"], work, self.WALLET), order_miner.Unknown)

    def test_call_names_the_order_contract_the_price_and_the_release(self):
        call = order_miner.order_call(self.OTHER, "ef" * 32)
        order = b'{"provider":1,"release_id":"' + b"ef" * 32 + b'"}'
        self.assertEqual(call[:72], bytes.fromhex(CODE * 2) + order_miner.ORDER_METHOD.to_bytes(8, "little"))
        self.assertEqual(call[72:96], b"\x01\0\0\0\x02\0\0\0" + (5_000_000).to_bytes(16, "little"))
        self.assertEqual(call[96:112], (120_000_000_000).to_bytes(16, "little"))
        self.assertEqual(call[112:], order_miner.sized(order_miner.sized(order)))
        other = order_miner.order_call(self.OTHER, "ef" * 32, 100, 7)
        self.assertEqual(other[80:96], (7).to_bytes(16, "little"))
        self.assertEqual(other[112:], order_miner.sized(order_miner.sized(order.replace(b":1,", b":100,"))))

    def test_only_the_wallet_s_own_new_order_counts(self):
        listed = [self.event("deploy.order", order="1"), self.event("deploy.order", self.OTHER, order="2"),
                  self.event("miner.order.hosting")]
        self.assertEqual(order_miner.orders(listed, self.WALLET), [(1, 0)])

    def test_a_restored_order_uses_a_new_nonce_only_with_complete_proof(self):
        later = [(11, "tee.wallet.sent", {"nonce": "10001"})]
        for rows, gap, expected in [(later, [], 10002), (later, [("a", "b")], 10000),
                                    (later + [(10, "tee.wallet.sent", {"nonce": "10000"})], [], 10000)]:
            with tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner, "events", return_value=(rows, gap)), \
                    mock.patch.object(order_miner.time, "time_ns", return_value=10_000_000_000), \
                    mock.patch("builtins.print"), mock.patch.object(order_miner.subprocess, "run") as run:
                path = Path(work)
                order_miner.keep(path, nonce=10000)

                def accept(command, **_):
                    self.assertEqual(order_miner.noted(path)["nonce"], expected)
                    self.assertEqual(int(command[-1]), expected)
                    return mock.Mock(stdout=b'{"outcome":{"status":"consumed"}}')

                run.side_effect = accept
                self.assertEqual(order_miner.send_order(["node"], path, ["stand"], self.WALLET, ["node"]), expected)
                run.assert_called_once()

    @mock.patch.object(order_miner, "events", return_value=([], []))
    def test_a_lost_order_answer_then_expiry_checks_the_original_nonce(self, _history):
        expired = mock.Mock(stdout=b'{"outcome":{"status":"refused","error":{"code":"INVALID_MESSAGE","message":"MessageExpired"}}}')
        with tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner, "ran", return_value=True) as seen, \
                mock.patch.object(order_miner.time, "sleep") as pause, mock.patch("builtins.print"), \
                mock.patch.object(order_miner.subprocess, "run", side_effect=[mock.Mock(stdout=b""), expired]) as run:
            order_miner.send_order("api", Path(work), ["stand", "network-call"], self.WALLET, ["first", "second"])
        first, second = [call.args[0] for call in run.call_args_list]
        self.assertEqual(first[4:], second[4:])
        seen.assert_called_once_with("api", self.WALLET, int(first[-1]), Path(work))
        pause.assert_not_called()

    @mock.patch.object(order_miner, "events", return_value=([], []))
    def test_next_node_gets_the_same_order(self, _history):
        taken = mock.Mock(stdout=b'{"outcome":{"status":"consumed"}}')
        for body in (b"", b'{"outcome":{"status":"refused","http_status":502}}'):
            with tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner.time, "sleep") as pause, \
                    mock.patch.object(order_miner.subprocess, "run", side_effect=[mock.Mock(stdout=body), taken]) as run:
                order_miner.send_order("api", Path(work), ["stand", "network-call"], self.WALLET)
            first, last = (call.args[0] for call in run.call_args_list)
            self.assertNotEqual(first[3], last[3])
            self.assertEqual(first[4:], last[4:])
            pause.assert_not_called()

    def test_an_order_above_the_limit_goes_again_with_its_nonce(self):
        limit = mock.Mock(returncode=2, stdout=json.dumps(dict(outcome=dict(
            status="refused", http_status=429, error=dict(code="HTTP 429", message="")))).encode())
        taken = mock.Mock(returncode=0, stdout=b'{"outcome":{"status":"consumed"}}')
        with tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner.time, "sleep") as pause, \
                mock.patch.object(order_miner.subprocess, "run", side_effect=[limit, limit, taken]) as run:
            order_miner.send_order("api", Path(work), ["stand"], self.WALLET, ["node"])
        first, second, third = (call.args[0] for call in run.call_args_list)
        self.assertEqual(first[-2], "--nonce")
        self.assertTrue(first == second == third)
        self.assertEqual(pause.call_count, 2)

    def test_a_refused_status_read_asks_for_the_status_only(self):
        def outcome(code, **fields):
            fields = dict(message_hash="ab" * 32, url="https://node/v2/avm/messages", **fields)
            return mock.Mock(returncode=code, stdout=json.dumps(dict(outcome=fields)).encode())
        limit = outcome(2, status="failed", http_status=429, error=dict(code="HTTP 429", message=""))
        front = outcome(2, status="failed", http_status=502, error=dict(code="HTTP 502", message=""))
        answers = [limit, front, outcome(0, status="queued", http_status=200),
                   outcome(0, status="consumed", http_status=200)]
        with mock.patch.object(order_miner, "events", return_value=([], [])), \
                tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner.time, "sleep"), \
                mock.patch.object(order_miner.subprocess, "run", side_effect=answers) as run:
            order_miner.send_order("api", Path(work), ["stand", "network-call"], self.WALLET)
        sent, *asked = (call.args[0] for call in run.call_args_list)
        self.assertEqual(sent[1], "network-call")
        self.assertEqual(asked, [["stand", "network-status", "--endpoint", "https://node",
                                  "--message-hash", "ab" * 32]] * 3)

    def test_an_open_silent_server_does_not_hold_a_fresh_read(self):
        import threading

        release = threading.Event()

        def answer(request):
            if request.full_url.startswith("https://a/"):
                if threading.current_thread() is threading.main_thread():
                    self.fail("the silent request holds the reader")
                release.wait()
                return io.BytesIO(b"{}")
            rows = dict(blocks=dict(edges=[dict(node=dict(height=3, gen_utime=9))]),
                        avm_events=dict(edges=[], gaps=[], pageInfo=dict(hasNextPage=False)))
            return io.BytesIO(json.dumps(dict(data=dict(blockchain=rows))).encode())

        with mock.patch.object(order_miner.urllib.request, "urlopen", answer):
            try:
                servers = ["https://a", "https://b"]
                self.assertEqual(order_miner.newest(servers), (3, 9))
                self.assertEqual(order_miner.events(servers, self.WALLET, 0), ([], []))
            finally:
                release.set()

    def test_a_server_above_the_limit_is_asked_again_after_its_pause(self):
        def empty():
            return io.BytesIO(json.dumps(dict(data=dict(blockchain=dict(
                blocks=dict(edges=[dict(node=dict(gen_utime=5))]),
                avm_events=dict(edges=[], gaps=[], pageInfo=dict(endCursor=None, hasNextPage=False)))))).encode())
        clock = mock.Mock(time_ns=lambda: now)
        with mock.patch.object(order_miner, "time", clock), mock.patch.object(order_miner, "paused", {}), \
                mock.patch.object(order_miner.urllib.request, "urlopen", side_effect=[limited("2"), empty(), empty(), empty()]) as asked:
            for now, servers in ((0, ["b"]), (1_999_999_999, ["b"]), (2_000_000_000, ["a"])):
                self.assertEqual(order_miner.events(["https://a", "https://b"], self.WALLET, 0), ([], []))
                self.assertEqual(asked.call_args.args[0].full_url, f"https://{servers[0]}/graphql")
        self.assertEqual([call.args[0].full_url for call in asked.call_args_list],
                         [f"{server}/graphql" for server in ("https://a", "https://b", "https://b", "https://a")])

    def test_settle_cannot_close_a_later_order(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            order_miner.keep(folder, nonce=7)
            order_miner.keep(folder, nonce=8)
            order_miner.settle(folder, 7)
            self.assertEqual(order_miner.noted(folder), {"nonce": 8})
            order_miner.settle(folder, 8)
            self.assertTrue(order_miner.noted(folder)["settled"])

    @mock.patch.object(order_miner, "events", return_value=([], []))
    def test_only_a_proven_refusal_retries_an_order(self, _history):
        def answer(status, code=None):
            error = dict(code=code, message="NonceReplay") if code else None
            return mock.Mock(stdout=json.dumps(dict(outcome=dict(status=status, error=error))).encode(), returncode=0)
        with tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner.time, "sleep"), \
                mock.patch.object(order_miner, "newest", side_effect=[(1, 50), (1, 50), (2, 51)]), \
                mock.patch.object(order_miner.subprocess, "run", side_effect=[answer("refused", "INVALID_MESSAGE"), answer("consumed")]) as run:
            order_miner.send_order("api", Path(work), ["stand"], self.WALLET, ["node"])
            self.assertEqual(run.call_count, 2)
            self.assertGreaterEqual(int(run.call_args.args[0][-1]), 51000)
            self.assertEqual(order_miner.newest.call_count, 3)
            order_miner.settle(Path(work), order_miner.noted(Path(work))["nonce"])
            # An unknown outcome sends the same nonce again, which runs at most once.
            for status in ("not_final", "lost", "failed"):
                with mock.patch.object(order_miner.subprocess, "run", side_effect=[answer(status), answer("consumed")]) as submit, \
                        mock.patch("builtins.print"):
                    order_miner.send_order("api", Path(work), ["stand"], self.WALLET, ["node"])
                first, second = submit.call_args_list
                self.assertEqual(first, second)
                order_miner.settle(Path(work), order_miner.noted(Path(work))["nonce"])
            for status, code, reason in (("refused", "INVALID_MESSAGE", "cannot pay the external: InsufficientBalance"),
                                         ("failed", "MESSAGE_REJECTED", "AccountKeyNotAllowed")):
                refusal = mock.Mock(stdout=json.dumps(dict(outcome=dict(status=status, error=dict(
                    code=code, message=reason)))).encode(), returncode=1)
                with mock.patch.object(order_miner.subprocess, "run", return_value=refusal) as submit, \
                        self.assertRaisesRegex(SystemExit, reason):
                    order_miner.send_order("api", Path(work), ["stand"], self.WALLET, ["node"])
                submit.assert_called_once()

    @mock.patch.object(order_miner, "events", return_value=([], []))
    def test_an_answer_that_is_not_the_node_s_never_refuses_an_order(self, _history):
        def answer(status, http, code, message):
            return mock.Mock(returncode=1, stdout=json.dumps(dict(outcome=dict(
                status=status, http_status=http, error=dict(code=code, message=message)))).encode())
        taken = mock.Mock(returncode=0, stdout=b'{"outcome":{"status":"consumed"}}')
        for unknown in (answer("refused", 403, "HTTP 403", "Forbidden"), answer("failed", 408, "HTTP 408", "Timeout"),
                        answer("refused", 200, "QUEUE_OVERFLOW", "the queue is full"),
                        answer("refused", 200, "WRONG_PRODUCER", "another node"),
                        answer("not_final", 200, "NOT_FINAL", "not final")):
            with self.subTest(unknown=unknown.stdout), tempfile.TemporaryDirectory() as work, \
                    mock.patch.object(order_miner.time, "sleep"), mock.patch("builtins.print"), \
                    mock.patch.object(order_miner.subprocess, "run", side_effect=[unknown, taken]) as run:
                order_miner.send_order("api", Path(work), ["stand"], self.WALLET, ["node"])
                first, second = run.call_args_list
                self.assertEqual(first, second)

    def drive(self, work, at=0, kind=None, long=1, dead=0, first_dead=False, waits=False, common=0, prior=None, hole=False):
        """One order from the start to the machine's address; request `at` and the `long` ones from it have no answer.
        With `dead` the first Block Manager has a gap in the wallet's events and the other answers only after that time;
        with `first_dead` the first one never answers; with `common` both have the gap until that time. 60 events of others follow each event.
        `prior` is an order.json with whether its order ran, and the seconds since then. With `hole` both have for ever
        the same gap between the first two orders."""
        wallet, contract, verifier = self.SEALED_FOR, self.ORDERS, self.VERIFIER
        world = dict(now=1_800_000_000.0, asked=0, orders=[], log=[], lost=None)
        own, address = wallet.replace(":", ""), self.SEALED

        def emit(source, name, **fields):
            world["log"].append((int(world["now"]), source, name, fields))

        def order(nonce):
            world["orders"].append(nonce)
            number = str(len(world["orders"]))
            emit(wallet, "tee.wallet.sent", nonce=str(nonce), to=contract)
            emit(contract, "deploy.order", order=number, wallet=own)
            emit(verifier, "deploy.success", order=number, wallet=own, address=address)
            for other in range(60):
                emit(wallet, "tee.received", value="1")
                emit(contract, "deploy.order", order=str(100 + other), wallet=CODE * 2)
                emit(verifier, "deploy.success", order=str(100 + other), wallet=CODE * 2, address=address)
        emit(wallet, "avm.account.init")
        emit(wallet, "tee.wallet.operational_key", **self.current_registration(work, wallet))
        emit(self.STORE, "tee.release.admitted", release_id=self.NEW, platform=b"snp".hex())
        if waits:
            order(1)
            if common:
                order(2)
            world["now"] += 3_000_000
        (work / "order.json").unlink(missing_ok=True)
        if prior:
            if prior[0]:
                record = json.loads(prior[0])
                record["signer"] = self.current_registration(work, wallet)["operational_key"]
                (work / "order.json").write_text(json.dumps(record))
            else:
                (work / "order.json").write_text("")
            if prior[1]:
                order(1_800_000_000_000)
            world["now"] += prior[2]
        # The Block Managers lose events once the order is on its way.
        world["lost"] = world["now"] if waits or prior else None

        def refused():
            world["asked"] += 1
            return at <= world["asked"] < at + long

        def urlopen(request):
            first = request.full_url.startswith("https://api/")
            if first and first_dead or not first and world["now"] < 1_800_000_000 + dead:
                raise ConnectionResetError()
            if refused():
                if kind in ("front", "limit"):
                    raise urllib.error.HTTPError("https://api", dict(front=502, limit=429)[kind], "", {}, None)
                if kind == "cut":
                    return io.BytesIO(b'{"da')
                raise http.client.IncompleteRead(b"") if kind == "late" else ConnectionResetError()
            query = json.loads(request.data)
            now = int(world["now"])
            rows = dict(blocks=dict(edges=[dict(node=dict(height=now, gen_utime=now))]))
            if "avm_events" in query["query"]:
                asked = query["variables"]
                source = f"{asked['dapp']}:{asked['account']}"
                since = re.search(r"time_from: (\d+)", query["query"])
                found = [(f"{place:05}", time, name, fields)
                         for place, (time, account, name, fields) in enumerate(world["log"])
                         if account == source and time >= int(since[1] if since else 0)
                         and asked.get("name") in (None, name) and f"{place:05}" > (asked.get("after") or "")]
                lost = world["lost"]
                lacks = lost is not None and world["now"] < lost + common and source == (contract if waits else wallet)
                gap = lost is not None and dead and first and source == wallet or lacks
                # The older order of the wallet is not in the gap.
                found = [row for row in found if not lacks or waits and row[3].get("order") != "2"]
                # Pages of 25 rows.
                more, found = len(found) > 25, found[-50:] if "last: 50" in query["query"] else found[:25]
                rows["avm_events"] = dict(edges=[dict(node=dict(chain_order=place, time=str(time), event_name=name, fields=[
                    dict(name=k, value=v) for k, v in fields.items()])) for place, time, name, fields in found if waits or not gap],
                    pageInfo=dict(endCursor=found[-1][0] if found else None, hasNextPage=more),
                    gaps=[dict(after_chain_order="1", before_chain_order="2")]
                    if gap or hole and int(since[1]) <= 1_800_000_000 else [])
            return io.BytesIO(json.dumps(dict(data=dict(blockchain=rows))).encode())

        def run(args, **_):
            if args[1] == "network-status":
                return mock.Mock(returncode=2, stdout=json.dumps(dict(outcome=dict(
                    status="failed", http_status=404, error=dict(code="HTTP 404", message="")))).encode())
            world["lost"] = world["lost"] or world["now"]
            lost = refused()
            if lost and kind in ("dropped", "forgotten"):
                if kind == "forgotten":
                    order(int(args[-1]))
                return mock.Mock(returncode=0, stdout=json.dumps(dict(outcome=dict(
                    status="queued", http_status=202, message_hash="ab" * 32,
                    url="https://node/v2/avm/messages"))).encode())
            if not lost or kind == "late":
                nonce = int(args[-1])
                late = nonce // 1000 + order_miner.MESSAGE_LIFE_S < world["now"]
                if nonce in world["orders"] or late:
                    outcome = dict(status="refused", http_status=400, error=dict(
                        code="INVALID_MESSAGE", message="MessageExpired" if late else "NonceReplay"))
                else:
                    order(nonce)
                    outcome = dict(status="consumed", http_status=200)
            if lost:
                code = dict(front=502, limit=429).get(kind)
                outcome = code and dict(status="refused", http_status=code, error=dict(code=f"HTTP {code}", message="x"))
            return mock.Mock(returncode=0, stdout=json.dumps(dict(outcome=outcome)).encode() if outcome else b"")

        def sleep(seconds):
            world["now"] += seconds
        clock = mock.Mock(sleep=sleep, time_ns=lambda: int(world["now"] * 1e9), strftime=lambda *_: "now")
        with mock.patch.object(order_miner, "time", clock), mock.patch.object(order_miner.urllib.request, "urlopen", urlopen), \
                mock.patch.object(order_miner.subprocess, "run", run), mock.patch.object(order_miner, "HERE", work), \
                mock.patch.object(order_miner, "quiet", set()), mock.patch.dict(order_miner.os.environ, AVM_SDK="sdk"), \
                mock.patch.object(order_miner.sys, "argv", ["order", *["--wait"] * waits, str(work)]), mock.patch("builtins.print") as shown:
            order_miner.main()
        self.shown = "\n".join(call.args[-1] for call in shown.call_args_list)
        return len(world["orders"]), shown.call_args.args[0], world["asked"]

    def test_one_order_is_paid_whichever_request_has_no_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            self.current_registration(work, self.SEALED_FOR)
            (work / "contracts.json").write_text(json.dumps(dict(nodes=["https://first", "https://second"], api="https://api",
                                                                 block_managers=["https://api", "https://other"], market=[
                dict(name="order contract", address=self.ORDERS), dict(name="Nitro verifier", address=self.VERIFIER),
                dict(name="code store", address=self.STORE)])))
            place = "https://203.0.113.7:40123"
            paid = (1, f"order 1 is deployed: {place}")
            sent = 5  # The Init of the wallet, its orders and two names of the code store are read before the send.
            orders, line, requests = self.drive(work)
            self.assertIn("installation starts immediately on a free machine", self.shown)
            self.assertEqual((orders, line), paid)
            for at in range(1, requests + 1):
                for kind in ("front", "limit", "broken", "cut", "late", "dropped", "forgotten"):
                    for long in (1, 1200):
                        with self.subTest(at=at, kind=kind, long=long):
                            self.assertEqual(self.drive(work, at, kind, long)[:2], paid)
            # The one Block Manager that answers lacks events: whether the order ran shows only the other.
            for kind in ("forgotten", "dropped"):
                with self.subTest(missing=kind):
                    self.assertEqual(self.drive(work, sent, kind, dead=5000)[:2], paid)
            # Both lack the same events for a long time.
            for kind in ("forgotten", "dropped"):
                with self.subTest(common=kind):
                    self.assertEqual(self.drive(work, sent, kind, common=5000)[:2], paid)
            # An older order is not shown as the last one while the last one can be in what both lack.
            self.assertEqual(self.drive(work, waits=True, common=5000)[:2], (2, f"order 2 is deployed: {place}"))
            self.assertRegex(self.shown, "not known which order .* the last one that is seen is 1: .* from 1 to 2 .*Do not place a second order")
            self.assertNotIn("order 1 is open", self.shown)
            # A new start goes on with the order whose outcome is not known, whether it ran or not.
            noted = json.dumps(dict(nonce=1_800_000_000_000))
            for runs in (True, False):
                for age in (10, 1000):
                    for lacks in (0, 5000):
                        with self.subTest(runs=runs, age=age, lacks=lacks):
                            self.assertEqual(self.drive(work, prior=(noted, runs, age), common=lacks)[:2], paid)
                            self.assertIn("goes on with it and sends no new one", self.shown)
            self.assertTrue(json.loads((work / "order.json").read_text())["settled"])
            for runs in (True, False):
                with self.subTest(waits_for_the_unknown=runs):
                    number = 1 + runs
                    self.assertEqual(self.drive(work, waits=True, prior=(noted, runs, 10))[:2],
                                     (number, f"order {number} is deployed: {place}"))
            self.assertEqual(self.drive(work, waits=True, prior=("", False, 10))[:2], paid)
            # A file without a nonce tells nothing about its order.
            for text in ("", '{"outcome":{"status":"consumed"}}',
                         '{"outcome":{"status":"refused","error":{"code":"INVALID_MESSAGE","message":"NonceReplay"}}}'):
                with self.subTest(unnamed=text), self.assertRaisesRegex(SystemExit, "once you know what became of this order"):
                    self.drive(work, prior=(text, True, 10))
            known = json.dumps(dict(nonce=1_800_000_000_000, settled=True))
            self.assertEqual(self.drive(work, prior=(known, True, 10))[0], 2)
            # The wait for a known order needs no whole history since the wallet's Init: here it is never whole.
            self.assertEqual(self.drive(work, waits=True, prior=(known, True, 10), hole=True)[:2],
                             (2, f"order 2 is deployed: {place}"))
            # Two programs in one directory.
            order_miner.settle(work, order_miner.noted(work)["nonce"])
            order_miner.settle(work, order_miner.noted(work)["nonce"])
            self.assertTrue(order_miner.noted(work)["settled"])
            # One healthy Block Manager is enough, whatever becomes of the order's message.
            for kind in (None, "forgotten", "dropped"):
                with self.subTest(first_dead=kind):
                    self.assertEqual(self.drive(work, sent if kind else 0, kind, first_dead=True)[:2], paid)
            # Only the wait for an order of long ago.
            for options in ({}, dict(first_dead=True), dict(dead=3_005_000)):
                with self.subTest(waits=options):
                    self.assertEqual(self.drive(work, waits=True, **options)[:2], paid)

    def test_a_missing_part_shows_nothing_about_an_order(self):
        created = 1_800_000_000
        nonce = created * 1000

        def page(*nonces, now=created + 301, more=False, gap=None):
            rows = dict(blocks=dict(edges=[dict(node=dict(gen_utime=str(now)))]), avm_events=dict(
                edges=[dict(node=dict(chain_order=str(n), time="1", event_name="tee.wallet.sent",
                                      fields=[dict(name="nonce", value=str(n))])) for n in nonces],
                pageInfo=dict(endCursor="5", hasNextPage=more),
                gaps=[dict(after_chain_order=gap[0], before_chain_order=gap[1])] if gap else []))
            return io.BytesIO(json.dumps(dict(data=dict(blockchain=rows))).encode())
        # The servers change places in the second round.
        common = [page(gap=gap) for gap in (("1", None), ("0", "2"), ("0", "2"), ("1", None))] + [page()]
        for answers, known in (([page(1, more=True), page(nonce)], True),
                               ([page(1, more=True), page()], False),
                               # A gap at each of them in another place hides nothing.
                               ([page(gap=("1", None)), page(nonce, gap=(None, "1"))], True),
                               ([page(gap=("1", None)), page(gap=(None, "1"))], False),
                               # What both lack can hold the send, however often they are asked.
                               (common, False),
                               ([page(gap=("1", None)) for _ in range(6)] + [page(nonce)], True),
                               # The message can still run, or the part is missing: the next round decides.
                               ([page(now=created + 300), OSError(), page(nonce)], True),
                               ([page(gap=("1", None)), OSError(), page(gap=("1", None)), page(nonce)], True),
                               ([page(1, more=True, gap=("1", None)), page(), OSError(), page(gap=("1", None)), page()], False)):
            with mock.patch.object(order_miner.urllib.request, "urlopen", side_effect=answers) as asked, \
                    mock.patch.object(order_miner.time, "sleep"), mock.patch("builtins.print") as shown, \
                    mock.patch.object(order_miner, "quiet", set()):
                self.assertEqual(order_miner.ran(["https://a", "https://b"], self.WALLET, nonce, Path("work")), known)
            self.assertEqual(asked.call_count, len(answers))
            told = [call.args[0] for call in shown.call_args_list if "Do not place a second order" in call.args[0]]
            # A wait names what is missing and the file, each reason once.
            self.assertEqual(bool(told), len(answers) > 2)
            self.assertEqual(len(told), len(set(told)))
            self.assertTrue(all("work/order.json" in text for text in told))
            if answers == common:
                self.assertIn("the events from 1 to 2 (chain_order)", told[-1])

    def test_a_failed_attempt_is_not_the_answer(self):
        code = b"hosting_refused".ljust(32, b"\0").hex()
        failed = self.event("deploy.result", order="3", kind="1", step="2", attempt="1", code=code)
        address = "0f" * 66
        foreign = self.event("deploy.success", self.OTHER, order="3", address=address)
        text = ["attempt 1 failed at step 2: hosting_refused"]
        self.assertEqual(order_miner.answers([failed, foreign], self.WALLET, 3), (None, text))
        done = self.event("deploy.success", order="3", address=address)
        result = self.event("deploy.result", order="3", kind="0", step="4", attempt="2", code="00" * 32)
        self.assertEqual(order_miner.answers([failed, result, done], self.WALLET, 3), (b"\x0f" * 66, text))

    def test_the_wallet_s_key_alone_opens_the_address(self):
        seed, sealed, wallet = bytes.fromhex(self.SEED), bytes.fromhex(self.SEALED), self.SEALED_FOR
        self.assertEqual(order_miner.machine(sealed, wallet, seed), "203.0.113.7:40123")
        for wrong in ((sealed, self.WALLET, seed), (sealed, wallet, bytes(32)), (sealed[:-1], wallet, seed), (b"", wallet, seed)):
            with self.assertRaises(Exception):
                order_miner.machine(*wrong)

    def test_an_order_out_of_fuel_ends_the_program_after_one_send(self):
        failed = self.event("tee.call.failed", nonce=None, status="31", to=self.ORDERS)
        said, calls = self.program({}, came=[(self.WALLET, failed)])
        self.assertIn(f"release error: miner.order.order ran out of its receiver reserve of {120 * 10**9} SHELL", said)
        self.assertEqual(len(calls), 1)
        self.assertTrue(self.settled)

    def test_a_refused_order_ends_the_program(self):
        old, foreign, new = (self.event("tee.call.failed", nonce=nonce, status=status, to=to) for nonce, status, to in
                             (("5", "1802", self.ORDERS), ("6", "1301", self.OTHER), (None, "1801", self.ORDERS)))
        chain = {self.WALLET: [old]}
        self.assertIn("it waits", self.program(chain, came=[(self.WALLET, foreign)])[0])
        said, _ = self.program(chain, came=[(self.WALLET, foreign), (self.WALLET, new)])
        self.assertIn("refused with the status 1801: the price is too low", said)
        self.assertTrue(self.settled)

    def test_the_order_names_the_last_miner_release_that_the_network_admits(self):
        now, listed = time.time(), [self.admitted(self.OLD), self.admitted(self.NEW), self.admitted("e3" * 32, "nitro")]
        for retiring, expected in (([], self.NEW), ([self.retiring(self.NEW, now + 900)], self.NEW),
                                   ([self.retiring(self.NEW, now - 1)], self.OLD),
                                   ([self.retiring(self.NEW, now + 900), self.retiring(self.NEW, now - 1)], self.OLD)):
            with self.subTest(retiring):
                said, calls = self.program({self.STORE: listed + retiring})
                self.assertEqual([call[112:] for call in calls], [order_miner.order_call(self.ORDERS, expected)[112:]], said)
        for listed in (None, [], [self.admitted("e3" * 32, "nitro")], [self.admitted(self.OLD), self.retiring(self.OLD, now)]):
            with self.subTest(listed):
                said, calls = self.program({self.STORE: listed})
                self.assertEqual(calls, [], "no order without the release from the network")
                self.assertIn("it waits" if listed is None else "admits no miner release", said)

    def test_the_release_alone_is_printed_and_nothing_is_ordered(self):
        for retired, expected in (([], self.NEW), ([order_miner.RELEASE], order_miner.OUTDATED)):
            with self.subTest(retired):
                chain = {self.STORE: [self.admitted(self.NEW)] + [self.retiring(each, time.time() - 1) for each in retired]}
                self.assertEqual(self.program(chain, "--release"), (expected + "\n", []))

    def test_a_program_of_a_retired_release_orders_nothing(self):
        now, own, listed = time.time(), order_miner.RELEASE, [self.admitted(order_miner.RELEASE), self.admitted(self.NEW)]
        self.assertRegex(own, "^[0-9a-f]{64}$")
        for retiring, sent in (([(own, now - 1)], 0), ([(own, now + 900), (own, now - 1)], 0), ([(own, now + 900)], 1),
                               ([(own, now + 1), (own, now + 900)], 1), ([(self.OLD, now - 1)], 1)):
            with self.subTest(retiring):
                said, calls = self.program({self.STORE: listed + [self.retiring(*each) for each in retiring]})
                self.assertEqual(len(calls), sent, said)
                self.assertEqual("update your copy" in said, not sent)

    def test_a_program_of_a_retired_release_still_shows_the_machine_of_an_order(self):
        wallet = self.SEALED_FOR
        chain = {self.ORDERS: [self.event("deploy.order", wallet, order="3")],
                 self.STORE: [self.admitted(self.NEW), self.retiring(order_miner.RELEASE, time.time() - 1)],
                 self.VERIFIER: [self.event("deploy.success", wallet, order="3", address=self.SEALED)]}
        said, calls = self.program(chain, "--wait", wallet=wallet)
        self.assertEqual(calls, [])
        self.assertIn("order 3 is deployed: https://203.0.113.7:40123", said)

    def test_a_wallet_with_an_order_without_a_machine_sends_nothing(self):
        orders = {self.ORDERS: [self.event("deploy.order", order="3"), self.event("deploy.order", self.OTHER, order="4")]}
        for results, reason in (([], "order 3 of this wallet has no machine yet"),
                                ([self.failed(3, "provider_error")], "order 3 of this wallet has no machine yet"),
                                ([self.failed(3, "not_found")], "order 3: the deployment module no longer has"),
                                ([self.event("deploy.success", self.OTHER, order="4", address="00")], "order 3 of"), (None, "it waits")):
            with self.subTest(reason):
                said, calls = self.program({**orders, self.VERIFIER: results})
                self.assertEqual(calls, [])
                self.assertIn(reason, said)
        _, calls = self.program({**orders, self.VERIFIER: [self.event("deploy.success", order="3", address="00")]})
        self.assertEqual(len(calls), 1)

    def test_a_sandbox_order_of_the_wallet_is_no_miner_order(self):
        # The seller wallet pays a Sandbox order too, and its machine is never shown to the seller.
        daughter = [self.event(name, order="7") for name in ("deploy.order", "deploy.daughter.ordered")]
        said, calls = self.program({self.ORDERS: daughter})
        self.assertEqual(len(calls), 1, said)
        first = self.event("deploy.order", self.SEALED_FOR, order="3")
        daughter = [self.event(name, self.SEALED_FOR, order="7") for name in ("deploy.order", "deploy.daughter.ordered")]
        machine = self.event("deploy.success", self.SEALED_FOR, order="3", address=self.SEALED)
        said, _ = self.program({self.ORDERS: [first, *daughter], self.VERIFIER: [machine]}, "--wait", wallet=self.SEALED_FOR)
        self.assertIn("order 3 is deployed: https://203.0.113.7:40123", said)

    def test_an_order_that_the_module_cannot_serve_ends_the_program(self):
        placed = self.event("deploy.order", order="3")
        for code, reason in (("not_found", "make a new wallet with another nonce and work directory"), ("provider_error", "it waits")):
            with self.subTest(code):
                said, calls = self.program({}, came=[(self.ORDERS, placed), (self.VERIFIER, self.failed(3, code))])
                self.assertEqual(len(calls), 1)
                self.assertIn(f"order 3: attempt 1 failed at step 1: {code}", said)
                self.assertIn(reason, said)

    def test_a_later_delivery_of_such_an_order_is_shown(self):
        wallet = self.SEALED_FOR
        chain = {self.ORDERS: [self.event("deploy.order", wallet, order="3")], self.VERIFIER: [
            self.failed(3, "not_found", wallet), self.event("deploy.success", wallet, order="3", address=self.SEALED)]}
        said, calls = self.program(chain, "--wait", wallet=wallet)
        self.assertEqual(calls, [])
        self.assertIn("order 3 is deployed: https://203.0.113.7:40123", said)


if __name__ == "__main__":
    unittest.main()

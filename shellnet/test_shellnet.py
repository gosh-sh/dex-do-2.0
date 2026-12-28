"""Offline tests of the Shellnet tools: python3 -m unittest discover -s shellnet -p 'test_*.py'"""
import base64
import hashlib
import json
import tempfile
import unittest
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

    def test_an_unreadable_book_is_down_even_with_active_accounts_and_nodes(self):
        failed = dict(self.collected(), book=False)
        self.assertFalse(status.healthy(failed))
        self.assertIn("Book proof failed", status.render(failed))

    def test_block_is_replaced_once(self):
        block = status.render(self.collected())
        page = (HERE / "README.md").read_text()
        once = status.replace_block(page, block)
        self.assertEqual(status.replace_block(once, block), once)
        self.assertEqual(once.split(status.BEGIN)[0], page.split(status.BEGIN)[0])
        self.assertEqual(once.split(status.END)[1], page.split(status.END)[1])
        with self.assertRaises(ValueError):
            status.replace_block("no block", block)

    def test_refresh_keeps_an_unchanged_recent_block(self):
        page = (HERE / "README.md").read_text()
        at = lambda when, **changed: status.render({**self.collected(**changed), "checked_at": when})
        saved = status.replace_block(page, at("2026-12-19 01:00 UTC"))
        self.assertTrue(status.current(saved, at("2026-12-19 06:59 UTC")))
        self.assertFalse(status.current(saved, at("2026-12-19 07:00 UTC")))
        self.assertFalse(status.current(saved, at("2026-12-19 01:30 UTC", state="absent")))
        self.assertFalse(status.current(saved, at("2026-12-19 01:30 UTC", node="no answer (HTTP 0)")))
        self.assertFalse(status.current(status.replace_block(page, ""), at("2026-12-19 01:30 UTC")))

    def test_listed_contracts_exist(self):
        listed = json.loads((HERE / "contracts.json").read_text())
        for entry in listed["contracts"]:
            self.assertTrue((HERE.parent / entry["source"]).is_dir(), entry["source"])
            for field in ("account", "package_id", "selected_code_id"):
                self.assertRegex(entry[field], r"\A[0-9a-f]{64}\Z")

    def test_the_release_files_belong_to_the_listed_miner_release(self):
        listed = json.loads((HERE / "contracts.json").read_text())
        network = HERE / "network"
        policy = json.loads((network / "miner-policy.json").read_text())
        self.assertEqual({uki["release_id"] for uki in policy["snp"]["uki"]}, {listed["miner_release"]})
        manifest = json.loads((network / "daughter-manifest.json").read_text())
        self.assertEqual(manifest["launch"]["vlek_miner_release"], listed["miner_release"])
        self.assertEqual(manifest["network_release_sha256"],
                         hashlib.sha256((network / "network-release.json").read_bytes()).hexdigest())


class OrderMiner(unittest.TestCase):
    WALLET, OTHER = f"{ACCOUNT}:{ACCOUNT}", f"{CODE}:{CODE}"

    def event(self, name, wallet=WALLET, **fields):
        return 0, name, dict(fields, wallet=wallet.replace(":", ""))

    def test_call_names_the_order_contract_the_price_and_the_release(self):
        call = order_miner.order_call(self.OTHER, "ef" * 32)
        order = b'{"provider":1,"release_id":"' + b"ef" * 32 + b'"}'
        self.assertEqual(call[:72], bytes.fromhex(CODE * 2) + order_miner.ORDER_METHOD.to_bytes(8, "little"))
        self.assertEqual(call[72:96], b"\x01\0\0\0\x02\0\0\0" + (5_000_000).to_bytes(16, "little"))
        self.assertEqual(call[96:112], (10_000).to_bytes(16, "little"))
        self.assertEqual(call[112:], order_miner.sized(order_miner.sized(order)))
        other = order_miner.order_call(self.OTHER, "ef" * 32, 100, 7)
        self.assertEqual(other[80:96], (7).to_bytes(16, "little"))
        self.assertEqual(other[112:], order_miner.sized(order_miner.sized(order.replace(b":1,", b":100,"))))

    def test_only_the_wallet_s_own_new_order_counts(self):
        listed = [self.event("deploy.order", order="1"), self.event("deploy.order", self.OTHER, order="2"),
                  self.event("miner.order.hosting")]
        self.assertEqual(order_miner.last_order(listed, self.WALLET), 1)
        self.assertIsNone(order_miner.last_order(listed, self.WALLET, 1))
        self.assertIsNone(order_miner.last_order(None, self.WALLET))

    def test_only_a_proven_refusal_retries_an_order(self):
        def answer(status, code=None):
            error = dict(code=code, message="NonceReplay") if code else None
            return mock.Mock(stdout=json.dumps(dict(outcome=dict(status=status, error=error))).encode(), returncode=0)
        with tempfile.TemporaryDirectory() as work, mock.patch.object(order_miner.time, "sleep"), \
                mock.patch.object(order_miner, "newest", side_effect=[(1, 50), (1, 50), (2, 51)]), \
                mock.patch.object(order_miner.subprocess, "run", side_effect=[answer("refused", "INVALID_MESSAGE"), answer("consumed")]) as run:
            order_miner.send_order("api", Path(work), ["stand"])
            self.assertEqual(run.call_count, 2)
            self.assertGreaterEqual(int(run.call_args.args[0][-1]), 51000)
            self.assertEqual(order_miner.newest.call_count, 3)
            for status in ("not_final", "lost", "failed"):
                with mock.patch.object(order_miner.subprocess, "run", return_value=answer(status)) as submit, self.assertRaises(SystemExit):
                    order_miner.send_order("api", Path(work), ["stand"])
                submit.assert_called_once()
            for status, code, reason in (("refused", "INVALID_MESSAGE", "cannot pay the external: InsufficientBalance"),
                                         ("failed", "MESSAGE_REJECTED", "AccountKeyNotAllowed")):
                refusal = mock.Mock(stdout=json.dumps(dict(outcome=dict(status=status, error=dict(
                    code=code, message=reason)))).encode(), returncode=1)
                with mock.patch.object(order_miner.subprocess, "run", return_value=refusal) as submit, \
                        self.assertRaisesRegex(SystemExit, reason):
                    order_miner.send_order("api", Path(work), ["stand"])
                submit.assert_called_once()

    def test_a_failed_attempt_is_not_the_answer(self):
        code = b"hosting_refused".ljust(32, b"\0").hex()
        failed = self.event("deploy.result", order="3", kind="1", step="2", attempt="1", code=code)
        address = b"192.0.2.1".hex()
        foreign = self.event("deploy.success", self.OTHER, order="3", address=address)
        text = ["attempt 1 failed at step 2: hosting_refused"]
        self.assertEqual(order_miner.answers([failed, foreign], self.WALLET, 3), (None, text))
        done = self.event("deploy.success", order="3", address=address)
        result = self.event("deploy.result", order="3", kind="0", step="4", attempt="2", code="00" * 32)
        self.assertEqual(order_miner.answers([failed, result, done], self.WALLET, 3), ("192.0.2.1", text))

    def test_a_refused_order_ends_the_program(self):
        order = f"{ACCOUNT}:{CODE}"  # the form of the live event view
        old, foreign, new = (self.event("tee.call.failed", nonce=nonce, status=status, to=to) for nonce, status, to in
                             (("5", "1802", order), ("6", "1301", f"{CODE}:{CODE}"), ("7", "1801", order)))
        read = iter([[], [old], [], [old], [], [old, foreign], [], [old, foreign, new]])
        sent = mock.Mock(returncode=0, stdout=b'{"outcome":{"status":"consumed"}}')
        with tempfile.TemporaryDirectory() as work, mock.patch.dict(order_miner.os.environ, AVM_SDK=work), \
                mock.patch.object(order_miner, "events", lambda api, address: next(read)), \
                mock.patch.object(order_miner.subprocess, "run", return_value=sent), \
                mock.patch.object(order_miner.time, "sleep"), mock.patch.object(order_miner, "HERE", Path(work)), mock.patch.object(order_miner.sys, "argv", ["order", work]):
            (Path(work) / "quote.json").write_text(json.dumps(dict(address=self.WALLET)))
            (Path(work) / "contracts.json").write_text(json.dumps(dict(api="api", miner_release=CODE, market=[
                dict(name="order contract", address=f"{ACCOUNT}:{CODE}"), dict(name="Nitro verifier", address=self.OTHER)])))
            with self.assertRaisesRegex(SystemExit, "refused with the status 1801: the price is too low"):
                order_miner.main()


if __name__ == "__main__":
    unittest.main()

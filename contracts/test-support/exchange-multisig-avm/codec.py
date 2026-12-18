#!/usr/bin/env python3
"""Encode an application request for --init-json/--args-json. No dependencies."""
import json
import sys


def number(value, size):
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer")
    return int(value).to_bytes(size, "little")


def fixed(value, size):
    value = bytes.fromhex(value.removeprefix("0x"))
    if len(value) != size:
        raise ValueError(f"expected {size} bytes")
    return value


def address(value):
    dapp, account = value.split(":")
    raw = fixed(dapp, 32) + fixed(account, 32)
    if raw[32:] == bytes(32):
        raise ValueError("zero account")
    return raw


def owners(value):
    if not 1 <= len(value) <= 32:
        raise ValueError("expected 1..32 owners")
    out = number(len(value), 1)
    seen = set()
    for owner in value:
        item = address(owner)
        if item in seen:
            raise ValueError("duplicate owner")
        seen.add(item)
        out += item
    return out


MAX_BODY = 60_000


def transfer(value):
    extra = sorted((int(k), int(v)) for k, v in value.get("extra", {}).items())
    if len(extra) > 16 or any(v <= 0 for _, v in extra):
        raise ValueError("expected at most 16 positive extra currencies")
    body = bytes.fromhex(value.get("body_hex", "").removeprefix("0x"))
    if len(body) > MAX_BODY:
        raise ValueError(f"body exceeds {MAX_BODY} bytes")
    return (address(value["destination"])
            + number(value["fuel_fee_shells"], 16) + number(value["method_id"], 8)
            + number(len(extra), 1)
            + b"".join(number(k, 4) + number(v, 16) for k, v in extra)
            + number(len(body), 4) + body)


def encode(operation, value):
    if operation in ("init", "owners"):
        for key in ("payments", "administration"):
            if not 1 <= int(value[key]) <= len(value["owners"]):
                raise ValueError("threshold out of range")
        return (owners(value["owners"]) + number(value["payments"], 1) + number(value["administration"], 1))
    if operation == "submit":
        return number(value["nonce"], 8) + transfer(value)
    if operation == "batch":
        items = value["items"]
        if not 1 <= len(items) <= 5:
            raise ValueError("expected 1..5 transfers")
        return number(value["nonce"], 8) + number(len(items), 1) + b"".join(map(transfer, items))
    if operation == "confirm":
        return number(value["id"], 8)
    raise ValueError("unknown operation")


class Reader:
    def __init__(self, raw):
        self.raw = raw
        self.pos = 0

    def take(self, length):
        if self.pos + length > len(self.raw):
            raise ValueError("truncated state")
        result = self.raw[self.pos:self.pos+length]
        self.pos += length
        return result

    def number(self, size):
        return int.from_bytes(self.take(size), "little")

    def address(self):
        return self.take(32).hex() + ":" + self.take(32).hex()

    def owners(self):
        result = []
        count = self.number(1)
        if not 1 <= count <= 32:
            raise ValueError("invalid owner count")
        for _ in range(count):
            result.append(self.address())
        return result

    def transfer(self):
        result = {"destination":self.address(),
                  "fuel_fee_shells":self.number(16), "method_id":self.number(8)}
        extra = {}
        for _ in range(self.number(1)):
            key = self.number(4)
            extra[str(key)] = self.number(16)
        result["extra"] = extra
        result["body_hex"] = self.take(self.number(4)).hex()
        return result


def decode_state(raw_hex):
    """Decode raw_state (with ABI prefix) or the CLI's decoded state (without)."""
    raw = bytes.fromhex(raw_hex.removeprefix("0x"))
    if not raw.startswith(b"EMAV\2"):
        if int.from_bytes(raw[:4], "little") != len(raw)-4:
            raise ValueError("invalid ABI bytes length")
        raw = raw[4:]
    r = Reader(raw)
    if r.take(5) != b"EMAV\2":
        raise ValueError("unknown state schema")
    result = {"owners":r.owners(),
              "payments":r.number(1), "administration":r.number(1),
              "nonce":r.number(8), "next_id":r.number(8)}
    requests = []
    for _ in range(r.number(1)):
        request = {"id":r.number(8), "expires":r.number(4), "creator":r.number(1),
                   "confirmations_mask":r.number(4)}
        tag = r.number(1)
        if tag == 0:
            request.update(kind="transfers", nonce=r.number(8))
            request["items"] = [r.transfer() for _ in range(r.number(1))]
        elif tag == 1:
            request.update(kind="owners", owners=r.owners(), payments=r.number(1), administration=r.number(1))
        else:
            raise ValueError("unknown request kind")
        requests.append(request)
    result["requests"] = requests
    if r.pos != len(raw):
        raise ValueError("trailing state bytes")
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: codec.py init|submit|batch|confirm|owners|decode-state < request.json")
    value = json.load(sys.stdin)
    if sys.argv[1] == "decode-state":
        print(json.dumps(decode_state(value), indent=2))
    else:
        print(json.dumps("0x" + encode(sys.argv[1], value).hex()))

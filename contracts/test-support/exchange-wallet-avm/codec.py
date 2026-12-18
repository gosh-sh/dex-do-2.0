#!/usr/bin/env python3
"""Encode exchange.send arguments and decode the wallet state. No dependencies."""
import json
import sys

MAGIC = b"EWAL\x01"


def number(value, size):
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer")
    return int(value).to_bytes(size, "little")


def address(value):
    dapp, account = value.split(":")
    raw = bytes.fromhex(dapp) + bytes.fromhex(account)
    if len(raw) != 64 or raw[32:] == bytes(32):
        raise ValueError("expected a non-zero dapp:account address")
    return raw


def send(destination, method_id, fuel_fee_shells, extra=None, body=b""):
    extra = sorted((int(k), int(v)) for k, v in (extra or {}).items())
    if len(extra) > 16 or any(v <= 0 for _, v in extra):
        raise ValueError("expected at most 16 positive currencies")
    return (address(destination) + number(fuel_fee_shells, 16) + number(method_id, 8)
            + number(len(extra), 1) + b"".join(number(k, 4) + number(v, 16) for k, v in extra)
            + number(len(body), 4) + body)


def decode_state(raw):
    if len(raw) != 45 or raw[:5] != MAGIC:
        raise ValueError("not an exchange wallet state")
    return {"key": raw[5:37].hex(), "nonce": int.from_bytes(raw[37:], "little")}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "state":
        print(json.dumps(decode_state(bytes.fromhex(sys.argv[2].removeprefix("0x")))))
    elif len(sys.argv) == 3 and sys.argv[1] == "send":
        v = json.loads(sys.argv[2])
        print("0x" + send(v["destination"], v["method_id"], v["fuel_fee_shells"], v.get("extra"),
                          bytes.fromhex(v.get("body_hex", "").removeprefix("0x"))).hex())
    else:
        sys.exit("usage: codec.py send '<json>' | state <hex>")

#!/usr/bin/env python3
"""Emit the exact inert NoCloud envelope for one original native R2 locator, its console server and its port."""

import argparse
import re
import sys

HEADER = b"#cloud-config\n# gosh-sandbox-r2-locator-v3\n# "


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operator", help="32-byte operator account ID in lowercase hex")
    parser.add_argument("order", help="original R2 order number as unsigned decimal")
    parser.add_argument("server", help="console server number as positive unsigned decimal")
    parser.add_argument("port", help="TCP port of the installation, 1024 to 65535")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{64}", args.operator):
        parser.error("operator must be exactly 64 lowercase hex characters")
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", args.order):
        parser.error("order must be a canonical u64")
    order = int(args.order)
    if order >= 1 << 64:
        parser.error("order must be a canonical u64")
    server = int(args.server) if re.fullmatch(r"[1-9][0-9]{0,19}", args.server) else 0
    if not 0 < server < 1 << 64:
        parser.error("server must be a canonical nonzero u64")
    port = int(args.port) if re.fullmatch(r"[1-9][0-9]{3,4}", args.port) else 0
    if not 1024 <= port < 1 << 16:
        parser.error("port must be a canonical number from 1024 to 65535")
    frame = (bytes.fromhex(args.operator) + order.to_bytes(8, "big") + server.to_bytes(8, "big")
             + port.to_bytes(2, "big"))
    sys.stdout.buffer.write(HEADER + frame.hex().encode("ascii") + b"\n{}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Emit the exact inert NoCloud envelope for one original native R2 locator."""

import argparse
import re
import sys

HEADER = b"#cloud-config\n# gosh-sandbox-r2-locator-v1\n# "


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operator", help="32-byte operator account ID in lowercase hex")
    parser.add_argument("order", help="original R2 order number as unsigned decimal")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{64}", args.operator):
        parser.error("operator must be exactly 64 lowercase hex characters")
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", args.order):
        parser.error("order must be a canonical u64")
    order = int(args.order)
    if order >= 1 << 64:
        parser.error("order must be a canonical u64")
    locator = bytes.fromhex(args.operator) + order.to_bytes(8, "big")
    sys.stdout.buffer.write(HEADER + locator.hex().encode("ascii") + b"\n{}")


if __name__ == "__main__":
    main()

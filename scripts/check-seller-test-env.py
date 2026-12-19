#!/usr/bin/env python3
"""Check local socket prerequisites for the seller-to-miner tests, not the tests."""
import os
import socket
import sys
import tempfile


def check_loopback():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)


def check_seller_socket():
    # Match the miner test's directory-FD pathname, not just a plain Unix path.
    with tempfile.TemporaryDirectory() as directory:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            path = f"/proc/self/fd/{fd}/miner.sock"
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen(1)
        finally:
            os.close(fd)


def main():
    if sys.platform != "linux" or not os.path.isdir("/proc/self/fd"):
        print("Seller test preflight requires Linux with /proc/self/fd.", file=sys.stderr)
        return 2

    failures = 0
    for name, check in (
        ("TCP loopback listener", check_loopback),
        ("Unix listener via /proc/self/fd", check_seller_socket),
    ):
        try:
            check()
        except OSError as error:
            print(f"FAIL: {name}: {error.strerror or error} (errno {error.errno})", file=sys.stderr)
            failures += 1
        else:
            print(f"OK: {name}")

    if failures:
        print("Use a Linux test runner that permits these local sockets.", file=sys.stderr)
        return 1
    print("Local socket prerequisites passed. No seller-to-miner test was run.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

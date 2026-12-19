#!/usr/bin/env python3
"""Local HTTP address for the AVM SDK in front of Shellnet's HTTPS nodes.

SDK releases before 0.7.5 send only plain HTTP, and Shellnet serves only HTTPS.
This forwarder listens on 127.0.0.1, sends each request to a Shellnet node over
HTTPS and follows the node's answer that names another block producer.

    python3 -I shellnet/forward.py            # http://127.0.0.1:18603
    python3 -I shellnet/forward.py --port N

Standard library only. It sees signed messages, never keys.
"""

import argparse
import http.client
import json
import re
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NODES = [f"shellnet-{n}.testbk.ackinacki.org" for n in range(5)]
PATH = re.compile(r"/v2/avm/messages(/[0-9a-f]{64})?")
REDIRECTS = {"WRONG_PRODUCER", "NOT_BLOCK_PRODUCER", "THREAD_MISMATCH"}
MAX_BODY = 16 * 1024 * 1024
TLS = ssl.create_default_context()


def named_producer(body):
    """The Shellnet node that a producer error names, or None."""
    try:
        error = json.loads(body).get("error") or {}
        if error.get("code") not in REDIRECTS:
            return None
        producer = error["data"]["producers"][0]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return None
    host = re.sub(r"^https?://", "", str(producer)).split("/")[0].split(":")[0]
    return host if host in NODES else None


def exchange(host, method, path, body):
    connection = http.client.HTTPSConnection(host, timeout=12, context=TLS)
    try:
        headers = {"Content-Type": "application/json"} if body else {}
        connection.request(method, path, body=body, headers=headers)
        answer = connection.getresponse()
        return answer.status, answer.read()
    finally:
        connection.close()


class Forwarder(BaseHTTPRequestHandler):
    node = NODES[3]  # the last node that accepted a message

    def relay(self, body=None):
        if not PATH.fullmatch(self.path):
            return self.answer(404, b'{"error":"only /v2/avm/messages is forwarded"}')
        host = Forwarder.node
        for _ in range(len(NODES)):
            try:
                status, answer = exchange(host, self.command, self.path, body)
            except OSError as error:
                # The node may have taken the message: report, never resend.
                return self.answer(502, json.dumps({"error": f"{host}: {error}"}).encode())
            producer = named_producer(answer)
            if producer is None or producer == host:
                break
            host = producer
        Forwarder.node = host
        self.answer(status, answer)

    def do_GET(self):
        self.relay()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            return self.answer(413, b'{"error":"body size"}')
        self.relay(self.rfile.read(length))

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, form, *args):
        sys.stderr.write(f"{Forwarder.node} {form % args}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--port", type=int, default=18603)
    port = parser.parse_args().port
    server = ThreadingHTTPServer(("127.0.0.1", port), Forwarder)
    print(f"forwarding http://127.0.0.1:{port} to Shellnet", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

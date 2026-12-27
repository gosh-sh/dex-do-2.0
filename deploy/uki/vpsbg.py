#!/usr/bin/env python3
"""Operate measured images and firewalls on an explicitly chosen existing VPSBG server."""

import argparse
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


API_ROOT = "https://api.vpsbg.eu/v1"
MAX_IMAGE_BYTES = 1024 * 1024 * 1024


class Error(Exception):
    """An operator-facing failure whose message contains no credentials."""


class Unavailable(Error):
    pass


class Locked(Error):
    """The console refused the request while the server was locked."""


def require(condition, message):
    if not condition:
        raise Error(message)


def positive_integer(value):
    require(re.fullmatch(r"[0-9]+", str(value)) is not None,
            "identifiers and poll counts must be positive integers")
    number = int(value)
    require(number > 0, "identifiers and poll counts must be positive integers")
    return number


def ip_address(value):
    require(isinstance(value, str), "expected a valid IP address")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise Error("expected a valid IP address") from None


def interval_seconds(value):
    try:
        interval = float(value)
    except (TypeError, ValueError, OverflowError):
        raise Error("poll interval must be finite and nonnegative") from None
    require(math.isfinite(interval) and interval >= 0,
            "poll interval must be finite and nonnegative")
    return interval


def json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def reject_json_constant(_value):
    raise ValueError("non-finite JSON number")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, _request, _response, _code, _message, _headers, _url):
        return None


class Client:
    """Fixed-origin console operations; selection confirms API state only."""

    def __init__(self, token_file=None):
        try:
            self._token = Path(token_file or "~/.config/vpsbg/api-token").expanduser().read_text().strip()
        except (OSError, UnicodeError, RuntimeError):
            raise Error("cannot read the API token file") from None
        require(self._token and all(32 <= ord(c) < 127 for c in self._token),
                "API token is empty or contains invalid HTTP header characters")
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

    def _redact(self, value):
        if isinstance(value, str):
            return value.replace(self._token, "[REDACTED]")
        if isinstance(value, list):
            return [self._redact(item) for item in value]
        if isinstance(value, dict):
            # A console response can echo an unknown per-order bootstrap password.
            # Remove it before returning data to callers or printing CLI output.
            return {self._redact(key): self._redact(item) for key, item in value.items()
                    if key.lower() != "password"}
        return value

    def _request(self, method, url, body=None, *, content_type=None,
                 content_length=None, statuses=(200,), timeout=60):
        headers = {"Accept": "application/json", "Authorization": "Bearer " + self._token}
        if content_type is not None:
            headers["Content-Type"] = content_type
        if content_length is not None:
            headers["Content-Length"] = str(content_length)
        try:
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            with self._opener.open(request, timeout=timeout) as response:
                require(response.status in statuses, "API returned an unexpected HTTP status")
                if response.status == 204:
                    return None
                raw = response.read()
        except urllib.error.HTTPError as error:
            code = error.code
            error.close()
            if code == 423:
                raise Locked("API server locked") from None
            if 500 <= code < 600:
                raise Unavailable(f"API request failed with HTTP {code}") from None
            raise Error(f"API request failed with HTTP {code}") from None
        except (OSError, http.client.HTTPException, UnicodeError, ValueError):
            raise Unavailable("API transport failed; the request was not retried") from None
        try:
            value = json.loads(raw, object_pairs_hook=json_object,
                               parse_constant=reject_json_constant)
            return self._redact(value)
        except (ValueError, UnicodeError, RecursionError):
            raise Error("API returned invalid JSON") from None

    def _page_url(self, url, collection):
        require(not any(ord(c) <= 32 or ord(c) == 127 for c in url) and "#" not in url,
                "unsafe API pagination link")
        try:
            parsed = urllib.parse.urlsplit(url)
            require(parsed.scheme == "https" and
                    parsed.netloc.lower() in ("api.vpsbg.eu", "api.vpsbg.eu:443") and
                    parsed.path == "/v1/" + collection and not parsed.fragment,
                    "pagination left the pinned API collection")
            pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
            page_sizes = [value for key, value in pairs if key == "per_page"]
            require(len(page_sizes) <= 1, "ambiguous pagination page size")
            if not page_sizes:
                pairs.append(("per_page", "50"))
            else:
                require(re.fullmatch(r"[0-9]+", page_sizes[0]) is not None and
                        0 < int(page_sizes[0]) <= 50, "unsafe pagination page size")
        except ValueError:
            raise Error("invalid API pagination link") from None
        return urllib.parse.urlunsplit(("https", "api.vpsbg.eu", parsed.path,
                                        urllib.parse.urlencode(sorted(pairs)), ""))

    def _collection(self, collection):
        url = self._page_url(API_ROOT + "/" + collection + "?per_page=50", collection)
        visited, records = set(), []
        for _ in range(100):
            require(url not in visited, "API pagination repeated a page")
            visited.add(url)
            value = self._request("GET", url)
            if isinstance(value, list):
                data, next_link = value, None
            else:
                require(isinstance(value, dict) and isinstance(value.get("data"), list),
                        "API collection response has an invalid shape")
                data = value["data"]
                links = value.get("links", {})
                require(isinstance(links, dict), "API pagination response has an invalid shape")
                next_link = links.get("next")
            require(all(isinstance(item, dict) for item in data),
                    "API collection contains an invalid record")
            records.extend(data)
            if next_link is None:
                return records
            require(isinstance(next_link, str) and next_link,
                    "API pagination response has an invalid next link")
            require(not any(ord(c) <= 32 or ord(c) == 127 for c in next_link) and
                    "#" not in next_link, "unsafe API pagination link")
            try:
                url = self._page_url(urllib.parse.urljoin(url, next_link), collection)
            except ValueError:
                raise Error("invalid API pagination link") from None
        raise Error("API pagination exceeded 100 pages")

    def servers(self):
        return self._collection("servers")

    def images(self):
        return self._collection("measured-boot-images")

    @staticmethod
    def _server(value, server_id):
        require(isinstance(value, dict) and type(value.get("id")) is int and
                value["id"] == server_id, "API server identity does not match the requested target")
        return value

    def inspect(self, server_id, timeout=60):
        server_id = positive_integer(server_id)
        return self._server(self._request("GET", API_ROOT + f"/servers/{server_id}", timeout=timeout),
                            server_id)

    def upload(self, uki_path, sha256):
        require(isinstance(sha256, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha256) is not None,
                "upload requires a 64-character SHA-256 digest")
        path = Path(uki_path)
        name = path.name
        require(name and all(32 <= ord(c) < 127 and c not in '\\"' for c in name),
                "UKI basename is unsafe for multipart upload")
        boundary = "tee-miner-" + secrets.token_hex(24)
        prefix = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
                  f"filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
        try:
            # Snapshot and hash one open regular file before making any API request.
            flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(path, flags), "rb") as source, tempfile.TemporaryFile() as body:
                info = os.fstat(source.fileno())
                require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_IMAGE_BYTES,
                        "UKI must be a nonempty regular file of at most 1 GiB")
                body.write(prefix)
                digest, size = hashlib.sha256(), 0
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    size += len(chunk)
                    require(size <= info.st_size, "UKI size changed while reading")
                    digest.update(chunk)
                    body.write(chunk)
                local_sha256 = digest.hexdigest()
                require(size == info.st_size and local_sha256 == sha256.lower(),
                        "UKI SHA-256 or size does not match")
                body.write(f"\r\n--{boundary}--\r\n".encode())
                length = body.tell()
                body.seek(0)
                result = self._request("POST", API_ROOT + "/measured-boot-images", body,
                                       content_type="multipart/form-data; boundary=" + boundary,
                                       content_length=length, statuses=(200, 201), timeout=180)
        except OSError:
            raise Error("cannot read or stage the UKI file") from None
        require(isinstance(result, dict) and type(result.get("id")) is int and result["id"] > 0,
                "API upload response has no positive image ID")
        require(type(result.get("size")) is int and result["size"] == size,
                "API upload receipt size does not match the UKI")
        return {"id": result["id"], "size": size, "sha256": local_sha256}

    def _target(self, server_id, expected_ip, timeout=60):
        current = self.inspect(server_id, timeout)
        addresses = current.get("ip_addresses")
        require(isinstance(addresses, list) and
                all(isinstance(item, dict) for item in addresses), "API server IP records are invalid")
        require(any(ip_address(item.get("ip_address")) == expected_ip for item in addresses),
                "API server does not retain the expected IP")
        state = current.get("state")
        require(isinstance(state, dict) and type(state.get("amd_sev_level")) is int and
                state["amd_sev_level"] == 3, "API server is not in the required SNP state")
        require(type(current.get("locked")) is bool, "API server lock state is invalid")
        return current

    def select(self, server_id, image_id, expected_ip, max_polls=150, poll_interval=4):
        server_id, image_id = positive_integer(server_id), positive_integer(image_id)
        max_polls = positive_integer(max_polls)
        interval = interval_seconds(poll_interval)
        expected_ip = ip_address(expected_ip)
        require(self._target(server_id, expected_ip)["locked"] is False,
                "API server is locked; selection was not sent")
        result = self._request("POST", API_ROOT + f"/servers/{server_id}/measured-boot",
                               json.dumps({"kernel_image_id": image_id}).encode(),
                               content_type="application/json")
        self._server(result, server_id)
        for attempt in range(max_polls):
            current = self._target(server_id, expected_ip)
            state = current["state"]
            measured = state.get("measured_boot")
            image = measured.get("kernel_image") if isinstance(measured, dict) else None
            if (current["locked"] is False and state.get("running") is True and
                    isinstance(image, dict) and type(image.get("id")) is int and image["id"] == image_id):
                return {"server_id": server_id, "image_id": image_id,
                        "status": "api-state-confirmed", "attestation_verified": False}
            if attempt + 1 < max_polls:
                time.sleep(interval)
        raise Error("API selection did not complete within the poll bound; it was not reissued")

    def restart(self, server_id, expected_ip):
        server_id = positive_integer(server_id)
        expected_ip = ip_address(expected_ip)
        for action in ("stop", "start"):
            deadline = time.monotonic() + 180
            sent = False

            def remaining(action=action, deadline=deadline):
                left = deadline - time.monotonic()
                require(left > 0, f"server {action} not confirmed")
                return left

            while True:
                try:
                    posting = False
                    current = self._target(server_id, expected_ip, min(remaining(), 60))
                    remaining()
                    running = current["state"].get("running")
                    require(type(running) is bool, "invalid server running state")
                    if not current["locked"]:
                        if running == (action == "start"):
                            break
                        if not sent:
                            url = API_ROOT + f"/servers/{server_id}/{action}"
                            posting = True
                            reply = self._request("POST", url, timeout=min(remaining(), 60))
                            self._server(reply, server_id)
                            sent = True
                except Locked:
                    pass
                except Unavailable:
                    if not sent and (posting or action == "stop"):
                        raise
                time.sleep(min(4, remaining()))
        return {"server_id": server_id, "status": "api-state-confirmed"}

    def stop(self, server_id, expected_ip, max_polls=45, poll_interval=4):
        server_id, max_polls = positive_integer(server_id), positive_integer(max_polls)
        require(max_polls <= 45, "stop poll count must be at most 45")
        interval = interval_seconds(poll_interval)
        expected_ip = ip_address(expected_ip)
        # One monotonic deadline covers the inspection, the stop request, every wait and every poll.
        deadline = time.monotonic() + 180

        def remaining():
            seconds = deadline - time.monotonic()
            require(seconds > 0,
                    "API stop did not complete within its 180-second deadline; no request was retried")
            return seconds

        def running():
            state = self._target(server_id, expected_ip, min(60, remaining()))["state"]
            remaining()  # a reply after the deadline confirms nothing
            require(type(state.get("running")) is bool, "API server running state is invalid")
            return state["running"]

        if not running():
            return {"server_id": server_id, "already_stopped": True, "status": "api-state-confirmed"}
        self._server(self._request("POST", API_ROOT + f"/servers/{server_id}/stop",
                                   timeout=min(60, remaining())), server_id)
        for attempt in range(max_polls):
            if not running():
                return {"server_id": server_id, "already_stopped": False, "status": "api-state-confirmed"}
            if attempt + 1 < max_polls:
                time.sleep(min(interval, remaining()))
        raise Error("API stop was not confirmed within the poll bound; it was not reissued")

    def delete_image(self, image_id):
        image_id = positive_integer(image_id)
        images = self.images()
        require(all(type(item.get("id")) is int and item["id"] > 0 and
                    type(item.get("in_use")) is bool for item in images),
                "API image listing contains a malformed record")
        matches = [item for item in images if item["id"] == image_id]
        require(len(matches) == 1 and matches[0]["in_use"] is False,
                "requested image is missing, ambiguous or attached; deletion was not sent")
        self._request("DELETE", API_ROOT + f"/measured-boot-images/{image_id}", statuses=(204,))
        return {"id": image_id, "deleted": True}

    def firewall(self, server_id, expected_ip, rules):
        """Attaches one new firewall to the server. Its inbound rules accept TCP only on the ports of `rules`,
        each `PORT=SOURCE` with an IP address or `any` as the source; the provider drops every other inbound
        packet and accepts all outbound traffic while the firewall has no outbound rule."""
        server_id, expected_ip = positive_integer(server_id), ip_address(expected_ip)
        sources = {}
        for rule in rules:
            port, _, source = str(rule).partition("=")
            require(re.fullmatch(r"[0-9]{1,5}", port) is not None and 0 < int(port) < 65536,
                    "a firewall rule is PORT=SOURCE with a TCP port from 1 to 65535")
            sources.setdefault(int(port), set()).add(
                source if source == "any" else str(ipaddress.ip_network(ip_address(source))))
        require(sources, "a firewall needs at least one rule")
        inbound = [{"direction": "inbound", "protocol": "tcp", "port_start": port, "port_end": port,
                    **({"address_kind": "any"} if "any" in found else
                       {"address_kind": "inline", "entries": sorted(found)})}
                   for port, found in sorted(sources.items())]
        require(self._target(server_id, expected_ip)["locked"] is False,
                "API server is locked; no firewall was created")
        name = f"tee-miner-{server_id}"
        created = self._request("POST", API_ROOT + "/firewalls",
                                json.dumps({"name": name, "template": "custom"}).encode(),
                                content_type="application/json", statuses=(201,))
        require(isinstance(created, dict) and type(created.get("id")) is int and created["id"] > 0,
                "API firewall response has no positive ID")
        firewall_id = created["id"]
        try:
            stored = self._request("PUT", API_ROOT + f"/firewalls/{firewall_id}",
                                   json.dumps({"name": name, "rules": inbound, "server_ids": [server_id]}).encode(),
                                   content_type="application/json", statuses=(202,))
            require(isinstance(stored, dict) and stored.get("id") == firewall_id,
                    "API firewall identity does not match")
        except Error as error:
            raise Error(f"{error}; firewall {firewall_id} filters nothing, delete it with delete-firewall") from None
        return stored

    def firewall_rules(self, server_id):
        server_id = positive_integer(server_id)
        rules = self._request("GET", API_ROOT + f"/servers/{server_id}/firewalls/effective-rules")
        require(isinstance(rules, dict) and rules.get("inbound") in ("open", "restricted"),
                "API effective firewall rules are invalid")
        return rules

    def _firewall(self, firewall_id):
        """The one listed firewall with this ID, or None."""
        found = [item for item in self._collection("firewalls") if item.get("id") == firewall_id]
        require(len(found) <= 1, "API lists the firewall more than once")
        return found[0] if found else None

    def delete_firewall(self, firewall_id, max_polls=45, poll_interval=4):
        # VPSBG accepts the DELETE of an attached firewall and keeps it active on its servers, so the
        # firewall is first detached and checked unattached, and after the DELETE checked gone or deleting.
        # The detach completes asynchronously: the listing is polled with the bounds of `stop`.
        firewall_id, max_polls = positive_integer(firewall_id), positive_integer(max_polls)
        require(max_polls <= 45, "detach poll count must be at most 45")
        interval = interval_seconds(poll_interval)
        current = self._firewall(firewall_id)
        require(current is not None and isinstance(current.get("name"), str), "API lists no such firewall")
        stored = self._request("PUT", API_ROOT + f"/firewalls/{firewall_id}",
                               json.dumps({"name": current["name"], "rules": [], "server_ids": []}).encode(),
                               content_type="application/json", statuses=(202,))
        require(isinstance(stored, dict) and stored.get("id") == firewall_id, "API firewall identity does not match")
        for attempt in range(max_polls):
            detached = self._firewall(firewall_id)
            require(detached is not None, f"API firewall {firewall_id} is no longer listed; it was not deleted")
            if detached.get("servers_count") == 0:
                break
            if attempt + 1 < max_polls:
                time.sleep(interval)
        else:
            raise Error(f"API firewall {firewall_id} is still attached; it was not deleted")
        result = self._request("DELETE", API_ROOT + f"/firewalls/{firewall_id}", statuses=(202,))
        require(isinstance(result, dict), "API firewall deletion response is invalid")
        left = self._firewall(firewall_id)
        require(left is None or (left.get("status") == "deleting" and left.get("servers_count") == 0),
                f"API firewall {firewall_id} is neither gone nor deleting")
        return {"id": firewall_id, "detached": True, "status": "deleted" if left is None else "deleting"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--token-file", type=Path, help="bearer-token file (default: ~/.config/vpsbg/api-token)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("servers", help="list existing servers")
    commands.add_parser("images", help="list measured images")
    commands.add_parser("inspect", help="inspect one explicit server").add_argument("server_id")
    upload = commands.add_parser("upload", help="upload a UKI once after validating its digest")
    upload.add_argument("uki", type=Path)
    upload.add_argument("--sha256", required=True)
    select = commands.add_parser("select", help="restart an existing server with the specified image")
    select.add_argument("server_id")
    select.add_argument("image_id")
    select.add_argument("--expected-ip", required=True)
    select.add_argument("--max-polls", default=150)
    select.add_argument("--poll-interval", default=4)
    restart = commands.add_parser("restart", help="stop and start the same server with its disk intact")
    restart.add_argument("server_id")
    restart.add_argument("--expected-ip", required=True)
    stop = commands.add_parser("stop", help="stop an existing server and wait until it is not running")
    stop.add_argument("server_id")
    stop.add_argument("--expected-ip", required=True)
    stop.add_argument("--max-polls", default=45)
    stop.add_argument("--poll-interval", default=4)
    commands.add_parser("delete-image", help="delete one exact unused image").add_argument("image_id")
    firewall = commands.add_parser("firewall", help="attach a new firewall that accepts inbound TCP only "
                                   "on the given ports from the given sources")
    firewall.add_argument("server_id")
    firewall.add_argument("--expected-ip", required=True)
    firewall.add_argument("--rule", action="append", required=True, help="PORT=SOURCE; SOURCE is an IP address or any")
    commands.add_parser("firewall-rules", help="the inbound and outbound rules in force on one server"
                        ).add_argument("server_id")
    delete_firewall = commands.add_parser("delete-firewall", help="detach one firewall from its servers, "
                                          "wait until it is unattached and delete it")
    delete_firewall.add_argument("firewall_id")
    delete_firewall.add_argument("--max-polls", default=45)
    delete_firewall.add_argument("--poll-interval", default=4)
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return int(error.code)
    try:
        client = Client(args.token_file)
        if args.command == "servers":
            result = client.servers()
        elif args.command == "images":
            result = client.images()
        elif args.command == "inspect":
            result = client.inspect(args.server_id)
        elif args.command == "upload":
            result = client.upload(args.uki, args.sha256)
        elif args.command == "select":
            result = client.select(args.server_id, args.image_id, args.expected_ip,
                                   args.max_polls, args.poll_interval)
        elif args.command == "restart":
            result = client.restart(args.server_id, args.expected_ip)
        elif args.command == "stop":
            result = client.stop(args.server_id, args.expected_ip, args.max_polls, args.poll_interval)
        elif args.command == "firewall":
            result = client.firewall(args.server_id, args.expected_ip, args.rule)
        elif args.command == "firewall-rules":
            result = client.firewall_rules(args.server_id)
        elif args.command == "delete-firewall":
            result = client.delete_firewall(args.firewall_id, args.max_polls, args.poll_interval)
        else:
            result = client.delete_image(args.image_id)
        print(json.dumps(client._redact(result), sort_keys=True, allow_nan=False))
        return 0
    except Error as error:
        print(f"VPSBG: {error}", file=sys.stderr)
    except (OSError, UnicodeError, ValueError, OverflowError):
        print("VPSBG: invalid input or local file operation failed", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

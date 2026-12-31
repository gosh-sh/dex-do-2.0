"""Refuse to package a file for a network that records another one.

The image builds check the current verifier executables (market K4), the Nitro
selection history for sandbox routes, and admitted daughter manifests (market
K3 and GOSH Sandbox Extensions X14). `network.json` (technical section 3.5)
provides the Block Manager, its trust roots and the K1 account identities."""
import base64
import hashlib
import http.client
import itertools
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import time
from decimal import Decimal
from threading import TIMEOUT_MAX
import urllib.error
import urllib.request

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "contracts"))
import market_codec as m  # noqa: E402

CODE = "query($dapp: String!, $account: String!) { blockchain { avm_account(dapp_id: $dapp, account_id: $account) " \
       "{ code_hash } } }"
EVENTS = "query($dapp: String, $account: String, $name: String, $after: String) { blockchain { " \
         "avm_events(src_dapp_id: $dapp, src_account: $account, event_name: $name, first: 1000, after: $after) " \
         "{ edges { node { event_name src_dapp_id src_account lt seq block_id tx_hash time kind event_class topics " \
         "fields { name type value } } } pageInfo { endCursor hasNextPage } } } }"
ADMITTED = "tee.daughter_release.admitted"
INIT = "avm.account.init"
SELECTED = "tee.code.selected"


def hex32(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def selection_order(event):
    lt, seq = event.get("lt"), event.get("seq")
    if (not isinstance(lt, str) or re.fullmatch(r"0|[1-9][0-9]*", lt) is None
            or type(seq) is not int or seq < 0):
        raise ValueError("invalid Nitro verifier selection order")
    return int(lt), seq


def data_fields(event):
    fields = event.get("fields")
    if not isinstance(fields, list):
        raise ValueError(f"invalid {event['event_name']} fields")
    values = {}
    for field in fields:
        if not isinstance(field, dict):
            raise ValueError(f"invalid {event['event_name']} field")
        name, value = field.get("name"), field.get("value")
        if (not isinstance(name, str) or not name or name in values or field.get("type") != "data"
                or not isinstance(value, str)):
            raise ValueError(f"invalid {event['event_name']} field")
        values[name] = value
    return values


def block_managers(facts):
    origins = facts.get("block_managers")
    if (not isinstance(origins, list) or not origins or
            any(not isinstance(url, str) or not url for url in origins)):
        raise ValueError("invalid Block Manager list")
    return origins


def limit_pause(retry_after, attempt):
    """The peer may lengthen the growing pause. Split delays too large for the system clock."""
    text = str(retry_after or "").strip()
    seconds = max(attempt, int(Decimal(text))) if text.isascii() and text.isdecimal() else attempt
    while seconds > TIMEOUT_MAX:
        time.sleep(TIMEOUT_MAX)
        seconds -= int(TIMEOUT_MAX)
    time.sleep(seconds)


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


def init_package(event):
    """The package of the code that an account's Init names."""
    fields = event.get("fields")
    if event.get("kind") != "EXTERNAL" or not isinstance(fields, list):
        raise ValueError(f"invalid {INIT} event")
    found = [field.get("value") for field in fields
             if isinstance(field, dict) and field.get("name") == "package" and field.get("type") == "data"]
    if len(found) != 1 or not hex32(found[0]):
        raise ValueError(f"invalid {INIT} package")
    return found[0]


class Network:
    def __init__(self, facts):
        self.facts = facts
        self.urls = [server + "/graphql" for server in facts["block_managers"]]
        self.accounts = m.K1.from_shared_init(bytes.fromhex(facts["gosh"]), bytes.fromhex(facts["packages"]))
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        for root in facts["roots"]:
            self.tls.load_verify_locations(cadata=bytes.fromhex(root))
        self.open = urllib.request.build_opener(Https(context=self.tls)).open

    def read(self, query, member, address, **variables):
        """The object `member` that the query about the account `address` returns; a failed read is an error."""
        dapp, account = address.split(":")
        body = json.dumps({"query": query, "variables": {"dapp": dapp, "account": account, **variables}}).encode()
        try:
            reply = self.answer(body)
            if reply.get("errors"):
                raise ValueError(reply["errors"])
            found = reply["data"]["blockchain"][member]
            if not isinstance(found, dict):
                raise ValueError(f"no {member}")
            return found
        except (OSError, ValueError, LookupError, TypeError, AttributeError) as error:
            raise ValueError(f"cannot read the network at {', '.join(self.urls)}: {error}") from error

    def answer(self, body):
        """The JSON answer. No answer (HTTP 5xx, a broken connection, a cut body) says nothing about the files: the
        read goes to the next Block Manager until there is one, and above the network's limit (HTTP 429) after its
        pause. A refusal ends it once each Block Manager gave one."""
        refused = set()
        for attempt, url in enumerate(itertools.cycle(self.urls), 1):
            request = urllib.request.Request(url, body, {"Content-Type": "application/json",
                                                         "User-Agent": "network-files"})
            try:
                with self.open(request) as response:
                    return json.load(response)
            except (OSError, http.client.HTTPException, ValueError) as error:
                code = getattr(error, "code", None)
                if code == 429:
                    limit_pause(error.headers.get("retry-after"), attempt)
                    continue
                if code is not None and code < 500:
                    refused.add(url)
                    if len(refused) == len(self.urls):
                        raise
                if attempt % 30 == 5:
                    print(f"the Block Manager does not answer ({error}), waiting for it", file=sys.stderr, flush=True)
                time.sleep(attempt)

    def check_verifier(self, platform, executables):
        """One of the packaged `executables` is the current code of the verifier account of `platform`."""
        address = self.accounts.verifier(platform)
        code = self.read(CODE, "avm_account", address).get("code_hash")
        packaged = [m.blake3(wasm).hex() for wasm in executables]
        if not hex32(code) or code not in packaged:
            name = m.PLATFORM_NAME[platform].decode()
            raise ValueError(f"the network's {name} verifier {address} runs the code {code}, "
                             f"not a packaged one: {', '.join(packaged)}")

        return code

    def events(self, address, name):
        after, seen = None, set()
        dapp, account = address.split(":")
        while True:
            page = self.read(EVENTS, "avm_events", address, name=name, after=after)
            edges, info = page.get("edges"), page.get("pageInfo")
            if not isinstance(edges, list) or not isinstance(info, dict) or type(info.get("hasNextPage")) is not bool:
                raise ValueError(f"invalid {name} page for {address}")
            for edge in edges:
                event = edge.get("node") if isinstance(edge, dict) else None
                if (not isinstance(event, dict) or event.get("event_name") != name
                        or event.get("src_dapp_id") != dapp or event.get("src_account") != account):
                    raise ValueError(f"invalid {name} event for {address}")
                yield event
            if not info["hasNextPage"]:
                return
            after = info.get("endCursor")
            if not edges or not isinstance(after, str) or not after or after in seen:
                raise ValueError(f"invalid {name} cursor for {address}")
            seen.add(after)

    def check_nitro_history(self, executables):
        address = self.accounts.verifier(m.NITRO)
        current = self.check_verifier(m.NITRO, executables)
        packaged = {m.blake3(wasm).hex() for wasm in executables}
        init = list(self.events(address, INIT))
        if len(init) != 1:
            raise ValueError(f"missing or repeated Nitro verifier Init for {address}")
        last = selection_order(init[0])
        # K1: the package of a code is the BLAKE3 of its tag and the code hash.
        package = init_package(init[0])
        code = next((code for code in packaged
                     if m.blake3(b"AVM_CODE_PACKAGE" + bytes.fromhex(code)).hex() == package), None)
        if code is None:
            raise ValueError(f"the network's Nitro verifier {address} initially selected the unpackaged code package {package}")
        for event in self.events(address, SELECTED):
            order = selection_order(event)
            if order <= last:
                raise ValueError(f"out-of-order Nitro verifier selection for {address}")
            last = order
            fields = data_fields(event)
            if set(fields) != {"selected_code_id", "code_hash"} or not all(map(hex32, fields.values())):
                raise ValueError(f"invalid Nitro verifier code selection for {address}")
            code = fields["code_hash"]
            if code not in packaged:
                raise ValueError(f"the network's Nitro verifier {address} selected unpackaged code {code}")
        if code != current:
            raise ValueError(f"the Nitro verifier selection history for {address} disagrees with current code {current}")

    def check_manifests(self, manifests):
        """Check each packaged manifest against all recorded admissions."""
        if not manifests:
            return
        admitted = {}
        for event in self.events(self.accounts.code_store(), ADMITTED):
            fields = data_fields(event)
            release, digest = fields.get("release_id"), fields.get("manifest_sha256")
            required = {"release_id", "manifest_sha256", "platform"}
            if (not required <= fields.keys() or not fields.keys() <= required | {"vlek_miner_release"}
                    or not hex32(release) or not hex32(digest)
                    or fields["platform"] not in (b"snp".hex(), b"tdx".hex())
                    or ("vlek_miner_release" in fields and not hex32(fields["vlek_miner_release"]))):
                raise ValueError(f"invalid {ADMITTED} fields")
            if admitted.setdefault(release, digest) != digest:
                raise ValueError(f"conflicting admissions for daughter release {release}")
        for manifest in manifests:
            release, digest = json.loads(manifest)["release_id"], hashlib.sha256(manifest).hexdigest()
            if release not in admitted:
                print(f"daughter release {release}: not admitted on the network yet")
            elif admitted[release] != digest:
                raise ValueError(f"the network admitted daughter release {release} with the manifest "
                                 f"{admitted[release]}, not the packaged {digest}")


def check_directory(directory, *, daughter=False):
    """Check the network inputs of a miner or daughter image."""
    facts = json.loads((directory / "network.json").read_bytes())
    network = Network(facts)
    network.check_verifier({"snp": m.SNP, "tdx": m.TDX}[facts["platform"]], [(directory / "verifier.wasm").read_bytes()])
    nitro = [path.read_bytes() for path in sorted(directory.glob("nitro-verifier*.wasm"))
             if re.fullmatch(r"nitro-verifier(?:-[0-9]+)?\.wasm", path.name)]
    if (directory / "sandbox.json").is_file() or (daughter and nitro):
        network.check_nitro_history(nitro)
    elif nitro:
        network.check_verifier(m.NITRO, nitro)


def check_bundle(bundle):
    """Check the network inputs of a deployment module image."""
    if "network" not in bundle:
        return  # a test build on a local stand
    network = Network(bundle["network"])
    network.check_manifests([base64.b64decode(daughter["manifest"]) for daughter in bundle.get("daughters", [])])
    executables = [base64.b64decode(wasm) for wasm in bundle.get("verifier_executables", [])]
    if bundle.get("daughters"):
        network.check_nitro_history(executables)
    elif executables:
        network.check_verifier(m.NITRO, executables)

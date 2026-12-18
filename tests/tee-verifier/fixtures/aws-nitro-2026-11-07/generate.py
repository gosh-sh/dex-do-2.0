#!/usr/bin/env python3
"""Derive the frozen AWS Nitro verification vectors from the genuine documents.

Reads genuine/*.cbor, requests.json, image-measurements.json and
aws-nitro-root-g1.pem next to this file; writes derived/*.cbor, vectors.json
and SHA256SUMS. The run is deterministic: test keys are the deliberately
public scalars of TestKey and every ECDSA signature uses an RFC 6979 nonce, so
a rerun reproduces every output byte for byte. Needs Python 3.10+ and the
cryptography package. Test keys and certificates are never AWS evidence.
"""

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import ExtensionOID, NameOID, ObjectIdentifier

HERE = Path(__file__).resolve().parent
DERIVED = HERE / "derived"
# SHA-256 of the AWS Nitro Enclaves root certificate DER, as published at
# https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html
AWS_ROOT_SHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"
CHAIN_TIME = 1794065597  # prod-n1 timestamp 1794065597782 ms, in seconds
TEST_ARC = "1.3.6.1.4.1.32473"  # enterprise number reserved for documentation (RFC 5612)
ERROR_CODES = {"malformed_input": 1, "input_too_large": 2, "unsupported_evidence": 3,
               "invalid_manifest": 5, "invalid_binding": 6, "policy_rejected": 9,
               "measurement_rejected": 10, "provider_rejected": 12, "invalid_nitro_evidence": 13,
               "expired_evidence": 14}


# CBOR (RFC 8949) with ordered maps, both length forms and duplicate keys.
class Map:
    def __init__(self, pairs, indefinite=False):
        self.pairs, self.indefinite = list(pairs), indefinite


class Array:
    def __init__(self, items, indefinite=False):
        self.items, self.indefinite = list(items), indefinite


class Tag:
    def __init__(self, number, value):
        self.number, self.value = number, value


class Chunks:
    """An indefinite-length byte or text string."""

    def __init__(self, *parts):
        self.parts = parts


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    size = next(size for size in (1, 2, 4, 8) if value < 1 << 8 * size)
    return bytes([major << 5 | {1: 24, 2: 25, 4: 26, 8: 27}[size]]) + value.to_bytes(size, "big")


def enc(value):
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        value = Array(value)
    if isinstance(value, Array):
        body = b"".join(enc(item) for item in value.items)
        return b"\x9f" + body + b"\xff" if value.indefinite else head(4, len(value.items)) + body
    if isinstance(value, Map):
        body = b"".join(enc(key) + enc(item) for key, item in value.pairs)
        return b"\xbf" + body + b"\xff" if value.indefinite else head(5, len(value.pairs)) + body
    if isinstance(value, Tag):
        return head(6, value.number) + enc(value.value)
    if isinstance(value, Chunks):
        major = 2 if isinstance(value.parts[0], bytes) else 3
        return bytes([major << 5 | 31]) + b"".join(enc(part) for part in value.parts) + b"\xff"
    raise TypeError(value)


def dec(data, at=0):
    """Decode the subset used by the documents here; containers keep their form."""
    first = data[at]
    major, info = first >> 5, first & 31
    at += 1
    if first == 0xf6:
        return None, at
    if first in (0x9f, 0xbf):
        items = []
        while data[at] != 0xff:
            item, at = dec(data, at)
            items.append(item)
        container = Array(items, True) if first == 0x9f else Map(zip(items[::2], items[1::2]), True)
        return container, at + 1
    if info > 27 or major > 5:
        raise ValueError(f"unsupported initial byte {first:#04x}")
    size = 0 if info < 24 else 1 << (info - 24)
    arg = info if info < 24 else int.from_bytes(data[at:at + size], "big")
    at += size
    if major < 2:
        return (arg if major == 0 else -1 - arg), at
    if major < 4:
        chunk = data[at:at + arg]
        return (chunk if major == 2 else chunk.decode()), at + arg
    items = []
    for _ in range(arg * (major - 3)):
        item, at = dec(data, at)
        items.append(item)
    return (Array(items) if major == 4 else Map(zip(items[::2], items[1::2]))), at


def decode(data):
    value, at = dec(data)
    if at != len(data):
        raise ValueError("trailing bytes")
    return value


# ECDSA with RFC 6979 nonces over the cryptography package's curve arithmetic.
CURVES = {
    "P-384": (ec.SECP384R1(), int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
                                  "581a0db248b0a77aecec196accc52973", 16)),
    "P-256": (ec.SECP256R1(), int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)),
}
HASHES = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384()}


def rfc6979(curve_name, scalar, message, hash_name):
    curve, order = CURVES[curve_name]
    qlen = order.bit_length()
    rlen = (qlen + 7) // 8
    digest = hashlib.new(hash_name, message).digest()
    bits = lambda data: int.from_bytes(data, "big") >> max(0, len(data) * 8 - qlen)
    z = bits(digest) % order
    mac = lambda key, data: hmac.new(key, data, hash_name).digest()
    seed = scalar.to_bytes(rlen, "big") + z.to_bytes(rlen, "big")
    v, k = b"\x01" * len(digest), b"\x00" * len(digest)
    k = mac(k, v + b"\x00" + seed)
    v = mac(k, v)
    k = mac(k, v + b"\x01" + seed)
    v = mac(k, v)
    while True:
        t = b""
        while len(t) < rlen:
            v = mac(k, v)
            t += v
        nonce = bits(t[:rlen])
        if 1 <= nonce < order:
            r = ec.derive_private_key(nonce, curve).public_key().public_numbers().x % order
            s = pow(nonce, -1, order) * (z + r * scalar) % order
            if r and s:
                return r, s
        k = mac(k, v + b"\x00")
        v = mac(k, v)


assert rfc6979("P-384", int("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8"
                            "96d5724e4c70a825f872c9ea60d2edf5", 16), b"sample", "sha384")[0] == int(
    "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46", 16)


class TestKey:
    """A deliberately public test key: its scalar is derived from its label."""

    def __init__(self, label, curve="P-384"):
        order = CURVES[curve][1]
        digest = hashlib.sha512(b"teeminer nitro test key " + label.encode()).digest()
        self.curve, self.scalar = curve, int.from_bytes(digest, "big") % (order - 1) + 1
        self.private = ec.derive_private_key(self.scalar, CURVES[curve][0])
        self.public = self.private.public_key()

    def sign(self, message, hash_name="sha384"):
        return rfc6979(self.curve, self.scalar, message, hash_name)


# DER and test certificates mirroring the genuine chain's shape.
def der(tag, body):
    size = len(body)
    width = (size.bit_length() + 7) // 8
    length = bytes([size]) if size < 128 else bytes([0x80 | width]) + size.to_bytes(width, "big")
    return bytes([tag]) + length + body


def der_children(element):
    at = 2 if element[1] < 128 else 2 + (element[1] & 0x7f)
    children = []
    while at < len(element):
        size, start = element[at + 1], at + 2
        if size >= 128:
            start += size & 0x7f
            size = int.from_bytes(element[at + 2:start], "big")
        children.append(element[at:start + size])
        at = start + size
    return children


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "teeminer test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, f"nitro test {label}")])


def usage(digital_signature=False, content_commitment=False, key_cert_sign=False, crl_sign=False):
    return x509.KeyUsage(digital_signature, content_commitment, False, False, False, key_cert_sign, crl_sign,
                         False, False)


def certificate(spec, key, issuer_key, issuer_name, serial, padding=None):
    # "basic_constraints" holds raw DER for encodings the builder refuses, e.g. pathLen without cA.
    constraints = (x509.UnrecognizedExtension(ExtensionOID.BASIC_CONSTRAINTS, spec["basic_constraints"])
                   if "basic_constraints" in spec else x509.BasicConstraints(spec["ca"], spec.get("path_length")))
    builder = (x509.CertificateBuilder().subject_name(name(spec["label"]))
               .issuer_name(spec.get("issuer", issuer_name)).public_key(key.public).serial_number(serial)
               .not_valid_before(datetime.fromtimestamp(spec["validity"][0], timezone.utc))
               .not_valid_after(datetime.fromtimestamp(spec["validity"][1], timezone.utc))
               .add_extension(constraints, critical=True))
    if spec.get("identifiers"):
        if issuer_key is not key:
            # "authority" is another issuer's key identifier, as a forged certificate would carry.
            authority = (x509.AuthorityKeyIdentifier(spec["authority"], None, None) if "authority" in spec
                         else x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public))
            builder = builder.add_extension(authority, critical=False)
        builder = builder.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public), critical=False)
    if spec.get("usage") is not None:
        builder = builder.add_extension(usage(**spec["usage"]), critical=spec.get("usage_critical", True))
    if spec.get("crl"):
        point = x509.DistributionPoint([x509.UniformResourceIdentifier(
            f"http://crl.example.invalid/{spec['label']}.crl")], None, None, None)
        builder = builder.add_extension(x509.CRLDistributionPoints([point]), critical=False)
    for extension, critical in spec.get("extra", ()):
        builder = builder.add_extension(extension, critical)
    if padding is not None:
        filler = x509.UnrecognizedExtension(ObjectIdentifier(TEST_ARC + ".1"), der(0x04, padding))
        builder = builder.add_extension(filler, critical=False)
    hash_name = spec.get("hash", "sha384")
    # cryptography signs with a random nonce; replace it with the RFC 6979 one.
    draft = builder.sign(issuer_key.private, HASHES[hash_name])
    tbs, algorithm, _ = der_children(draft.public_bytes(serialization.Encoding.DER))
    signature = encode_dss_signature(*issuer_key.sign(tbs, hash_name))
    return der(0x30, tbs + algorithm + der(0x03, b"\x00" + signature))


def build_chain(specs):
    """Return the DER certificates, root first and leaf last."""
    certificates, keys = [], []
    for index, spec in enumerate(specs):
        key = TestKey(spec["label"], spec.get("curve", "P-384"))
        issuer_key = keys[-1] if keys else key
        issuer_name = name(specs[index - 1]["label"] if index else spec["label"])
        encoded = certificate(spec, key, issuer_key, issuer_name, index + 1)
        if "pad_to" in spec:
            # Signature lengths vary by a byte or two; the fill byte gives other signatures.
            start = max(0, spec["pad_to"] - len(encoded) - 40)
            encoded = next(candidate for candidate in (
                certificate(spec, key, issuer_key, issuer_name, index + 1, bytes([fill]) * size)
                for fill in range(16) for size in range(start, start + 80)) if len(candidate) == spec["pad_to"])
        certificates.append(encoded)
        keys.append(key)
    return certificates


# Genuine inputs.
def genuine(label):
    return (HERE / "genuine" / f"{label}.cbor").read_bytes()


PROD = genuine("prod-n1")
PROTECTED, UNPROTECTED, PAYLOAD, SIGNATURE = decode(PROD).items
FIELDS = decode(PAYLOAD).pairs
assert enc(decode(PROD)) == PROD and enc(decode(PAYLOAD)) == PAYLOAD and decode(PAYLOAD).indefinite
assert PROTECTED == enc(Map([(1, -35)])) and UNPROTECTED.pairs == [] and len(SIGNATURE) == 96


def field(fields, key):
    return next(value for name_, value in fields if name_ == key)


def put(fields, key, value):
    return [(name_, value if name_ == key else old) for name_, old in fields]


def drop(fields, key):
    return [(name_, value) for name_, value in fields if name_ != key]


AWS_ROOT = x509.load_pem_x509_certificate((HERE / "aws-nitro-root-g1.pem").read_bytes()).public_bytes(
    serialization.Encoding.DER)
assert hashlib.sha256(AWS_ROOT).hexdigest() == AWS_ROOT_SHA256 == hashlib.sha256(
    field(FIELDS, "cabundle").items[0]).hexdigest()
GENUINE_CHAIN = [x509.load_der_x509_certificate(cert)
                 for cert in field(FIELDS, "cabundle").items + [field(FIELDS, "certificate")]]
# The key identifiers of the genuine root, regional and zonal; each next certificate names its issuer's.
GENUINE_KEY_IDS = [cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
                   for cert in GENUINE_CHAIN[:3]]
assert GENUINE_KEY_IDS == [cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
                           for cert in GENUINE_CHAIN[1:4]]
VALIDITY = [(int(cert.not_valid_before.replace(tzinfo=timezone.utc).timestamp()),
             int(cert.not_valid_after.replace(tzinfo=timezone.utc).timestamp())) for cert in GENUINE_CHAIN]
LATEST_NOT_BEFORE = max(start for start, _ in VALIDITY)
EARLIEST_NOT_AFTER = min(end for _, end in VALIDITY)
assert (LATEST_NOT_BEFORE, EARLIEST_NOT_AFTER) == (1794065594, 1794076397)
assert field(FIELDS, "timestamp") // 1000 == CHAIN_TIME
PCRS = field(FIELDS, "pcrs").pairs
assert [index for index, _ in PCRS] == list(range(16))
PCR0, PCR1 = PCRS[0][1], PCRS[1][1]
MEASURED = json.loads((HERE / "image-measurements.json").read_text())["Measurements"]
assert [MEASURED[f"PCR{index}"] for index in range(3)] == [value.hex() for _, value in PCRS[:3]]
REQUESTS = json.loads((HERE / "requests.json").read_text())
MANIFESTS = {key: REQUESTS[f"manifest_{key}"].encode() for key in ("v2", "v1", "noncanonical")}
OTHER_PCR0 = PCR0[:-1] + bytes([PCR0[-1] ^ 1])


def nonce(index):
    return bytes([0xa0 + index]) * 32


def policy(root_sha256, *pcr0):
    return {"root_sha256": root_sha256, "pcr0": [value.hex() for value in pcr0]}


# Test chain, COSE helpers and the test policy.
def base_specs():
    root, regional, zonal, instance, leaf = VALIDITY
    ca = dict(digital_signature=True, key_cert_sign=True, crl_sign=True)
    return [
        dict(label="root", validity=root, ca=True, usage=ca, identifiers=True),
        dict(label="regional", validity=regional, ca=True, path_length=2, usage=ca, identifiers=True, crl=True),
        dict(label="zonal", validity=zonal, ca=True, path_length=1, usage=ca, identifiers=True, crl=True),
        dict(label="instance", validity=instance, ca=True, path_length=0, usage=dict(key_cert_sign=True),
             identifiers=True),
        dict(label="leaf", validity=leaf, ca=False, usage=dict(digital_signature=True, content_commitment=True),
             usage_critical=False),
    ]


def chain(**changes):
    """The base test chain with per-certificate changes, e.g. zonal=dict(ca=False)."""
    specs = base_specs()
    labels = [spec["label"] for spec in specs]
    for label, change in changes.items():
        specs[labels.index(label)].update(change)
    return build_chain(specs)


def long_chain(intermediates):
    root, _, zonal, _, leaf = base_specs()
    middle = [dict(zonal, label=f"intermediate-{index}", path_length=intermediates - 1 - index)
              for index in range(intermediates)]
    return build_chain([root, *middle, leaf])


BASE = chain()
LEAF, INSTANCE = TestKey("leaf"), TestKey("instance")
TEST = policy(hashlib.sha256(BASE[0]).hexdigest(), PCR0)
AWS = policy(AWS_ROOT_SHA256, PCR0)


def with_chain(fields, certificates):
    return put(put(fields, "certificate", certificates[-1]), "cabundle", certificates[:-1])


def with_pcrs(pairs, fields=None):
    return put(fields or TEST_FIELDS, "pcrs", Map(pairs))


TEST_FIELDS = with_chain(FIELDS, BASE)


def sig_structure(protected, payload):
    return enc(["Signature1", protected, b"", payload])


def es384(key, message):
    r, s = key.sign(message)
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def cose(protected, unprotected, payload, signature, indefinite=False):
    return enc(Array([protected, unprotected, payload, signature], indefinite))


def signed(fields=None, key=LEAF, protected=PROTECTED, payload=None, message=None, definite=False):
    """A test-chain document; the signature covers exactly the encoded payload."""
    payload = enc(Map(fields or TEST_FIELDS, not definite)) if payload is None else payload
    content = b"".join(payload.parts) if isinstance(payload, Chunks) else payload
    signature = es384(key, sig_structure(protected, content) if message is None else message)
    return cose(protected, Map([]), payload, signature)


def zero_pcr(index):
    return with_pcrs([(i, bytes(48) if i == index else value) for i, value in PCRS])


def reference_accepts(document, manifest, envelope_nonce, expected_nonce, nitro_policy, now):
    """Independent positive check of accept vectors with the cryptography package."""
    protected, unprotected, payload, signature = decode(document).items
    assert protected == PROTECTED and unprotected.pairs == [] and len(signature) == 96
    fields = dict(decode(payload).pairs)
    assert len(fields) == len(decode(payload).pairs) == 9 and fields["digest"] == "SHA384"
    pcrs = dict(fields["pcrs"].pairs)
    assert all(len(value) == 48 for value in pcrs.values()) and all(any(pcrs[i]) for i in range(3))
    assert pcrs[0].hex() in nitro_policy["pcr0"]
    raw = list(getattr(fields["cabundle"], "items", fields["cabundle"])) + [fields["certificate"]]
    assert len(raw) <= 8 and all(len(cert) <= 1024 for cert in raw)
    assert hashlib.sha256(raw[0]).hexdigest() == nitro_policy["root_sha256"]
    certs = [x509.load_der_x509_certificate(cert) for cert in raw]
    for issuer, subject in zip(certs, certs[1:]):
        subject.verify_directly_issued_by(issuer)
    max_path = len(certs) - 1  # RFC 5280 6.1.4 (l) and (m); cabundle[0] is the trust anchor
    for cert in certs[1:-1]:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        assert constraints.ca and max_path > 0
        max_path -= 1
        if constraints.path_length is not None:
            max_path = min(max_path, constraints.path_length)
    ends = []
    for cert in certs:
        start = cert.not_valid_before.replace(tzinfo=timezone.utc).timestamp()
        end = cert.not_valid_after.replace(tzinfo=timezone.utc).timestamp()
        assert start <= now <= end
        ends.append(int(end))
    r, s = int.from_bytes(signature[:48], "big"), int.from_bytes(signature[48:], "big")
    certs[-1].public_key().verify(encode_dss_signature(r, s), sig_structure(protected, payload),
                                  ec.ECDSA(hashes.SHA384()))
    assert fields["user_data"] == hashlib.sha256(MANIFESTS[manifest]).digest()
    assert fields["nonce"] == envelope_nonce == expected_nonce
    assert fields["public_key"] == bytes.fromhex(json.loads(MANIFESTS[manifest])["kem"])
    return pcrs[0], min(ends)


CASES = []


def case(name_, why, document, expect, manifest="v2", envelope=1, expected=None, now=CHAIN_TIME, nitro=AWS,
         collateral_data=None, provider=None):
    """Record one vector; `document` is a genuine label or derived bytes; `nitro=None` omits policy.nitro;
    `provider` replaces the provider policy, otherwise level a."""
    if isinstance(document, str):
        path, data = f"genuine/{document}.cbor", genuine(document)
    else:
        path, data = f"derived/{name_}.cbor", document
        (HERE / path).write_bytes(data)
    envelope_nonce = nonce(envelope)
    expected_nonce = nonce(envelope if expected is None else expected)
    entry = {"name": name_, "why": why, "document": path, "manifest": manifest, "nonce": envelope_nonce.hex(),
             "expected_nonce": expected_nonce.hex(), "now": now, "policy": nitro}
    if collateral_data is not None:
        entry["collateral_data"] = collateral_data
    if provider is not None:
        entry["provider"] = provider
    if expect == "accept":
        pcr0, expires_at = reference_accepts(data, manifest, envelope_nonce, expected_nonce, nitro, now)
        facts = json.loads(MANIFESTS[manifest])
        entry["expect"] = {"ok": {"release_id": hashlib.sha256(pcr0).hexdigest(),
                                  "miner_pubkey": facts["sign"],
                                  "key_manifest_hash": hashlib.sha256(MANIFESTS[manifest]).hexdigest(),
                                  "tool_keys": facts["tools"],
                                  "collateral_expires_at": expires_at,
                                  "attestation_hash": hashlib.sha256(data).hexdigest()}}
    else:
        assert expect in ERROR_CODES, expect
        entry["expect"] = {"error": expect}
    CASES.append(entry)


DERIVED.mkdir(exist_ok=True)
for stale in DERIVED.glob("*.cbor"):
    stale.unlink()
ACCEPT = "accept"
MALFORMED, TOO_LARGE, MANIFEST = "malformed_input", "input_too_large", "invalid_manifest"
BINDING, DEBUG, MEASUREMENT = "invalid_binding", "policy_rejected", "measurement_rejected"
NITRO, EXPIRED = "invalid_nitro_evidence", "expired_evidence"

# Genuine documents under the AWS root pin.
case("genuine-prod-n1", "Production document, nonce a1.", "prod-n1", ACCEPT)
case("genuine-prod-n2", "Production document with a different nonce, a2.", "prod-n2", ACCEPT, envelope=2)
case("genuine-manifest-v1", "A v1 key manifest is valid evidence for every platform.", "manifest-v1", ACCEPT,
     manifest="v1", envelope=10)
case("genuine-at-latest-not-before", "Validity bounds are inclusive: the leaf's notBefore.", "prod-n1", ACCEPT,
     now=LATEST_NOT_BEFORE)
case("genuine-at-earliest-not-after", "Validity bounds are inclusive: the leaf's notAfter.", "prod-n1", ACCEPT,
     now=EARLIEST_NOT_AFTER)
case("genuine-pcr0-among-admitted", "PCR0 is one of several admitted values.", "prod-n1", ACCEPT,
     nitro=policy(AWS_ROOT_SHA256, OTHER_PCR0, PCR0))
case("genuine-outer-array-indefinite", "Arrays may use either length form; the outer array is not signed.",
     cose(PROTECTED, UNPROTECTED, PAYLOAD, SIGNATURE, indefinite=True), ACCEPT)
case("genuine-before-latest-not-before", "One second before the leaf's notBefore.", "prod-n1", EXPIRED,
     now=LATEST_NOT_BEFORE - 1)
case("genuine-after-earliest-not-after", "One second after the leaf's notAfter.", "prod-n1", EXPIRED,
     now=EARLIEST_NOT_AFTER + 1)
case("genuine-debug", "Debug mode: PCR0, PCR1 and PCR2 are zero.", "debug-n1", DEBUG)
case("genuine-debug-zero-pcr0-admitted", "Debug mode is rejected before PCR0 admission.", "debug-n1", DEBUG,
     nitro=policy(AWS_ROOT_SHA256, bytes(48)))
case("genuine-pcr0-not-admitted", "PCR0 differs from the admitted value in its last byte.", "prod-n1",
     MEASUREMENT, nitro=policy(AWS_ROOT_SHA256, OTHER_PCR0))
case("genuine-admitted-list-empty", "No PCR0 is admitted.", "prod-n1", MEASUREMENT,
     nitro=policy(AWS_ROOT_SHA256))
case("genuine-pcr1-value-admitted", "Only PCR0 is compared with the admitted list.", "prod-n1", MEASUREMENT,
     nitro=policy(AWS_ROOT_SHA256, PCR1))
case("genuine-under-test-root-pin", "cabundle[0] is not the pinned root.", "prod-n1", NITRO, nitro=TEST)
case("genuine-manifest-substituted", "user_data is the hash of another valid manifest.", "prod-n1", BINDING,
     manifest="v1")
case("genuine-public-key-flipped", "public_key differs from the manifest kem.", "public-key-flipped", BINDING,
     envelope=3)
case("genuine-public-key-der", "public_key is a DER SubjectPublicKeyInfo, not the raw kem.", "public-key-der",
     BINDING, envelope=4)
case("genuine-user-data-64", "user_data has 32 extra bytes.", "user-data-64", BINDING, envelope=5)
case("genuine-user-data-null", "user_data is null.", "no-user-data", BINDING, envelope=6)
case("genuine-public-key-null", "public_key is null.", "no-public-key", BINDING, envelope=7)
case("genuine-nonce-null", "nonce is null.", "no-nonce", BINDING, envelope=8)
case("genuine-nonce-33-bytes", "The document nonce has an extra byte.", "nonce-33", BINDING, envelope=9)
case("genuine-stale-document", "Envelope and caller nonce agree; the document carries another.", "prod-n1",
     BINDING, envelope=2)
case("genuine-envelope-nonce-differs", "Document and caller nonce agree; the envelope differs.", "prod-n1",
     BINDING, envelope=2, expected=1)
case("genuine-caller-nonce-differs", "Document and envelope nonce agree; the caller issued another.", "prod-n1",
     BINDING, expected=2)
case("genuine-manifest-noncanonical", "The manifest bound by user_data is not canonical JSON.",
     "manifest-noncanonical", MANIFEST, manifest="noncanonical", envelope=11)

# Genuine documents with altered bytes.
case("genuine-signature-byte-flipped", "Last signature byte flipped.",
     cose(PROTECTED, UNPROTECTED, PAYLOAD, SIGNATURE[:-1] + bytes([SIGNATURE[-1] ^ 1])), NITRO)
flipped = [(i, b"\x01" + value[1:] if i == 15 else value) for i, value in PCRS]
altered = enc(Map(put(FIELDS, "pcrs", Map(flipped)), True))
assert len(altered) == len(PAYLOAD) and sum(a != b for a, b in zip(altered, PAYLOAD)) == 1
case("genuine-pcr-byte-flipped", "A signed PCR15 byte changed; the signature no longer verifies.",
     cose(PROTECTED, UNPROTECTED, altered, SIGNATURE), NITRO)
case("genuine-empty", "Empty attestation.", b"", MALFORMED)
case("genuine-truncated", "Last byte removed.", PROD[:-1], MALFORMED)
case("genuine-trailing-byte", "A byte after the COSE_Sign1 item.", PROD + b"\x00", MALFORMED)
case("genuine-tagged-18", "The genuine documents are untagged, so tag 18 rejects.", b"\xd2" + PROD, MALFORMED)
case("genuine-tagged-98", "A COSE_Sign tag.", b"\xd8\x62" + PROD, MALFORMED)
case("genuine-unprotected-header-not-empty", "The unprotected header must be an empty map.",
     cose(PROTECTED, Map([(4, b"\x01")]), PAYLOAD, SIGNATURE), MALFORMED)
case("genuine-signature-der", "The signature must be the 96-byte r || s, not DER.",
     cose(PROTECTED, UNPROTECTED, PAYLOAD, encode_dss_signature(int.from_bytes(SIGNATURE[:48], "big"),
                                                                 int.from_bytes(SIGNATURE[48:], "big"))),
     MALFORMED)
case("genuine-signature-95-bytes", "The signature must be exactly 96 bytes.",
     cose(PROTECTED, UNPROTECTED, PAYLOAD, SIGNATURE[:95]), MALFORMED)
case("genuine-payload-null", "The payload must be attached.", cose(PROTECTED, UNPROTECTED, None, SIGNATURE),
     MALFORMED)
case("genuine-three-element-array", "COSE_Sign1 has four elements.", enc([PROTECTED, PAYLOAD, SIGNATURE]),
     MALFORMED)
case("genuine-padded-to-bound", "16,384 bytes pass the size bound; the trailing bytes do not parse.",
     PROD + bytes(16384 - len(PROD)), MALFORMED)
case("genuine-padded-over-bound", "16,385 bytes exceed the size bound before parsing.",
     PROD + bytes(16385 - len(PROD)), TOO_LARGE)

# Test chain under its own root pin: accepted shapes.
case("test-root-control", "The test chain and document mirror the genuine shape.", signed(), ACCEPT, nitro=TEST)
case("test-root-definite-payload-map", "Maps may use either length form.", signed(definite=True), ACCEPT,
     nitro=TEST)
case("test-root-indefinite-cabundle", "Arrays may use either length form inside the payload.",
     signed(put(TEST_FIELDS, "cabundle", Array(BASE[:-1], True))), ACCEPT, nitro=TEST)
case("test-root-eight-certificates", "A chain of eight certificates is at the bound.",
     signed(with_chain(FIELDS, long_chain(6))), ACCEPT, nitro=TEST)
case("test-root-certificate-at-bound", "A 1,024-byte leaf certificate is at the bound.",
     signed(with_chain(FIELDS, chain(leaf=dict(pad_to=1024)))), ACCEPT, nitro=TEST)
others = [(i, hashlib.sha384(b"pcr %d" % i).digest() if i in (3, 4, 8) else value) for i, value in PCRS]
case("test-root-other-pcrs-not-compared", "PCR3, PCR4 and PCR8 hold other values and PCR16 is present.",
     signed(with_pcrs(others + [(16, hashlib.sha384(b"pcr 16").digest())])), ACCEPT, nitro=TEST)
case("test-root-instance-ca-expires-first", "collateral_expires_at is the earliest notAfter; here the instance CA's.",
     signed(with_chain(FIELDS, chain(instance=dict(validity=(VALIDITY[3][0], EARLIEST_NOT_AFTER - 1))))), ACCEPT,
     nitro=TEST)
root_first = chain(root=dict(validity=(VALIDITY[0][0], EARLIEST_NOT_AFTER - 2)))
case("test-root-root-expires-first", "collateral_expires_at is the earliest notAfter; here the pinned root's.",
     signed(with_chain(FIELDS, root_first)), ACCEPT, nitro=policy(hashlib.sha256(root_first[0]).hexdigest(), PCR0))
case("test-root-regional-expires-first", "collateral_expires_at is the earliest notAfter; here the regional's.",
     signed(with_chain(FIELDS, chain(regional=dict(validity=(VALIDITY[1][0], EARLIEST_NOT_AFTER - 3))))), ACCEPT,
     nitro=TEST)
case("test-root-zonal-expires-first", "collateral_expires_at is the earliest notAfter; here the zonal's.",
     signed(with_chain(FIELDS, chain(zonal=dict(validity=(VALIDITY[2][0], EARLIEST_NOT_AFTER - 4))))), ACCEPT,
     nitro=TEST)

# Test chain: signature, chain and validity defects.
case("test-root-under-aws-pin", "A locally generated foreign root.", signed(), NITRO)
forged = chain(regional=dict(issuer=GENUINE_CHAIN[0].subject, authority=GENUINE_KEY_IDS[0]))
case("aws-root-forged-regional", "The regional names the AWS root as issuer and authority key, but another key "
     "signed it.", signed(with_chain(FIELDS, [AWS_ROOT] + forged[1:])), NITRO)
forged = chain(zonal=dict(issuer=GENUINE_CHAIN[1].subject, authority=GENUINE_KEY_IDS[1]))
case("aws-root-forged-zonal", "The zonal names the genuine regional as issuer and authority key, but another key "
     "signed it.", signed(with_chain(FIELDS, field(FIELDS, "cabundle").items[:2] + forged[2:])), NITRO)
forged = chain(instance=dict(issuer=GENUINE_CHAIN[2].subject, authority=GENUINE_KEY_IDS[2]))
case("aws-root-forged-instance", "The instance CA names the genuine zonal as issuer and authority key, but another "
     "key signed it.", signed(with_chain(FIELDS, field(FIELDS, "cabundle").items[:3] + forged[3:])), NITRO)
case("test-root-signature-over-payload", "Signed over the payload instead of the Sig_structure.",
     signed(message=enc(Map(TEST_FIELDS, True))), NITRO, nitro=TEST)
case("test-root-signed-by-instance-key", "The COSE signature must verify with the leaf key.",
     signed(key=INSTANCE), NITRO, nitro=TEST)
other = chain(instance=dict(label="other instance"), leaf=dict(issuer=name("instance")))
case("test-root-leaf-signed-by-another-key", "The leaf names the instance CA as issuer, but another key signed it.",
     signed(with_chain(FIELDS, BASE[:-1] + other[-1:])), NITRO, nitro=TEST)
root_key = TestKey("root")
reissued_root = certificate(base_specs()[0], root_key, root_key, name("root"), 2)
case("test-root-pinned-root-not-first", "cabundle[0] must be the pinned root; a re-issued copy of it comes first.",
     signed(put(TEST_FIELDS, "cabundle", [reissued_root, *BASE[:-1]])), NITRO, nitro=TEST)
case("test-root-certificate-der-truncated", "A cabundle certificate is one byte short; its DER does not parse.",
     signed(with_chain(FIELDS, [*BASE[:2], BASE[2][:-1], *BASE[3:]])), NITRO, nitro=TEST)
case("test-root-intermediates-reversed", "cabundle must be root first, then each issued certificate in order.",
     signed(put(TEST_FIELDS, "cabundle", [BASE[0], *BASE[3:0:-1]])), NITRO, nitro=TEST)
case("test-root-intermediate-not-ca", "An issuer without basicConstraints cA.",
     signed(with_chain(FIELDS, chain(zonal=dict(ca=False, path_length=None)))), NITRO, nitro=TEST)
root_not_ca = chain(root=dict(ca=False))
case("test-root-root-not-ca", "Issuers need cA; the pinned root's basicConstraints has cA false.",
     signed(with_chain(FIELDS, root_not_ca)), NITRO, nitro=policy(hashlib.sha256(root_not_ca[0]).hexdigest(), PCR0))
case("test-root-intermediate-without-key-cert-sign", "An issuer whose keyUsage lacks keyCertSign.",
     signed(with_chain(FIELDS, chain(zonal=dict(usage=dict(digital_signature=True, crl_sign=True))))), NITRO,
     nitro=TEST)
case("test-root-leaf-without-digital-signature", "A leaf whose keyUsage lacks digitalSignature.",
     signed(with_chain(FIELDS, chain(leaf=dict(usage=dict(content_commitment=True))))), NITRO, nitro=TEST)
case("test-root-intermediate-without-key-usage", "Every certificate carries keyUsage; an issuer lacks it.",
     signed(with_chain(FIELDS, chain(zonal=dict(usage=None)))), NITRO, nitro=TEST)
case("test-root-leaf-without-key-usage", "Every certificate carries keyUsage; the leaf lacks it.",
     signed(with_chain(FIELDS, chain(leaf=dict(usage=None)))), NITRO, nitro=TEST)
no_usage_root = chain(root=dict(usage=None))
case("test-root-root-without-key-usage", "Every certificate carries keyUsage; the pinned root lacks it.",
     signed(with_chain(FIELDS, no_usage_root)), NITRO, nitro=policy(hashlib.sha256(no_usage_root[0]).hexdigest(),
                                                                       PCR0))
case("test-root-leaf-ca", "The leaf must not be a CA: basicConstraints cA is true.",
     signed(with_chain(FIELDS, chain(leaf=dict(ca=True)))), NITRO, nitro=TEST)
case("test-root-leaf-path-length", "The leaf basicConstraints must not carry pathLenConstraint (cA false).",
     signed(with_chain(FIELDS, chain(leaf=dict(basic_constraints=der(0x30, der(0x02, b"\x00")))))), NITRO,
     nitro=TEST)
critical = x509.UnrecognizedExtension(ObjectIdentifier(TEST_ARC + ".2"), der(0x05, b""))
case("test-root-leaf-unknown-critical-extension", "Unknown critical extensions reject.",
     signed(with_chain(FIELDS, chain(leaf=dict(extra=[(critical, True)])))), NITRO, nitro=TEST)
case("test-root-intermediate-unknown-critical-extension", "Unknown critical extensions reject on every certificate.",
     signed(with_chain(FIELDS, chain(zonal=dict(extra=[(critical, True)])))), NITRO, nitro=TEST)
case("test-root-issuer-name-mismatch", "The leaf issuer name differs from the instance subject.",
     signed(with_chain(FIELDS, chain(leaf=dict(issuer=name("unrelated issuer"))))), NITRO, nitro=TEST)
case("test-root-intermediate-issuer-name-mismatch", "The zonal issuer name differs from the regional subject; the "
     "regional key signed it.", signed(with_chain(FIELDS, chain(zonal=dict(issuer=name("unrelated issuer"))))), NITRO,
     nitro=TEST)
case("test-root-sha256-certificate-signature", "Certificates are signed with ECDSA and SHA-384 only.",
     signed(with_chain(FIELDS, chain(leaf=dict(hash="sha256")))), NITRO, nitro=TEST)
case("test-root-p256-intermediate", "Issuer keys are P-384 only.",
     signed(with_chain(FIELDS, chain(instance=dict(curve="P-256")))), NITRO, nitro=TEST)
case("test-root-path-length-exceeded", "regional allows one CA below it (RFC 5280 6.1.4); two follow.",
     signed(with_chain(FIELDS, chain(regional=dict(path_length=1)))), NITRO, nitro=TEST)
expired_root = chain(root=dict(validity=(VALIDITY[0][0], CHAIN_TIME - 1)))
case("test-root-root-expired", "The pinned root itself is outside its validity.",
     signed(with_chain(FIELDS, expired_root)), EXPIRED, nitro=policy(hashlib.sha256(expired_root[0]).hexdigest(),
                                                                       PCR0))
case("test-root-intermediate-not-yet-valid", "An intermediate's notBefore is after the chain time.",
     signed(with_chain(FIELDS, chain(zonal=dict(validity=(CHAIN_TIME + 1, VALIDITY[2][1]))))), EXPIRED,
     nitro=TEST)
case("test-root-intermediate-expired", "An intermediate's notAfter is before the chain time.",
     signed(with_chain(FIELDS, chain(regional=dict(validity=(VALIDITY[1][0], CHAIN_TIME - 1))))), EXPIRED,
     nitro=TEST)

# Test chain: COSE and CBOR defects; each document is otherwise valid and signed.
case("test-root-alg-es256", "The protected header must hold alg -35 (ES384).",
     signed(protected=enc(Map([(1, -7)]))), MALFORMED, nitro=TEST)
case("test-root-protected-extra-parameter", "The protected header holds only alg.",
     signed(protected=enc(Map([(1, -35), (4, b"\x01")]))), MALFORMED, nitro=TEST)
case("test-root-protected-empty-map", "The protected header must hold alg -35; an empty map rejects.",
     signed(protected=enc(Map([]))), MALFORMED, nitro=TEST)
case("test-root-payload-not-a-map", "The payload must be a map.",
     signed(payload=enc([value for _, value in TEST_FIELDS])), MALFORMED, nitro=TEST)
case("test-root-payload-trailing-byte", "A byte after the payload map.",
     signed(payload=enc(Map(TEST_FIELDS, True)) + b"\x00"), MALFORMED, nitro=TEST)
case("test-root-payload-missing-break", "An indefinite-length payload map without its break byte.",
     signed(payload=enc(Map(TEST_FIELDS, True))[:-1]), MALFORMED, nitro=TEST)
module_id = field(FIELDS, "module_id")
case("test-root-indefinite-text-string", "Text strings must be definite-length.",
     signed(put(TEST_FIELDS, "module_id", Chunks(module_id[:8], module_id[8:]))), MALFORMED, nitro=TEST)
body = enc(Map(TEST_FIELDS, True))
case("test-root-indefinite-payload-byte-string", "Byte strings must be definite-length.",
     signed(payload=Chunks(body[:1000], body[1000:])), MALFORMED, nitro=TEST)
case("test-root-tag-in-payload", "Tags are not allowed inside the payload.",
     signed(put(TEST_FIELDS, "timestamp", Tag(1, field(FIELDS, "timestamp")))), MALFORMED, nitro=TEST)
case("test-root-digest-sha256", "digest must be SHA384.", signed(put(TEST_FIELDS, "digest", "SHA256")), MALFORMED,
     nitro=TEST)
case("test-root-pcr-32-bytes", "Every PCR value is 48 bytes, PCR3 included.",
     signed(with_pcrs([(i, value[:32] if i == 3 else value) for i, value in PCRS])), MALFORMED, nitro=TEST)
case("test-root-pcrs-empty", "pcrs needs at least PCR0, PCR1 and PCR2.", signed(with_pcrs([])), MALFORMED,
     nitro=TEST)
case("test-root-pcr-index-32", "PCR indexes are 0 to 31.", signed(with_pcrs(PCRS + [(32, bytes(48))])),
     MALFORMED, nitro=TEST)
case("test-root-pcr-index-text", "PCR indexes are integers.",
     signed(with_pcrs([(str(i) if i == 15 else i, value) for i, value in PCRS])), MALFORMED, nitro=TEST)
case("test-root-pcr-index-duplicate", "Duplicate PCR index.", signed(with_pcrs(PCRS + [PCRS[3]])), MALFORMED,
     nitro=TEST)
case("test-root-pcr0-missing", "PCR0 must be present.", signed(with_pcrs([p for p in PCRS if p[0] != 0])),
     MALFORMED, nitro=TEST)
case("test-root-pcr1-missing", "PCR1 must be present.", signed(with_pcrs([p for p in PCRS if p[0] != 1])),
     MALFORMED, nitro=TEST)
case("test-root-pcr2-missing", "PCR2 must be present.", signed(with_pcrs([p for p in PCRS if p[0] != 2])),
     MALFORMED, nitro=TEST)
case("test-root-unknown-field", "Unknown payload keys reject.", signed(TEST_FIELDS + [("extra", b"")]),
     MALFORMED, nitro=TEST)
case("test-root-integer-key", "Payload keys are text.", signed(TEST_FIELDS + [(1, b"")]), MALFORMED, nitro=TEST)
case("test-root-duplicate-field", "Duplicate payload key.", signed(TEST_FIELDS + [("nonce", nonce(1))]),
     MALFORMED, nitro=TEST)
case("test-root-timestamp-missing", "timestamp is mandatory.", signed(drop(TEST_FIELDS, "timestamp")),
     MALFORMED, nitro=TEST)
case("test-root-timestamp-text", "timestamp is an unsigned integer.",
     signed(put(TEST_FIELDS, "timestamp", str(field(FIELDS, "timestamp")))), MALFORMED, nitro=TEST)
case("test-root-module-id-empty", "module_id is a non-empty text string.", signed(put(TEST_FIELDS, "module_id", "")),
     MALFORMED, nitro=TEST)
case("test-root-module-id-null", "null is allowed only for the optional fields.",
     signed(put(TEST_FIELDS, "module_id", None)), MALFORMED, nitro=TEST)
case("test-root-user-data-text", "user_data is a byte string.",
     signed(put(TEST_FIELDS, "user_data", field(FIELDS, "user_data").hex())), MALFORMED, nitro=TEST)
case("test-root-cabundle-empty", "cabundle is a non-empty array.", signed(put(TEST_FIELDS, "cabundle", [])),
     MALFORMED, nitro=TEST)
case("test-root-timestamp-zero", "The AWS format requires a timestamp above 0.",
     signed(put(TEST_FIELDS, "timestamp", 0)), MALFORMED, nitro=TEST)

# Test chain: size bounds.
case("test-root-certificate-over-bound", "A 1,025-byte leaf certificate.",
     signed(with_chain(FIELDS, chain(leaf=dict(pad_to=1025)))), TOO_LARGE, nitro=TEST)
case("test-root-intermediate-over-bound", "A 1,025-byte cabundle certificate.",
     signed(with_chain(FIELDS, chain(zonal=dict(pad_to=1025)))), TOO_LARGE, nitro=TEST)
case("test-root-nine-certificates", "A chain of nine certificates.", signed(with_chain(FIELDS, long_chain(7))),
     TOO_LARGE, nitro=TEST)

# Test chain: debug mode and absent binding fields.
case("test-root-pcr0-zero", "Debug mode: PCR0 alone is zero.", signed(zero_pcr(0)), DEBUG, nitro=TEST)
case("test-root-pcr1-zero", "Debug mode: PCR1 alone is zero.", signed(zero_pcr(1)), DEBUG, nitro=TEST)
case("test-root-pcr2-zero", "Debug mode: PCR2 alone is zero.", signed(zero_pcr(2)), DEBUG, nitro=TEST)
case("test-root-user-data-absent", "user_data is absent.", signed(drop(TEST_FIELDS, "user_data")), BINDING,
     nitro=TEST)
case("test-root-public-key-absent", "public_key is absent.", signed(drop(TEST_FIELDS, "public_key")), BINDING,
     nitro=TEST)
case("test-root-nonce-absent", "nonce is absent.", signed(drop(TEST_FIELDS, "nonce")), BINDING, nitro=TEST)

# Caller ABI: the nitro policy and collateral are strict.
case("abi-policy-without-nitro-section", "Without policy.nitro no root is pinned and no PCR0 is admitted.",
     "prod-n1", "policy_rejected", nitro=None)
case("abi-policy-unknown-field", "Unknown policy.nitro field.", "prod-n1", MALFORMED,
     nitro={**AWS, "unexpected": True})
case("abi-root-sha256-31-bytes", "root_sha256 is 32 bytes.", "prod-n1", MALFORMED,
     nitro={**AWS, "root_sha256": AWS_ROOT_SHA256[:62]})
case("abi-pcr0-32-bytes", "Admitted PCR0 values are the full 48 bytes.", "prod-n1", MALFORMED,
     nitro=policy(AWS_ROOT_SHA256, PCR0[:32]))
case("abi-collateral-data-field", "nitro collateral data is an empty object.", "prod-n1", MALFORMED,
     collateral_data={"unexpected": True})

# Provider policy levels: a adds no check; nitro evidence has no hardware identity for b to admit.
case("provider-level-b", "Level b admits only pinned PPID hashes and CHIP_IDs, here the SHA-256 and SHA-512 of "
     "module_id; nitro evidence has no hardware identity.", "prod-n1", "provider_rejected",
     provider={"level": "b", "tdx_ppid_sha256": [hashlib.sha256(module_id.encode()).hexdigest()],
               "snp_chip_ids": [hashlib.sha512(module_id.encode()).hexdigest()]})
case("provider-level-c", "Level c is not supported.", "prod-n1", "unsupported_evidence", provider={"level": "c"})
case("provider-level-dcea", "Level dcea is not supported.", "prod-n1", "unsupported_evidence",
     provider={"level": "dcea"})

assert len({entry["name"] for entry in CASES}) == len(CASES)
vectors = {
    "v": 1,
    "chain_time_unit": "seconds since the Unix epoch",
    "aws_root_sha256": AWS_ROOT_SHA256,
    "genuine_latest_not_before": LATEST_NOT_BEFORE,
    "genuine_earliest_not_after": EARLIEST_NOT_AFTER,
    "manifests": {key: base64.b64encode(value).decode() for key, value in MANIFESTS.items()},
    "error_codes": ERROR_CODES,
    "cases": CASES,
}
(HERE / "vectors.json").write_text(json.dumps(vectors, indent=1) + "\n")
listed = sorted(path for path in HERE.rglob("*")
                if path.is_file() and path.name not in ("SHA256SUMS", "README.md", "generate.py"))
(HERE / "SHA256SUMS").write_text("".join(
    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(HERE).as_posix()}\n" for path in listed))
print(f"{len(CASES)} cases, {len(listed)} files listed")

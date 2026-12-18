#!/usr/bin/env python3
"""Deterministic synthetic TEST TDX evidence; never processor or hardware evidence.

Stdin: {nonce, block_time?, owner_contract?, key_manifest?, td15?, report_xor?, td_report_xor?, tcb_evaluation?}. Stdout: {policy, admit, verify}.
td15 emits a quote v5 with a TD 1.5 report body (type 3): the TD10 report, TEE_TCB_SVN2 = TEE_TCB_SVN, zero MR_SERVICE_TD.
report_xor lists [offset, hex] pairs XORed into the signed quote header, body descriptor and TD report before signing;
td_report_xor lists [offset in the TD report, hex mask] pairs XORed into the quote before signing.
tcb_evaluation sets the tcbEvaluationDataNumber of {tcb_info?, qe_identity?} before their signing.
--policy emits only the synthetic TDX policy section. Public test keys sign a
new PCK/QE/quote chain and collateral. Genuine retained files supply format and
measurement templates only; their signatures establish no trust in this helper.
Requires Python 3.10+ and cryptography. Performs no network access or file writes.
"""

import base64
import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
import struct
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import NameOID, ObjectIdentifier


ROOT = Path(__file__).resolve().parents[4]
FIXTURES = ROOT / "tests/tee-verifier/fixtures"
HERE = Path(__file__).resolve().parent
ORDER = int("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
START, END = 1767225600, 1893456000  # Synthetic TEST validity: 2026 through 2029.
SGX_EXTENSION = ObjectIdentifier("1.2.840.113741.1.13.1")
MODULE = Ed25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
OWNER = Ed25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def scalar(label):
    return int.from_bytes(hashlib.sha256(b"synthetic TEST TDX " + label.encode()).digest(), "big") % (ORDER - 1) + 1


def key(label):
    return ec.derive_private_key(scalar(label), ec.SECP256R1())


def signature(label, message):
    """P-256/SHA-256 with RFC 6979, for byte-for-byte reproducible TEST data."""
    secret = scalar(label)
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big") % ORDER
    seed = secret.to_bytes(32, "big") + z.to_bytes(32, "big")
    mac = lambda k, data: hmac.new(k, data, hashlib.sha256).digest()
    v, k = b"\x01" * 32, b"\x00" * 32
    k = mac(k, v + b"\x00" + seed)
    v = mac(k, v)
    k = mac(k, v + b"\x01" + seed)
    v = mac(k, v)
    while True:
        v = mac(k, v)
        nonce = int.from_bytes(v, "big")
        if 1 <= nonce < ORDER:
            r = ec.derive_private_key(nonce, ec.SECP256R1()).public_key().public_numbers().x % ORDER
            s = pow(nonce, -1, ORDER) * (z + r * secret) % ORDER
            if r and s:
                return r, s
        k = mac(k, v + b"\x00")
        v = mac(k, v)


def raw_signature(label, message):
    return b"".join(part.to_bytes(32, "big") for part in signature(label, message))


def der(tag, body):
    size = len(body)
    width = (size.bit_length() + 7) // 8
    length = bytes([size]) if size < 128 else bytes([0x80 | width]) + size.to_bytes(width, "big")
    return bytes([tag]) + length + body


def children(element):
    at = 2 if element[1] < 128 else 2 + (element[1] & 0x7f)
    result = []
    while at < len(element):
        size, start = element[at + 1], at + 2
        if size >= 128:
            start += size & 0x7f
            size = int.from_bytes(element[at + 2:start], "big")
        result.append(element[at:start + size])
        at = start + size
    return result


def deterministic_der(draft, label):
    tbs, algorithm, _ = children(draft.public_bytes(serialization.Encoding.DER))
    sig = encode_dss_signature(*signature(label, tbs))
    return der(0x30, tbs + algorithm + der(0x03, b"\x00" + sig))


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic TEST TDX"),
                      x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic TEST TDX " + label)])


def certificate(label, issuer, serial, ca=False, path_length=None, extension=None):
    private, issuer_private = key(label), key(issuer)
    builder = (x509.CertificateBuilder().subject_name(name(label)).issuer_name(name(issuer))
               .public_key(private.public_key()).serial_number(serial)
               .not_valid_before(datetime.fromtimestamp(START, timezone.utc))
               .not_valid_after(datetime.fromtimestamp(END, timezone.utc))
               .add_extension(x509.BasicConstraints(ca, path_length), critical=True)
               .add_extension(x509.KeyUsage(True, False, False, False, False, ca, ca, False, False), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_private.public_key()), critical=False))
    if extension is not None:
        builder = builder.add_extension(x509.UnrecognizedExtension(SGX_EXTENSION, extension), critical=False)
    return deterministic_der(builder.sign(issuer_private, hashes.SHA256()), issuer)


def crl(issuer):
    builder = (x509.CertificateRevocationListBuilder().issuer_name(name(issuer))
               .last_update(datetime.fromtimestamp(START, timezone.utc))
               .next_update(datetime.fromtimestamp(END, timezone.utc))
               .add_extension(x509.CRLNumber(1), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key(issuer).public_key()), critical=False))
    return deterministic_der(builder.sign(key(issuer), hashes.SHA256()), issuer)


def pem(encoded):
    return x509.load_der_x509_certificate(encoded).public_bytes(serialization.Encoding.PEM).decode()


def unpack(raw):
    """Read the retained MessagePack template's plain maps, arrays and scalars."""
    at = 0

    def take(size):
        nonlocal at
        value, at = raw[at:at + size], at + size
        if len(value) != size:
            raise ValueError("truncated fixture template")
        return value

    def read():
        marker = take(1)[0]
        if marker <= 0x7f:
            return marker
        if marker >= 0xe0:
            return marker - 256
        if marker in (0xc0, 0xc2, 0xc3):
            return {0xc0: None, 0xc2: False, 0xc3: True}[marker]
        if 0x80 <= marker <= 0x9f:
            size = marker & 15
            return {read(): read() for _ in range(size)} if marker < 0x90 else [read() for _ in range(size)]
        if 0xa0 <= marker <= 0xbf:
            return take(marker & 31).decode()
        if marker in (0xcc, 0xcd, 0xce, 0xcf):
            return int.from_bytes(take(1 << (marker - 0xcc)), "big")
        if marker in (0xd0, 0xd1, 0xd2, 0xd3):
            return int.from_bytes(take(1 << (marker - 0xd0)), "big", signed=True)
        if marker in (0xc4, 0xc5, 0xc6, 0xd9, 0xda, 0xdb):
            width = {0xc4: 1, 0xc5: 2, 0xc6: 4, 0xd9: 1, 0xda: 2, 0xdb: 4}[marker]
            value = take(int.from_bytes(take(width), "big"))
            return value.decode() if marker >= 0xd9 else value
        if marker in (0xdc, 0xdd, 0xde, 0xdf):
            size = int.from_bytes(take(2 if marker in (0xdc, 0xde) else 4), "big")
            return {read(): read() for _ in range(size)} if marker >= 0xde else [read() for _ in range(size)]
        raise ValueError(f"unsupported fixture template marker {marker:#x}")

    value = read()
    if at != len(raw):
        raise ValueError("trailing fixture template bytes")
    return value


def pack(value):
    """Write the same bounded MessagePack subset without an extra dependency."""
    if value is None:
        return b"\xc0"
    if isinstance(value, bool):
        return b"\xc3" if value else b"\xc2"
    if isinstance(value, int):
        if 0 <= value < 128:
            return bytes([value])
        if value < 0:
            raise ValueError("fixture contains a negative integer")
        size, marker = next((size, marker) for size, marker in ((1, 0xcc), (2, 0xcd), (4, 0xce), (8, 0xcf))
                            if value < 1 << (8 * size))
        return bytes([marker]) + value.to_bytes(size, "big")
    if isinstance(value, (bytes, str)):
        body = value.encode() if isinstance(value, str) else value
        size = len(body)
        if isinstance(value, str) and size < 32:
            return bytes([0xa0 | size]) + body
        base = 0xd9 if isinstance(value, str) else 0xc4
        width = next(width for width in (1, 2, 4) if size < 1 << (8 * width))
        return bytes([base + {1: 0, 2: 1, 4: 2}[width]]) + size.to_bytes(width, "big") + body
    if isinstance(value, (list, dict)):
        mapping, size = isinstance(value, dict), len(value)
        if size < 16:
            prefix = bytes([(0x80 if mapping else 0x90) | size])
        else:
            width = 2 if size < 65536 else 4
            prefix = bytes([(0xde if mapping else 0xdc) + (width == 4)]) + size.to_bytes(width, "big")
        entries = (pack(k) + pack(v) for k, v in value.items()) if mapping else (pack(v) for v in value)
        return prefix + b"".join(entries)
    raise TypeError(type(value))


def material(tcb_evaluation=None):
    template = (FIXTURES / "dcap07/tdx_quote").read_bytes()
    if struct.unpack_from("<HHI", template) != (4, 2, 0x81):
        raise ValueError("expected retained v4 TD10 quote template")
    cert_start = template.index(b"-----BEGIN CERTIFICATE-----")
    cert_end = template.index(b"-----END CERTIFICATE-----", cert_start) + len(b"-----END CERTIFICATE-----")
    pck_template = x509.load_pem_x509_certificate(template[cert_start:cert_end])
    extension = pck_template.extensions.get_extension_for_oid(SGX_EXTENSION).value.value
    entries = children(extension)
    ppid_oid, _ = children(entries[0])
    if ppid_oid != bytes.fromhex("060a2a864886f84d010d0101"):
        raise ValueError("expected SGX PPID template entry")
    synthetic_ppid = hashlib.sha256(b"synthetic TEST TDX PPID").digest()[:16]
    entries[0] = der(0x30, ppid_oid + der(0x04, synthetic_ppid))
    root = certificate("Root CA", "Root CA", 1, ca=True, path_length=1)
    pck_ca = certificate("PCK Platform CA", "Root CA", 2, ca=True, path_length=0)
    pck = certificate("PCK Leaf", "PCK Platform CA", 3, extension=der(0x30, b"".join(entries)))
    signing = certificate("TCB Signing", "Root CA", 4)
    chain = pem(pck) + pem(pck_ca) + pem(root)
    collateral = json.loads((FIXTURES / "dcap07/tdx_quote_collateral.json").read_text())
    for field in ("tcb_info", "qe_identity"):
        document = json.loads(collateral[field])
        document["issueDate"], document["nextUpdate"] = "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z"
        if field in (tcb_evaluation or {}):
            document["tcbEvaluationDataNumber"] = tcb_evaluation[field]
        collateral[field] = compact(document)
        collateral[field + "_signature"] = raw_signature("TCB Signing", collateral[field].encode()).hex()
        collateral[field + "_issuer_chain"] = pem(signing) + pem(root)
    collateral["pck_certificate_chain"] = chain
    collateral["pck_crl_issuer_chain"] = pem(pck_ca) + pem(root)
    collateral["root_ca_crl"], collateral["pck_crl"] = crl("Root CA").hex(), crl("PCK Platform CA").hex()
    policy = json.loads((FIXTURES / "dcap07/tdx_quote_policy.json").read_text())
    policy["root_ca_der"] = base64.b64encode(root).decode()
    return template, chain.encode(), collateral, policy


def public(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def generate(request):
    nonce = bytes.fromhex(request["nonce"])
    if len(nonce) != 32:
        raise ValueError("nonce must contain exactly 32 bytes")
    template, chain, collateral, tdx_policy = material(request.get("tcb_evaluation"))
    reference = json.loads((FIXTURES / "dstack/appraisal_reference.json").read_text())
    attestation = unpack((FIXTURES / "dstack/tdx_lite_v1.msgpack").read_bytes())
    manifest = compact(request.get("key_manifest", {
        "kem": "55" * 32, "operator": public(OWNER), "sign": public(MODULE),
        "tls_spki_sha256": "33" * 32, "tools": {}, "v": 2})).encode()
    report_data = hashlib.sha512(b"tee-miner/v1/attest\0" + nonce + hashlib.sha256(manifest).digest()).digest()
    signed = bytearray(template[:632])
    for field, offset in (("mrtd", 136), ("rtmr0", 328), ("rtmr1", 376), ("rtmr2", 424)):
        signed[48 + offset:48 + offset + 48] = bytes.fromhex(reference[field])
    lite_quote = bytes(attestation["platform"]["data"]["quote"])
    signed[48 + 472:48 + 520] = lite_quote[48 + 472:48 + 520]
    signed[48 + 520:48 + 584] = report_data
    if request.get("td15"):
        # Quote v5: the header, a (type 3, 648-byte) body descriptor, then the TD 1.5 report.
        signed[0:2] = struct.pack("<H", 5)
        signed[48:48] = struct.pack("<HI", 3, 648)
        signed += signed[54:70] + bytes(48)
    for offset, mask in request.get("report_xor", []):
        for at, byte in enumerate(bytes.fromhex(mask), offset):
            signed[at] ^= byte
    td_report_offset = 54 if request.get("td15") else 48
    for offset, mask in request.get("td_report_xor", []):
        for index, byte in enumerate(bytes.fromhex(mask)):
            signed[td_report_offset + offset + index] ^= byte
    attestation_key = key("Attestation").public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    # Quote v4 certification type 6 wraps the QE report, auth data and PCK chain.
    qe_report = bytearray(template[770:1154])
    auth_data = bytes([0x44]) * 32
    qe_report[320:384] = hashlib.sha256(attestation_key + auth_data).digest() + bytes(32)
    inner = (bytes(qe_report) + raw_signature("PCK Leaf", bytes(qe_report))
             + struct.pack("<H", len(auth_data)) + auth_data + struct.pack("<HI", 5, len(chain)) + chain)
    auth = raw_signature("Attestation", bytes(signed)) + attestation_key + struct.pack("<HI", 6, len(inner)) + inner
    quote = bytes(signed) + struct.pack("<I", len(auth)) + auth
    attestation["platform"]["data"]["quote"] = list(quote)
    attestation["stack"]["data"]["report_data"] = list(report_data)
    attestation["stack"]["data"]["config"] = reference["legacy_unit_only"]["config"]
    os_image = {"kind": "tdx_legacy", "os_image_hash": reference["os_image_hash"],
                "machines": [reference["legacy_unit_only"]["machine"]]}
    release = {"release_id": reference["release_id"], "os_images": [os_image]}
    policy = json.loads((HERE / "synthetic_policy.json").read_text())
    policy["tdx"], policy["releases"] = tdx_policy, [release]
    owner_contract = request.get("owner_contract", {"dapp_id": "11" * 32, "account_id": "21" * 32})
    binding = {"v": 1, "network": "66" * 32, "owner_contract": owner_contract, "owner_pubkey": public(OWNER),
               "miner_pubkey": public(MODULE), "nonce": "77" * 32}
    preimage = (b"tee-miner/v1/owner-binding\0\x01" + bytes.fromhex(binding["network"])
                + bytes.fromhex(owner_contract["dapp_id"]) + bytes.fromhex(owner_contract["account_id"])
                + bytes.fromhex(public(OWNER)) + bytes.fromhex(public(MODULE)) + bytes([0x77]) * 32)
    digest = hashlib.sha256(preimage).digest()
    binding.update(binding_hash=digest.hex(), owner_sig=OWNER.sign(digest).hex(), miner_sig=MODULE.sign(digest).hex())
    return {"policy": policy, "admit": {"release_id": release["release_id"], "measurements": {"os_images": [os_image]},
                                       "csp_ids": [], "module": False},
            "verify": {"evidence": {"v": 1, "nonce": nonce.hex(), "key_manifest": base64.b64encode(manifest).decode(),
                                    "attestation": pack(attestation).hex()},
                       "collateral": {"kind": "tdx", "data": collateral}, "binding": binding}}


if __name__ == "__main__":
    if sys.argv[1:] == ["--policy"]:
        print(compact(material()[3]))
    else:
        print(compact(generate(json.load(sys.stdin))))

#!/usr/bin/env python3
"""Create test-authorized SNP collateral; none of these signatures are hardware evidence."""

from datetime import datetime, timezone
from pathlib import Path
import argparse
import base64
import hashlib
import json
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

OUTPUT = Path(__file__).parent
OUTPUT.mkdir(exist_ok=True)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--scratch-dir", type=Path, required=True)
scratch = parser.parse_args().scratch_dir.resolve()
repository = OUTPUT.resolve().parents[3]
if scratch == repository or scratch.is_relative_to(repository):
    parser.error("temporary CA keys require a scratch directory outside the repository")
scratch.mkdir(parents=True, exist_ok=True)
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2030, 1, 1, tzinfo=timezone.utc)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
VCEK_SCALAR = int.from_bytes(bytes([0x73]) * 48, "big")


def name(common_name):
    return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Advanced Micro Devices"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])


def builder(subject, issuer, public, serial):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(public).serial_number(serial)
            .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False))


def usage(ca):
    return x509.KeyUsage(digital_signature=not ca, content_commitment=False,
                         key_encipherment=False, data_encipherment=False,
                         key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                         encipher_only=False, decipher_only=False)


def authority(public):
    return x509.AuthorityKeyIdentifier.from_issuer_public_key(public)


def output(certificate, filename):
    raw = certificate.public_bytes(serialization.Encoding.DER)
    (OUTPUT / filename).write_bytes(raw)
    return raw


ark_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
ask_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
vcek_key = ec.derive_private_key(VCEK_SCALAR, ec.SECP384R1())
ark = (builder(name("ARK-Genoa"), name("ARK-Genoa"), ark_key.public_key(), 1)
       .add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
       .add_extension(usage(True), True)
       .sign(ark_key, hashes.SHA384(), rsa_padding=PSS))
ask = (builder(name("SEV-Genoa"), ark.subject, ask_key.public_key(), 2)
       .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
       .add_extension(usage(True), True)
       .add_extension(authority(ark_key.public_key()), False)
       .sign(ark_key, hashes.SHA384(), rsa_padding=PSS))


def vcek(microcode):
    """The VCEK of the reported TCB whose microcode SVN is `microcode`."""
    leaf = (builder(name("SEV-VCEK"), ask.subject, vcek_key.public_key(), 3)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(usage(False), True)
            .add_extension(authority(ask_key.public_key()), False))
    extensions = {
        "1.3.6.1.4.1.3704.1.1": b"\x02\x01\x00",
        "1.3.6.1.4.1.3704.1.2": b"\x16\x08Genoa-B1",
        "1.3.6.1.4.1.3704.1.3.1": b"\x02\x01\x01",
        "1.3.6.1.4.1.3704.1.3.2": b"\x02\x01\x01",
        "1.3.6.1.4.1.3704.1.3.3": b"\x02\x01\x01",
        "1.3.6.1.4.1.3704.1.3.4": b"\x02\x01\x00",
        "1.3.6.1.4.1.3704.1.3.5": b"\x02\x01\x00",
        "1.3.6.1.4.1.3704.1.3.6": b"\x02\x01\x00",
        "1.3.6.1.4.1.3704.1.3.7": b"\x02\x01\x00",
        "1.3.6.1.4.1.3704.1.3.8": bytes([0x02, 0x01, microcode]),
        "1.3.6.1.4.1.3704.1.4": bytes([0x63]) * 64,
    }
    for oid, value in extensions.items():
        leaf = leaf.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(oid), value), False)
    return leaf.sign(ask_key, hashes.SHA384(), rsa_padding=PSS)


ark_der = output(ark, "synthetic-ark.der")
output(ask, "synthetic-ask.der")
output(vcek(1), "synthetic-vcek.der")
# The same chip after a firmware update that raises the microcode SVN to 2.
output(vcek(2), "synthetic-vcek-microcode-2.der")

with tempfile.TemporaryDirectory(prefix="synthetic-snp-", dir=scratch) as directory:
    temporary = Path(directory)
    (temporary / "ark.pem").write_bytes(ark.public_bytes(serialization.Encoding.PEM))
    (temporary / "ark.key").write_bytes(ark_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (temporary / "index").write_text("")
    (temporary / "crlnumber").write_text("01\n")
    config = f"""[ ca ]
default_ca = synthetic
[ synthetic ]
database = {temporary}/index
new_certs_dir = {temporary}
certificate = {temporary}/ark.pem
private_key = {temporary}/ark.key
default_md = sha384
default_crl_days = 7
crlnumber = {temporary}/crlnumber
policy = policy
crl_extensions = extensions
[ policy ]
commonName = supplied
[ extensions ]
authorityKeyIdentifier = keyid:always
"""
    (temporary / "ca.conf").write_text(config)
    subprocess.run(["openssl", "ca", "-gencrl", "-batch", "-config", str(temporary / "ca.conf"),
                    "-crl_lastupdate", "20260101000000Z", "-crl_nextupdate", "20300101000000Z",
                    "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48",
                    "-out", str(temporary / "crl.pem")], check=True, capture_output=True)
    crl = x509.load_pem_x509_crl((temporary / "crl.pem").read_bytes())
    assert crl.is_signature_valid(ark_key.public_key())
    (OUTPUT / "synthetic-ark-crl.der").write_bytes(crl.public_bytes(serialization.Encoding.DER))

metadata = {
    "notice": "Synthetic test-authorized hierarchy, not AMD or hardware evidence.",
    "ark_sha256": hashlib.sha256(ark_der).hexdigest(),
    "vcek_private_scalar_hex": "73" * 48,
    "report_measurement_hex": "42" * 48,
    "report_chip_id_hex": "63" * 64,
    "valid_at_seconds": 1800000000,
}
(OUTPUT / "provenance.json").write_text(json.dumps(metadata, indent=2) + "\n")
(OUTPUT / "SHA256SUMS").write_text("".join(
    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
    for path in sorted(OUTPUT.glob("*.der"))))

#!/usr/bin/env python3
"""Create a test-only Genoa hierarchy whose VCEK ends before every other cutoff.

It certifies the chip and the reported TCB of the captured router report for a
deliberately public scalar, so a test can sign that report again. None of these
signatures are AMD or hardware evidence, and the CA keys are not kept.
"""

from datetime import datetime, timezone
from pathlib import Path
import argparse
import base64
import json
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

OUTPUT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--scratch-dir", type=Path, required=True)
scratch = parser.parse_args().scratch_dir.resolve()
repository = OUTPUT.parents[4]
if scratch == repository or scratch.is_relative_to(repository):
    parser.error("temporary CA keys require a scratch directory outside the repository")
document = json.loads((OUTPUT.parent / "tinfoil-router-v3/attestation.json").read_bytes())
report = base64.b64decode(document["cpu_evidence"]["report_base64"])
CHIP_ID, TCB = report[416:480], report[384:392]
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
CA_NOT_AFTER = datetime(2030, 1, 1, tzinfo=timezone.utc)
# Before the captured model freshness cutoff, 2026-12-26T02:21:02Z.
VCEK_NOT_AFTER = datetime(2026, 12, 25, tzinfo=timezone.utc)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
VCEK_SCALAR = int.from_bytes(bytes([0x73]) * 48, "big")


def certificate(common_name, public, serial, issuer, signer, ca, extensions=()):
    """`issuer` is the issuer's name; a root is signed by its own key."""
    def name(value):
        return x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Advanced Micro Devices"),
            x509.NameAttribute(NameOID.COMMON_NAME, value),
        ])
    built = (x509.CertificateBuilder().subject_name(name(common_name)).issuer_name(name(issuer))
             .public_key(public).serial_number(serial).not_valid_before(NOT_BEFORE)
             .not_valid_after(CA_NOT_AFTER if ca else VCEK_NOT_AFTER)
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 signer.public_key()), False)
             .add_extension(x509.KeyUsage(
                 digital_signature=not ca, content_commitment=False, key_encipherment=False,
                 data_encipherment=False, key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                 encipher_only=False, decipher_only=False), True))
    for oid, value in extensions:
        built = built.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(oid), value), False)
    return built.sign(signer, hashes.SHA384(), rsa_padding=PSS)


def integer(value):
    return bytes([2, 1, value]) if value < 0x80 else bytes([2, 2, 0, value])


ark_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
ask_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
vcek_key = ec.derive_private_key(VCEK_SCALAR, ec.SECP384R1())
AMD = "1.3.6.1.4.1.3704.1."
ark = certificate("ARK-Genoa", ark_key.public_key(), 1, "ARK-Genoa", ark_key, True)
ask = certificate("SEV-Genoa", ask_key.public_key(), 2, "ARK-Genoa", ark_key, True)
vcek = certificate("SEV-VCEK", vcek_key.public_key(), 3, "SEV-Genoa", ask_key, False, [
    (AMD + "1", integer(0)), (AMD + "2", b"\x16\x08Genoa-B1"), (AMD + "4", CHIP_ID),
    *((f"{AMD}3.{index + 1}", integer(TCB[index])) for index in (0, 1)),
    (AMD + "3.3", integer(TCB[6])), (AMD + "3.8", integer(TCB[7])),
    *((f"{AMD}3.{index}", integer(0)) for index in (4, 5, 6, 7)),
])
for certified, filename in [(ark, "ark.der"), (ask, "ask.der"), (vcek, "vcek.der")]:
    (OUTPUT / filename).write_bytes(certified.public_bytes(serialization.Encoding.DER))

scratch.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(prefix="synthetic-genoa-", dir=scratch) as directory:
    temporary = Path(directory)
    (temporary / "ark.pem").write_bytes(ark.public_bytes(serialization.Encoding.PEM))
    (temporary / "ark.key").write_bytes(ark_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    (temporary / "index").write_text("")
    (temporary / "crlnumber").write_text("01\n")
    (temporary / "ca.conf").write_text(f"""[ ca ]
default_ca = synthetic
[ synthetic ]
database = {temporary}/index
new_certs_dir = {temporary}
certificate = {temporary}/ark.pem
private_key = {temporary}/ark.key
default_md = sha384
crlnumber = {temporary}/crlnumber
policy = policy
crl_extensions = extensions
[ policy ]
commonName = supplied
[ extensions ]
authorityKeyIdentifier = keyid:always
""")
    subprocess.run(["openssl", "ca", "-gencrl", "-batch", "-config", str(temporary / "ca.conf"),
                    "-crl_lastupdate", "20260101000000Z", "-crl_nextupdate", "20300101000000Z",
                    "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48",
                    "-out", str(temporary / "crl.pem")], check=True, capture_output=True)
    crl = x509.load_pem_x509_crl((temporary / "crl.pem").read_bytes())
    assert crl.is_signature_valid(ark_key.public_key())
    (OUTPUT / "ark-crl.der").write_bytes(crl.public_bytes(serialization.Encoding.DER))

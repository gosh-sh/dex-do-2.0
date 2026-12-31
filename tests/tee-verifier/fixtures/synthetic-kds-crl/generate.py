#!/usr/bin/env python3
"""Make the synthetic revocation lists of the KDS lookup tests, never hardware evidence.

  generate.py OUTPUT SCRATCH

OUTPUT is a new directory. The CA keys exist only in a temporary directory under SCRATCH."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID, ObjectIdentifier

output, scratch = Path(sys.argv[1]), Path(sys.argv[2])
output.mkdir(parents=True)
START, END = datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2030, 1, 1, tzinfo=timezone.utc)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Advanced Micro Devices"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def certificate(subject, issuer, key, signer, serial, path_length=None, extensions=()):
    ca = path_length is not None
    result = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
              .public_key(key).serial_number(serial).not_valid_before(START).not_valid_after(END)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(key), False)
              .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), True)
              .add_extension(x509.KeyUsage(digital_signature=not ca, content_commitment=False, key_encipherment=False,
                                           data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                                           crl_sign=ca, encipher_only=False, decipher_only=False), True)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False))
    for oid, value in extensions:
        result = result.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(oid), value), False)
    return result.sign(signer, hashes.SHA384(), rsa_padding=PSS)


def emit(item, filename):
    (output / filename).write_bytes(item.public_bytes(serialization.Encoding.DER))


def integer(value):
    return b"\x02\x01" + bytes([value])


ark_key, ask_key, other_key = (rsa.generate_private_key(public_exponent=65537, key_size=4096) for _ in range(3))
# The report signing key of the lookup tests (`vcek_fixture.rs`).
vcek_key = ec.derive_private_key(int.from_bytes(bytes([0x74]) * 48, "big"), ec.SECP384R1())
ark = certificate("ARK-Genoa", "ARK-Genoa", ark_key.public_key(), ark_key, 1, 1)
ask = certificate("SEV-Genoa", "ARK-Genoa", ask_key.public_key(), ark_key, 2, 0)
emit(ark, "genoa-ark.der")
emit(ask, "genoa-ask.der")
AMD = "1.3.6.1.4.1.3704.1."
for serial, letter, chip in ((3, "a", 0xa1), (4, "b", 0xb2)):
    tcb = {"1": 1, "2": 2, "3": 3, "4": 0, "5": 0, "6": 0, "7": 0, "8": 4}
    emit(certificate("SEV-VCEK", "SEV-Genoa", vcek_key.public_key(), ask_key, serial, extensions=[
        (AMD + "1", integer(0)), (AMD + "2", b"\x16\x08Genoa-B1"),
        *((AMD + "3." + part, integer(value)) for part, value in tcb.items()),
        (AMD + "4", bytes([chip]) * 64)]), f"genoa-vcek-{letter}.der")

with tempfile.TemporaryDirectory(dir=scratch) as directory:
    def revocation_list(filename, first, end, issuer=ark, key=ark_key, revoked=None, key_id=True):
        with tempfile.TemporaryDirectory(dir=directory) as ca:
            ca = Path(ca)
            (ca / "ca.pem").write_bytes(issuer.public_bytes(serialization.Encoding.PEM))
            (ca / "ca.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (ca / "index").write_text("")
            (ca / "crlnumber").write_text("01\n")
            (ca / "ca.conf").write_text(f"""[ca]
default_ca = synthetic
[synthetic]
database = {ca}/index
certificate = {ca}/ca.pem
private_key = {ca}/ca.key
default_md = sha384
crlnumber = {ca}/crlnumber
policy = policy
{"crl_extensions = extensions" if key_id else ""}
[policy]
commonName = supplied
[extensions]
authorityKeyIdentifier = keyid:always
""")
            command = ["openssl", "ca", "-batch", "-config", str(ca / "ca.conf")]
            if revoked is not None:
                (ca / "revoked.pem").write_bytes(revoked.public_bytes(serialization.Encoding.PEM))
                subprocess.run([*command, "-revoke", str(ca / "revoked.pem"), "-crl_reason", "keyCompromise"],
                               check=True, capture_output=True)
            subprocess.run([*command, "-gencrl", "-crl_lastupdate", first, "-crl_nextupdate", end,
                            "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:48",
                            "-out", str(ca / "crl.pem")], check=True, capture_output=True)
            emit(x509.load_pem_x509_crl((ca / "crl.pem").read_bytes()), filename)

    revocation_list("crl-current.der", "20270101000000Z", "20300101000000Z")
    revocation_list("crl-expired.der", "20260101000000Z", "20270109010000Z")
    revocation_list("crl-not-yet-valid.der", "20280101000000Z", "20300101000000Z")
    revocation_list("crl-revoked.der", "20270101000000Z", "20300101000000Z", revoked=ask)
    # The same issuer name, and no key identifier that would name the other key: only the signature differs.
    revocation_list("crl-other-key.der", "20270101000000Z", "20300101000000Z", key=other_key, key_id=False,
        issuer=certificate("ARK-Genoa", "ARK-Genoa", other_key.public_key(), other_key, 1, 1))
    # The same key: only the issuer's name, that of another product, differs.
    revocation_list("crl-other-product.der", "20270101000000Z", "20300101000000Z",
        issuer=certificate("ARK-Milan", "ARK-Milan", ark_key.public_key(), ark_key, 1, 1))

(output / "SHA256SUMS").write_text("".join(
    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in sorted(output.glob("*.der"))))

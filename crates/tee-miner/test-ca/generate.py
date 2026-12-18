#!/usr/bin/env python3
"""Write the test CA of test builds and its private key; both are public and NOT TRUSTED.

RFC 6979 deterministic ECDSA makes the output byte-identical on every run."""

from datetime import datetime, timezone
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
NAME = "TEE Miner LOCAL TEST CA - NOT TRUSTED"
SCALAR = int.from_bytes(bytes([0x75]) * 32, "big")  # deliberately public

key = ec.derive_private_key(SCALAR, ec.SECP256R1())
public = key.public_key()
spki = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)])
usage = x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                      data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                      encipher_only=False, decipher_only=False)
certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(public)
               .serial_number(1)
               .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
               .not_valid_after(datetime(2126, 1, 1, tzinfo=timezone.utc))
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(usage, critical=True)
               # The key identifier that rcgen writes into the leaves as their authority key identifier.
               .add_extension(x509.SubjectKeyIdentifier(hashlib.sha256(spki).digest()[:20]), critical=False)
               .sign(key, hashes.SHA256(), ecdsa_deterministic=True))
(HERE / "test-ca.der").write_bytes(certificate.public_bytes(serialization.Encoding.DER))
(HERE / "test-ca-key.der").write_bytes(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))

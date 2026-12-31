#!/usr/bin/env python3
"""Synthetic TEST collateral with one item that ends before all others, or that names no end.

Argument: snp or tdx. Stdout: a list of {item, ends, collateral, evidence?, policy?}, where `ends` is
null for the item without an end. The TDX samples are those of tdx_fixture.py. The SNP samples are the
certificates and the revocation list of synthetic-https-v2, issued again by RSA keys that are new in
every run. Nothing here is processor evidence.
"""

import base64
from datetime import datetime, timezone
import json
import sys
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import tdx_fixture as fixture

EARLY = 1800086400  # One day after the chain time of the tests; every other item ends at fixture.END.
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)


def day(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc)


def without_end(revocations):
    """The signed part of a DER revocation list without its nextUpdate, which X.509 leaves optional."""
    parts = fixture.children(fixture.children(revocations)[0])
    return fixture.der(0x30, b"".join(parts[:4] + parts[5:]))


def early(build, label):
    """`build` (a certificate or a revocation list of the TDX fixture) ends early for the item `label`."""
    def built(name, *arguments, **options):
        with mock.patch.object(fixture, "END", EARLY if name == label else fixture.END):
            return build(name, *arguments, **options)
    return built


def tdx():
    crl = fixture.crl

    def endless(label):
        def built(issuer):
            if issuer != label:
                return crl(issuer)
            _, algorithm, _ = fixture.children(crl(issuer))
            tbs = without_end(crl(issuer))
            signed = encode_dss_signature(*fixture.signature(issuer, tbs))
            return fixture.der(0x30, tbs + algorithm + fixture.der(0x03, b"\0" + signed))
        return built

    changes = [("certificate", label, EARLY, early(fixture.certificate, label))
               for label in ("Root CA", "PCK Platform CA", "PCK Leaf", "TCB Signing")]
    for label in ("Root CA", "PCK Platform CA"):
        changes += [("crl", label, EARLY, early(crl, label)), ("crl", label, None, endless(label))]
    for kind, label, ends, built in changes:
        with mock.patch.object(fixture, kind, built):
            yield f"{label} {kind}", ends, fixture.generate({"nonce": "77" * 32})
    for field in ("tcb_info", "qe_identity"):
        for ends in (EARLY, None):
            sample = fixture.generate({"nonce": "77" * 32})
            data = sample["verify"]["collateral"]["data"]
            document = json.loads(data[field])
            del document["nextUpdate"]
            if ends:
                document["nextUpdate"] = day(ends).strftime("%Y-%m-%dT%H:%M:%SZ")
            data[field] = fixture.compact(document)
            data[field + "_signature"] = fixture.raw_signature("TCB Signing", data[field].encode()).hex()
            yield field, ends, sample


def snp():
    committed = fixture.FIXTURES / "synthetic-https-v2"
    ark, ask = (rsa.generate_private_key(public_exponent=65537, key_size=4096) for _ in range(2))
    # The public scalar with which the synthetic reports are signed.
    vcek = ec.derive_private_key(int.from_bytes(bytes([0x73]) * 48, "big"), ec.SECP384R1())

    def certificate(name, key, issuer, ends):
        old = x509.load_der_x509_certificate((committed / f"synthetic-{name}.der").read_bytes())
        builder = (x509.CertificateBuilder().subject_name(old.subject).issuer_name(old.issuer)
                   .serial_number(old.serial_number).public_key(key.public_key())
                   .not_valid_before(day(fixture.START)).not_valid_after(day(ends)))
        for extension in old.extensions:
            value = extension.value
            if isinstance(value, x509.SubjectKeyIdentifier):
                value = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
            elif isinstance(value, x509.AuthorityKeyIdentifier):
                value = x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key())
            builder = builder.add_extension(value, extension.critical)
        return (builder.sign(issuer, hashes.SHA384(), rsa_padding=PSS)
                .public_bytes(serialization.Encoding.DER))

    def revocations(ends):
        old = (committed / "synthetic-ark-crl.der").read_bytes()
        tbs, algorithm, _ = fixture.children(old)
        parts = fixture.children(tbs)
        parts[4] = fixture.der(0x17, day(ends or EARLY).strftime("%y%m%d%H%M%SZ").encode())
        tbs = fixture.der(0x30, b"".join(parts))
        if ends is None:
            tbs = without_end(fixture.der(0x30, tbs))
        issuer = x509.load_der_x509_certificate((committed / "synthetic-ark.der").read_bytes())
        named = [x509.SubjectKeyIdentifier.from_public_key(key).digest
                 for key in (issuer.public_key(), ark.public_key())]
        tbs = tbs.replace(*named)
        signed = ark.sign(tbs, PSS, hashes.SHA384())
        return fixture.der(0x30, tbs + algorithm + fixture.der(0x03, b"\0" + signed))

    for item, end in [("ark", EARLY), ("ask", EARLY), ("vcek", EARLY), ("crl", EARLY), ("crl", None)]:
        ends = dict.fromkeys(("ark", "ask", "vcek", "crl"), fixture.END) | {item: end}
        encoded = [base64.b64encode(raw).decode() for raw in (
            certificate("ark", ark, ark, ends["ark"]), certificate("ask", ask, ark, ends["ask"]),
            certificate("vcek", vcek, ask, ends["vcek"]), revocations(ends["crl"]))]
        yield item, end, {"ark_der": encoded[0], "intermediate_der": encoded[1], "vek_der": encoded[2],
                          "crls_der": encoded[3:]}


if sys.argv[1] == "snp":
    samples = [{"item": item, "ends": ends, "collateral": {"kind": "snp", "data": data}}
               for item, ends, data in snp()]
else:
    samples = [{"item": item, "ends": ends, "policy": sample["policy"],
                "evidence": sample["verify"]["evidence"], "collateral": sample["verify"]["collateral"]}
               for item, ends, sample in tdx()]
print(fixture.compact(samples))

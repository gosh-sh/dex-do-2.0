"""The market scenarios' side of the real verifiers: their test-policy builds, the releases the synthetic evidence
admits and the hardware it names. Synthetic TEST trust only (README.md)."""
import base64
import hashlib
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import evidence as ev

NAME = {1: "tdx", 2: "snp", 3: "nitro"}
# The only machines the synthetic evidence can sign for: the retained VCEK's chip and the fixture's PCK PPID.
HW = {"snp": {"kind": "snp", "chip_id": "63" * 64},
      "tdx": {"kind": "tdx", "ppid": hashlib.sha256(b"synthetic TEST TDX PPID").digest()[:16].hex()}}


def artifacts(index):
    """{platform: artifact dir} from build.py's artifacts.json, or from the latest-artifacts.json pointing at it."""
    data = json.loads(Path(index).read_text())
    if "index" in data:
        data = json.loads(Path(data["index"]).read_text())
    return {p: Path(data[p]) for p in ("snp", "tdx", "nitro")}


def admits():
    """{platform: tee.admit object} of the releases the generated evidence attests."""
    miner, operator = ev.test_key(1), ev.test_key(2)
    manifest = ev.manifest(miner, operator, seller_wallet_key=bytes(32))
    owner = "11" * 32 + ":" + "22" * 32
    return {p: ev.generate(p, bytes(32), miner, owner, manifest, owner_key=operator)["admit"]
            for p in ("snp", "tdx", "nitro")}


def publication_init(owner_id):
    """Raw init of a verifier's K2 publication copy, deployed externally with `owner_id`: K1 `ids` of eleven package ids, the 352 raw bytes the verifier's init takes. A synthetic nonzero catalog id satisfies the current constructor. The copy
    lives in a DApp of its own, outside its K1 place, where nobody accepts it."""
    del owner_id
    return bytes(10 * 32) + bytes([1]) * 32


def large_snp_measurements(release_id):
    """About 1 KiB of SNP measurements the real verifier still verifies with: at most 8 OS images per release
    (tee-miner-verifier MAX_OS_IMAGES; a release with more makes every SNP verification fail input_too_large) and
    one UKI entry."""
    images = [{"kind": "snp", "os_image_hash": hashlib.sha256(bytes([i])).hexdigest()} for i in range(8)]
    uki = [{"release_id": release_id.hex(), "measurement": "01" * 48, "guest_policy": 131072,
            "firmware_sha256": "02" * 32, "vcpus": 1, "vcpu_type": "EPYC-Genoa", "guest_features": 0}]
    return ev.canonical({"os_images": images, "uki": uki})


def measurements(admit):
    return ev.canonical(admit["measurements"])


def snp_registration(body, wallet, wallet_key, network, admitted, now):
    """A second reader of a published `tee.verify` (Test Specification SSSC-03): it appraises the openings of an SNP
    registration with no code of the verifier contract and returns what the registration has to name. A check that
    does not hold raises."""
    submission = json.loads(body[4:])
    evidence, data, binding = submission["evidence"], submission["collateral"]["data"], submission["binding"]
    ark, ask, vcek = [base64.b64decode(data[name]) for name in ("ark_der", "intermediate_der", "vek_der")]
    assert ark == (ev.FIXTURES / "synthetic-https-v2/synthetic-ark.der").read_bytes(), "another root"
    root, middle, leaf = map(x509.load_der_x509_certificate, (ark, ask, vcek))
    for certificate, issuer in [(root, root), (middle, root), (leaf, middle)]:
        certificate.verify_directly_issued_by(issuer)
        assert certificate.not_valid_before_utc.timestamp() <= now < certificate.not_valid_after_utc.timestamp()
    revoked, = [x509.load_der_x509_crl(base64.b64decode(crl)) for crl in data["crls_der"]]
    assert revoked.is_signature_valid(root.public_key())
    assert revoked.get_revoked_certificate_by_serial_number(middle.serial_number) is None
    report = bytes(ev.tdx.unpack(bytes.fromhex(evidence["attestation"]))["platform"]["data"]["report"])
    r, s = (int.from_bytes(report[at:at + 72], "little") for at in (0x2a0, 0x2e8))
    leaf.public_key().verify(encode_dss_signature(r, s), report[:0x2a0], ec.ECDSA(hashes.SHA384()))
    chip = leaf.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.3704.1.4")).value.value
    assert chip[-64:] == report[0x1a0:0x1e0], "the key of another chip"
    raw, nonce = base64.b64decode(evidence["key_manifest"]), bytes.fromhex(evidence["nonce"])
    assert report[0x50:0x90] == hashlib.sha512(
        b"tee-miner/v1/attest\0" + nonce + hashlib.sha256(raw).digest()).digest(), "other report data"
    release, = [release for release, admit in admitted for image in admit["measurements"]["uki"]
                if bytes.fromhex(image["measurement"]) == report[0x90:0xc0]
                and image["guest_policy"] == int.from_bytes(report[8:16], "little")]
    manifest = json.loads(raw)
    assert manifest["tools"]["seller"]["wallet_ed25519"] == wallet_key.hex(), "the keys of another wallet"
    digest = hashlib.sha256(b"tee-miner/v1/owner-binding\0\x01" + network + ev.address_bytes(wallet)
                            + bytes.fromhex(manifest["operator"] + manifest["sign"] + binding["nonce"])).digest()
    for key, signature in [(manifest["operator"], "owner_sig"), (manifest["sign"], "miner_sig")]:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(bytes.fromhex(binding[signature]), digest)
    return dict(nonce=nonce, miner_pubkey=manifest["sign"], tls_spki_sha256=manifest["tls_spki_sha256"],
                release_id=release, chip_id=chip[-64:].hex())


def wrong_miner_signature(submission, signer):
    """The binding with its miner signature by another key."""
    digest = bytes.fromhex(submission["binding"]["binding_hash"])
    submission["binding"]["miner_sig"] = signer.sign(digest).hex()

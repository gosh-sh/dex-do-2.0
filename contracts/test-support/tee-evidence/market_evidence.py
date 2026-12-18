"""The market scenarios' side of the real verifiers: their test-policy builds, the releases the synthetic evidence
admits and the hardware it names. Synthetic TEST trust only (README.md)."""
import hashlib
import json
from pathlib import Path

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
    """Raw init of a verifier's K2 publication copy, deployed externally with `owner_id`: K1 `ids` of ten zero package ids, the 320 raw bytes the verifier's init takes. The copy
    lives in a DApp of its own, outside its K1 place, where nobody accepts it."""
    del owner_id
    return bytes(10 * 32)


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


def wrong_miner_signature(submission, signer):
    """The binding with its miner signature by another key."""
    digest = bytes.fromhex(submission["binding"]["binding_hash"])
    submission["binding"]["miner_sig"] = signer.sign(digest).hex()

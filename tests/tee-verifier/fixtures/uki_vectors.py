"""Independent measured-UKI wire/hash vectors; Python standard library only.

Run after copying the SHA256SUMS-identified hardware files. No verifier imports,
private keys, network access, UKI binaries, or prepared-cache fabrication.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import ssl


FIXTURES = Path(__file__).resolve().parent
UKI = FIXTURES / "vpsbg-turin-2026-10-31"
NOW = 1_793_463_366
EXPIRES = 1_796_778_000
MAX_SNP_UKI_ENTRIES = 32
ABI_QUALIFICATION = (
    "MAX_SNP_UKI_ENTRIES = 32, rejection at policy bounds of recorded guest_policy DEBUG or migration bits "
    "(including unused rows, before any cryptography), and the snp.uki[] field names are the "
    "adopted verifier-ABI decisions, fail-closed like the existing bounds.rs limits; they are not derived "
    "from the specification. Missing genuine unsafe-report fixtures: DEBUG, migration, HOST_DATA, ID_KEY_DIGEST."
)
FIRMWARE = "e4ac90be71f3b455922ebc7106c5630536bf67027de585e34319b0a42fcd716e"
RELEASE1 = "544c51232d828832f4256f603d068c2f20d3c4a579bf9a59be3622d65ab46978"
RELEASE2 = "2f68cdbd00774d814e5d5507145d5131352638665fac03e614a3581361f8da84"
REPORTS = ["uki2-bound-5a.hex", "uki2-bound-5b.hex", "report-uki2.hex", "report-uki1.hex", "report.hex"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def report(name):
    return bytes.fromhex((UKI / name).read_text())


def msgpack(value):
    # The pinned producer uses named maps and Vec<u8> numeric arrays. This
    # deliberately small fixture encoder supports exactly those JSON types.
    if isinstance(value, int):
        return bytes([value]) if value < 128 else b"\xcc" + bytes([value])
    if isinstance(value, str):
        data = value.encode()
        return (bytes([0xa0 | len(data)]) if len(data) < 32 else b"\xd9" + bytes([len(data)])) + data
    if isinstance(value, list):
        prefix = bytes([0x90 | len(value)]) if len(value) < 16 else b"\xdc" + len(value).to_bytes(2, "big")
        return prefix + b"".join(msgpack(item) for item in value)
    if isinstance(value, dict):
        return bytes([0x80 | len(value)]) + b"".join(msgpack(k) + msgpack(v) for k, v in value.items())
    raise TypeError(type(value))


def attestation(raw, kind="sev-snp", dstack=False, stack_report_data=None):
    platform = {"report": list(raw), "cert_chain": [], "mr_config": "{}"}
    if kind == "tdx":
        platform = {"quote": list((FIXTURES / "dcap07/tdx_quote").read_bytes()), "event_log": []}
    stack = {"report_data": list(raw[0x50:0x90] if stack_report_data is None else stack_report_data)}
    if dstack:
        stack.update(runtime_events=[], config="{}")
    return msgpack({"version": 1, "platform": {"kind": kind, "data": platform},
                    "stack": {"kind": "dstack" if dstack else "uki", "data": stack}})


def generate():
    listed = dict(line.split(maxsplit=1)[::-1] for line in (UKI / "SHA256SUMS").read_text().splitlines())
    for name in REPORTS + ["vcek_turin.der", "turin_cert_chain.pem", "turin_crl.der",
                           "report_data_bound_5a.txt", "report_data_bound_5b.txt", "report_data.txt"]:
        assert sha((UKI / name).read_bytes()) == listed[name], name
    reports = {name: report(name) for name in REPORTS}
    assert all(len(raw) == 1184 for raw in reports.values())
    template = json.loads((FIXTURES / "cache_preparation_call.json").read_text())
    manifest64 = template["submission"]["evidence"]["key_manifest"]
    manifest = base64.b64decode(manifest64)
    manifest_hash = sha(manifest)
    for suffix in ("5a", "5b"):
        raw = reports[f"uki2-bound-{suffix}.hex"]
        expected = hashlib.sha512(b"tee-miner/v1/attest\0" + bytes.fromhex(suffix * 32) + bytes.fromhex(manifest_hash)).digest()
        assert raw[0x50:0x90] == expected
        assert (UKI / f"report_data_bound_{suffix}.txt").read_text().strip() == expected.hex()
    pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", (UKI / "turin_cert_chain.pem").read_text(), re.S)
    ask, ark = [ssl.PEM_cert_to_DER_cert(pem) for pem in pems]
    platform = {"product": "turin", "key_type": "vcek", "ark_sha256": sha(ark), "allowed_report_versions": [5],
                "vmpl": 0, "min_reported_tcb": {"bootloader": 3, "tee": 2, "snp": 6, "microcode": 98, "fmc": 1},
                "up_to_date_tcb": {"bootloader": 3, "tee": 2, "snp": 6, "microcode": 98, "fmc": 1}}
    def entry(release, raw):
        return {"release_id": release, "measurement": raw[0x90:0xc0].hex(), "guest_policy": 196608,
                "firmware_sha256": FIRMWARE, "vcpus": 1, "vcpu_type": "EPYC-Turin", "guest_features": 1}
    one, two = entry(RELEASE1, reports["report-uki1.hex"]), entry(RELEASE2, reports["uki2-bound-5a.hex"])
    policy = {"releases": [], "tdx": {"root_ca_der": "", "modules": [], "xfam": [], "mr_config_ids": [], "mr_owners": [], "mr_owner_configs": []},
              "snp": {"platforms": [platform], "uki": [two]}, "tcb": {"rules": []}, "provider": {"level": "a"}}
    policies = {"uki2-approved": policy}
    for name, rows in [("uki1-only", [one]), ("empty-uki", []),
                       ("debug-entry", [dict(two, guest_policy=196608 | (1 << 19))]),
                       ("different-guest-policy", [dict(two, guest_policy=196608 ^ (1 << 16))]),
                       ("migration-entry", [dict(two, guest_policy=196608 | (1 << 18))])]:
        policies[name] = copy.deepcopy(policy)
        policies[name]["snp"]["uki"] = rows
    for name, value in policies.items():
        write(UKI / f"policy-{name}.json", value)
    collateral = {"kind": "snp", "data": {"ark_der": base64.b64encode(ark).decode(), "intermediate_der": base64.b64encode(ask).decode(),
                  "vek_der": base64.b64encode((UKI / "vcek_turin.der").read_bytes()).decode(),
                  "crls_der": [base64.b64encode((UKI / "turin_crl.der").read_bytes()).decode()]}}
    evidence = {"v": 1, "nonce": "5a" * 32, "key_manifest": manifest64,
                "attestation": attestation(reports["uki2-bound-5a.hex"]).hex()}
    base = {"v": 1, "submission": {"v": 1, "evidence": evidence, "collateral": collateral}, "policy": policy, "expected_nonce": "5a" * 32}
    cases = []
    def add(name, filename="uki2-bound-5a.hex", policy_name="uki2-approved", error=None, nonce="5a", expected_nonce=None, raw=None, kind="sev-snp", stack_report_data=None):
        raw = reports[filename] if raw is None else raw
        carrier = attestation(raw, kind=kind, stack_report_data=stack_report_data)
        ev = dict(evidence, nonce=nonce * 32, attestation=carrier.hex())
        row = {"name": name, "source_report": filename, "evidence": ev,
               "policy": copy.deepcopy(policies[policy_name]), "expected_nonce": (expected_nonce or nonce) * 32,
               "expected_error": error}
        if error is None:
            keys = json.loads(manifest)
            row["expected_verified"] = {"v": 1, "platform": "snp", "hw_identity": {"kind": "snp", "chip_id": "56268bffad495e08" + "00" * 56, "key_type": "vcek"},
                "release_id": RELEASE2, "miner_pubkey": keys["sign"], "key_manifest_hash": manifest_hash, "tool_keys": keys["tools"],
                "tcb_status": "UpToDate", "collateral_expires_at": EXPIRES, "attestation_hash": sha(carrier)}
        cases.append(row)
        return row
    add("positive_5a")
    add("positive_5b", "uki2-bound-5b.hex", nonce="5b")
    add("wrong_nonce_5b_with_5a_context", "uki2-bound-5b.hex", nonce="5b", expected_nonce="5a", error="invalid_binding")
    add("relabelled_5b_nonce", "uki2-bound-5b.hex", error="invalid_binding")
    changed = add("wrong_manifest", error="invalid_binding")
    changed_manifest = manifest.replace(json.loads(manifest)["kem"].encode(), b"42" * 32, 1)
    assert changed_manifest != manifest
    changed["evidence"]["key_manifest"] = base64.b64encode(changed_manifest).decode()
    for name, filename, bound_manifest in [
        ("substituted_stack_report_data_nonce", "uki2-bound-5b.hex", manifest),
        ("substituted_stack_report_data_manifest", "uki2-bound-5a.hex", changed_manifest),
    ]:
        substituted = hashlib.sha512(b"tee-miner/v1/attest\0" + bytes.fromhex("5a" * 32) + hashlib.sha256(bound_manifest).digest()).digest()
        assert substituted != reports[filename][0x50:0x90]
        row = add(name, filename, error="measurement_rejected", stack_report_data=substituted)
        row["evidence"]["key_manifest"] = base64.b64encode(bound_manifest).decode()
        row["qualification"] = "Unchanged genuine signed report; unsigned stack REPORT_DATA recomputed for the submitted manifest and nonce/context 5a. Binding authority is the signed report only; carrier disagreement maps to code 10 (appraisal.rs:189-190)."
    add("uki1_other_release", "report-uki1.hex", error="measurement_rejected")
    add("grub_no_measured_boot", "report.hex", error="measurement_rejected")
    add("uki2_placeholder_not_full_positive", "report-uki2.hex", error="invalid_binding")
    add("uki2_against_uki1_only", policy_name="uki1-only", error="measurement_rejected")
    add("uki1_approved_but_unbound", "report-uki1.hex", policy_name="uki1-only", error="invalid_binding")
    add("empty_uki_list", policy_name="empty-uki", error="measurement_rejected")
    missing = add("no_uki_field", error="measurement_rejected")
    del missing["policy"]["snp"]["uki"]
    add("recorded_policy_mismatch", policy_name="different-guest-policy", error="policy_rejected")
    add("debug_policy_entry_at_bounds", policy_name="debug-entry", error="policy_rejected")
    add("migration_policy_entry_at_bounds", policy_name="migration-entry", error="policy_rejected")
    both = add("matching_entry_is_second")
    both["policy"]["snp"]["uki"].insert(0, one)
    first = add("matching_entry_is_first")
    first["policy"]["snp"]["uki"].append(one)
    for name, offset, mask in [("flipped_report_byte", 0x50, 1), ("tampered_host_data", 0xc0, 1),
                                ("tampered_id_key_digest", 0xe0, 1), ("tampered_report_debug", 10, 8)]:
        changed = bytearray(reports["uki2-bound-5a.hex"]); changed[offset] ^= mask
        row = add(name, raw=bytes(changed), error="invalid_snp_evidence")
        row["mutation"] = {"offset": offset, "xor": mask, "qualification": "invalid signature; cannot exercise authenticated policy_rejected"}
    debug = add("tampered_debug_even_if_recorded", policy_name="debug-entry", error="policy_rejected",
                raw=reports["uki2-bound-5a.hex"][:10] + bytes([reports["uki2-bound-5a.hex"][10] ^ 8]) + reports["uki2-bound-5a.hex"][11:])
    debug["qualification"] = ABI_QUALIFICATION + " This tampered report is not an authenticated DEBUG fixture."
    signature = bytearray(reports["uki2-bound-5a.hex"])
    signature[0x2a0] ^= 1
    row = add("report_signature_only_corrupted", raw=bytes(signature), error="invalid_snp_evidence")
    row["mutation"] = {"offset": 0x2a0, "xor": 1, "qualification": "Report signature R scalar only; signed report prefix unchanged; collateral preparation must succeed."}
    row["group"] = "platform_authentication"
    for name, field in [("ask_signature_corrupted", "intermediate_der"),
                        ("vcek_signature_corrupted", "vek_der"), ("crl_signature_corrupted", "crls_der")]:
        row = add(name, error="invalid_snp_evidence")
        row["collateral"] = copy.deepcopy(collateral)
        original = collateral["data"][field][0] if field == "crls_der" else collateral["data"][field]
        damaged = bytearray(base64.b64decode(original))
        damaged[-1] ^= 1
        value = base64.b64encode(damaged).decode()
        row["collateral"]["data"][field] = [value] if field == "crls_der" else value
        row["collateral_mutation"] = {"field": field, "offset": len(damaged) - 1, "xor": 1,
            "qualification": "Final DER signature byte only; authentic signed contents preserved; collateral preparation must reject."}
        row["group"] = "platform_authentication"
    row = add("absent_crl", error="invalid_snp_evidence")
    row["collateral"] = copy.deepcopy(collateral)
    row["collateral"]["data"]["crls_der"] = []
    row["group"] = "platform_authentication"
    row = add("collateral_expired", error="invalid_snp_evidence")
    row["now_seconds"] = EXPIRES
    row["cached_preparation_now_seconds"] = NOW
    row["group"] = "platform_authentication"
    row["qualification"] = "At CRL nextUpdate, cold verification and preparation reject; cached verification uses a genuine cache prepared at the original valid time."
    tdx = add("tdx_platform_uki_stack", kind="tdx", error="unsupported_evidence")
    # Use matching genuine TDX collateral/policy: a collateral-kind mismatch
    # must not be the reason the unsupported platform/stack pair is rejected.
    tdx["collateral"] = {"kind": "tdx", "data": json.loads((FIXTURES / "dcap07/tdx_quote_collateral.json").read_text())}
    tdx["policy"]["tdx"] = json.loads((FIXTURES / "dcap07/tdx_quote_policy.json").read_text())
    for name, field, value in [("vmpl_rejected", "vmpl", 1), ("report_version_rejected", "allowed_report_versions", [4]),
                               ("tcb_floor_rejected", "min_reported_tcb", dict(platform["min_reported_tcb"], fmc=2)),
                               ("ark_pin_rejected", "ark_sha256", "00" * 32)]:
        row = add(name, error="invalid_snp_evidence" if field == "ark_sha256" else "policy_rejected")
        row["policy"]["snp"]["platforms"][0][field] = value
    provider = add("provider_b_rejected", error="provider_rejected")
    provider["policy"]["provider"] = {"level": "b", "tdx_ppid_sha256": [], "snp_chip_ids": []}
    preparation_errors = {"debug_policy_entry_at_bounds": "policy_rejected", "migration_policy_entry_at_bounds": "policy_rejected",
                          "tampered_debug_even_if_recorded": "policy_rejected", "tdx_platform_uki_stack": "unsupported_evidence",
                           "ark_pin_rejected": "invalid_snp_evidence", "ask_signature_corrupted": "invalid_snp_evidence",
                           "vcek_signature_corrupted": "invalid_snp_evidence", "crl_signature_corrupted": "invalid_snp_evidence",
                           "absent_crl": "invalid_snp_evidence", "collateral_expired": "invalid_snp_evidence"}
    for row in cases:
        row["expected_preparation_error"] = preparation_errors.get(row["name"])
        if row["name"] in ("debug_policy_entry_at_bounds", "migration_policy_entry_at_bounds"):
            row["qualification"] = ABI_QUALIFICATION
    corpus = {"v": 1, "source_head": "898daf1f530c38c2b3d6568f0fa6cc666fc79ee2", "now_seconds": NOW,
              "qualification": ABI_QUALIFICATION,
              "max_snp_uki_entries": MAX_SNP_UKI_ENTRIES, "base_call": base, "cases": cases}
    write(UKI / "cases.json", corpus)
    preparation = copy.deepcopy(base); del preparation["expected_nonce"]
    write(UKI / "preparation-call.json", preparation)
    # Every directory member except the self-referential provenance file is
    # hashed. The parent provenance file pins this manifest's own SHA-256.
    files = []
    for path in sorted(UKI.iterdir()):
        if path.name == "provenance.json" or not path.is_file():
            continue
        files.append({"path": path.name, "bytes": path.stat().st_size, "sha256": sha(path.read_bytes()),
                      "origin": "hardware capture/KDS, byte-preserved" if path.name in listed else "independent test derivation"})
    write(UKI / "provenance.json", {"v": 1, "fixed_now_seconds": NOW, "source_head": corpus["source_head"],
        "origin": "Owner-retained VPSBG CVM 212.73.134.32 captures, 2026-10-31; KVM/Proxmox; AMD EPYC Turin 26/2/1; 1 vCPU; Ubuntu 24.04; kernel 6.8.0-147-generic; SNP_GET_REPORT via /dev/sev-guest, sev 8.0.0 Firmware::get_ext_report, VMPL 0; no hypervisor certificates",
        "source_directory": "<scratch>/tee-verifier/hardware/2026-10-31-vpsbg-snp",
        "qualification": "5a/5b are genuine signed miner-REPORT_DATA-bound verification vectors, not evidence of a production miner UKI, provider ownership proof, reproducible release, or SDK/runtime qualification. Other three reports are measurement-stage fixtures with unrelated placeholder manifests, never full positives.",
        "full_binding_reports": REPORTS[:2], "measurement_stage_only": REPORTS[2:],
        "firmware": {"filename": "OVMF_SEV_MEASUREDBOOT_4M.fd", "sha256": FIRMWARE, "publication": "https://github.com/vpsbg/ovmf-measured-boot", "source_revision": "fbe0805b2091393406952e84724188f8c1941837", "build_target": "OvmfPkg/AmdSev/AmdSevX64.dsc"},
        "measured_releases": [one, two],
        "measurement_reproduction": {"origin": "Owner-provided offline reproduction; not rerun in brief A (UKI bytes outside scope)", "tool": "sev-snp-measure 0.0.13", "command": "sev-snp-measure --mode snp --vcpus 1 --vcpu-type EPYC-Turin --vmm-type QEMU --ovmf OVMF_SEV_MEASUREDBOOT_4M.fd --kernel <uki>", "guest_features": 1},
        "collateral": {"origin": "AMD KDS, fetched by owner 2026-10-31", "vcek_url": "https://kdsintf.amd.com/vcek/v1/Turin/56268bffad495e08?blSPL=3&teeSPL=2&snpSPL=6&ucodeSPL=98&fmcSPL=1", "chain_order": "SEV-Turin ASK, then ARK-Turin", "ark_der_sha256": sha(ark), "ask_der_sha256": sha(ask), "crl_expires_at": EXPIRES},
        "tcb_admission": "UpToDate: every REPORTED_TCB component at or above the policy minimum; floor and minimum fmc=1, bootloader=3, tee=2, snp=6, microcode=98; no exceptional/grace rules",
        "manifest_source": {"path": "../cache_preparation_call.json", "file_sha256": sha((FIXTURES / "cache_preparation_call.json").read_bytes()), "key_manifest_sha256": manifest_hash},
        "generator": {"path": "../uki_vectors.py", "sha256": sha(Path(__file__).read_bytes())}, "files": files})
    parent_path = FIXTURES / "provenance.json"
    parent = json.loads(parent_path.read_text())
    parent["measured_uki_snp"] = {"path": "vpsbg-turin-2026-10-31/provenance.json", "sha256": sha((UKI / "provenance.json").read_bytes()),
        "qualification": "Genuine miner-REPORT_DATA-bound test UKI positives (5a/5b); other three reports measurement-stage only; not production release/provider/runtime acceptance"}
    write(parent_path, parent)
    abi_path = FIXTURES.parent / "abi-errors.json"
    abi = json.loads(abi_path.read_text())
    codes = {row["error"]: row["core_code"] for row in abi["cases"]}
    abi["measured_uki"] = [{"case": row["name"], "error": row["expected_error"], "core_code": codes[row["expected_error"]] if row["expected_error"] else 0,
        **({"notes": ABI_QUALIFICATION} if row["name"] in ("debug_policy_entry_at_bounds", "migration_policy_entry_at_bounds", "tampered_debug_even_if_recorded") else {})} for row in cases]
    abi["measured_uki_notes"] = ABI_QUALIFICATION
    # Preserve the existing selected ABI rows and their compact style.
    abi_path.write_text('{\n  "v": 1,\n  "cases": [\n' + ',\n'.join('    ' + json.dumps(row) for row in abi["cases"]) +
                        '\n  ],\n  "measured_uki": [\n' + ',\n'.join('    ' + json.dumps(row) for row in abi["measured_uki"]) + '\n  ],\n  "measured_uki_notes": ' + json.dumps(abi["measured_uki_notes"]) + '\n}\n')


if __name__ == "__main__":
    generate()

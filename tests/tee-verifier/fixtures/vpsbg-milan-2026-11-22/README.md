# VPSBG Milan SNP report of server 27799

`report.bin` (1184 bytes, SHA-256
`d7489b6fc703dc29e0b1257223446071ba5154cd2aea16ab930a7579ca69b70f`) is the SNP
report that VPSBG server 27799 returned to the deployment module on 2026-11-22,
at `now_seconds` 1795361775: the `platform.data.report` of the
`evidence.attestation` in record 0 of the paid live run's
`certify-diagnostics.jsonl` (SHA-256
`f45b6780c79e8a90bc8b467ea524fb1e3cb327dcbe9f2900ba1047ebf910fb64`, recorded in
[the end-to-end README](../../../e2e/README.md)).

`vcek.der` (1370 bytes, SHA-256
`c3776512f6cad6c591dcc455a324a8efaae47cca9aef342f47b695b21e6a27f7`) is the VCEK
that AMD KDS returned for the report's `CHIP_ID` and `REPORTED_TCB`
(`/vcek/v1/Milan/<CHIP_ID>?blSPL=4&teeSPL=0&snpSPL=29&ucodeSPL=222`), valid from
2026-11-21 to 2033-11-21. Its product name is `Milan-B0` although the chip is a
B1, so the stepping comes from the report's `CPUID_STEP`, never from the
certificate. The ARK, ASK and CRL are `../sev8/ark_milan.der`,
`../sev8/ask_milan.der` and `../sev8/amd_milan_2026_10_27.crl.der`, identical to
the KDS downloads of the same day.

The report: version 5, VMPL 0, `POLICY` 0x30000, all four TCB vectors
BOOT_LOADER 4, TEE 0, SNP 0x1D, MICROCODE 0xDE, `CURRENT_MIT_VECTOR` and
`LAUNCH_MIT_VECTOR` 0xf, `PLATFORM_INFO` 0x25, CPUID family 0x19, model 0x01,
stepping 1 (Milan B1, `0x00A00F11`), and the MEASUREMENT of the one-byte
experiment's UKI `04db7a2f…` under `EPYC-Milan` (`deploy/uki/test_build.py`).
Its REPORT_DATA binds that run's key manifest, which is not here, so the report
is a platform-stage fixture: the AMD signature and chain, which the tests verify
on every run under the pinned ARK, and the policy rows. It never shows a full
miner admission.

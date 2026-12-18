# Attestation fixture provenance

The `sev8` files come from the published `sev` 8.0.0 crate, source revision
`76535be354648a3e4adf00631fdf4941ab51fb88`, under Apache-2.0:

- `report_milan.bin` is the exact hex-decoded
  [`tests/certs_data/report_milan.hex`](https://github.com/virtee/sev/blob/76535be354648a3e4adf00631fdf4941ab51fb88/tests/certs_data/report_milan.hex).
- `vcek_milan.der` is the unchanged paired
  [`tests/certs_data/vcek_milan.der`](https://github.com/virtee/sev/blob/76535be354648a3e4adf00631fdf4941ab51fb88/tests/certs_data/vcek_milan.der).

Their SHA-256 and source-package checksum are recorded in `provenance.json`.
An independent native reference probe verified the report signature and AMD
ARK/ASK/VCEK chain with `sev` 8.0.0 `crypto_nossl`, then rejected a changed
report-data byte. The crate's accompanying license is retained here.

This authentic report is a signature-stage fixture. It does not include a
miner nonce/manifest binding, dstack release measurement material, or the full
date/revocation admission corpus. It must not be labeled a successful full
miner verification. No synthetic root or signature-valid boolean is used.

The separate [VPSBG Turin measured-UKI corpus](vpsbg-turin-2026-10-31/README.md)
adds genuine signed SNP v5 reports. Its 5a/5b captures bind the exact miner
REPORT_DATA rule and fixed fixture manifest; the three other reports remain
measurement-stage specimens. The explicit test UKI policy is caller-owned.
Phase A freezes their tests as ignored until measured-UKI appraisal exists;
hardware signatures alone do not establish a production miner release or
SDK/runtime qualification. Local and parent provenance manifests pin the files.

The [VPSBG Milan report of server 27799](vpsbg-milan-2026-11-22/README.md) is a
genuine signed SNP v5 report of a Milan B1 host with its KDS VCEK. It is a
platform-stage fixture for the policy rows of each CPU stepping, never a full
miner admission.

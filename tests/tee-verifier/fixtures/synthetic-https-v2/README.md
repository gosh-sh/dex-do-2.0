# Synthetic HTTPS-v2 acceptance fixtures

This directory contains an explicitly synthetic SNP signing hierarchy. These
certificates are not issued by AMD and the signed reports are not hardware
evidence. Only private test code admits this exact root through its own policy.
No production root, verification bypass or submitter-provided success flag is
added.

The ARK and ASK use RSA-4096 with RSA-PSS/SHA-384 issuer signatures. The VCEK
contains a P-384 public key with the AMD certificate-profile extension shape.
`synthetic-vcek-microcode-2.der` is the VCEK of the same key and ASK for the
same chip after a firmware update that raises the reported TCB microcode SVN
to 2; `ReportCase::MicrocodeTwo` signs reports of that TCB. One generator run
writes both VCEKs.
The ARK CRL has a real synthetic RSA-PSS/SHA-384 signature. `snp.rs` constructs
new reports from zeroed Appendix-B storage and signs fresh nonce/manifest
bindings with the deliberately public scalar recorded in `provenance.json`.
It never modifies a genuine signed report.

`SHA256SUMS` freezes the certificate and CRL bytes. `generate.py --scratch-dir
<external-scratch-directory>` creates a new
synthetic hierarchy with fresh temporary RSA keys; regeneration changes those
bytes and requires a reviewed hash update. The RSA private keys are deleted
after generation and are not repository fixtures. The TLS roots and TLS private
keys used by local HTTPS peers are created only by test code in process memory.

The manifest vectors contain exact canonical bytes and independently computed
SHA-256/SHA-512 values. Their REPORT_DATA domain remains
`tee-miner/v1/attest\0`; the evidence and verdict envelopes remain version 1.

The original genuine Turin v1 fixtures and their hash records are unchanged.
A genuine v2 positive still requires a separately authorized hardware capture.
Local synthetic success does not qualify a measured miner image, public ACME
issuance, provider address assignment, TDX, SNP hardware or AVM runtime.

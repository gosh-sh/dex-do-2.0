# Synthetic VLEK fixtures

This directory contains an explicitly synthetic SNP VLEK hierarchy: ARK-Genoa,
the ASVK `SEV-VLEK-Genoa` and a `SEV-VLEK` leaf whose `CSP_ID` extension
(OID `1.3.6.1.4.1.3704.1.5`) is `tee-test-csp`. These certificates are not
issued by AMD and no report signed under them is hardware evidence. Only test
code admits this exact root through its own policy; no release build contains
it. There is no genuine VLEK report bound to a miner nonce and manifest, so the
VLEK path of `TEE_Market.md` V5 and technical section 20.3 is exercised with
this hierarchy.

The VLEK certifies the deliberately public P-384 scalar of
`../synthetic-https-v2/provenance.json`, so the report builder of
`../synthetic-https-v2/snp.rs` signs the report; the test sets the report's
`SIGNING_KEY` to VLEK and signs it again. The ARK CRL carries a real synthetic
RSA-PSS/SHA-384 signature.

`SHA256SUMS` freezes the certificate and CRL bytes. `generate.py --scratch-dir
<external-scratch-directory>` creates a new hierarchy with fresh temporary RSA
keys; regeneration changes those bytes and requires a reviewed hash update. The
RSA private keys are deleted after generation and are not repository fixtures.

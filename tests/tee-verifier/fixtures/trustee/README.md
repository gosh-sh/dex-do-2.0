These Apache-2.0 fixtures come from confidential-containers/trustee commit
`597151c87568e43a8f440056a66f0e04c994a217`, tree
`a71c4dbd6634e02f46d9b9b9fe6cd1c9543fe558`. `LICENSE` is the exact upstream
license. `provenance.json` records original blob IDs, URLs, SHA-256 hashes,
derivations, the independently verified chain and CRL identities, and the exact
qualification limits. No signed report bytes were changed.

`milan_vlek_report.bin` and `milan_vlek.der` are the original files. The genuine
Milan VLEK v3 capture has VMPL 1 and a signed all-zero CHIP_ID. Its AMD chain,
report signature and certificate/report binding pass. Its leaf expired on
2025-12-10, before the retained Milan CRL became current. It therefore supplies
no full-backend freshness positive. Current expiry, historical nonoverlapping
CRL, explicit VMPL 0 policy, ungoverned OutOfDate status and provider-B zero-ID
rejections remain required. This is not a masked v2 fixture.

`genoa_report.bin` is the exact 1184-byte slice at offset 32 in the original
`original/evidence-genoa.json` report array. The fixture test checks this byte
equality. `genoa_vcek.der` is the original PEM-decoded leaf; the ARK/ASK DERs are
PEM-decoded from the original Trustee bundle by subject. The authentic Genoa
v3 VCEK capture passes the complete private SNP backend at Unix 1793366621,
with collateral expiry 1796778000. The signed ARK CRL revokes serial 020001;
the selected authentic ASK has serial 020002 and remains valid.

The CRL is the unchanged public product-level response from
`https://kdsintf.amd.com/vcek/v1/Genoa/crl`, the distribution URL in the pinned
ARK-Genoa certificate. No chip-specific endpoint or provider API was queried.
The separate Milan ARK, ASVK and CRL fixtures are reused by exact hash.

These are platform-stage tests. Neither REPORT_DATA has the miner nonce and
manifest binding, and neither fixture qualifies dstack launch/OS/release
appraisal. Extracting the Genoa report does not verify its Azure/vTPM wrapper
or establish provider-DCEA admission. No AVM runtime positive follows.

Run the focused native matrix from the repository root:

```sh
# $SCRATCH is the task's scratch directory outside the repository.
export TMPDIR="$SCRATCH" TMP="$SCRATCH" TEMP="$SCRATCH"
cargo +1.93.0 test --locked -p tee-miner-verifier --lib trustee_matrix
```

The extraction is defined by the test's `original_genoa_wrapper` case and the
checked-in originals, so it needs no private generator. Standard PEM decoding
preserves the original DER bytes. An independent chain/CRL check can use
OpenSSL 3 `verify -no-CAfile -no-CApath -no-CAstore -check_ss_sig -attime
1793366621 -crl_check` with the retained ARK as `-CAfile`, the retained CRL as
`-CRLfile`, and the selected ASK as the certificate. Decode DER/PEM outputs
only under `$TMPDIR/tee-verifier`; preserve the fixture files.

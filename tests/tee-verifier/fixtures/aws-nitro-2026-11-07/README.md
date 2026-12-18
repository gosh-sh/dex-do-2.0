# AWS Nitro attestation documents, 2026-11-07

Genuine attestation documents from a real AWS Nitro Enclave, and the vectors
derived from them that freeze `nitro` evidence verification before it exists.
The harness is `crates/tee-miner-verifier/tests/nitro_contract.rs`. Its vector
and cache tests run only with the non-default `nitro` feature and fail until the
verifier is implemented; the implementation must then pass them unchanged:

    cargo test -p tee-miner-verifier --features nitro --test nitro_contract

## Provenance

- **Instance.** One `c7g.large` in eu-north-1 with enclave support, Amazon
  Linux 2023 AMI `ami-0ce161e3f91e3f04e` (release 2023.12.20261102.0, kernel
  6.12, arm64). Instance `i-038cfbe41bc529e32` ran from 15:23:22Z to
  15:35:21Z UTC on 2026-11-07 and was then terminated.
- **Software on the instance.** `aws-nitro-enclaves-cli-1.5.0-0.amzn2023`
  (Nitro CLI 1.5.0) with the allocator set to 1,024 MiB and one vCPU;
  `rust-1.99.0-1.amzn2023`; `docker-25.0.18-1.amzn2023.0.2`;
  `glibc-static-2.34-231.amzn2023.0.5`.
- **Capture program.** `capture/` is the exact project that ran. `src/main.rs`
  asks the NSM (`aws-nitro-enclaves-nsm-api` 0.5.2) for one document per row of
  `requests.json` and sends them to the parent over vsock port 5005;
  `receive.py` stores them on the parent. `capture.sh` built the static binary,
  a `FROM scratch` image and the enclave image file (EIF), then ran the
  enclave once with `--debug-mode` and once in production mode.
- **Image.** The EIF has SHA-256
  `1f73bfdaef5f7dde1dba3d3547c3de2f4b5695b1691909ae3db07c321e70cb70`
  (12,763,164 bytes) and is unsigned. `image-measurements.json` is its
  `nitro-cli describe-eif` output; PCR0 to PCR2 there equal those in every
  production document. Debug-mode documents carry zero PCR0 to PCR2.
- **Requests.** `requests.json` holds the request rows and the three key
  manifests. `user_data` is the SHA-256 of the manifest bytes, `nonce` is 32
  bytes and `public_key` is the manifest's raw X25519 `kem`; every row other
  than `prod-n1` and `prod-n2` breaks one of them on purpose.
- **Documents.** `genuine/` holds the 11 production documents byte for byte,
  named after their rows, and `debug-n1.cbor`, the debug-mode document of row
  `prod-n1`. The other ten debug-mode documents are kept with the capture
  records outside the repository.
- **Root.** `aws-nitro-root-g1.pem` is `root.pem` from
  <https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip>
  (zip SHA-256
  `8cf60e2b2efca96c6a9e71e851d00c1b6991cc09eadbe64a6a1d1b1eb9faff7c`), linked
  from <https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html>,
  fetched on 2026-11-07. Its DER SHA-256
  `641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b` equals
  the fingerprint published on that page and `cabundle[0]` of every document.
- **Offline check.** All 12 documents verify with the Python cryptography
  package: the COSE signature over the RFC 9052 Sig_structure with the leaf
  key, each certificate signed by its predecessor, and validity at the
  document time. `prod-n1` was also verified with OpenSSL 3.0.13.

## What the genuine documents show

- An untagged COSE_Sign1 (first byte `0x84`); protected header `a1 01 38 22`
  (alg -35, ES384); an empty unprotected map; an attached payload; a 96-byte
  `r || s` signature.
- The payload map has indefinite length (`0xbf` ... `0xff`); every item inside
  is definite-length. The keys are `module_id`, `digest` (`SHA384`),
  `timestamp` (milliseconds), `pcrs` (16 values of 48 bytes), `certificate`,
  `cabundle`, `public_key`, `user_data` and `nonce`. Unset optional fields are
  encoded as `null`, although the AWS text says no field can be null.
- The chain is the AWS root, a regional, a zonal and an instance CA, then the
  enclave leaf: five certificates of at most 797 bytes, all ECDSA P-384 with
  SHA-384. The leaf is valid for about three hours (10,803 s) and has no
  authority key identifier. Over all 22 captured documents the size is 4,535
  to 4,602 bytes.
- Every certificate carries keyUsage: the four CA certificates a critical one
  with `keyCertSign`, the leaf a non-critical one with `digitalSignature`. The
  leaf's critical basicConstraints has `cA` false and no path length.
- PCR3 is zero (the instance had no IAM role) and PCR4, the parent instance
  hash, is the same in both modes.

## Vectors

`vectors.json` has 125 cases. Each names a document, a manifest from
`manifests` (base64 key-manifest bytes), the envelope and caller nonces, the
chain time in seconds, the complete `policy.nitro` (`null` for a policy without
it), the provider policy where it is not `{"level":"a"}`, and the outcome: `ok`
with the frozen verified fields, or an `error` class.

- Genuine documents run under the AWS root pin and the image PCR0.
- `generate.py` writes `derived/`. Genuine-derived documents change bytes of
  a genuine document. Test-chain documents reuse the genuine payload with a
  locally generated chain mirroring the genuine one (five certificates, the
  same validity windows, extensions and criticality, test names) under a policy
  pinning that test root. The `aws-root-forged-regional`, `-zonal` and
  `-instance` documents instead keep the genuine certificates down to the root,
  the regional or the zonal under the AWS pin; the next certificate names that
  one as issuer and authority key but is signed by a test key, and correctly
  chained test certificates follow. Each negative has exactly one defect and is
  otherwise valid and correctly signed. The test keys are deliberately public
  scalars and are never evidence.
- `generate.py` is deterministic: RFC 6979 nonces make a rerun byte-identical.
  The committed bytes come from Python 3.12.3 with cryptography 41.0.7 (OpenSSL
  3.0.13). It checks every accepted case independently with the cryptography
  package before writing it.
- `SHA256SUMS` covers every file here except `README.md`, `generate.py` and
  itself; the always-on test `nitro_fixtures_match_their_hashes_and_the_published_aws_root`
  checks it and the root fingerprint, and pins the SHA-256 of `SHA256SUMS` and
  `generate.py`, so a regenerated corpus must also update the test.

## Rules the vectors freeze

The rules were decided before the implementation; the documents above settled
tag 18, the length forms and the size bounds.

1. **ABI.** The evidence envelope is unchanged; `attestation` is the lowercase
   hex of the exact COSE_Sign1 bytes. Collateral is
   `{"kind":"nitro","data":{}}`. `policy.nitro` is
   `{"root_sha256":"<hex32>","pcr0":["<hex48>", ...]}`. Unknown fields and
   wrong widths reject as `malformed_input`. The section is optional, so SNP
   and TDX policies still parse; `nitro` evidence under a policy without it is
   `policy_rejected`, because nothing is pinned or admitted.
2. **COSE.** Untagged only, as AWS emits it; protected header exactly
   `{1: -35}`; empty unprotected map; attached payload; exactly 96 signature
   bytes; Sig_structure per RFC 9052 section 4.4. Defects: `malformed_input`.
3. **CBOR.** Maps and arrays may use either length form anywhere; byte and
   text strings must be definite-length. No tags, no trailing bytes, no
   unknown, duplicate or non-text payload keys. Fields and types follow the AWS
   format: non-empty `module_id`, `digest` exactly `SHA384`, a non-zero
   unsigned `timestamp`, integer PCR indexes 0 to 31 with 48-byte values and
   PCR0 to PCR2 present, a non-empty `cabundle`. `null` is allowed only for
   `public_key`, `user_data` and `nonce`. Defects: `malformed_input`.
4. **Size.** At most 16,384 COSE_Sign1 bytes, checked before parsing; at most
   1,024 bytes per certificate; at most 8 certificates. `input_too_large`.
5. **Signature and chain.** The COSE signature verifies with the P-384 key of
   `certificate`. The chain is `cabundle[0]`, the other `cabundle` entries in
   order, then `certificate`, each signed by its predecessor with ECDSA SHA-384
   and a P-384 key, with matching names. `cabundle[0]` must hash to
   `root_sha256`. Every certificate carries keyUsage: issuers with
   `keyCertSign`, the leaf with `digitalSignature`. Issuers, the root included,
   need `cA`; the leaf is not a CA: if it has basicConstraints, `cA` is false
   and `pathLenConstraint` absent. `pathLenConstraint` applies per RFC 5280
   section 6.1.4; an unknown critical extension rejects on any certificate; the
   authority key identifier is not required; a certificate whose DER does not
   parse rejects. No revocation check. `invalid_nitro_evidence` (13).
6. **Validity.** Every certificate, the root included, satisfies
   `notBefore <= chain time <= notAfter`. `expired_evidence` (14). Beyond its
   syntax, the document `timestamp` is no freshness or acceptance condition.
7. **Debug mode.** Any of PCR0, PCR1 or PCR2 consisting of zero bytes rejects
   as `policy_rejected` before PCR0 admission.
8. **PCR0.** The full 48 bytes must be in the admitted list; no other PCR is
   compared. `measurement_rejected`.
9. **Binding.** `user_data` is the 32-byte SHA-256 of the evidence manifest;
   `nonce` equals the caller's and the envelope's 32-byte nonce; `public_key`
   is the manifest's raw 32-byte `kem`. Any mismatch, `null` or absence:
   `invalid_binding`. The shared manifest checks apply, so v1 and v2 manifests
   are valid and a non-canonical one is `invalid_manifest`.
10. **Result.** `platform` is `nitro`; `hw_identity` is empty,
    `{"kind":"nitro"}`; `release_id` is the SHA-256 of the 48-byte PCR0;
    `miner_pubkey`, `key_manifest_hash` and `tool_keys` come from the manifest;
    `tcb_status` is one fixed value; `collateral_expires_at` is the earliest
    `notAfter` of all certificates in the document, the `cabundle` and the leaf;
    `attestation_hash` is the SHA-256 of the COSE_Sign1 bytes. Results are
    deterministic.
11. **Platforms.** A build without `nitro` answers `unsupported_evidence` for
    `nitro` evidence (an ignored test until then). A `nitro` build without
    `snp` or `tdx` rejects their evidence through the existing disabled-platform
    tests in `platform_contract.rs`.
12. **No cache.** `nitro` has one full verification entry point.
    `prepare_collateral` with `nitro` collateral, and `verify_cached` with a
    well-formed cache bound to the policy that claims a `nitro` backend, answer
    `unsupported_evidence` (`nitro_collateral_has_no_cache_path`).
13. **Provider levels.** On the valid genuine document: level `a` adds no
    check; level `b` answers `provider_rejected` (12), because it admits only
    pinned PPID hashes and CHIP_IDs and `nitro` evidence has no hardware
    identity; levels `c` and `dcea` answer `unsupported_evidence` (3), as for
    every platform.

## Not frozen

- The `tcb_status` encoding: the implementation chooses the fixed value, and
  the tests require only that every accepted result carries the same one.

How a registry derives the registration expiry from `collateral_expires_at` is
the caller's rule, and fuel is measured elsewhere; neither is tested here.

The harness uses only existing public entry points: `decode_call`,
`verify_call` and `encode_result`, and for the cache test
`decode_preparation_call`, `prepare_call`, `encode_preparation_result`,
`decode_cached_call` and `verify_cached_call`. `error_codes` in `vectors.json`
also freezes the numeric codes and names, including the new
`invalid_nitro_evidence` (13) and `expired_evidence` (14).

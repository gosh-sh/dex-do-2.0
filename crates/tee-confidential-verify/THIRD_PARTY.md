# Third-party sources for confidential inference appraisal

Source: Enclava Confidential Inference SDK, copyright 2026 Enclava, MIT.
The reviewed tree is [05d1fbf8d9f8a74701b79fb3e766ef72e581e3ca](https://github.com/aljazceru/confidential-inference-sdk/tree/05d1fbf8d9f8a74701b79fb3e766ef72e581e3ca).
The full upstream notice is in [THIRD_PARTY_LICENSE](THIRD_PARTY_LICENSE).
All source references below are at that commit. Paths beginning with
`attestation/` are relative to `crates/confidential-inference-attestation/src/`.

| Local component | Upstream source | Adaptation |
|---|---|---|
| `tinfoil.rs` | `attestation/evidence.rs:410-427`; `attestation/tinfoil.rs:184-268`; `attestation/sev_snp.rs:212-239`; `attestation/tinfoil_config.rs:461-496` | Strict capture framing, bounded single gzip member, exact peer DER from the caller, then signed report SPKI. Require a proved config commitment and refuse missing model/downstream stage evidence. |
| `snp.rs` | `attestation/sev_snp.rs:258-575` (`verify_report_signature`, `verify_report_policy`, `verify_amd_bulletin_tcb`, `tcb_at_least`, `verify_amd_vcek_extensions`, `check_tcb_ext`) | Existing SEV decoder and canonical re-encoding, verification of original signed bytes; keep AMD bulletin, firmware and VCEK binding checks. Reuse the repository's `tee-miner-verifier` manufacturer collateral verifier and hardware refusal policy with caller-admitted roots and P13 time. No embedded production ARK, optional CRL, certificate fetching or verifier cache. |
| `tdx.rs` | `attestation/tdx.rs:344-473` (`verify_tdx_quote`, `verify_td_features`, `validate_tcb_status`) | Use the vendored DCAP 0.7.0 and caller-selected root/collateral/time. Decode the provider's hex collateral fields into backend bytes without altering signed strings. Require exact quote framing, authenticated independent QE/platform status and exact measured launch values. |
| `chutes.rs` | `attestation/evidence.rs:275-295,386-407`; `attestation/e2ee.rs:23-35,72-107`; `attestation/verifier.rs:283-402` | Retain exact lower-case challenge and standard-base64 key hash and both REPORT_DATA halves. Distinguish relayed TLS peer and attested instance certificate. Require detached GPU proofs for the same key challenge. Do not treat capture route/model/instance labels as proof. |
| `gpu.rs` | `attestation/gpu.rs:83-126,283-642` (`verify_nvidia_nras_jwt_with_jwks`, `verify_jwt_signature`, `verify_gpu_tokens`, `appraise_gpu_claims`, JWK/time helpers) | Supplied NVIDIA JWKS and P13 time, without wall-clock or accepted future timestamps. Every signed detached GPU submodule must match its digest, nonce, identity, security and revocation claims. |
| `sigstore.rs` | `attestation/sigstore.rs:11-261,263-379` (`verify_tinfoil_sigstore_release`, `signed_release`, identity and chain helpers) | Supplied Fulcio, Rekor and CT trust opening, reject integrations after P13 time, return both signed SNP and TDX measurements and exact config digest. |
| `sigstore_rekor.rs` | `attestation/sigstore_rekor.rs:6-294` | Keep DSSE binding, signed entry timestamp, inclusion proof and signed checkpoint. Serialize the four fixed SET fields in JCS key order; their only strings are base64/hex and the two integers are bounded to the JCS safe range. |
| `sigstore_sct.rs` | `attestation/sigstore_sct.rs:1-293` | Keep pure SCT verification against caller-admitted CT roots. |
| `tinfoil_config.rs` | `attestation/tinfoil_config.rs:24-460,499-501` (`verify_tinfoil_deployment_config`, `verify_tinfoil_upstream_image`, their YAML helpers) | Keep signed, digest-pinned configuration and refusal of unsafe router controls. The appraiser has an explicit rejection for zero or mismatched host config commitment. |


| `ppq.rs` | `attestation/evidence.rs:456-469`; `attestation/ppq.rs:31-84,92-240` (`verify_ppq_ehbp_quote`, `parse_ppq_ehbp_evidence`, `dns_matches`, `decode_domains`) | Verify exact declared enclave DNS/SAN, base32 chunks, SHA-256 of the native attestation-document wire fields and both quote report-data halves. Check the original leaf, quote, CRL and signed release through the shared hardware path. Use the existing data-encoding dependency for base32. |
| `near.rs` | `attestation/evidence.rs:433-451`; `attestation/verifier.rs:127-135,418-585` | Original report, exact live peer SPKI, ECDSA address and nonce/report-data binding, verified DCAP and detached GPU tokens. Refuse exposed model labels that lack authenticated per-instance and path proof. |
| `redpill.rs` | `attestation/evidence.rs:474-492`; `attestation/redpill.rs:14-30,53-207,234-428`; `crates/confidential-inference-trust/src/redpill.rs:153-184,249-326`; `crates/confidential-inference-providers/src/redpill.rs:810-916` | Same quote-bound fresh gateway keyset, exact peer, measured compose/KMS replay and nested session digest checks. Accept only the known consistent MRCONFIGID forms (zero or v1), forbid unpinned launch images and host SSH provisioning. Verify receipts independently with the existing strict Ed25519 backend and pinned JCS format, P13 time and exact ordered body hashes. |
| `dstack.rs` | `attestation/evidence.rs:496-519`; `attestation/tcb.rs:5-53`; `crates/confidential-inference-providers/src/dstack.rs:113-201` | Keep the normalized measurement/compose-hash consistency check. A claims-only bundle never enters a hardware verification or protected success path. |
| `privatemode.rs` | `attestation/privatemode.rs:179-333,334-571,702-770,1012-1065`; `crates/confidential-inference-providers/src/contrast.rs:58-92,190-241,342-366,404-428` | Strict original Contrast SNP protobuf/report reconstruction; existing AMD collateral engine validates the captured inline issuer-scoped CRL at caller-supplied P13 time. Bind the challenge, manifest history and both coordinator CAs; require the approved measurement, chip and coordinator role. Check served policy hashes and the exact image annotations when every active policy is present. The coordinator emits no appraised model/session success. |

The byte-for-byte evidence under `tests/fixtures/` is from the pinned tree's
`fixtures/evidence/{sev-snp,dcap-qvl,nvidia-nras,privatemode}/` and
`fixtures/evidence/venice-dstack-valid.json`, and
`attestation/{ppq_test_bundle.json,sigstore_bundle_fixture.json,sigstore_ppq_bundle_fixture.json,sigstore_trusted_root.json}`.
The Privatemode document embeds a coordinator policy carrying Microsoft Corporation's 2023
Apache-2.0 notice. The original data is retained byte-for-byte and its license
is in [THIRD_PARTY_CONTRAST_LICENSE](THIRD_PARTY_CONTRAST_LICENSE).
`tinfoil-router-v3/` holds Tinfoil's public answers, recorded on 2026-12-21
without a key over one TLS connection to `inference.tinfoil.sh`: the
attestation for the challenge in the tests, `/.well-known/tinfoil-proxy` and the
server leaf certificate. `profiles/tinfoil/sigstore_trusted_root.json` is the
same Sigstore trusted root as the fixture.
`synthetic-genoa/` is a test-only AMD hierarchy that `generate.py` made; nothing
in it is AMD or hardware evidence.
`genoa-ark.der` and `genoa-ask.der` are the base64-decoded constants from
`attestation/sev_snp.rs:20-78`. The two DCAP quote and collateral samples
originate from Phala Network's dcap-qvl and are distributed with
[THIRD_PARTY_DCAP_LICENSE](THIRD_PARTY_DCAP_LICENSE). The Intel test root
comes from the repository's existing vendored dcap-qvl package. The v4 sample
contains 70 zero bytes after its declared signed quote frame; the tests retain
the file and separately reject that padding on the production parsing path.
The v4 and v5 samples' authenticated PCK flags include dynamic platform,
cached keys and SMT. Test policy explicitly permits those flags and verifies
that strict defaults refuse them. The vendor
fixtures are compiled only into tests and provide no default profile or roots.

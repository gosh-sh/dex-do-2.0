# Shared TEE verifier

This crate verifies current dstack TDX and AMD SEV-SNP evidence and AWS Nitro
Enclaves attestation documents using a stateless Rust core. The
[native AVM library](../tee-miner-verifier-avm/README.md) calls the core.
Obtaining evidence or checking a request certificate signature is a separate task.

The default features enable both `snp` and `tdx`; the `nitro` feature adds AWS
Nitro Enclaves. Select a single backend with `--no-default-features --features snp`,
`--no-default-features --features tdx` or `--no-default-features --features nitro`;
at least one backend is required. Evidence for a disabled backend returns
`UnsupportedEvidence`, code 3, at the existing unsupported-platform boundary.
Public policy, collateral and result records keep the same representation in
every build. `dcap-qvl` remains a dependency for the public TDX collateral type;
`cc-eventlog` and `dstack-mr` are shared by the evidence and SNP/TDX appraisal
paths. Their transitive `dstack-types` and `ez-hash` dependencies can therefore
remain in a SNP build even though this crate's direct uses are gated by `tdx`.
`wide-arithmetic` changes RSA digits only when SNP is enabled; it does not
enable SNP. Cargo unifies features when another selected workspace package
requests a backend.

The typed entry point is
`verify_attestation(&EvidenceEnvelope, &Collateral, &VerificationPolicy, &VerificationContext)
-> Result<VerifiedTee, VerifyError>`. A contract constructs the context from its
trusted block time and saved challenge:

```rust
let context = VerificationContext {
    now_seconds: block_time_seconds,
    expected_nonce: issued_nonce,
};
let verified = verify_attestation(&evidence, &collateral, &approved_policy, &context)?;
```

The calling contract must authenticate its caller, load policy and an issued,
unused challenge from authorized state, check chain association, and consume
the challenge atomically with successful registration. The core does not store
or consume challenges. Submitter fields named policy, time or nonce cannot
establish that authority. There is no common `chain_id` field or change to the
miner's REPORT_DATA format. The AVM SDK adapter obtains block time from its
actual runtime boundary; a native helper call alone does not prove that origin.

`verify_attestation_with_csp_id` and `verify_attestation_cached_with_csp_id`
take the inputs of `verify_attestation` and `verify_attestation_cached` and
return the same `VerifiedTee` beside the `CSP_ID` of the authenticated VLEK that
signed an SNP report, or `None` for any other report. The core admits no
`CSP_ID`: the verifier contract decides `vlek` against the release's `csp_ids`
(`TEE_Market.md` V5 and V10).

`decode_submission` reads the untrusted v1 `Submission` JSON containing
`evidence` and `collateral`. The trusted caller constructs the internal
`VerificationCall { v, submission, policy, expected_nonce }` record from its own
state. `decode_call` parses that record, and `verify_call(&call, now_seconds)`
executes the same verifier. Its wire has no submitted time/context override.
The exact public records are in [types.rs](src/types.rs).

For renewal, the caller can retain authenticated collateral instead of repeating
its certificate, CRL and signed-metadata checks:

```rust
let prepared = prepare_collateral(&evidence, &collateral, &approved_policy, block_time_seconds)?;
// Persist both fields in authenticated contract state as an active record.
let cache = prepared.cache;
let active_cache_hash = prepared.cache_hash;
let verified = verify_attestation_cached(
    &fresh_evidence, &cache, &active_cache_hash, &approved_policy, &context,
)?;
```

Preparation authenticates manufacturer collateral only. It does not approve the
carrier report, miner binding, release or provider. Complete registration still
requires cold verification or `verify_attestation_cached`. Every cached call
authenticates the fresh quote/report and rechecks the live policy, measurements,
provider and challenge binding. The cache hash is the key
`SHA-256(policy_hash || collateral_hash)` of `TEE_Market.md` V4: `policy_hash`
covers the policy without admitted releases (`releases` and `snp.uki` empty) and
`collateral_hash` the collateral, so the same collateral prepared later, or after
another release is admitted, has the same key. The key does not hash the cache
bytes: the caller stores `prepared.cache` under `prepared.cache_hash` only from
its own preparation, and a submitter names only the key of an active record; a
submitter-provided hash or cache does not establish trust. A cached call returns
`invalid_context` unless the entry holds the preimage of the given key and the
`policy_hash` of the current policy. The caller removes or replaces that record
when revocation material or authorization changes. Cached material is usable only in
`[verified_at, expires_at)`; misses and expiry reject without an implicit cold
fallback. The original cold path retains its existing validation boundaries.

The corresponding internal wire helpers are `decode_preparation_call`,
`prepare_call`, `encode_preparation_result`, `decode_cached_call` and
`verify_cached_call`. Their records carry no submitted time override. Cache bytes
use base64 and are capped at 512 KiB, including the versioned envelope and its
backend snapshot; the 1 MiB wire cap also applies. This does not alter the cold
input limits or the selected SDK's stricter limits.

Fixed bytes use lowercase hexadecimal. In the evidence envelope,
`key_manifest` is padded RFC4648 base64 and `attestation` is lowercase hex of
the complete current VersionedAttestation MessagePack bytes. TDX collateral
retains `dcap_qvl::QuoteCollateralV3`'s own representation, including hex-string
CRLs. SNP collateral contains explicit ARK, ASK/ASVK and VCEK/VLEK DER slots
plus CRLs, encoded as base64. Project-owned envelope JSON rejects unknown fields and
versions other than 1; vendor collateral retains its library parser semantics.
Old SCALE/v0, other platform families and dstack-pod evidence are unsupported.

The key manifest requires version 2 and a valid `tls_spki_sha256` field; version 1
is refused. The manifest must be the miner's exact canonical JSON. Its bytes are not
normalized before hashing. Authenticated REPORT_DATA must equal
`SHA512(b"tee-miner/v1/attest\0" || expected_nonce || SHA256(manifest_bytes))`.
`VerifiedTee.attestation_hash` is SHA-256 of the exact decoded attestation
payload, independently of JSON wrapper serialization. `encode_result` produces
a success envelope with exactly `v`, `ok: true` and the complete `verified`
record, or an error envelope with exactly `v`, `ok: false` and `error`:

```json
{"v":1,"ok":false,"error":"invalid_binding"}
```

Error names and fixed codes are in [error.rs](src/error.rs).
The native AVM adapter maps them to status `1200 + code` in the SDK's legal
failure envelope.

TDX verification checks authenticated quote/collateral claims, trust roots,
dates, revocation, TCB/advisories, DEBUG, module/XFAM/owner/config allowlists,
REPORT_DATA, runtime RTMR3 replay, V2 preimages and approved OS/release binding.
Lite regenerates ACPI digests and all four launch measurements from the verified
measurement document. Legacy requires a complete trusted measurement tuple
bound to the exact config, release, OS hash and declared variant, plus regenerated
ACPI digests. Governance must derive and reproduce that tuple through the exact
approved full-image measurement path; an attached hash or a tuple copied from
a quote is not approved OS provenance. Legacy never falls back to Lite.

SNP verification checks the selected VCEK/VLEK endorsement route, pinned ARK,
certificate signatures/constraints, dates and the actual ARK-issued CRL scope,
product/report-version/VMPL/TCB policy, report signature and exact raw encoding.
DEBUG and migration remain forbidden. A row's `guest_policy` is the guest POLICY
recorded for its platform: a report is admitted under that row only with exactly
that POLICY, and a row without it admits no dstack report (a measured UKI is also
checked against its `snp.uki` entry). The pinned dstack launch helper verifies
MEASUREMENT, HOST_DATA, MrConfig and OS material. HOST_DATA-bound MrConfig supplies
the release identity; unmeasured SNP runtime events cannot override it.
REPORTED_TCB and LAUNCH_TCB below the row's floor (`min_reported_tcb`) are
refused, and every bit of `required_current_mit_vector`,
`required_launch_mit_vector` and `required_platform_info` must be set in
CURRENT_MIT_VECTOR, LAUNCH_MIT_VECTOR and PLATFORM_INFO; a report version without
mitigation vectors has none of their bits set. A report of version 3 or later
applies only to the rows of the product that its CPUID family and model name,
and to none when they name no product. A row may name a CPU stepping
(`stepping`): it then applies only to a report of version 3 or later whose
CPUID_STEP equals it, and a row without one applies to every stepping of its
product. The governed SNP status is UpToDate when every REPORTED_TCB component,
including the applicable FMC, meets the minimum (`up_to_date_tcb`) of the
report's CPU product and stepping, otherwise OutOfDate. All rows of one product
that apply to a report, VCEK and VLEK rows alike, must name the same minimum: a
product and stepping whose rows name none, name different ones or name one in
some rows only admits no report of that product and stepping. TDX additionally
refuses signed TCB Info or QE Identity whose `tcbEvaluationDataNumber` is below
`min_tcb_evaluation_data_number`;
the minimum is mandatory, so a TDX policy without it, or with zero, admits no quote.
SWHardeningNeeded, ConfigurationNeeded and their combinations require a nonempty
advisory list. Every provided governance deadline is exclusive; OutOfDate rules
require a finite deadline. Revoked and unapproved statuses fail.

Nitro evidence carries the enclave's attestation document, an untagged
COSE_Sign1 signed with ES384, as lowercase hex in `attestation`, with collateral
`{"kind":"nitro","data":{}}`: the document carries its own certificates. The
governed `policy.nitro` holds the SHA-256 of the pinned AWS root certificate
(`root_sha256`) and the admitted 48-byte PCR0 values (`pcr0`); without it Nitro
evidence returns PolicyRejected. The CBOR reader accepts only definite-length
strings, unsigned and negative integers, arrays and maps of either length form,
and `null` for the three optional binding fields; tags, floats, unknown or
duplicate keys and trailing bytes are malformed. Verification checks the document
bounds, the pinned root, each certificate's ECDSA P-384/SHA-384 signature by its
issuer, the CA and leaf constraints and path lengths, unknown critical extensions,
the document signature by the leaf key and every certificate's validity at block
time (ExpiredEvidence, code 14). Other chain and signature failures return
InvalidNitroEvidence, code 13. Debug mode (an all-zero PCR0, PCR1 or PCR2) returns
PolicyRejected, a PCR0 outside the list MeasurementRejected. `user_data`, `nonce`
and `public_key` must equal the manifest hash, the expected nonce and the manifest
`kem` key. The result has platform
`nitro`, `hw_identity` `{"kind":"nitro"}`, `release_id` SHA-256(PCR0), `tcb_status`
`NotApplicable` and `collateral_expires_at` the earliest certificate `notAfter`.
Nitro has no collateral to prepare, so preparation and cached verification return
UnsupportedEvidence.

Provider policy A requires the TEE/release checks. B additionally checks an
approved SHA-256(PPID) or authenticated SNP CHIP_ID list; a zero/masked SNP ID
cannot pass B, and Nitro evidence, which names no hardware, never passes B.
C and DCEA return UnsupportedEvidence, code 3, as separate proof schemes requiring
their own development.

The crypto backends are pinned to `dcap-qvl = 0.7.0` with RustCrypto/default-X509
and `sev = 8.0.0` with `snp`/`crypto_nossl`, both without default features.
Nitro verification uses the same pinned `p384`, `x509-cert` and `der` crates
and its own strict CBOR reader. The dstack measurement/event crates are pinned to
`9c1a01e8862ad17453d5f6e0327d0d26aca476e9`. Auxiliary X.509/RSA/DER/SHA-2 versions
and the complete resolved graph are recorded in [Cargo.toml](Cargo.toml) and
the workspace [Cargo.lock](../../Cargo.lock).

The root Cargo patch selects [vendor/sev-8.0.0](../../vendor/sev-8.0.0/PATCHES.md).
Its additive generation-aware decoder handles valid masked-ID V2 layouts using
the authenticated endorsement certificate's generation, cross-checks V3+ signed
CPUID, and preserves the decoded TCB layout when encoding. The published crypto
verification remains unchanged. Original bytes must still match re-encoding
before signature acceptance, because reserved TCB bytes can otherwise normalize.
The vendor note records the exact archive, source and patch hashes and retains
the original license.

The root patch also selects
[vendor/dcap-qvl-0.7.0](../../vendor/dcap-qvl-0.7.0/PATCHES.md). Its additive
collateral preparation/restoration and fresh-quote APIs call the existing
authentication helpers and retain only authenticated facts needed by renewal.
The original cold functions and cryptographic implementations are unchanged.
Restoration is a trusted-state boundary, not a way to authenticate arbitrary
serialized snapshots. No previous quote verdict is reused.

The root patch also selects
[vendor/der-0.7.10](../../vendor/der-0.7.10/PATCHES.md). Its `read_vec`
rejects a declared length beyond the remaining input before allocating it,
with the error upstream returns afterwards; the vendored `dcap-qvl` quote
decoder does the same for its variable-length fields. Bounded-memory
contracts therefore return an error status for such input instead of trapping.

The fixed application profile caps JSON wire input at 1 MiB, attestation bytes
at 256 KiB (a Nitro document at 16 KiB, with at most 8 certificates of at most
1 KiB each) and manifest bytes at 16 KiB. Inner config, quote, certificate, CRL,
event and policy collection limits are in [bounds.rs](src/bounds.rs) and enforced
before crypto. MessagePack has an explicit depth limit and a borrowed validation
pass before owned decoding. Event names/payloads are bounded; V2 preimage hex may
use up to the attestation cap. The total envelope still constrains combinations
of field maxima. These are application bounds, not new AVM limits; the selected
SDK input/admission/execution profile may be stricter. They do not prove peak
memory, fuel or host runtime acceptance.

Native tests run with `cargo +1.93.0 test --locked -p tee-miner-verifier`.
The miner workspace retains its separate pinned Rust 1.98 toolchain. Tests use
genuine historical signed backend fixtures, independent binding vectors and
explicitly labeled measurement/policy specimens. A historical authentic report
with unrelated REPORT_DATA must fail miner binding; a binding-shaped report with
an invalid signature must also fail. Native unit tests do not prove hardware or
SDK runtime acceptance. Genuine miner-bound captures, VLEK/all-generation report
coverage, approved Legacy image provenance and selected-profile runtime/resource
qualification remain separate gates. Runtime fixtures are under
[tests/tee-verifier/runtime](../../tests/tee-verifier/runtime).

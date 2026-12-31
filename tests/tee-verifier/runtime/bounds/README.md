# Core-bound runtime measurements

`run.py` measures T §20.4 for SNP and TDX, separately for `verify`,
`prepare-collateral` and `verify-cached`, and for Nitro, which has only
`verify`. The retained result is
[`bench/verifier/bounds-measurement.json`](../../../../bench/verifier/bounds-measurement.json).
`test_bounds_measurement.py` checks coverage, exact boundary sizes, refusals,
positive baselines and the source/bounds/profile fingerprints, and compares the
SDK, Wasmtime and engine options of the measurement with those of the contracts
and of the network's node. It runs in the existing offline runtime test step.
Changing a bound without replacing the measurement fails that test.

The three test-only callers are built by the AVM SDK pinned in `contracts/avm-sdk.json` with Rust
1.99.1 and wide arithmetic. The host uses Wasmtime 48.0.12 and the SDK release
engine configuration, shared with the existing crypto microbenchmark. It
rejects a different profile hash. Compilation and instantiation are outside
the per-call fuel interval. Call fuel includes guest input allocation, the
entry point and freeing output/input, matching the executor's sequence. A
breakdown records each stage separately.
Every measured call gets a fresh instance. Memory is the high-water mark of
linear-memory capacity, including the input allocation, not host RSS or live
Rust allocations. The SDK's `--for-testing` bootstrap allocation is included;
this is not a deployment memory qualification.

The host calls the SDK's `process_message` export with an unwrapped ACMI
fixture. The SDK decodes the frame, and the adapter invokes the core's JSON
decoder and selected entry point. This is necessary to exercise `MAX_WIRE_BYTES`
and the larger individual fields: the SDK 0.6.8 local stand's 65,536-byte
`max_body_size` (network value TBD; `specs/TEE_Market.md:1887-1888` and the SDK
`docs/runtime-limits.md`) would reject them before reaching the core. These results do not qualify network
admission, signed ingress, caller authority or challenge consumption. The
adapter is only a runtime test fixture and must never be deployed.

Scope: the callers are the test-only adapter `guest.rs`, built with the SDK's
`--for-testing` memory, and the host is the custom Wasmtime host `host.rs`, not
the AVM runtime. T §20.4 (T:1420-1423) requires the measurement with the native
caller builds in the runtime harness of `tests/tee-verifier/runtime`, each
backend in its own contract type. That measurement is not covered here.

Of the 101 at-limit carriers of SNP and TDX, 65 are refused after the size guard
(`invalid_context`, `invalid_binding`, `invalid_tdx_evidence`,
`invalid_snp_evidence` or `measurement_rejected`): their certificate, CRL,
signature, quote and root carriers are zero bytes, their TDX collateral strings
are spaces, and their manifest, configuration and event-log carriers no longer
match the signed evidence or its measurements. The manifest at its limit is the
canonical one with the most tools, whose number only its bytes bound (T §10.5):
the core reads it completely. The recorded fuel of these calls is that of
the refusal. The cost of an accepted largest chain, CRL and event log is not
measured. Of the six at-limit carriers of Nitro two are refused: the padded
document (`malformed_input`) and the manifest (`invalid_binding`). Its longest
chain and its largest certificate are accepted.

The ordinary baselines are valid synthetic attestations, with the existing
synthetic SNP and TDX signing hierarchies. The fixture generator verifies the
cold and cached results agree and obtains each cache from successful
preparation. The Nitro baseline is a genuine production document, and that and
the documents at and over the Nitro bounds are frozen vectors of the core's
tests. The guest embeds no roots; the test harness supplies the test policy.
No production library feature or release trust root changes.

Each field is varied independently. At-limit carriers pass the target size
guard; modifying signed bytes, a manifest or the event log may still cause a
cryptographic, binding or appraisal refusal. They are not described as valid
attestations. One-byte/item-over carriers must return core `input_too_large`
(SDK status 1202), with no VM trap or rejected memory growth. The wire and cache
boundary carriers use trailing JSON whitespace to preserve their contents.

Coverage includes:

- SNP and TDX, all three entries: wire, attestation, manifest, quote/report,
  stack config, runtime event count, event name/payload and policy root
  certificate bytes.
- SNP, all entries: `mr_config` and bundled certificate bytes. Cold verification
  and preparation also measure all three collateral certificates, CRL bytes
  and CRL count.
- TDX, all entries: TDX event-log count and event name/payload. Cold verification
  and preparation also measure all six collateral strings, both CRLs and both
  signature byte fields.
- Nitro, `verify`: wire, manifest and policy root certificate bytes, the bytes
  of the document, the number of its certificates and the bytes of one of them.
- Cached verification: the prepared-cache byte bound. It has no raw collateral
  or CRL-list parameter. TDX has two fixed CRL fields, so `MAX_CRLS` does not
  apply to its collateral schema.

The combined attestation-bound carrier fills multiple individually bounded
fields; it is not a truncated encoding or a valid document with trailing junk.
The retained file records wire, decoded evidence/manifest/cache, encoded
collateral and raw ABI sizes separately. A boundary for one field is not a
claim that all fields can simultaneously reach their maxima under the total
wire bound.

Run from a Git checkout, with the cached dependencies and toolchains. CPU
affinity, `CARGO_BUILD_JOBS` and free disk space are set on the operator's own
command line. Each source tree needs its own scratch directory, outside the
tree:

```bash
python3 tests/tee-verifier/runtime/bounds/run.py \
  --sdk /path/to/avm-sdk-linux-x86_64 \
  --scratch /path/to/scratch \
  --guest-toolchain /path/to/toolchains/1.99.1-x86_64-unknown-linux-gnu \
  --host-toolchain /path/to/toolchains/1.98.0-x86_64-unknown-linux-gnu \
  --record /path/to/bounds-measurement.json
```

`CARGO_HOME` must contain the
locked native/guest dependencies, and Python needs the existing `cryptography`
dependency used by the TDX synthetic signer. Retain the command log and copy
the successful record to `bench/verifier/bounds-measurement.json`; then run
`python3 -m unittest tests/tee-verifier/runtime/test_bounds_measurement.py -v`.
The source fingerprint covers the tracked core, locks, vendored dependencies,
fixtures, builder projection helpers and this harness, without Markdown files
and the test. It deliberately excludes the measurement itself to avoid a
self-referential hash. The record is written only after every call passed its
boundary check.

Fuel counters are accounting headroom, not an execution budget. `core_status`
is the SDK envelope observed before cleanup; `status` is present only when the
entire guest sequence completes. No budget or exhausted-call contract result is
measured or specified here: both remain GAP-03. The owner must separately refresh the
contract-memory measurements after these new test inputs; existing
`avm-memory.json` files are unchanged.

This is a reconstructed historical TD10 test carrier. It is not a fresh hardware issuance, an approved production release, or a successful miner verification.

The pinned public `cc_eventlog::tdx::label_tdx_acpi_data_events` helper changed only three existing boot metadata names. The original 5,006-byte quote, its REPORT_DATA (`1234` followed by zeros), every digest and payload, and the exact 337-byte config remain unchanged. All eight V1 runtime digests and RTMR3 matched the authenticated quote. This case does not exercise V2 preimages.

The ordinary cold verifier completed platform authentication and Legacy release appraisal, then returned the expected `InvalidBinding` (6) for an unrelated existing valid manifest and nonce. The policy admits this development image only inside this test. The result does not establish current collateral freshness, real miner binding, provider B proof, cache r7 behavior, or a WASM execution budget.

Acceptance owns repository integration. The minimal fixture payload is the derived carrier, unchanged original capture and matching collateral, independent measurement and image provenance, the explicit test policy, and this recipe/provenance. Reuse existing binding vectors, Intel root and licenses when suitable. Do not add image archives, firmware, kernel, initrd, native executables, Cargo targets or the full cold source snapshot to Git. The optional reproduction files can enter the existing reference package rather than create a product CLI.

Carrier reproduction uses `reproduction/reconstruct_legacy_carrier.rs`. Its exact pipeline is:

1. Parse the historical quote and log with pinned `Attestation::from_tdx_quote`.
2. Restore the original config string without reformatting it.
3. Call the pinned public ACPI name normalizer.
4. Project with `into_v1` and serialize with `VersionedAttestation::V1::to_bytes`.
5. Check immutable fields, all runtime digests, RTMR3, and the ordinary public verifier's binding-6 result.

`Cargo.manifest.used.toml` and `Cargo.lock.used` record the actual standalone dependencies. To relocate the package, change only source/path patch locations and input paths, then record the new source and lock identities. Copy the helper into `src/main.rs` and preserve all assertions. Run from this bundle directory so the portable input paths resolve:

```sh
# $SCRATCH is the task's scratch directory outside the repository.
export TMPDIR="$SCRATCH" TMP="$SCRATCH" TEMP="$SCRATCH"
export CARGO_TARGET_DIR="$TMPDIR/tee-verifier/legacy-carrier-reproduction-target"
taskset -c 0 cargo +1.98.0 run --locked --offline \
  --manifest-path <standalone-package>/Cargo.toml \
  --bin reconstruct_legacy_carrier -j 1 -- \
  reproduction/inputs.portable.json <new-output-directory>
```

The baseline is the complete sealed `adapter-product-final-20261030-r2/source` closure identified in `PROVENANCE.json`. The incomplete quota Rust snapshot is excluded. Changing verifier source, policy or assertions requires new qualification evidence.

Independent image reconstruction is a separate phase, already completed. `reference/image-input-provenance.json` retains the exact official URL, GET/HEAD headers and all file hashes. The rootfs-free bundle is 16,847,006 bytes with SHA-256 `e855df75a3161282fd3d4220d356ac7b0e17ff9d8f634667c32ec2970ebb2e29`. Bound downloads to 20 MiB and expansion to 128 MiB; reject absolute paths, traversal, links and nonregular entries. Verify that SHA-256 of `sha256sum.txt` is `14ad42d0270b444eaeb53918a5a94d9b17eec7a817cd336173b17c5327541c67`, then validate every listed file.

Use unchanged dstack CLI source at revision `9c1a01e8862ad17453d5f6e0327d0d26aca476e9` (`dstack/dstack-mr/cli/src/main.rs`, SHA-256 `c3e30b13bdfa04313f762434f301386c5c75d89e542965a4730e0863da48cbdc`):

```sh
dstack-mr diagnose --vm-config <original-337-byte-config> \
  --image-dir <validated-image-directory> --json
```

Compare all four registers and three ACPI hashes with `reference/independent-measurement.json`. No rootfs download or VM boot is needed. Image metadata says development version 0.5.4.1 and unknown Git revision; the OS components retain their respective licenses and are not included here.

Historical authentication used `1771459200` (2026-02-19 00:00:00 UTC); the earliest collateral expiry is `1774003275` (2026-03-20 10:41:15 UTC). No live provider, PCCS or hardware call occurred. The reconstructed-carrier experiment did not repeat the earlier stock authentication or image-measurement runs.

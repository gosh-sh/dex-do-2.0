# Immutable verifier policy

Each build enables exactly one of `snp`, `tdx` and `nitro`. The ordinary build
takes `production.json` and `production.sha256` from this directory. The owner
accepted SHA-256 `f1b31f68d3332bf9606535c9d1f78564164f6f3a3c730d4f00222f812e7969e4`
as the qualification baseline: the baseline of 2026-12-11 with the Milan SNP
floor and minimum at 28 since 2026-12-20. Live qualification and production
authorization follow the owner's release gates. The complete shared core
`VerificationPolicy` uses provider policy A, pins AMD and AWS trust, and
leaves release measurements to `tee.admit` under K3. Either every SNP row
of a product names a CPU stepping or none does.

The digest file contains the SHA-256 of the exact JSON bytes as 64 lowercase
hexadecimal characters, optionally followed by one newline. The ordinary build
compares the exact input digest to both the digest file and the approved pin in
`build.rs`, then compiles the corresponding V1 policy record. A policy change
requires a new build and code identity (a K4 upgrade). A change in
`src/policy.rs` that changes the policy names its own complete policy, checked
in the same way; it is in force from its `effective_at`, and the previous one
before it.

The explicit `test-policy` feature selects `tests/fixtures/synthetic_policy.json`
as the initial policy and `tests/fixtures/synthetic_policy_b.json` for the
scheduled SNP change. Each has an adjacent `.sha256`. These synthetic roots
qualify local tests only.

For an ordinary release artifact, select the platform and the fixed policy
with the existing projection. Set `SOURCE` to the exact release checkout,
`PROJECTION` to a new scratch directory, `AVM_SDK` to its pinned SDK bundle,
and `VERIFIER_MEMORY` to the selected platform memory record. Run these
commands on the build pod for SNP.

```sh
manifest=$(python3 -B "$SOURCE/contracts/tee-verifier/tests/runtime/prepare.py" \
  --source "$SOURCE" --output "$PROJECTION" --platform snp --production-policy)
cargo update --workspace --offline --manifest-path "$manifest"
python3 -B "$SOURCE/contracts/tee-verifier/tests/runtime/prepare.py" \
  --check-lock "$PROJECTION/Cargo.lock" "$SOURCE/contracts/tee-verifier/Cargo.lock"
cp "$VERIFIER_MEMORY" "$PROJECTION/contracts/tee-verifier/avm-memory.json"
"$AVM_SDK/bin/avm-contract-build" build --manifest-path "$manifest"
```

Release compilation uses optimization level 3, LTO and one code generation
unit. Each platform requires its own SDK capture, measured memory metadata,
ordinary artifact and complete runtime replay. The recipe dispatches the
builtin `receive` method without listing that builtin as a named ABI method.

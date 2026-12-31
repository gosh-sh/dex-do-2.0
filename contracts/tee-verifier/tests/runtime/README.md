# Market verifier runtime acceptance

`prepare.py` retains the selected platform's source and records every manifest
projection. It selects exactly one of `snp`, `tdx`, and `nitro`; explicit
`test-policy` selects the independent synthetic policy. These artifacts qualify
local test behavior only. Owner-supplied production policy selection remains a
separate gate. The optional stub export exists only to establish the initial
red runtime result before implementation.

`run.py` builds through `AVM_CONTRACT_BUILD` (or the executable on `PATH`) and
runs the original Rust acceptance tests. The projected configuration enables
`support/stand.rs`; the source checkout has no runtime configuration and runs
the native assertions normally. Every transition records its exact SDK input
and encoded native output. Separate process files, a mutex, bounded JSONL
chunks, and atomic counts preserve all cases across test binaries and threads.
The runner then checks every recorded case with the documented SDK
`avm-local-stand check-contract-tests` command. Overall success requires both
the independent native assertions and the pinned VM expectation for the complete
recorded corpus. Admitted inputs require exact native/WASM output equality,
including SDK status, state changes, messages, and events. The pinned SDK's
runtime admits ProcessMessage frames up to 5,242,880 bytes (the
1,048,576-byte input cap, which the frame's account data does not count against,
and the 4,194,304-byte account data cap) and Init frames up to 3,276,800 bytes. Larger frames remain recorded and replayed with VM status 42
and empty VM output; their exact native output is retained separately in
`native_output`. This expectation follows the pinned entrypoint limits, before
guest execution, and does not itself measure spent fuel.
The native result alone never establishes runtime acceptance.

An ordinary run also checks two rules of technical specification section 20.4 on the module that it
replays. The four calls of `one_pass.rs` run once more with their FUEL: a signature with two long
scalars costs little more than with one, because one pass doubles for both. The builder's command and
flags compile the crates once more to assembly, and no crate calls the software multiplication
`__multi3`. The receipt keeps the FUEL as `scalar_fuel`. A `--for-testing` run leaves both out.

Native acceptance uses `opt-level = 3` and `debug = 0`, inheriting the dev
profile's debug assertions and overflow checks. Large-state tests construct a
valid near-boundary challenge set, prove its one-record encoding against a real
transition, and then make the last admitted and the first refused calls, so
thousands of setup transitions are not recorded and replayed.

An additional resource case initializes with the actual WASM, descriptor and
ACAB, derives its package identity and self address, and requires successful
initialization. Its input includes its own code rather than a call-only body.
The raw guest checker does not establish transaction admission or guaranteed
delivery. The deployment integration stand supplies that separate evidence.

The runner preserves the SDK collector's instrumentation variables. The
enclosing sanitized command owns the Cargo lock; the runner acquires no lock
and adds no initial environment variable. Start with only `PATH`, `HOME`,
`TMPDIR`, `TMP`, `TEMP`, and `CARGO_TARGET_DIR`. Put the pinned guest compiler,
installed SDK and the existing Python environment containing `blake3` on
`PATH`. No download is required.

The pinned SDK's raw checker reports actual memory aggregates for its
complete batch. It does not write the per-run memory sidecar that the stateful
stand capture wrapper expects. For raw checks the runner suppresses only
`AVM_MEMORY_TEST_VECTORS` in the checker subprocess, retaining executable
wrappers, project/build registration and every other injected variable. After
successful VM status/output checking it exports the same cases as
`direct-native-*.jsonl`, with `direct: false`. The released selector explicitly
loads this JSONL schema and replays these cases through its native checker
branch with their original entrypoints, inputs, expected outputs, VM statuses,
FUEL budgets, output caps and CodeHash. Resource reports remain actual batch
aggregates. No per-case memory value or sidecar is inferred from an aggregate.
Full transaction integration capture uses its existing stateful path.

To reuse an earlier successful raw capture without repeating native test
generation, create a separate new corpus:

```sh
python3 -B tests/runtime/run.py --export-native-corpus "$OLD_CAPTURE" \
  --suite-receipt "$ORIGINAL_SUITE/runtime-receipt.json" \
  --profile "$PROFILE" --output "$NEW_CORPUS"
```

This export requires the successful complete-suite receipt, identical profile
and captured WASM identity, and the complete original vector count. It retains
project/build metadata and module snapshots, verifies emitted execution-field
hashes by reading the new JSONL files back, and records each original TSV hash
in `native-corpus-receipt.json`. Original captures remain unchanged. Run the
pinned resource selector on the new corpus; conversion alone makes no memory
qualification claim.

For each retained platform projection, invoke the pinned SDK collector with
`--contract` naming the projected contract directory and the complete test
command after `--`:

```sh
python3 -B tests/runtime/run.py \
  --manifest-path Cargo.toml --profile "$PROFILE" --output "$RESULTS"
```

Use absolute arguments when the collector changes the working directory.
Select resources from that capture with the SDK
`measure_contract_resources.py`, retain the resulting adjacent
`avm-memory.json`, rebuild an ordinary deployment artifact, then rerun the
whole original command without `--for-testing`. Resource selection and raw
replay do not replace this final replay. Retain `runtime-receipt.json`, the
source projection receipt, build provenance, every replay report and the SDK
capture/selection outputs. The receipt reports final WASM size against the
pinned runtime's 3,145,440-byte code cap, source and policy identities, exact
vector counts and all equality results.

`test_build_policy.py` checks the fixed build-policy interface in a disposable
projection. The ordinary release check accepts the approved policy, compares
the scope and the form of the policy record that this build writes (K4), fails
when it is missing, and rejects a synthetic substitution with a matching
digest at the production paths. The explicit `test-policy` checks exercise
the synthetic test fixtures and their validation.

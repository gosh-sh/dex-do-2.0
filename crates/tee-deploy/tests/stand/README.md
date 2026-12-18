# Local stand deployment acceptance

`run.py` builds the real `miner.order` and active verifier contracts (SNP and Nitro),
successor-policy verifier variants, and stand-only Rust WASM relay and owner
contracts with the pinned SDK. It then builds and directly runs the scoped
library tests in separate fresh scratch working directories. Supply `--sdk`,
`--output`, `--target` and `--lock`; the SDK must match the source and artifact
hashes checked by the runner. The test environment contains only `PATH`, `HOME`,
`TMPDIR`, `TMP`, `TEMP` and `CARGO_TARGET_DIR`.

The owner-upgrade scenario,
`upgrade_flow::real_owner_contract_upgrade_keeps_k1_state_and_rejects_unauthorized`,
uses an owner contract to exercise real same-package selection changes for
the order and all active verifier platforms. The successor builds carry the
same two synthetic policies and a distinct, later activation time for
`synthetic_policy_b.json`. The scenario checks that an owner-authorized switch
keeps the state unchanged, refuses a migration payload and serves subsequent
ordinary calls. The verifier policy tests exercise the activation boundary.

The fourth scenario, `relay_doubles_forward_requests_at_the_message_body_limit`,
sends `stand.relay` requests whose body is exactly the 65,536-byte message body
limit through the relay and the owner contract to one receiver, three and two
times, after checking that a 65,537-byte request is refused. Each forwards its
whole hex-decoded payload.

The relay originates internal messages for hosting configuration, release
admission and paid orders. It is a test double, not a standard wallet. The module
reads genuine stand events, runs the existing local dummy console through one
upload failure and one successful retry, and sends its signed TDA1 answers to
the receiver through the documented stand call transport. The host independently
checks exact canonical answer bytes, Ed25519 signatures and bound fields. No
real provider is contacted. This historical scenario retains its receiver-only
event behavior and does not qualify Nitro or V12.

The second scenario, `verifier_flow::real_nitro_v12_paid_order_module_answer_reaches_ordering_wallet`,
uses the actual Nitro contract built with `nitro,test-policy`. The projection
helper in `contracts/tee-verifier/tests/runtime/prepare.py` retains its path
dependencies and records the projected build recipe. Its fixed synthetic policy
is `contracts/tee-verifier/tests/fixtures/synthetic_policy.json`; its single
identity pin is the adjacent `synthetic_policy.sha256`. The runner checks both
the checked-in policy and the projected policy against that pin and includes their identity in the test config
and result. Synthetic trust is test-only and cannot qualify real Nitro hardware.

The test obtains a real challenge, registers a synthetically signed Nitro
module through the verifier core, pays an order, runs the real deployment module
against the local dummy console, and relays its signed answers through the
module's K1 wallet address to real V12. It checks a failed attempt, successful
retry, exact ordering-wallet delivery, rejection paths, bounded verifier events
and summary acknowledgment. The code-store, GOSH and wallets remain doubles;
standard-wallet behavior and network transport require separate qualification.
The runner computes the actual relay and Nitro package ids from the built WASM.
The runner leaves the deferred TDX slot empty in the K1 list. The owner deferred
TDX on 2026-12-10; `.github/tee-verifier-capture.py` sets the platform scope for
measurement, replay and the memory gate.

The third scenario, `verifier_flow::an_operators_module_answers_its_order`,
uses the actual order and Nitro contracts without the module's program. An operator's wallet double in
its own DApp manages the order contract that the GOSH double deployed for it and registers a module, whose
`verified` the Nitro contract sends to the wallet of the module's key. An answer signed by that key about an
order of the contract reaches the ordering wallet double. Every message between DApps carries the
reserve its sender sets and pays (M G6). When TDX is active, the same scenario also checks TDX
`verify` with the hardware of the answer and retirement-bound expiry and renewal refusal (M V2, V6).

Over the first 72 bytes of a relayed `deploy_answer` the wallet double writes the registration of its last
`verified` with evidence `module` from the verifier contract it relays to, and refuses the relay with
`not_active` when it has none (M W4).

The runner pins SDK 0.7.2 at `5f7d218ca7d947fb60c00ca772c006674ea427f7`, runtime
`8fd9a745b2cd7c3b817c2f16842c915bcbd259c9`, release tag
`avm-dev-8fd9a745b2cd-sdk-5f7d218ca7d9`, and the bundle SHA-256
`d1d4f8ed58d0a28bf16bcf6d952852d3356add70738ba40155f85b8847e07d17`.
The verifier contracts use the same release. SDK 0.7.2 gives
code-carrying deploys their separate 3,276,800-byte input cap and requires
funding for each external deploy's complete pre-execution charge.

In the historical scenario the receiver emits compact failure and success `deploy.result` events. Their
eleven fields occupy 426 bytes plus 4 per deletion failure, including field
names, event name and the 64-byte address topic, below the 500-byte aggregate event budget. The full signed
TDA1 answers, including the success DeployCert and raw resource IDs, remain in
receiver state. The test checks failure-driven retry and success-driven
completion. The fixture must never be installed as a verifier or wallet.

SDK 0.7.2 admits external calls only under the destination's stored owner key.
The historical empty-init receiver keeps the deployment owner's key. Relays
with nonempty K1 constructors use the external deployer's signing key for
test-only ingress and preserve it in every replacement state. The helper uses
the developer identity only after the user identity is rejected before execution
with `AccountKeyNotAllowed`. This supports the non-user K1 owners of the
code-store and module-wallet relays without treating their account ids as
signing keys. External ingress carries no value; the relay sends
money through internal messages. A separate owner-key probe checks owner ingress
reaches execution, foreign-key rejection before fees or state changes, and
external-value rejection. The SDK's ACAB naming rules cannot expose the
single-segment `receive` method through the stand CLI. The probe therefore calls
`miner.order.set_hosting` under the owner key: admission succeeds and the
contract refuses it with `malformed` (1002), since the probe is outside the GOSH
DApp of its code store (K1).

The first deployment publishes each fixture's code. Later instances reuse the
committed package and selection through the SDK's documented deploy options;
resubmitting the same WASM as new code is rejected by this SDK.

The test also checks actual foreign-emitter filtering, a 410-byte hosting list,
rejection of a 411-byte list without committed state or event changes, and an
underpaid order's automatic refund. The refund check reads the pinned local
state v8 account envelope and canonical account v1 currency collection without
decoding or exposing stand identity secrets.
It separately derives accrued order-account rent from the canonical account
bytes, retained payment time and active stand price, then checks that no refused
principal remains at the order contract and all 99 SHELL return to the wallet
minus actual fees. The order's raw state, counter and events remain unchanged.

After that paid scenario, two additional signed answers exercise 255-byte raw
machine and image IDs and sixteen deletion failures, each with a 255-byte ID,
for both success and failure. The receiver retains their complete signed bytes.
The test decodes the actual stand EventLog frames, requires the exact
eleven-field summary shape with no raw answer or signature fields, checks the
digests and `failed_ids`, and measures the aggregate payload bytes of the four
result events: 426 for the two paid summaries, which name no deletion failure, and
490 for the two maximum answers. These extra
fixtures do not create module attempts.

For `tee.verified`, `deploy.order.success` and `deploy.order.failure` the receiver
only appends the complete JSON body plus `_method` and the actual internal
`_sender` to its receipt list. A body above 16,384 bytes is appended as its
`_body_bytes` length and `_body_sha256` instead, so the receipt state stays
below the 65,536-byte account image that permits a full state replacement.
These passive paths emit no verifier events, validate no evidence or answers
and authorize no registrations.

The receiver's historical [memory profile](receiver/avm-memory.json) records a
212302-byte ABI arena, a 4624-byte stack, 65536 bytes of initial memory and
327680 bytes of peak memory over 17 captured calls. These historical
measurements cover the earlier fixture's exercised inputs only; the maximum
constructor includes its own WASM and requires a fresh SDK capture. The
[manifest](receiver/avm-contract.toml) leaves resource selection to adjacent
measured metadata. Nitro must use its own selected
`avm-memory.json`, including its canonical constructor input. The runner does
not relax the pinned profile or bypass either scenario's deployment memory checks.

For external capture and selection, `--verifier-memory` accepts the selected
Nitro `avm-memory.json`; `--snp-verifier-memory`
selects the SNP profile. `--receiver-memory`, `--order-memory` and
`--owner-memory` select the stand relay, order and owner profiles. The
`--snp-policy-b-memory` and `--nitro-policy-b-memory`
options select successor-policy profiles. The runner copies only exact JSON bytes into the
corresponding disposable source projections before an ordinary SDK build.
It records the supplied paths, SHA-256 identities and previous metadata hashes
in `memory-inputs.json` and the final receipt. Source recipes stay unchanged;
the final deployment checks still use the pinned profile and `--check-memory`.
Without these options the runner uses source-adjacent metadata. Select each
contract's own captured corpus before the final replay; Nitro and receiver
metadata are separate inputs. Run Python with `-B` to keep bytecode in memory.

The integration capture uses `--receiver-resource-bootstrap`, which is
mutually exclusive with selected relay, owner and successor-policy profiles.
Only disposable receiver, owner and successor-policy projections omit
historical memory JSON, allowing the collector's documented testing build to
select bootstrap resources. The runner records the omitted
metadata's previous hash in `memory-inputs.json` and reports a null receiver
memory hash for each bootstrap capture build. Source profiles are preserved.
The capture exercises the unchanged maximum constructor with its actual
embedded WASM, then selects resources from the complete corpus. The final
ordinary replay supplies all selected profiles and repeats every active scenario
and deployment check against the final artifact's own WASM.

Integration uses custom orchestration around the unmodified released SDK tools.
The released collector records each guest build separately, with an explicitly
labelled build-only callback; those callbacks do not claim scenario acceptance.
A small router forwards stand commands unchanged and selects unique files for
the runtime's raw TSV and memory reports. The complete scenario run must pass
before selection. `capture/master` retains every command and raw trace, while
`capture/builds` retains genuine isolated SDK recipes, module snapshots, policy
inputs and build provenance. Verifier variants retain their actual Cargo package
name; no package aliases are introduced.

`capture/partition-receipt.json` describes lossless derived corpora, rather than
claiming that a combined capture is a released SDK collector output. It binds
the complete master trace, source suite receipt, isolated recipes and modules,
derived file hashes and an exhaustive source-ordinal crosswalk. Every original
TSV line and memory-run object is assigned solely by its actual CodeHash;
refusals, duplicates and occurrence order are preserved. Incomplete observations,
hash or entrypoint mismatches, unknown modules and ambiguous ownership fail
preparation. The unmodified released selector measures each derived corpus
separately, within the `select` or `cover` mode of
`.github/tee-verifier-capture.py`; `capture/selection-receipt.json` binds the
commands of these modes, each with the selector's command in it, and the
selected profiles. The active verifier variants retain their
complete platform-runtime profiles. `cover` tests each at its runtime stack,
without a search unless the tests fail there, and the runtime profile must cover
the stack, arena, initial memory and peak memory so measured; a larger stand
demand stops adoption. The final ordinary replay injects those original
complete-runtime profiles and checks exact artifact identity in
`runtime-identity.json`. The owner, order, relay and successor-policy variants
use their own stand-selected profiles. `select` keeps the stack of the committed
profile when the tests pass at it and fail 16 bytes below, and searches
otherwise.
Final ordinary WASM can differ from measurement WASM because the
SDK build purpose and instrumentation differ. Its own hashes and actual whole
replay establish final execution identity.

`commands.json` records commands and working directories. `stand-command-results.jsonl`
retains actual deploy, call and event JSON, including FUEL and code-deploy memory
diagnostics. `result.json` binds
the source files, SDK tools, actual package ids, synthetic policy and all
WASM/ABI/descriptor and memory-profile artifacts to the run. Each scenario's
state, command receipts and proof files are kept in its own scenario directory.
`stand-e2e-receipts.json` contains the exact received answer calls;
`stand-e2e-maximum-receipts.json` retains the two maximum-size answer fixtures;
`stand-e2e-proof.json` contains hosting state/event snapshots, refund balances
and fees, and the actual failure and success event payload sizes. Every output
belongs to the supplied scratch directory.

The documented stand `events` command returns hex-encoded Cap'n Proto EventLog
frames in JSON; it does not expose their typed fields as JSON. The existing
generated EventLog schema binding decodes those frames for real event assertions.
Replacing it with a handwritten binary parser would duplicate that schema and
its safety checks rather than simplify the supported interface.

# Real verifier test evidence

Offline **synthetic TEST evidence** for the real Rust SNP, TDX and Nitro
`contracts/tee-verifier` contracts at base `608340c`. Nothing here qualifies
hardware, a provider, production roots, or the full market integration. The
market contracts, wallet, K1 implementation and existing market build are untouched.

## Run

From the repository root:

```sh
python3 -B contracts/test-support/tee-evidence/test_evidence.py
python3 -B contracts/test-support/tee-evidence/build.py
python3 -B contracts/test-support/tee-evidence/demo_stand.py
```

Both build and demo accept `--work /path/to/task-scratch/tee-evidence-work` and
`--sdk /path/to/avm-sdk-072` and demo also accepts `--stand avm-local-stand`.
The default work directory is `tee-evidence-work` under Python's temporary
directory (respecting `TMPDIR`, `TMP` and `TEMP`). The default SDK directory is
`$MARKET_SDK`, or `$HOME/.cache/avm-sdk-072` when that variable is unset.
Python needs the existing `cryptography` package; Cargo needs the installed
`1.99.1` toolchain and cached dependencies. No provider website is used.
The scripts set `TMPDIR`, `TMP`, `TEMP` and `CARGO_TARGET_DIR` under `--work`.
Build projections, logs, SDK artifacts and receipts stay there.
`latest-artifacts.json` points to the artifact index. Repeated demos
use separate directories; `latest-demo.json` points to the newest successful receipt.

`build.py` is the separate build command, analogous to
`.github/market-contracts.sh build`; that existing command is unchanged. It
uses the existing `tests/runtime/prepare.py` projection, selecting exactly one
platform plus `test-policy`, and the pinned SDK 0.7.2 commit
`5f7d218ca7d947fb60c00ca772c006674ea427f7` / runtime
`8fd9a745b2cd7c3b817c2f16842c915bcbd259c9`. The committed policy's SHA-256 is
checked by the unchanged `build.rs`. **All artifacts use `--for-testing`.** No
production policy is supplied or synthesized. Build receipts retain commands,
source hashes and artifact hashes; this is a transaction demonstration, not a
new complete resource qualification run.

## Generator

Import `evidence.py` after adding this directory to `sys.path`:

```python
import evidence as ev

# Key objects in the test process; this helper never prints them.
miner = ev.test_key(0x11)       # deliberately public fixture seed
operator = ev.test_key(0x22)
manifest = ev.manifest(miner, operator, seller_wallet_key=wallet_pubkey,
                       tls_spki_sha256=tls_hash)
sample = ev.generate('snp', issued_nonce, miner, owner_wallet, manifest,
                     owner_key=operator, block_time=chain_time)
# Trusted code_store must send sample['admit'] to tee.admit first.
verify_body = ev.abi(sample['verify'])
```

Platforms are `snp`, `tdx`, `nitro`; nonce is bytes32 or hex32, the owner wallet
is `dapp:account` or `{dapp_id, account_id}`, and signing keys are
`cryptography` Ed25519 private-key objects. Manifest accepts an object or exact
canonical UTF-8 bytes. It authenticates the supplied `tools.seller.wallet_ed25519`,
top-level TLS hash and optional seller TLS hash before signing the report.
`owner_binding()` signs the specified owner-binding digest with **both** keys;
`network` and `binding_nonce` can be supplied to `generate()`.

The result is `{admit, verify}`. `verify` contains the exact JSON evidence,
collateral and binding accepted by the real verifier. `abi()` wraps canonical
JSON with the SDK bytes length prefix. It never authorizes admission itself:
`tee.admit` still requires the actual K1 code_store caller, and `tee.verify`
still consumes an actual caller challenge. The owner binding is transported
by the verifier; its signatures and network must also be enforced by the wallet.

Sources reused:

- SNP: `synthetic-https-v2/snp.rs` report layout, public VCEK scalar `0x73`
  repeated 48 times, retained synthetic VCEK/ASK/ARK/CRL. Signing uses
  `cryptography` P-384/SHA-384. Fixed measurement `42` × 48, chip `63` × 64,
  release `ab` × 32; arbitrary chip IDs are not admitted by that VCEK.
- TDX: existing `tdx_fixture.py` quote, collateral and synthetic signing chain.
  Its only extension is optional `key_manifest`, inserted before signing;
  omitted input preserves existing fixture behavior. Its retained dstack
  template determines the admitted release, image and hardware identity.
- Nitro: existing `nitro_fixture.py`/AWS corpus signing primitives, root,
  PCR0 and chain validity. Its attested nonce, manifest hash, KEM key and
  timestamp are rebuilt from the request. Nitro release is SHA-256(PCR0).

`deploy_certificate(module_key, module_release_id, hw_identity, ...)` returns
`{preimage, sig}` for TDC1. It hashes the chip ID (SNP) or PPID (TDX), following
`nitro_market.rs`; module signs SHA-256(exact 156-byte preimage).
`deployment_answer(..., endpoint=..., order=..., attempt=...)` creates a signed
successful TDA1, including optional failed deletion IDs. These helpers emulate
a test module's signatures; they perform no provider deployment or TLS handshake.
`corrupt_signature(platform, submission)` mutates a real signed report without
resigning, for negative cases.

## Stand demonstration

`demo_stand.py` deploys all three real verifiers and `sender/`, a small Rust AVM
test sender/receiver standing in for GOSH, code_store and wallets. It computes
constructors and K1 addresses exactly as the base HEAD's verifier
`identity.rs`/`wire.rs`: five package IDs, sorted JSON, ABI bytes prefix,
`code_store` salt, `tee.verifier.<platform>` salt and wallet key salt. No market
wallet is built or changed. External CLI calls pass raw JSON to declared `bytes`
inputs (the CLI adds their length prefix); internal calls use `abi()` explicitly.
The sender transports JSON directly and constructs target ABI bytes inside WASM,
so the TDX request fits the Linux per-argument size limit. The sender has no market policy; Python checks
callback source and content, and its use must stay confined to tests.

The scenario registers the Nitro module through its GOSH owner, admits each
release through code_store, and asserts challenge{} → verify → actual wallet
callback for SNP and TDX. dev's verifier (#104) has no `tee.check_deploy_cert`
and `verify` carries no DeployCert: a machine's DeployCert reaches its wallet in
the module's TDA1 (`deploy.order.success`). The demo submits a real TDA1 through
the module's K1 wallet, with the 72-byte module registration in front (W4).
It checks that corrupted signatures produce platform-specific rejection codes
and no callback. Exact execution traces, state, input hashes and result codes
are retained outside the checkout.

## Connecting the market stand and network scenario after K1 work

The wallet already reads JSON callbacks. There is a concrete schema mismatch
at base HEAD: `contracts/common/src/wire.rs::read_verified` requires exactly
five fields, while the real verifier also sends `nitro_epoch`; `read_binding`
requires eight fields, while the real verifier requires and forwards
`binding_hash` as its ninth field. `json::Value::fields` rejects extra fields.
Full market integration therefore also needs that callback schema alignment;
K1 changes alone do not resolve it. No market file is changed here.

1. Replace `STUB`/`STUB_NITRO` artifact selection in `test_market_stand.py`
   and `test_market_net.py` with the three paths in `builds/<input hash>/artifacts.json`.
   Use distinct package IDs for `snp`, `tdx`, `nitro`, including in K1 inputs.
   `NetStand` already accepts artifact paths in `deploy_options`, `deploy` and
   `adopt`; it needs no evidence/network implementation. Do not publish these
   test roots to a production network.
2. After the separate K1 changes, construct real verifier init exactly as
   `identity.rs`/`wire.rs` prescribe. The demo is a standalone reference for the
   base format, not a replacement for `market_codec.K1`.
3. Replace stub `verifier.challenge` and its empty binary body with
   `m.method_id('tee.challenge')` and `ev.abi({'key': keys[w].hex()})`.
   GOSH module registration uses `{}` and the GOSH multisig as actual caller,
   rather than the current `buyer` shortcut. Read the nonce from the emitted
   `tee.challenge` event or `ev.challenge_from_state(raw_state, caller)`; the
   old stub-state decoder does not decode TVS1. Network code must wait for the
   issued challenge before generating evidence.
4. Replace `tee_result(...)`, `stub_evidence(...)`, `m.verify_args(...)` in
   both local `verify()` helpers with `ev.generate(...)` and
   `send(w, verifier, m.method_id('tee.verify'), ev.abi(sample['verify']))`.
   Admit `sample['admit']` through the real code_store `tee.admit` route,
   preserving measurement authority there. Use the fixture's actual release
   IDs and chip/PPID hashes in expected registrations and DeployCerts, rather
   than choosing arbitrary synthetic hardware and release IDs for a positive.
5. Build DeployCerts with `ev.deploy_certificate(...)` and put them into
   TDA1 answers (`ev.deployment_answer(...)`); `verify` takes none (dev #104).
   Register the Nitro module first, through its operator (the GOSH multisig),
   with `sample['admit']['module'] == True`; the verifier sends `verified` with
   evidence `module` to the module key's wallet. Send TDA1 with
   `m.method_id('tee.deploy_answer')`, 72 bytes for the module registration and
   `ev.abi(answer)`, through the module-key K1 wallet, which overwrites the 72
   bytes (W4). The module release comes from Nitro's actual PCR0.
6. At the wallet integration boundary, reconcile the strict `tee.verified`
   schemas above and check deployment-answer handling, preserving signatures, network,
   seller keys, TLS hashes, provider proof and source checks. Keep all existing
   negative tests: use a wrong signing key/binding, a mismatching seller key,
   corrupted signed evidence, or a wrongly signed DeployCert. An invalid
   issued-nonce binding becomes a committed `tee.verify.result` core refusal
   and consumes the challenge; no active challenge still yields status 1101.
   Arbitrary `raw=chip`/preverified booleans from the stub cannot reproduce
   signed hardware changes. Extra signed fixture identities are needed for
   those market cases; do not weaken their assertions.

Live network submission and complete market/wallet integration remain separate
work after the concurrent K1 changes. This directory does not change those files.

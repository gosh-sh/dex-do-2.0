# Local collateral preparation capability

The upstream payload is the published `dcap-qvl 0.7.0` crate archive,
SHA-256 `b992c9511adf7135ae7c63c023c9303a3615c0f38d7b39514dcc262f91c6adda`,
with VCS identity `94208e2753a854191759e493ca5892be482ad453`.
All upstream files and licenses are preserved except `src/verify.rs` and
`src/quote.rs`.

The exact source delta is [PATCH.diff](PATCH.diff). It adds an opaque prepared
collateral object, a bounded-caller snapshot DTO, collateral authentication,
trusted-state restoration and fresh-quote verification entry points. The existing
date metadata gains serde derives. The original cold verification functions and
cryptographic helper bodies remain byte-for-byte unchanged. No dependency,
signature algorithm, trust anchor or default feature is changed.

Preparation calls the existing root/CRL, signed TCB/QE and selected PCK-chain
authentication helpers. The snapshot retains parsed TCB/QE facts, the effective
PCK leaf/identity, authenticated date windows and CRL numbers. It stores no prior
quote verdict or redundant raw collateral bundle. Cached verification checks the
current root and exclusive cache interval on every call, then uses the original
fresh QE/report-signature, key-linkage, attributes and TCB helpers and policy.

`restore_collateral_from_trusted_snapshot` does not authenticate arbitrary
serialized data. Its caller must load previously prepared bytes from
authenticated active state. The shared verifier additionally binds that state
record to its expected hash and complete current-policy digest. This separation
does not change the original cold validation semantics.

In `src/quote.rs`, `Data<T>::decode` returns an error before allocating when
the declared length exceeds the input's known `remaining_len`. Upstream it
allocates up to its 1 MiB field bound first, so a short quote that declares a
long variable-length field makes a contract with bounded memory trap
instead of returning its error status. The error is the one the following
slice `read` returns; everything else is unchanged.

Modified source SHA-256: `src/verify.rs`
`4c6f2ec78c516a0434c500a7bf65fe44a845c42d6a957b62dfc636af4a6efcee`,
`src/quote.rs` `c11be99ffc96787fc0373c6170ba80dcbd997d58653e49718e55d7a2faecf4e7`.
Patch SHA-256: `1c8e1ae86cf1d070420112f97eea08e6b9bfc9f6adf84a6b6d9765d2369fb360`.
The root workspace selects this payload through its local Cargo patch. Independent
reference workspaces retain the published registry dependency.

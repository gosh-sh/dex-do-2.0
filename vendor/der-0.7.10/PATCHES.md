# Local der 0.7.10 declared-length guard

The upstream payload is the published `der 0.7.10` crate archive
(Apache-2.0 OR MIT; both licenses retained), VCS
`b7a60edfc7cb0d657e6b3d7b4f7fb0ceeed2e4e6`.
Archive: https://crates.io/api/v1/crates/der/0.7.10/download
Archive SHA-256: `e7c1832837b905bbfb5101e07cc24c8deddf52f93225eee6ead5f4d63d53ddcb`.

Only `src/reader.rs` changes; every other archive file is unchanged.
[PATCH.diff](PATCH.diff) reconstructs the change from that archive
(`patch -p0` in the directory that contains `der-0.7.10`). Its SHA-256 is
`287ac42e5047486230f44055ca1ee982ad022485ef21151d6f3c7018ef3274db`.
Original source SHA-256:
`e065486cb68fab6831ddee0f4a9b9635a05259cc1f0ec2939de767f6e375743f`.
Patched source SHA-256:
`7cddf2fa864d32b534fba4981a600831639941087455c92df3f85960120a871f`.

Upstream `Reader::read_vec` allocates the declared length before `read_into`
compares it with the input. A DER length may declare up to `Length::MAX`
(256 MiB), so one over-declared owned value (`OctetString`, `BitString`, `Any`
and others) in a short certificate or CRL allocates that much before decoding
fails. A contract with bounded memory then traps instead of returning its
error status. The patched default method returns before allocating whenever
`len > self.remaining_len()`, through `read_slice(len)`.

For such a length `read_slice` fails exactly as `read_into` does, so decoding
results and errors are unchanged:

- `SliceReader` uses the default `read_into`, which is `read_slice` and a copy.
- `NestedReader::read_into` and `NestedReader::read_slice` both start with
  `advance_position(len)`, which rejects the length.
- `PemReader` cannot lend slices, and its `read_slice` returns
  `ErrorKind::Reader`. Upstream, its `read_into` never returns for a length
  beyond the input: `BufReader::copy_to_slice` loops once the decoder is
  exhausted.

These three are the only `Reader` implementations in the dependency graphs
that select this payload, and none overrides `read_vec`. Each reports the
exact `remaining_len`, `input_len - position`: the slice length, the nested
length (checked against the outer reader on creation) or the decoded PEM
length computed on creation. The guard therefore rejects exactly the lengths
that `read_into` rejects.

`der 0.8.3`, which `x509-cert 0.3` brings in through `dcap-qvl 0.7.0`, has the
same `read_vec` and is not patched. Its `Decode` reads each value through
`read_value`, whose `read_nested(header.length())` rejects a length beyond the
input before `decode_value` runs. Moreover, only authenticated or trusted data
reaches `x509-cert 0.3` in the `dcap-qvl` paths the verifier uses (lines of
the vendored `../dcap-qvl-0.7.0` sources):

- `verify_pck_cert_chain` parses the PCK leaf extension (`src/verify.rs:862`)
  after webpki verifies the chain (`src/verify.rs:849-859`).
- `prepare_collateral` parses both CRLs (`src/verify.rs:1808-1809`) after
  `verify_pck_cert_chain` (`src/verify.rs:1799`). The root CA CRL passed
  `OwnedCertRevocationList::from_der_verified` (`src/utils.rs:224`); webpki
  checked the PCK CRL with `RevocationCheckDepth::Chain` and
  `UnknownStatusPolicy::Deny`.
- `compute_collateral_time_window` (`src/verify.rs:1599`) reads only the
  certificates of verified paths and the policy root.
- `QuoteVerificationResult::claims` (`src/verify.rs:151-153`) runs only on a
  verified result.
- `src/verify.rs:1492` and `src/verify.rs:1823` read the policy root.
- `verify_with_policy_cached` does not use `x509-cert`.

The collateral download in `src/collateral.rs` decodes an unauthenticated
certificate, but it needs the `report` feature, which the verifier does not
enable.

The root workspace, the AVM caller fixtures, the native hardware harness and
`verifbench` select this payload through their Cargo patch. Independent
reference, benchmark and measurement workspaces keep the published registry
dependency.

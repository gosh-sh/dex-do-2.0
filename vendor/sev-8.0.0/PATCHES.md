# Local sev8 capability patch

Upstream is the published sev8.0.0 archive (Apache-2.0; original LICENSE
retained), VCS `76535be354648a3e4adf00631fdf4941ab51fb88`.
Archive: https://crates.io/api/v1/crates/sev/8.0.0/download
Archive SHA256: `5031e00ad6d00d24f6b9990a181fdc8dc6e6222ba9ef657f2d8cf29e4c36b948`.

Only `src/firmware/guest/types/snp.rs` and the normalized `Cargo.toml` change.
`PATCH.diff` reconstructs the changes from that archive. Its SHA256 is
`8d6fe3087c28b1cc8060c5c913d3ee6fdcbe191bd532cb23b07170bf81c3aad8`.
Original source SHA256:
`3de2c938d677698c1093b22ad0f8f72abe4edeab9fd7882071a2242ce4200a85`.
Patched source SHA256:
`891a4f318fed904965e1a9862b3cfe42b7aa5df16ad587e0a8a261e1d494ef8d`.

V2 lacks CPUID fields and a valid signed report may mask CHIP_ID. The additive
`AttestationReport::from_bytes_with_generation` API reuses the existing decoder
with generation supplied by the authenticated endorsement certificate chain;
V3+ cross-checks signed CPUID. Existing unhinted parsing remains unchanged.
V2 encoding retains the consistent FMC presence of all four decoded TCBs,
instead of inferring layout from the potentially masked identifier.

The normalized manifest disables RSA's default features and enables only `std`.
The default `u64_digit` feature otherwise selects 64-bit `num-bigint-dig`
digits, whose limb products require software 64x64-to-128 multiplication on
wasm32. The 32-bit digits preserve RSA-PSS verification, SPKI/DER decoding and
SHA-384; no RSA PEM API is used here. The verifier's direct RSA dependency
also disables defaults, preventing feature unification from restoring
`u64_digit`. Native tests use the same feature set. `Cargo.toml.orig` remains
the original archive manifest.

The original RSA/P384 verification code is unchanged. The caller must retain
exact original raw==reencoded report checking before signature acceptance;
the existing TCB decoder can normalize reserved bytes. No surrogate bytes or
replacement hardware identity are used. Platform policy and miner/launch
bindings remain the caller's responsibility.

Independent regression source is
`tests/tee-verifier/sev-api/generation_contract.rs`. Synthetic masked/layout
cases verify codec decisions and invalid signatures; they are not genuine
manufacturer-signed masked reports or miner admission positives.

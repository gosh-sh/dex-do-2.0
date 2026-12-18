# Synthetic VCEK resolution fixtures

This separate key family is explicit test authority, not AMD-issued collateral
or hardware evidence. The earlier frozen synthetic family and all genuine
platform fixtures remain unchanged.

One temporary RSA-4096 ARK/ASK key pair produced the closed Milan, Genoa and
Turin certificate profiles. Each profile has its own exact issuer names and
policy-pinned root bytes. Public synthetic VCEK scalar 74 repeated 48 times is
recorded in provenance and shared across the certified chip/TCB identities so
negative cases exercise HWID/TCB binding rather than just a wrong signing key.
The private RSA CA keys were kept in external temporary scratch and deleted.

The packaged A leaf represents chip A and base TCB. B represents another chip
under the same issuer/policy. Genoa TCB9 represents a changed reported microcode
under the same chip/issuer/policy. Signed expired and revoked issuer variants
must remain rejected after fetching a matching leaf. The exact 16,384-byte
Genoa B certificate uses a synthetic noncritical padding extension solely to
exercise the written streaming-size boundary.

`SHA256SUMS` freezes DER bytes. `generate.py` requires a new empty output
directory and separate external scratch; it never regenerates this directory
in place. Any new generated family requires independent signature/binding
checks and reviewed hashes before adoption into tests.

Dynamic reports are freshly constructed and signed by the test-only Rust helper
for the issued nonce and canonical v2 manifest. No old signed report is edited,
no verification boolean is supplied, and no new test root enters a normal build.
Local HTTPS/KDS success does not qualify public KDS, a canonical image, provider
assignment, or genuine SNP/TDX hardware.

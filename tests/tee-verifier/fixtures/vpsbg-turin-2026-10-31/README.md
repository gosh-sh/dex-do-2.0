# VPSBG Turin measured-UKI SNP vectors

Owner-retained captures from 2026-10-31, copied byte-for-byte after checking
the source `SHA256SUMS`. Origin, source identity, collateral and every local
file hash are in `provenance.json`; its own hash is pinned by the parent
`../provenance.json`. No synthetic root or trusted verification boolean exists.

`uki2-bound-5a.hex` and `uki2-bound-5b.hex` are genuine signed 1184-byte reports
with the miner's technical §7.1 REPORT_DATA, the existing
`../cache_preparation_call.json` key manifest, and challenges 5a/5b repeated
32 times. They are frozen full verifier positive inputs under the explicit **test** UKI-2
policy. They do not demonstrate a production miner release, exclusive access
to the attestation device, provider ownership proof, or runtime acceptance.

`report-uki2.hex`, `report-uki1.hex` and `report.hex` have placeholder-manifest
REPORT_DATA. They qualify measurement rejection/appraisal stages only. The
UKI-2 placeholder and approved UKI-1 report must still fail miner binding; the
other UKI and GRUB boot fail measurement admission under the UKI-2 policy.

The provider measured firmware and VMSA plus the entire UKI; HOST_DATA and ID
block digests are zero. The two UKI hashes and offline measurement reproduction
are owner-supplied provenance, not a reproduction performed by these tests.
Neither the 91.7 MB UKIs nor the firmware image is included. The original UKIs
are outside this executor's scope, outside the repository (an untracked `hardware/uki/` directory).

The retained AMD KDS chain is ASK first, ARK second. The exact decoded ARK is
pinned by SHA-256; certificates and the CRL remain authenticated by the normal
platform path. Time is fixed at 1793463366; expiry is the CRL nextUpdate
1796778000. All four TCBs equal the actual admission floor, so `UpToDate` needs
no exception/advisory/grace rule (`tcb.rules = []`). Provider level A makes no
provider ownership claim.

`cases.json` is the independent ABI corpus: one base cold call plus each
case's complete evidence, policy and expected nonce. These are **authorized
caller inputs**, never authority supplied by a miner. `preparation-call.json`
is the same positive 5a with only the preparation ABI fields. Preparation must
authenticate collateral without admitting a report or consuming a challenge.
Prepared cache bytes must come from `prepare_call`; none is fabricated here.

`MAX_SNP_UKI_ENTRIES = 32`, rejection at policy bounds of recorded `guest_policy`
DEBUG or migration bits (including unused rows, before any cryptography), and
the `snp.uki[]` field names are the adopted verifier-ABI decisions,
fail-closed like the existing `bounds.rs` limits; they are not derived from the
specification. `policy-*.json` freezes those wire names. Release and firmware
hashes are exactly 32 bytes and measurements 48 bytes, all lowercase hex.

Mutated signed bytes are explicitly invalid-signature negatives (code 8).
There are no genuine signed DEBUG, migration, nonzero HOST_DATA or nonzero ID_KEY_DIGEST
captures here: those authenticated policy-rejected cases (code 9) remain a
fixture gap. An invalid recorded DEBUG/migration policy is independently
rejectable at policy bounds (code 9) before report authentication.

The substitution negatives retain genuine signed reports and replace only
unsigned stack REPORT_DATA, recomputed for nonce/context 5a or a changed valid
manifest. Signed REPORT_DATA alone authorizes binding; carrier disagreement
rejects with code 10. Each runs cold and after real collateral preparation.

The authentication group corrupts only a report-signature scalar byte (0x2a0),
or the final signature byte of the authentic ASK, VCEK or CRL DER; it also
omits the CRL and checks exclusive expiry at 1796778000. All freeze code 8.
Report corruption still prepares successfully; corrupted/missing/expired
collateral rejects preparation. Report corruption and expiry run again through
a genuine cache prepared at 1793463366. The matching-first positive uses policy
`[UKI-2, UKI-1]` and requires UKI-2's release ID in both cold and cached output.

Regenerate deterministic derived JSON with the Python standard library:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tests/tee-verifier/fixtures/uki_vectors.py
```

The MessagePack builder preserves the pinned numeric-array representation.
Only the UKI stack's `report_data` exists: there are no dstack runtime events,
config, or dstack-verifier result fields. The existing SNP platform container
fields remain unchanged. The TDX/UKI case is a wire-negative combination only.

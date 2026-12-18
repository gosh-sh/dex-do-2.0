This is a genuine historical TD10 capture plus a separately reconstructed test
carrier. The original quote, REPORT_DATA, event digests and raw337-byte config
remain unchanged. The pinned current producer helper changes only the three
ACPI names; all eight V1 runtime digests and authenticated RTMR3 still match.

Independent pinned dstack image tooling reproduced all four measured registers
and three ACPI digests from the retained immutable image-input manifest for
16vCPU,64GiB,1GPU,QEMU9.2.1. The image is dev0.5.4.1 with unknown git revision.
Its17MiB measurement bundle stays external; metadata, checksum and exact URL/hash
are retained. Neither this dev policy nor its reported compose hash is approved
production governance. Time1771459200 is historical; collateral expires1774003275.

The ordinary current-core integration test must return binding error6 after real
platform/Legacy appraisal, because the original REPORT_DATA has no miner
nonce/manifest preimage. Signature and config-shape mutations must still reject.
This is no fresh quote, full miner-positive, current freshness, cache-renewal or
runtime qualification claim.

`provenance.json` describes this delivered subset. `history/` preserves original
receipts, including a recipe tied to a sealed old core; that historical command
is not a portable fresh-clone reproduction. The separate unpublished
`../../reference/legacy-carrier` package regenerates only carrier bytes using
pinned public helpers, without that old core or root patches. The current
repository test owns the ordinary binding6 assertion. The previously delivered
four reference generators and their lock are unchanged.

`derived/preparation-call.json` is an internal fixture carrier, not submitter
authority: callers select its policy/challenge/time from authenticated test state.
It provides the shared evidence/collateral/policy for later separately qualified
measurements. Reused licenses are `../LICENSE.dstack` and `../LICENSE.dcap-qvl`.

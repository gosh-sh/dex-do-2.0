# AVM 1.2 native market funding (#348) — qualification gate

These are native network reserve rules for the current candidate, not a change to
commercial prices, rewards, commissions or the existing 0.01/0.03 SHELL tariffs.
A SHELL is 10^9 base units. Native Init consumes 10 SHELL once when the account
is created, before its guest Init; a failure after that charge still consumes it.
The paid delivery and requested callback each require a 1-SHELL fixed allowance.
Storage rent remains a raw base-unit-per-byte-second cost; the initial Stream
rent allowance remains 4800 seconds, independent of the 1200-second seller timeout.

A native receiver reserve is not a payment to the seller or a commercial fee.
On successful internal delivery, unused receiver FUEL credits the receiver
according to runtime routing. On external delivery the prepaid external reserve
is retained by the network. A same-DApp address does not itself prove a free
route: the runtime determines the route. Conservative internal route funding
reserves for a charged delivery; do not describe the whole reserve as consumed.
An explicit buyer operational balance top-up into Stream is separate from the
trade principal and remains subject to ordinary final settlement and residual
return. No additional generic refund or debt ledger is introduced.

## Quotations for callers

- A Book order attaches `checked_min_opening_money_for_rates_with_coverage`
  for its frozen rates and coverage flag, plus the Book's own
  `book_call_funding(MARKET_ORDER)`. The default convenience helper is ordinary
  (uncovered). `ManualOrderQuote.opening == total` is the single Book order
  value; `invoice_report` is informational, not a second caller attachment.
  The order includes one worst-case signed row's report funding, or the larger
  known first invoice once. Python `min_order_money(..., covered=...)` and
  `manual_order_quote(..., covered=...)` follow that allocation. A covered
  Rust client uses the with-coverage opening and actual report helpers.
- A close caller attaches only the missing mandatory native reserve, quoted
  from the current usable balance after rent and actual pending paid work
  (`market_codec.stream_close_shortfall`). A final close requires the Book ended route and both Wallet ended
  notices, plus the paid-work route only when work is pending; an initial
  later-epoch close request requires the pending paid route. Underfunding
  refuses atomically without deleting paid work. An already funded close
  needs zero additional SHELL, and no work means no work report. This is
  separate from ordinary invoice/refusal, which remains deal-funded.

- Opening funding includes two independent Wallet opened receivers and the
  Stream creation receiver, sized by the actual rate-list length and cached
  input-tier count. Use `wallet_opened_fuel`, `stream_deploy_fuel` and the
  corresponding route helpers, never the default ordinary constants for a
  large rate list. Ordinary five-line lists retain the 1-SHELL classes.
  Largest measured lawful cache-heavy 4304-line lists need approximately
  49.982 SHELL for Wallet opened and 80.891 SHELL for Stream Init, with
  provisional classes74 and109. These are native liquidity, not price.
- Stream invoices and buyer refusals carry no separate attachment. Under G8/S3/S4,
  the deal funds its actual `book_report_funding` for frozen rates and signed
  rows before seller payment and commission. An empty invoice sends no report.
  The amount is native receiver/delivery funding, not a seller price or commission.
- Eligibility sync uses `eligibility_sync_quote(current_root_window_count)`.
  The Book's attached value is `total=book_overhead+page_funding`; its receiver
  reserve and the outer invocation/callback are separate. The Book and Root
  validate whole prepaid pages, 1..1024, each containing up to 64 current windows.
  Root validates the actual count when executing; if the list grows after the
  quote, re-read and requote. The 1024-page framing cap is not a proof of compute
  sufficiency at every list size. Overquoted whole pages may remain receiver
  native operating funds when the list shrinks.
- The current `FUEL` in Python is an ordinary **client** reserve, not the internal
  Wallet receiver reserve used by `ROUTE`. Do not infer delivery as `ROUTE-FUEL`.
  Use `DELIVERY_FEE`, and choose measured receiver classes for body/state shape.

## Mandatory rollout gate for pre-1.2 states

Do not upgrade the existing market in place solely by switching the fee unit.
An existing account that was funded under the old schedule still owes its
original commercial and native obligations, but its old raw network allowances
are not enlarged automatically. Before activating the new code or fee regime,
read the actual confirmed native balance and outstanding state, and explicitly
fund the difference from an authorized operating balance (not user principal).
In particular:

- Open Stream: calculate mandatory end notice, remaining epoch delivery and
  final notifications/payout routes, storage due and rent horizon. Underfunded
  terminal notice is refused rather than sending an uncovered output. Do not
  treat a balance that only covers principal as a funded closing path.
- Book: preserve all existing offer backing and retained failed-deploy-return
  liabilities; old frozen slots may be below the new minimum. They need a valid
  renewed/funded slot or must not be used for new orders. Account for all pending
  callbacks and existing shared/native operating obligations independently.
- Boosts: the separate paid work receiver class is 1.6 SHELL (route 2.6); automatic counts/credit is 1.6 SHELL (route 2.6), Root NACKL reply is 1.5 SHELL (route 2.5),
  separate from `BOOSTS_PAID_ATTACHMENT` (the immediate Root tap route plus
  the unchanged 0.03 SHELL business funding) and actual accrued rent. Before
  first paid work, verify the mature Boosts operating balance and top it up if
  needed through the ordinary owner route. Compute protected liability as the
  sum of `root_claim_funding(n,L)` for each nonempty accepted work epoch (its
  actual portion count and distinct levels), plus pending membership routes,
  native rent and other committed payments. Before accepting more work, fund
  the exact increment of that liability and the immediate
  `ROOT_GET_TAP_ROUTE + ROOT_FEE`, less the actual incoming work attachment.
  A fresh one-portion epoch reserves 7.91 SHELL for its eventual claim, with
  0.02 SHELL of the existing immediate attachment left in the operating
  balance; the additional free requirement is 7.89 SHELL before actual rent.
  The full fallback remains protected until send; authenticated evidence that
  the immutable original epoch is prepared permits the smaller actual claim
  transfer, not a reduction in the accepted obligation before it is sent. Allow margin for native execution/rent since balance checks
  are not atomic with later delivery. The wallet owner maintains this operating balance
  and tops it up via ordinary receive. Each buyer/client/seller program
  responsible for its own canonical Boosts periodically reads the actual
  committed balance and accepted-epoch/membership obligations, warns the
  owner before free funds fall below the applicable floor, and checks again
  before forwarding new work; a report never attaches the future claim
  allowance again. This monitoring is not a commercial payment condition. On insufficient native funding, the trade invoice
  and seller proceeds do not wait or change: the new mining contribution is
  not accepted and an existing drop event reports it; there is no deferred
  queue, replay, or retroactive reward, while previously accepted liabilities
  remain protected. Fresh-provider idle intervals are clipped and
  credited locally in Boosts; the obsolete Root roundtrip attachment is zero
  in this mode. The legacy Root idle route remains unchanged. The
  bounded paid patch preserves unrelated previously persisted voting bytes;
  existing tombstones remain until the normal vote-dependent decoder
  normalizes them. Ordinary / measured full valid state and rollover
  qualify this class in local guest replay, not all other Boosts commands.
  Fund each existing claim at its actual accepted shape, including the 2.51
  SHELL NACKL-reply funding, plus outstanding membership/vote routes and actual
  rent before activation. A recorded claim is not free operating balance.
  `tee.boosts.paid` and `tee.boosts.dropped` expose `free_shell` at guest
  execution time after protected obligations (native success may credit unused
  execution reserve afterward); it is not the final committed balance.
- CodeStore, MinerOrder, MiningRoot and verifier: fund current operational
  continuations, outstanding native callbacks and actual rent, separately from
  custody or commercial tariffs. Check the actual chain of downstream routes,
  not just the first message.
- CodeStore v6 uses its existing lock byte to identify the new format and its
  existing pending-count word at the end of the account. The same 144-byte
  pending records are maintained in key order. Fresh deployments use v6;
  successful authenticated callbacks locate and remove the matching record
  without decoding unrelated publication data. No persistent bytes or
  ordinary messages are added. Actual v6 guest replay under the fixed native
  1-SHELL callback budget passes ordinary, near full-replace, full 4-MiB
  metadata and dense sorted pending state (14/14; maximum measured
  compute+memory equivalent 0.899297 SHELL). Before upgrading a v5 account, drain old
  pending deliveries and callbacks under the old format. The existing K4 code lock remains
  irreversible. After selecting v6, the GOSH multisig invokes the existing paid `receive` once to migrate the
  old layout; ordinary business calls are blocked until migration. A legacy
  nonempty pending list can be sorted only when its required native patch
  fits the runtime limit; an oversized migration refuses atomically, not
  silently changing or discarding records. Do not rely on an in-flight
  large legacy callback fitting the native fixed callback budget.

No staged code or quote is an approval to activate an existing account. The
operator must verify a funded balance and successful ordinary settlement against
the joined actual runtime before activation. Measured ordinary and bounded
samples are not proof for every legal full retained state. In particular a
fixed-native-budget callback or an execution exceeding the host maximum cannot
be fixed merely by increasing a transferable SHELL reserve; those paths require
separate bounded implementation/runtime qualification before release.

### Retained MiningRoot rollout guard

The **normal** MiningRoot build is for a fresh Root. Never select that artifact
for an existing pre-provider Root. For a retained Root, use the separate
`system-mint + provider-eligibility-prototype + shellnet-hybrid` build and
verify the actual WASM is the separately qualified hybrid feature artifact
before any owner-authorized selected-code change. The ABI alone is not a
sufficient check: the normal artifact's ABI may also name `mining_root.activate_market`.
Verify the actual hybrid WASM hash and selected code identity under the retained
Root's original package, not the fresh package ID or the WASM hash itself. The existing GOSH multisig authorization and canonical Root
address checks remain mandatory. A normal build does not contain the old-state
activation/rollback decoder; do not rely on a later repair upgrade after
selecting it on old state.

The retained Root activation guard requires its old pending obligations and
Boosts-code list to be empty, and no nonzero higher-level population, as
required by the existing activation decoder; do not call `set_boosts_codes` before activation. Verify the retained address,
emission parameters, epoch and accounting across the authorized transition,
then perform normal current setup. This repository does not authorize or
perform a live rollout; the deployment tool must refuse a retained Root
WASM that is not the verified hybrid activation build before submission. This distinction is
separate from fresh deployment. At the exact authorized retained Shellnet target,
the one-time signed list has canonical unique endpoints and uses the existing
15 SHELL first-provider gross per entry, paid once by the GOSH multisig, without a
proposal fee. The activation writes the ordinary anchored state with PJ02 at once. The existing
market_activated event marks initiation, not completed provider setup: the
rollout must read back the actual admitted Provider records before enabling mining.
A refused Provider Init returns its SHELL to the Root; that endpoint is admitted by an ordinary vote.
The list-specific code is absent from the normal Mainnet artifact and ordinary
governance remains unchanged.

### AVM 1.2 stand follow-up

Ordinary early provider-vote approval (owner 2026-12-31) uses the existing
explicit `mining_vote.finalize` caller and only the existing Root decision
route: current gross attachment is 38.01 SHELL (receiver reserve36, delivery1,
callback1, Root fee0.01), versus existing deadline finalize46.03. This is
reserved liquidity, not actual execution burn; the early path needs no
separate population request and does not fund automatically from each ballot.
The Root ring is a complete advisory snapshot of recognized locked NACKL;
the actual canonical Root decision independently checks current nonzero
locked custody and strict YES majority at application, then the native
acknowledgment confirms the exact actual population. Unknown outcomes remain
pending, ordinary deadline soft majority and reclaim deadline remain unchanged.
Mainnet electorate comes from the existing authorized actual TVM migration;
zero recognized locked NACKL grants no automatic decision or admission.
The separate proposed one-time Shellnet test initialization is not implemented
here; a distinct verified testnet deployment/instance boundary is pending.

The SandboxOrder referral reserves 2.2 SHELL for receiver FUEL (measured
2.061721 including memory, plus 0.05 SHELL and round upward to a tenth),
plus 1 delivery and 1 callback (4.2 total). Daughter release keeps its
existing 3 SHELL receiver reserve and fixed 1 delivery and 1 callback (5 total);
its historical settlement modes have not all been measured at a smaller quote.
Authorization retains rent and both ordinary payout routes before sending.
The ordinary Sandbox native callback validates the exact existing fixed prefix
and each authorization flag, reuses unchanged record bytes, and writes only
the existing selected flag when required. Genuine funded ordinary success and
business-refusal callback execution in both output modes matched the previous
native bytes; actual maximum 0.172238 SHELL at the existing callback reserve
1. This is representative positive qualification, not a universal bound on
very large unmeasured retained state. The commercial lease price and settlement
are unchanged. The reported
ordinary Root tap and level transition receiver reserves are 1.5 and 1.0
SHELL; initial join is 1.0. The 26 SHELL Boosts deployment and 2 SHELL Init
route are unchanged; savings on the Root join remain available to Boosts.
Root tap records the original frozen population and basic reward plus a checked
work counter without eagerly calculating the epoch-wide coefficients. Existing
Root-owned authenticated self preparation uses 4.1 SHELL for one record,
4.3 for a same-cut pair, or 7.8 for distinct cuts, plus fixed 1 SHELL delivery
(gross own treasury floors 5.1/5.3/8.8, apart from protected governance and rent).
These owner-funded allowances remain unchanged. The reductions-only revision
rounds verified receiver costs plus 0.05 SHELL up to a tenth. The ordinary
pre2 measured normal/retained maxima, including both output modes, quiet
epochs and review-provided funded fixtures, were 1.400652 for tap, 0.936444
for level transition and 0.913376 for join. Exact fixed-point preparation
preserves the original truncation at each step; immutable segment constants,
shared adjacent endpoints and byte-identical fixed share-event encoding reduce
the actual work without changing rewards. On the matched 6,948 adequately
funded review claim invocations (1,737 shapes across both reward periods and
output modes), no measured receiver exceeds its existing quote: maximum
pending/ready cost 8.863195/7.829119 SHELL including memory. The 62 ready/full
measurements with less than 0.05 SHELL spare remain sufficient (minimum
0.013827); the owner-approved reductions-only policy retains their existing
quote instead of raising it. This is measured coverage, not a universal FUEL
bound on unmeasured states. The retained-Root follow-up validates the complete
original and active canonical identity once per unchanged input prefix and
reuses that verified immutable view in ordinary processing. Exact adjacent-level
claim factor reuse and checked nonnegative denominator arithmetic preserve
all individual signed overflow and per-portion floor rules. The separately
activated retained anchor grid (6,948 funded positive invocations in both
output modes) and fresh grid both produce identical prior outputs and every
measured cost fits the existing quote. The sole retained grid margin below
0.05 was 0.048527 SHELL; no quote increase. Previous retained ordinary positive
quiet/transition/tap history measured maxima 0.871208 join, 0.893640 level
transition, and 1.398195 tap. The first independent reviewer reference
(5ed8370e, actual activation) then confirmed all 608 Root cases per build,
byte-exact and at least 0.05 SHELL spare; retained join 0.920062, transition
0.942194 and previous-epoch tap 1.444636 maxima. The second reviewer reference
(fc013e3c, canonical anchored test state) confirmed 120 ordinary retained
operations and 6,948 retained claims byte-exact and sufficient at the existing
quotes: five level-change measurements have less than 0.05 spare (minimum
0.027122), and one claim margin is 0.048519. The reductions-only decision
retains these adequate existing quotes. The later exact callback and level
follow-up retains full original native receipt and canonical identity checks;
only the proven unchanged journal prefix and unchanged level words avoid
redundant rebuilding. The existing required full-output image still carries
all unchanged state. Exact ordinary 7706b21 callback cases (56 current
successful executions, including ordinary business outcomes) matched all
original output bytes, max 0.529680 SHELL at callback reserve 1. The targeted
level/join change reduced the prior retained 120-case level maximum to
0.866323 and join to 0.839125, all 120 margins now at least 0.05; another
31+31 ordinary open-vote work-history reference matched exactly, max retained
0.882602. The full claim grid remains exact and within quoted reserves on both
builds, with one retained measured margin 0.048521. These measured ordinary
references do not qualify arbitrary larger retained state. No identity
validation, reward or accepted-accounting change. The ordinary MiningVote remainder return preserves
its prior checked sender and body and exact unchanged-state output; matched
positive fresh/retained sweep cost at most 0.599019, but the existing 2 SHELL
receiver reserve remains for other supported historical layouts.
If free treasury is insufficient, optional preparation is skipped; an accepted
tap still commits and its claim prepares synchronously at original arrival.
The compact claim borrows validated original rows and preserves each original
per-portion rounding, frozen coefficients and reward/event order. Pending
receiver quote is ceil0.1(3.3 + 0.0024*n + 0.043*L) SHELL, where `n` and `L`
are the actual accepted portion count and distinct levels; maximum measured-shape quote
10.0 plus 1.0 delivery is 11.0, not an ordinary default. On the existing native authenticated readiness
read, an exact immutable prepared epoch permits ceil0.1(1.6 +
0.0030*n + 0.045*L) SHELL for nonempty claims (1.7 to 9.1 SHELL for
supported shapes). Missing/evicted proof preserves the unchanged full fallback. No extra message,
waiting claim queue or changed emission is introduced. Root own preparation
publishes a bounded internal readiness event only on actual commitment.
The immediate Wallet attachment is 2.53 SHELL, actual Root tap funding 2.51,
with the existing 0.02 remainder credited to Boosts. Migration membership is
3.01 SHELL. Protected claim funding adds delivery, callback and 2.51 SHELL
NACKL reply to the pending receiver quote. Ordinary normal/retained cases in both output modes and funded review-provided
claim/quiet-period cases were measured. Callback and funded reply are distinct
obligations, not included in the 11.0 receiver-plus-delivery maximum. Final guest artifacts/local host and actual
committed node mint/delivery/withdrawal are distinct qualification gates.
Historical stored ready rows and accepted receipts remain, while the fresh
business entrypoints use current compact/owner forms. Commercial tariff,
frozen snapshot and reward formula unchanged.
The Python SNP verification reserve is 350 SHELL (reported 316.4).
The separate verifier-to-Wallet verified receipt receiver reserve is 6.7
SHELL (7.7 with delivery), deployment result success/failure uses one class
of 1.5 SHELL (2.5 with delivery). The current standard Wallet release
optimization and exact largest supported ordinary owner-state V2 receiver
fixtures, both output modes, measured 6.628541/1.409471/1.292828 SHELL for
verified/success/accepted failure notification including memory on SDK
pre.2; the verified fixtures include legal full manifest maps and V2 module
metadata. The canonical Root surplus's simple single-SHELL RECEIVE uses
0.4 SHELL (1.4 with delivery), positive full owner-state measured 0.316096.
Generic Wallet notification reserve remains 1 SHELL; no change to tariffs,
custody, signatures or native delivery fee. Each reduced receiver quote
rounds measured cost plus 0.05 SHELL to the next tenth; guest qualification
does not claim every unrelated receiver or deployed host ledger.
The Boosts PAID and automatic counts/legacy idle receiver reserves are each 1.6 SHELL; the separate Root NACKL reply reserve is 1.5 SHELL. On the official AVM SDK pre.2, the positive funded review fixture and previous genuine retained-work histories (both state output modes) measured maxima 1.532203, 1.488472 and 1.403466 SHELL respectively, including ending memory. Round the measured class plus 0.05 SHELL upward to 0.1. The optimized standard Rust release build reduces execution cost, with exact bounded per-row amount accumulation and unchanged original ordered compact claim bytes, per-portion floors, native custody and event amounts. No persistent sum cache or altered state/wire is introduced. The additional matched 74 adequately funded ordinary PAID cases with retained votes and purchase receipts retain their exact prior output and accepted vote/receipt semantics; checked canonical unchanged vote/receipt bytes are reused only when no original normalization is required. The maximum measured full/patch cost fell from 8.454110/1.640264 to 1.122662/1.588244 SHELL. All 74 fit the existing 1.6 receiver reserve; 20 patch measurements have less than 0.05 SHELL spare (minimum 0.011756), retained under the owner-approved reductions-only decision rather than increased. These are decimal guest-qualified ordinary cases, not a universal bound on unmeasured historical state or a host ledger receipt. The fc013e3c ordinary vote-history reference adds 270 adequately funded cases, including valid nonascending active vote insertion order. Every original row and amount is checked. Full-state processing can validate uniqueness without reordering persisted votes, using the original strict order, a proven adjacent logical inversion, or temporary sorted keys for other permutations; pending cleanup, restoration and normalization retain the original behavior. All 270 matched the original native output byte for byte and fit the current quotes. Measured PAID/NACKL/COUNTS/idle maxima are 1.566672/1.434843/1.539921/1.455995; six measurements remain below the 0.05 margin (minimum 0.033328), sufficient at current reserves and retained without increase. A later exact ordinary vote settlement optimization retains all active amount/key uniqueness and pending normalization checks; compact independent keys are used only when the complete key fits, with the original full-key fallback otherwise. Owned vote results reuse unchanged, fully checked work/receipt regions but retain the original canonical patch/output assembler, authenticated matching, custody and events. Eight genuine ordinary vote/reclaim operations with 100 held work rows matched the original full encoded output byte for byte; full/patch maximum 0.210979/0.364044. The prior 495 ordinary positive cases also remain exact and sufficient, giving 503/503 actual direct positive cases; 28 margins are below 0.05 (minimum 0.011046), retained without increase. These are representative measured cases, not a guarantee for all very large state or unmeasured vote histories. No change to commerce, proposal prices or the reward formula.

The Book's ordinary no-callback calls credit unused reserve to the native
receiver; the contract does not receive a separate authoritative actual
FUEL bill with which to return it. The fresh BK12 state indexes active
coverage and reads closed-hour history lazily. Native SDK previews measured
ordinary reports at 4,182,281 bytes and 29,438 retained records below one
SHELL including memory; a legal near-64-KiB FullReplace case required two.
The ordinary receiver quote is rounded once from a measured envelope in
million-FUEL units: 1,500,000 + 7,500 per row + 3,500 per usage + 1,800 per
rate line + 2,200 per distinct key. Covered referrals add 400,000 + 18,000
per potential comparable key + 80,000 per contiguous comparable kind range;
ordinary reports incur none of that coverage work. For a raw row price above
`u64::MAX`, exact proportional settlement can require wide arithmetic: add
1,000 per usage across such rows and 25,000 per usage of the largest such
row (only one row can be partially funded). For the first report bound use
the maximum rate per distinct key and maximum count; ordinary small rows
retain the same quote. The native delivery fee
is separate. The Stream pays this route once from existing deal value;
invoice/refusal carries no SHELL attachment. A terminal Book notice uses
two SHELL receiver reserve, independently of its one SHELL delivery. These
are receiver reserves, not claims that the whole value was consumed; prices,
seller payout and commission formulas remain unchanged. The old market is
settled before the switch; this fresh quote is not a guarantee for obsolete
state formats. No new repayment message or deduction is introduced.

Ordinary Book `market.next` reserves 2 SHELL for the Stream receiver (plus the unchanged delivery and possible return route). This is native execution funding, separate from buyer principal, seller price and commission. The receiver uses the immutable validated pricing bytes directly and preserves the exact principal on acceptance or return.

Ordinary automatic Boosts credit (`counts`, `idle_credit`, NACKL reward
reply) can trigger a real epoch rollover. Counts and idle credit use the
1.6 SHELL receiver reserve, NACKL replies use 1.5 SHELL, separately from
generic MINING_FUEL. Existing quote helpers include actual outgoing delivery
and reply funding once. The commercial 0.03/Root tariff and reward/custody
formula are unchanged.

For an ordinary owner-signed Boosts buy, the signed receiver-reserve field
must be zero; Wallet derives the existing fixed receiver funding itself.
Reward/vote/reclaim/withdraw operations may carry an explicitly signed
larger receiver reserve, subject to the existing MINING_FUEL minimum and
native affordability. No change to owner principal or commercial fee.
Other fixed automatic routes remain separate.

For fresh account-owned Nitro module registration the canonical module Wallet
itself pays the existing native `challenge` and `verify` routes and applicable
contract tariff. Its immutable operator funds that Wallet and uses its existing
owner-quorum key setter (W1); the operator does not separately send the
registration calls. The same existing V2 proof and callback are used. No new
commercial fee or duplicate registration funding is introduced.

Account-owned V2 module delivery/disposal retains only the original unresolved
accepted receipt until the actual terminal recipient acknowledges it. The V2
caller separately supplies `MODULE_TERMINAL_ROUTE = MODULE_TERMINAL_FUEL +
DELIVERY_FEE`: 2 SHELL receiver reserve and 1 SHELL delivery. The earlier
ordinary indexed ACK measured 1 SHELL, the lawful near-64 KiB FullReplace
measured 2 SHELL; no principal or price changes. Native unused reserve follows
the existing host route, not a second commercial charge. CodeStore relay and
MinerOrder terminal-only retry preserve the original receipt and held price.
Each unresolved receipt adds 153 bytes of verifier storage (and four bytes for
the nonempty section count), currently 0.0005508 SHELL per hour per receipt at
one base unit per byte-second. The existing verifier operating balance must
remain funded and monitored until actual terminal completion; no finite
initial reserve guarantees indefinite rent, and an accepted obligation does
not expire merely because operating funding is low. The exact V2 wire is in
[Market V12](../specs/TEE_Market.md#53-verifier-contracts-snp--tdx--nitro).

### Program-facing ordinary ordered-purchase and administrative receiver quotes

Use the actual current-state execution and memory quote for the specific
ordinary call, round upward to a tenth SHELL, and keep the fixed one-SHELL
paid delivery/callback routes separate. Do not treat the large conservative
fallback constants as the ordinary recurring reserve. The buying Wallet's
normal indexed V2 daughter and non-daughter `miner.order.order` classes
measured up to 1.667528 SHELL (including genuine 1,500-order history);
`MINER_ORDER_ORDER_ORDINARY_FUEL` remains the existing 1.7 SHELL indexed V2
caller estimate, not a universal bound. The separate qualified generic
non-daughter purchase quote `MINER_ORDER_ORDER_GENERIC_FUEL` is 1.0 SHELL
(measured ordinary generic maximum 0.874423, plus 0.05 SHELL rounded upward).
Cold admitted/hosting metadata and native output mode are separate from the
indexed order rows; quote the actual mature state. The unchanged admitted
metadata write is skipped only after its existing checked decode and expiry
handling. Matched current small indexed miner/daughter cases measured
0.465/1.611 SHELL, while a genuine full-output retained-machine daughter
case still measured 2.244569 SHELL. Neither 1.0 nor 1.7 is a universal order
reserve. No existing estimate is raised under the reductions-only decision.
If no current-state quote is available, the previous
120 SHELL conservative caller fallback remains, with unused reserve credited
to MinerOrder, not refunded to the buying Wallet. Principal, commerce and
fixed native delivery are unchanged.

Actual ordinary indexed MinerOrder deliveries and direct disposals (including
V2 terminal ACKs) measured maxima 1.175804 and 1.050821 SHELL including memory.
The exposed indexed-only estimate `MINER_ORDER_INDEXED_NOTIFY_FUEL` is 1.3
SHELL (3.3 including delivery and callback). Current indexed turnover reply
measured 0.914613, so `MINER_ORDER_INDEXED_TURNOVER_REPLY_FUEL` is 1.0 SHELL.
These are **measured estimates, not active automatic sender reserves**: the
canonical target address and V2 receipt do not distinguish retained JSON from
indexed storage. Automatic CodeStore→MinerOrder delivery and direct
Nitro→MinerOrder disposal therefore retain the existing 108 receiver / 110
route; Nitro→CodeStore also retains 108/110. The two-leg certification chain
remains 220 SHELL, with the separate V2 terminal reply unchanged. Automatic
turnover reply remains 120 receiver, 124 including callback/delivery and final
refund, and 234 SHELL for the entire collection chain. This preserves existing
obligations until a reliable class selection is available.
Buyer-initiated `transfer{order}` and `delete_machine{order}` retain the separate
caller-selected `MINER_ORDER_CLEANUP_FUEL` = 1.0 SHELL estimate (measured
0.888444 and 0.877147 on current indexed states); the generic Wallet caller
selects the signed reserve. None of these measured indexed-only estimates is
an owner amount withdrawal quote, a new custody charge, or a historical-state
bound. Existing old settlements retain their original code/funding.
All unused native receiver reserve credits its actual receiver. The SDK
preview is not a committed native balance or a refund mechanism.

### Scope of the measured 11-SHELL technical-route target

The owner-approved reduction target is measured receiver execution plus the
fixed one-SHELL delivery allowance, not a cap on commercial principal, Init,
actual rent, callback or separately forwarded reply obligations. The compact
pending-claim receiver curve now has a maximum 10 SHELL reserve (11 including
its delivery allowance); the protected full claim hold also includes a
separate native callback and Root-to-Boosts NACKL reply. Do not remove those
accepted obligations to make a combined number appear below 11. The ordinary
Wallet verifier reply and deployment result routes use 6.7 and 1.5 SHELL
receiver reserves respectively (7.7/2.5 with delivery); the dedicated canonical
single-SHELL Wallet receive uses 0.4 (1.4 with delivery), not the unrelated
shared notification class. These are actual qualified positive both-mode
classes, not a mathematical FUEL bound for every arbitrary metadata shape.

The existing broad fallback constants `VERIFIER_NOTIFY_FUEL` (108),
`CODE_STORE_VERIFIER_ADMIN_FUEL` (300), `CODE_STORE_ORDER_ADMIN_FUEL` (120),
`MINER_ORDER_TURNOVER_FUEL` (108), `MINER_ORDER_TURNOVER_REPLY_FUEL` (120), and
`MINER_ORDER_ORDER_FUEL` (120) are **not** claimed to meet this target. Ordinary
non-daughter purchase has a measured separate caller quote; other small
receiver samples are also much lower. The earlier large synthetic capacity
states are not current positive mature-state bounds. The current strict
CodeStore scanner was requalified on accepted grown states through 100 release
versions / 1,500 associations / 100 pending entries (462,770 bytes): measured
notification 1.819102 and turnover 1.408871 SHELL including memory. The full
supported 4-MiB state class and a reliable sender-side class selection are not
qualified by that subset. These conservative fallbacks remain for unqualified
metadata;
do not replace them with a blanket 2 or 10 SHELL and risk an accepted
settlement. Review/update the distinct routes on the joined current tree.

Actual hardware attestation verification is a separate computational class:
prior actual positive synthetic Nitro registration required about 165 SHELL
and SNP about 316 SHELL (receiver compute plus memory). A low cap on ordinary
message delivery does not make these cryptographic operations cheaper. Native
optimized verification primitives or a separately approved bounded staged
verification protocol would require independent exact proof/authorization and
runtime qualification; no such change is included here.

The fixed `VERIFIER_PREPARE_VALUE` of 100 SHELL is a storage attachment for a
new/expired authenticated collateral cache entry, including the 0.01 tariff;
an active authenticated hit requires only that tariff. It is not the receiver
FUEL reserve. For illustration, existing legal positive synthetic fixtures
stored 2,993 bytes (SNP) and 7,993 bytes (TDX), with 93,456,000 seconds of
remaining synthetic validity. At the pinned raw rate of one base unit per
byte-second the incremental full-validity rent estimates are 279.713808 and
746.993808 SHELL respectively, excluding account/chunk overhead and other
entries; these are not committed rent bills or a representative real-world
certificate lifetime. A cap of 11 cannot guarantee those storage lifetimes
without a separate approved owner-treasury/retention policy. The existing
attachment, authentication, expiry and native-rent rules remain unchanged.

## Receiver reserves that a program computes

Most calls have one fixed reserve (`message_fuel`, `stream_fuel`). The need of the
calls below grows with the body or the state, so the program computes the reserve
(`deploy_answer_fuel`, `sandbox_fuel` and `machine_fuel` of `tee-market-api`). All
amounts are SHELL and include the memory of the call.

| Call | Reserve | What is counted | Measured |
| --- | --- | --- | --- |
| `tee.deploy_answer_v2` | 12 + 1 for each started 1,536 bytes | the bytes of the body | 16.40 for 9,879 bytes; 17.01 for 10,333; 47.11 for the largest message |
| `market.reclaim` | 3 + 1 for each whole 8,192 bytes | the bytes of the body | with the largest Book: 0.67 for 772 bytes; 3.07 for 15,757; 9.53 for 63,427 |
| `sandbox.authorize_order`, `sandbox.release_daughter`, `sandbox.sweep` | 5 + 0.0028 N | N = the orders that the lease authorized | N = 0: 4.03, 0.28, 0.18; N = 20,000: 58.31, 51.02, 50.93 |
| `sandbox.close` | 5 + 0.0095 N | the same | N = 0: 0.21; N = 20,000: 187.10 |
| `sandbox.rekey` | 12 + 0.0095 N | the same | N = 0: 6.81; N = 20,000: 193.82 |
| `miner.order.order` | the larger of 120 and 20 + 0.3 D | D = the daughter admissions that the order contract keeps | D = 1: 2.18; D = 30: 7.70; D = 100: 29.10 |

N is the number of authorizations in the state of the Order, or of its
`tee.sandbox.order_authorized` events. D is the number of
`tee.daughter_order.admitted` events of the order contract. The program reads them
completely before it sends the call. `miner.order.transfer` with an order number and
`miner.order.delete_machine` need at most 0.89 and carry 1
(`MINER_ORDER_CLEANUP_FUEL`).

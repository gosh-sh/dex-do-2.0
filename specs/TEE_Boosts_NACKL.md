# TEE market: Boosts, mamaboard and NACKL rewards (draft r1)

**Native authority, finality and funding (owner decision 2026-12-09).** Apply M §5's Native chain authority and Native reserves and finality rules to this document. The application consumes authenticated finalized native facts and the AVM-prescribed deterministic execution snapshot, not an independently reconstructed payment, replay or finality protocol. Only native-required execution/storage funding and explicitly required business amounts remain. A non-final native result is awaited through the existing native interface; it never becomes a failure by timeout or silence. No ordinary-transfer receipt ledger, arbitrary contingency amount, or duplicate native guarantee is an application requirement.

Status: draft for the owner's review. Source: the document "Contract
specification. Boosts for the order book and NACKL rewards", with the
owner's decisions of 20–24.11.2026, which replace parts of it (marked **O**).
Canon terms (K1, B*, S*, W*, G6) refer to `specs/TEE_Market.md`.

## 1. Contracts

| Contract | Who deploys | DApp | Code |
| --- | --- | --- | --- |
| `boosts` (one per market wallet) | the wallet, from its `init` (internal deploy) | the wallet's DApp | upgradeable only by its own canonical wallet through owner-signed send (M K4, owner 2026-12-05) |
| `mining_root` (one) | the GOSH multisig | GOSH DApp | upgradable by the multisig, like the verifiers (K4) (**O**) |

There is no per-user Miner contract (**O**): a seller's paid work goes from
each deal's stream to its Boosts contract every small mining epoch, the Boosts
contract taps `mining_root` and, once an epoch is finished, requests its
reward, and `mining_root` pays NACKL back to the Boosts contract.

K1 address of a Boosts contract: internal deploy by wallet `W` in `W`'s DApp,
salt `"market.boosts"`, owner = `W`'s account id, init data the address of the
mining root followed by the address of the mamaboard catalog (128 bytes,
`specs/TEE_Market.md` K1). A Boosts contract accepts
signals, owner commands and `boosts.paid` only from its own wallet, and
`boosts.nackl` only from `mining_root`.

## 2. Boosts accrual (**O**, replaces §§1–4 and 6 of the source)

One trading wallet is one registered CVM (M W3). One Boost per second of verified idle sellable availability, at most once per wallet irrespective of the number of offers, with no account-level cap or mapping across independently funded CVMs. Keep binary no-open-deal semantics: a pending/active deal disqualifies that wallet's interval. All qualifying paid inference contributes to its own NACKL work separately. The owner may order multiple servers with distinct wallets; do not infer independent upstream quota from separate keys (§4 T, M P8).

Do not credit time merely from stale offer/deal counters or prospectively from an expiry. Reuse the ordinary measured signed sell/renewal (G10/P8), not a new periodic report, contract, signer or external oracle:
- At renewal the measured seller may include boost_previous_signed_at and boost_through (both u64 chain seconds, zero pair means no credit). They name the exact preceding offer version and exclusive end of a completed interval. Sign only if authenticated finalized chain history through that end establishes the original offer was continuously actually orderable with reserved P8 capacity, its wallet had no pending/open deal, valid registration and approved route, and actual local/provider availability remained qualified. Use actual probes/work observations under T §10.9; an outage, expired qualification, unresolved history/offer/deal or shared-quota failure prevents claiming the affected interval. Never extrapolate future readiness from a single startup probe. A generic API does not prove availability between observations or exclusivity across unrelated accounts; eligibility is the qualified observed interval, not a claim of guaranteed upstream future throughput.
- Book uses its old stored offer (actual stored_at, signed_at, expires_at, remaining funded allotments and original hourly price eligibility). Check exact preceding version, continuous funded eligibility in that Book and same registered miner key/offer generation; no accrual for an old version after deletion/exhaustion or a missing original opening. Cap exclusive end at min(boost_through, original expiry, registration expiry, end of original eligible benchmark hour, actual now). Only if positive interval and signed readiness valid, pass [stored_at,end) on existing authenticated wallet.offer_on notification with new compatible ABI payload model_hash[32] ‖ model_name[128] ‖ flags:u64le ‖ earned_from:u64le ‖ earned_to:u64le ‖ endpoint[32] (216 bytes before the G12 outer length; the first three fields alone, 168 bytes, for count-only). wallet.offer_off carries no interval; a new initial offer has no past interval. Seller claims only if the entire claimed availability interval is supported, otherwise zero; do not count after known loss of offer qualification. The provider mining-admission history is clipped separately in Boosts below. Requalify/renew at benchmark boundary if necessary. A delayed or missed off/expiry notice cannot generate further credit, because no automatic credit from counters.
- Reuse wallet→Boosts counts delivery for earned interval: boosts.counts{offers:u32,deals:u32,earned_from:u64,earned_to:u64,endpoint[32],wallet_key[32]}, fields in that order, integers little-endian (88-byte payload before the G12 length); zero pair for count-only notice. Wallet accepts interval only from exact canonical Book's authenticated offer renewal and forwards unchanged. Boosts accepts only its own wallet. For the per-provider admission-ring path (Vote §5), intersect the reported completed interval with the authenticated provider's admitted windows and the current Boosts code's approved start time; select the oldest positive intersection [f,t), with the reported end <= native now. Then credit max(0,t-max(f,credited_through)), advancing credited_through to t only when this amount is positive. Do not select a later intersection merely because the first is already behind the watermark. For example, an otherwise qualifying interval 12:00–12:05 with provider removal at 12:03 earns 180 Boosts, assuming code approval and the watermark do not further shorten it; no Boosts accrue for 12:03–12:05. Missing, invalid or insufficient admission/code history earns nothing, without discarding the diagnostic counts or changing trade payments. Keep only the monotonic watermark, not per-model/interval history or daily batches; out-of-order earlier overlapping/missed intervals may undercredit, never create extra seconds. Counts remain display/diagnostic data, never accrual authority. No credit for missing final renewal after stop, rather than pay unverifiable downtime. One wallet can never earn two Boosts in one second; idle availability can earn without a buyer only after Book §3 eligible. Buy levels only by owner command; existing self-buy rule remains.

## 3. Book opening and price threshold (as in the source, §§2–3)

- A book is open for Boosts from the hour after its first positive paid request (actual row pay > 0, status 1 or 6). Expand each authenticated #15 under M B6 and S3. Use one snapshot before adding the rows. The benchmark population includes positive capped payments. Use actual Stream principal. N counts positive paid rows in this hour. For each such row accumulate the count of each used kind, size and variant (M G3), its length as L (the length by which M G3 selects its lines), N += 1, K += actual row payment × 1,000,000, using checked arithmetic; use actual positive payment in the same price-numerator units as F, not the unrounded contractual price numerator. Preserve the existing 24 hourly buckets and snapshot of the last 24 closed hours; F is the sum over these kinds of count × the candidate's price at the length floor(L/max(N,1)) of the snapshot; a price for requests counts once for each row. Of a kind that the candidate does not sell neither the count is in F nor the actual payment in K, which is kept for each kind. Eligibility requires a kind of the snapshot that the candidate sells and 2×F<3×K. Close hours lazily on the next book call. Sandbox referrals use authenticated full positive native seller payments and actual Book commission under X7 without an extra receipt protocol. The ordinary benchmark includes capped rows and makes no independent receipt claim.

## 4. Mamaboard (**O**)

- The mamaboard lives in the Boosts contract and reads price and chance from
  the mamaboard catalog (`mamaboard-catalog`, GOSH multisig, K4). Chances are
  in parts per billion. Levels 1–72 retain their prices and are certain.
  Levels 73–96 use the exact integer prices of Mamaboard v18 (design record 182,
  owner direction of 13.12.2026), from 141,680 to 17,001,600 Boosts per attempt.
  For target level `73 + k`, `k = 0..23`, the initial chance is exactly
  `800000000 - floor((300000000 * k + 11) / 23)` parts per billion,
  decreasing from 80% to 50%. The 24 prices sum to 185,600,800 Boosts;
  the minimum no-failure total through level 96 is 200,010,800 Boosts.
- Catalog: price of level `n` = `price` of `mb_shop_items` entry `seq_no = n`;
  all levels 1–72 have chance 100%.
- Owner purchase (**O**, 24.11; replaces automatic purchases): send
  wallet.send{to: own_boosts, method: boosts.buy, fuel: 0, value: actual purchase routing and rent funding under §5, body: u32le(38) || (wallet_key[32] || levels:u8 || expected_level:u8 || expected_generation:u32le)} (38-byte payload, 42-byte G12 ABI body; existing #32 purchase ABI).
  `levels` must be positive and is the exact number of consecutive levels to
  buy, not an upper limit. Wallet stamps only its actual wallet_key and preserves expected_level and expected_generation. Boosts accepts only own wallet. After the wallet check, first match a stored failed receipt by its exact expected_generation and expected_level, including across reset. Otherwise require current generation and applicable count (expected_level >=72 requires levels=1), then check an existing successful receipt in that generation at the expected level. Matching stored receipts return the native replay success with original receipt result, no additional Boosts debit or root transition; an older-generation success cannot replay a different board's receipt. If no receipt matches require exact current board level for a fresh purchase (`malformed` otherwise), never buy at a new price. Existing generation update on reset/withdraw and probabilistic transition remains. Actual reserve follows M G6 including a split. Check the entire price from already credited seconds and debit/buy atomically. G11's nonce callback identifies the business purchase. Accrued rent accompanies the first actual Boosts message of the operation under §5, not a separate rent-only receive; native refusal does not rewind rent already collected.
  For a fresh purchase starting below 72 the end level must be at most 72. From level 72 buy one level per call.
  Insufficient Boosts (`not_covered`) or an invalid fresh count (`malformed`) refuses the fresh purchase in full; no partial purchase. A matching stored receipt follows the replay checks above without a second Boosts debit or a fresh balance test.
- A fresh owner purchase supplies fixed BOOSTS_BUY_FUNDING = 30,000,000 SHELL base units (0.03 SHELL), separately from accrued rent. Signed purchase selector fuel=0; the wallet supplies the actual outgoing native effect and combines rent with the first real Boosts message under §5. There is no one-hour advance, portion deposit or separate rent-only receive. Refuse an unaffordable fresh purchase atomically. A stored-receipt replay creates no second purchase funding or board debit. Native failure keeps actual rent already collected paid and returns the remaining value under G6; it is not permission to repeat a completed business effect or rewind the rent clock.
- Every newly successful purchase (not a stored-receipt replay) requests a paid
  `mining_root.level_transition{wallet_key, join, old_level, new_level, unlocked}`
  with `unlocked = 0` for purchases. Every new canonical Boosts, ordinary or
  awaiting migration, sends one ordinary `mining_root.initial_join{wallet_key}`
  during Init (no native callback is allowed in Init). This is a join at level
  zero with no custody change. Root validates the canonical sender, increments
  only level zero by one and returns `boosts.initial_joined{effective_epoch,level}`.
  The existing pending record distinguishes the initial ordinary response from
  later native callbacks. It admits only the canonical Root's corresponding
  response; an unknown outcome is never permission to resend the join. The
  actual Root tariff and both ordinary routes are funded by the existing
  constructor amount under M W1. The Boosts never issues a second join while the first is
  pending or confirmed. Offers are irrelevant to initial membership. Only one transition is in flight;
  purchases, withdrawal and probabilistic rollback during it keep their immediate
  commercial result and synchronize the final desired level after its native
  callback. No delivery or deal is required. The effective epoch and unchanged
  B calculation follow §5. A definitive native refusal preserves the outstanding
  adjustment for a later funded action; silence never authorizes resending it.
- The canonical catalog is `crates/tee-market-api/src/mamaboard.rs`:
  the number of stored levels is `PRICES.len() + 1`, including level zero;
  price and chance table lengths must match. Compile-time checks forbid
  `PRICES.len() >= 200`: levels ≥200 are impossible while CALCMINERREWARD
  retains its fixed 200-slot vector. Root counts and tap totals have one slot
  per catalog level and are padded with zeros only for the formula.
- Each catalog entry also carries its reset level (below the entry's level).
  Initially, failure at 72→73 stays at 72; for every target level `l >= 74`,
  failure returns to `l - 2`, one level below the board before the attempt.
  The catalog republishes the series in
  `tee.mamaboard.series` whenever a price, chance or reset level changes.
  Prices are positive.
- A level with chance < 100% is a paid attempt (method 1): the price is
  debited and not returned; success advances one level; failure returns the
  board to the entry's reset level and, if this changes the level, sends the root
  that transition; it emits
  `tee.boosts.attempt_failed` and increments the board generation. Chance 0
  closes the level. The draw is `BLAKE3(block_rand ‖ boosts ‖ generation ‖
  level) mod 10⁹ < chance` in the purchase call (owner decision of
  02.12.2026). Later the draw moves to a delayed self-call of the Boosts, once
  the network supports deferred transactions, so the block producer cannot
  choose it (teeminer #70).

## 5. NACKL (**O**)

mining_root is an AVM Rust → WASM contract (current approved SDK/runtime), deployed internally
by the GOSH multisig at K1: GOSH DApp, owner = multisig, salt `mining_root`,
with only the eleven raw K1 package IDs (352 bytes) and no role prefix. The constructor accepts no reward parameters or initial locked aggregate. Root starts with `total_locked = 0`; authenticated Boosts custody transitions maintain that count (Vote §2). Reward configuration is absent until the GOSH multisig explicitly installs it with `mining_root.set_params`. K2 defines zerostate installation or, for manual bootstrap, publication of an unused copy first. Only
the multisig may change parameters or send `avm.code_upgrade` / `CODE_UPGRADE`
(K4). The latter accepts the SDK `ACUG` header with an empty migration payload,
returns a `CodeUpgradeIntent`, and preserves state; runtime validates the
selection/package/hash atomically. Boosts accepts native code upgrade only from its own canonical wallet (M K4); its package identity, locked balances, levels, earned portions and unresolved original obligations remain intact. The mining root is the NACKL system minter (§5): the network designates its address, its executing selected code ID and the NACKL currency, so after a code upgrade it mints only once the new selected code is designated; until then the runtime rejects its mint intent. Verify designation and the actual native result on the selected network.

**Retained Root market activation.** The new market may use a retained Root at its original K1 address and package. Only after the old market's original claims, votes and obligations are settled, the GOSH multisig selects the authorized hybrid Root code in the original package, then invokes `mining_root.activate_market` with the exact expected retired level-zero population count, fresh 352-byte market IDs and approved Boosts selected-code IDs. The transition is once, fail-closed on mismatched old obligations/population or invalid authority. It does not initialize a new Root, change the reward formula or reset historical emission, reward/epoch data, sequence and recognized historical accounting. Retire only the verified prior inactive level-zero membership at the authorized boundary; the fresh active population begins separately. Emit `tee.mining_root.market_activated{cutover_epoch,fresh_ids_hash,retired_level0}` from the original Root and retain the original prefix/anchor history. The new non-Root canonical constructor vector is `ids[352] || ASCII ROOT || retained Root account_id[32]` (388 bytes). The Root's own original 352-byte constructor/address stays unchanged. Mining remains separately disabled until the GOSH-authorized configuration call and the network designates this exact Root address/executing selected code as the NACKL system minter. Actual delivered positive reward, not only a mint intent, is the activation qualification.

**One-time initial Shellnet-only list (owner 2026-12-31).** At the exact retained Shellnet Root authorized by its original GOSH multisig and complete old release tuple, `activate_market` must append `count:u32le` and that many `length:u32le | canonical HTTPS endpoint bytes` after the approved Boosts code vector. The actual signed list is unique and never normalized; the owner supplies the existing standard Provider first-admission gross 15 SHELL per entry. This is only the one-time retained Shellnet setup, not an ordinary owner admission or Vote. Activation creates each exact canonical Provider through its standard native Init. No proposal, ballot, ordinary provider directory or new admission authority is synthesized. The existing market_activated event marks initiation, not completion of the list: actual admitted Provider records must be read back before enabling mining. The list-specific code is absent from the normal Mainnet artifact and its ordinary voting is unchanged by this setup; no initializer list is allowed there. Existing no-list retained activation outside the fixed Shellnet target admits no providers. The approved actual target and original K1 derivation bind the account; a separate test-marked stand build uses a different fixed test account, never an on-chain target argument.


**Mining-only provider eligibility (owner 2026-12-04/05).** The inclusion/removal of a canonical provider endpoint in the mining eligibility list is decided by voting with recognized locked NACKL in canonical Boosts, not unilaterally by a holder, GOSH administrator or market operator. The open market, ordinary paid inference, Books, ranking and BYOP do not consult this list. All valid ordinary seller payments continue regardless of mining eligibility. Only eligible authenticated paid work may enter the existing get_tap / epoch denominator and reward path; a late reward-only filter is insufficient. Bind work to its actual original provider endpoint using existing authenticated offer/Stream lineage, not a caller-chosen label. Apply the same mining eligibility principle to idle Boosts rewards; retain the existing self-buy rule and reward formula. Do not introduce a model list, separate committee, reputation or market admission service. **Voting rule (owner 2026-12-07):** use Everscale's original Soft Simple Majority Voting (SMV), not soft supermajority or a separate turnout quorum (Everscale Whitepaper, Governance §§23–26, p. 7, https://www.cryptocompare.com/media/39501503/everscalewhitepaper.pdf#page=8). Apply the same rule to admission and removal proposals. Announce the exact canonical endpoint and proposed action before voting, with a fixed closing boundary. Voting power is proportional to NACKL, not wallet count. Let T be Root.total_locked returned to the proposal from Root's state when it processes the authenticated post-deadline population request (owner 2026-12-13). There is no opening snapshot. Under the owner decision of 2026-12-31, explicit early approval is possible before the fixed deadline only with a strict YES majority of the effective current recognized locked electorate and the Root's own current-state confirmation. The native Root ring is an advisory precheck; the actual Root decision rechecks current T atomically, zero T cannot approve, and no early rejection or custody release is introduced. If no confirmed early approval, the original deadline and SMV apply. The aggregate includes recognized Boosts locks and their actual pending/in-vote custody. Mining rewards and NACKL recognized as locked at migration activation increase the aggregate. The aggregate decreases only when recognized NACKL is actually withdrawn. Free Wallet coins and arbitrary user NACKL deposits cannot vote. Y is the authenticated yes weight, N the no weight; abstention is neutral. At finalization accept iff T_effective > 0, Y > N and 10*Y >= T_effective + 8*N, with T_effective = max(T, Y + N) and exact overflow-safe integer arithmetic. Zero turnout and ties never pass. No additional fixed quorum. Failed proposals leave eligibility unchanged. Votes last 604800 chain seconds, with no application limit on the number of open candidates and no per-endpoint slot. Any holder of recognized locked NACKL can open a proposal through their canonical Boosts by committing recognized NACKL to the first YES or NO ballot and paying the nonrefundable creation fee of 1,000 SHELL (M G6 and Vote §3). Root keeps the proposal nonce and current open count; each child holds its own terms, votes and NACKL. An accepted change takes effect at the next 1000-block mining epoch after the mining root applies the authenticated result. The multisig has no separate override. The list gates paid-work taps, idle Boosts and the mining price benchmark; legitimately earned Boosts and levels and their global B participation are preserved. The mining root deploys a separate proposal contract for each vote. That contract tallies and holds the NACKL supplied through each holder's own Boosts. Boosts records the proposal, choice and recognized lock contribution; free Wallet coins and arbitrary deposits cannot vote. It can reclaim the NACKL after the proposal closes and sends its result, into its recognized lock without changing the then-current Mamaboard level or paying the Wallet. The proposal sends its result to the root, which applies the corresponding eligibility action. See `specs/TEE_Boosts_NACKL_Vote.md` for the native representation and eligibility ring. Already earned valid work is not retroactively confiscated. No new reward formula or separate benchmark ledger is authorized by this clause.

- Epoch: 1000 blocks, `e = seq_no − seq_no mod 1000`. Chain block sequence,
  not wall time, controls every window. No assumption about actual block rate
  is needed for these checks.
- Work delivery (**O**, 24.11): the stream sends
  `wallet.paid{model_hash, model_name, totals}` once per 300 s small epoch with paid work,
   with no money. Wallet authenticates canonical Stream, pays its own Boosts' actual accrued native storage rent (§5), and forwards the work funded from its own balance. Use the fixed BOOSTS_ROOT_FUNDING of M W7. If it cannot fund the work delivery emit tee.wallet.boosts_dropped{stream,amount}; no deferred work queue.
- Each delivery is one portion `(level, g)`, `g` = SHELL paid in that small
  epoch, recorded in the Boosts' current 1000-block epoch
  `e = seq_no − seq_no mod 1000`. Every accepted portion uses the Root-confirmed effective Mamaboard level for its
  1000-block epoch. Purchases, resets and withdrawals affect commercial state
  immediately; membership transitions become effective from the next epoch after
  finalized Root execution. Boosts serializes transitions with authenticated
  native callbacks; multiple pending changes collapse to the final desired level.
  The new Boosts' Init registers level zero, with the canonical key supplied by
  its deploying Wallet under M W1, regardless of Book, offer, sale, purchase or
  provider admission. Eligible work at level zero uses the unchanged reward
  calculation after its confirmed epoch. Repeated counts, sales and later
  purchases cannot register another member. An
  awaiting migration remains diagnostic-only for work until activation or
  cancellation. The sent-transition epoch retains the known
  previous level, including after withdrawal. Only an unresolved membership join or level-changing transition can make the
  effective level unknown. A pending custody-only adjustment that keeps the
  last Root-confirmed level is not a level transition for work eligibility;
  its authenticated success does not replace or advance the confirmed level
  boundary. If the effective level is unknown, the portion is not tapped or paid
  in NACKL and emits a dropped-work event; its SHELL payment
  is unchanged. Sufficiently
  funded membership messages and their native callbacks or initial ordinary reply execute successfully,
  so there are no timeout retries and no second per-member receipt ledger.
  An unexpected missing or refused confirmation is not permission to apply the
  same Root delta twice. Earlier accepted portions retain
  their recorded levels. Each portion is tapped at
  once: `mining_root.get_tap{amount, epoch, level, wallet_key}` (TVM
  `acceptTap → getTap`). Portions are never combined, so the root floors each
  5-minute delivery separately. Like the TVM `Miner` (`_taps`, `_oldTaps`),
  a Boosts holds only the current and the previous epoch, at most 1,024
  portions each (49 bytes per portion: level, amount and provider id); a delivery beyond that, or without
  SHELL for the `get_tap` route, is reported by `tee.boosts.dropped` (reason 1 for full, reason 3 for missing route,
  reason 4 for no confirmed effective epoch level) and its
  NACKL share is lost (the payment stays with the seller).
- Reward request, fire and forget (**O**, 21.11, TVM `_processOldEpochRewards`,
  `_updateEpoch`, `_sendTapReward`, `_clearOldTaps`): on every authenticated
  Boosts action (a delivery, an offer or deal signal, the root's NACKL, an
  owner command) the Boosts first checks
  `epoch_start_old + 1000 < current_epoch`; if so and the previous epoch holds
  portions, it sends them all in one `mining_root.tap_reward{epoch,
  wallet_key, portions, code}` and deletes them in the same call. Compact
  v1 uses the same ABI bytes envelope and selector: one epoch, wallet ID,
  a u16 count with bit 15 set, ordered 49-byte `(level, amount, provider)`
  rows, then recording code. Root also accepts the prior unflagged layout
  (57-byte rows carrying their own epoch). Each row is still rewarded and
  rounded separately; no grouping or delayed request is introduced. Deploy
  the compatible Root before Boosts sends the compact form. On the first
  action of a new epoch it then moves the current epoch's portions to the
  previous slot and checks again. A request is therefore sent exactly once
  per epoch; nothing is pending and nothing is repeated. The owner command
   boosts.get_reward rolls epochs; boosts.withdraw and boosts.get_reward use existing wallet-funded calls, preserving the approved accrued Boosts rent funding under §5.
  A request the Boosts cannot pay (two routes) is dropped with
  `tee.boosts.dropped` reason 3. Its receiver reserve follows the actual
  accepted portions `n` and distinct recorded levels `L` in that occupied
  epoch: round `3.3 + 0.0024*n + 0.043*L` SHELL upward to 0.1 SHELL, then
  protect the native delivery, callback and funded NACKL reply separately.
  When the actual native send reads the canonical Root's immutable
  `tee.mining_root.epoch_prepared{epochs:Data}` event naming this exact
  epoch, use the lower measured receiver quote
  `ceil0.1(1.6 + 0.0030*n + 0.045*L)` SHELL for nonempty claims (1.7 to
  9.1 SHELL for supported shapes), while the full fallback remains protected
  until dispatch. Missing/evicted proof
  keeps the fallback. No new request or state queue; unused protection
  stays available in Boosts once the claim is sent.
  Each additional accepted portion must cover the increase in that epoch's
  liability; previous accepted work remains protected, and no new work is
  queued when its funding is missing. Any populated older-version Boosts
  must drain prior work or explicitly fund the updated liability before
  switching to this quote.
- mining_root.tap_reward computes shares from existing epoch history and, for a positive accepted claim, invokes the native system-mint surface of Mining Root under its authorized network designation, minting and emitting the NACKL forward to the original canonical Boosts in one source execution (owner decision reported in #174, 2026-12-09). No separate minter receipt, owed/pay_owed ledger or duplicate mint. Claim and actual receiving execution are distinct native facts; the receiver owner keeps its Boosts alive and funded, and a refused receiving Boosts forfeits the reward under the approved rule. No history or zero reward sends no mint. Native system-minter designation and selected code are qualification inputs. No application repayment guarantee.
- Boosts code gating (owner 2026-12-08): every Boosts message to the root that earns NACKL carries the Boosts' own `selected_code_id` (`get_tap.code`, `tap_reward.code`, `idle.code`, 32 bytes, trailing). The multisig sets the accepted Boosts codes with `mining_root.set_boosts_codes{codes}` (one or two distinct non-zero selected code ids; the call replaces the list and emits `tee.mining_root.boosts_codes{codes}`). Two entries let the published latest code and the one it replaces coexist while owners upgrade; dropping the old entry makes the old code earn nothing. A newly listed code counts from the next 1000-block epoch and its idle seconds from the chain time of the call; a code kept in a new list keeps its start. The root counts, pays or credits only work whose code is listed and started (taps and claims by the work's epoch, idle seconds clipped to the start), so work refused while a code was unlisted is never paid later; other work emits `tee.mining_root.outdated{amount, boosts, code, epoch}` and is lost (not queued, not refunded as NACKL; the seller's SHELL payment is unaffected). A Boosts records the code of each epoch's first portion; an epoch whose portions came from two codes (an upgrade within the epoch) is claimed with the reserved code `0xff…ff`, which is never accepted, so that epoch's reward is forfeited. The code is the Boosts' own claim, authenticated only by its canonical address: the rule stops honest older code, not an owner-modified Boosts (the same trust as for its amounts). Dropping a code also forfeits its tapped but unclaimed epochs.
- Before `boosts.paid` rolls epochs or stores a work portion, Boosts reads the authenticated internal Root event `tee.mining_root.reward_ready{configured:u64=1}`. Wallet declares this native read when forwarding `paid`. Require the configured full Root source address, its sole full-address topic, exact event name, event class `u64le(BLAKE3(ASCII "tee.mining_root.reward_ready")[0..8])`, and the configured field. Missing or invalid readiness records `tee.boosts.dropped` reason 9 without a Root tap, preserving the existing Boosts portions and preventing pre-configuration work from being claimed after configuration in the same epoch. Every successful `set_params` publishes this internal readiness event; the existing external `tee.mining_root.reward` parameter event remains unchanged. This introduces no next-epoch delay: the authenticated ready snapshot permits work immediately. Ordinary trading and the seller's payment are unaffected.
- **Zerostate and mining activation.** The contracts are present in AVM zerostate before the live TVM emission parameters are transferred after network launch. Root must not create reward epochs, accept `get_tap` work or issue rewards using invented initial values during that interval. AVM mining starts only after the GOSH multisig installs the transferred TVM reward parameters with `set_params`. This gate does not wait for migration of every user.
- Multisig `mining_root.set_params{reward_sum:u128, reward_adjustment:u128,
  reward_period:u32, min_reward_period:u32, reward_last_time:u32,
  calc_reward_num:u32, network_start:u32}` is TVM `setConfig` plus the
  network start. The AVM constructor supplies no implicit reward values or network clock.
  Before this optional configuration is explicitly installed, `get_tap` and
  `tap_reward` refuse with `not_ready`, without creating epoch history or minting.
  Other level/custody, voting and migration-key operations remain available.
  An explicitly configured zero `reward_sum` or `reward_adjustment` is not absence.
  Once configured, every `get_tap` and `tap_reward` runs TVM `ensureBalance` (recalculating
  `reward_adjustment` with `calcbmmvrewardadj` when `min_reward_period` has
  passed or nothing was calculated yet); a new tap epoch fixes
  `basicReward = reward_adjustment * MINING_DUR_TAP (330)`, and each payout
  adds to `reward_sum`. Claims use the TVM `calcminerreward` arithmetic with
  B derived from the global mamaboard counts. The setter
  is multisig-only and does not change `total_locked` or Root's K1 identity.
- Reward over the schedule (**O**, 21.11): when the minted sum exceeds the
  emission schedule, `calc_mbk(...) − reward_sum` underflows. The TVM node is
  built with `overflow-checks = true`, so TVM aborts that call; by the
  owner's rule the AVM root instead sets `reward_adjustment = 0` and the call
  proceeds normally: epochs created with it get `basicReward = 0` and mint
  nothing until a later due recalculation is back under the schedule. During
  the pause Root retains the last nonzero TVM adjustment cap, without changing
  the effective zero exposed in state or the reward event. Recalculation uses
  that cap, so the adjustment never increases above its pre-pause value. If
  the schedule has caught up but the calculation still rounds to zero, the
  pause continues; the first positive recalculation clears the retained cap.
  An ordinary calculation outside a pause follows the same TVM formula,
  including a zero result. Explicit `set_params`
  replaces the configuration and clears the pause; an explicitly configured
  zero is not a temporary pause. Existing epoch records keep their frozen
  `basicReward`.

The root keeps `PRICES.len() + 1` level-total slots per epoch record and
that many global participant counters. Every epoch record also stores the mandatory
200-entry coefficient vector B[e], computed from the effective aggregate population
at the start of e. Root records all crossed retained epoch cuts, including epochs
without work, before applying a transition; late taps use only their saved cut.
Root keeps no per-Boosts list and returns the effective epoch and level through
the native callback. The reward formula, historical B and basicReward selection
remain unchanged. There is no fabricated historical cut or coefficient. Records
are created only inside the 6000-block window up to the current epoch, at most
32 are held (`full` before any change), and expired records are removed in
batches of at most five on the first tap of a newer epoch, as in TVM. Only the
canonical Boosts of the wallet key named in a message may tap, request or move
a level.

Once recorded, B[e] is immutable for that epoch. Every payout from the same epoch
uses that same saved vector, both for its numerator and denominator; later Mamaboard
count changes or a later claim do not recalculate it. This fixes when B is selected
and does not change the reward formula, existing T accumulation, epoch boundaries,
claim rules or eligibility rules.

For `D[e] = sum(k=0..199, T[e,k] * B[e,k])` (the level totals `T` are TVM
`uint64` and zero beyond the catalog), each portion receives
`floor(u64(basicReward[e]) * u64(g) * B[e,k] / D[e])`, exactly TVM
`CALCMINERREWARD` (`token.rs:1072–1136` at tvm-sdk `ebd0d3a1`): `basicReward`
and `g` are narrowed with `as u64` first, and `D` and the numerator are `i128`.
Portions are never combined before flooring. A zero denominator produces zero
shares. Where the TVM node (built with `overflow-checks = true`) panics, the
AVM root refuses the whole call with `full` and no effects:

- `tap_reward`: an `i128` overflow of a numerator `u64(basicReward) * u64(g) *
  B` (`D` cannot overflow with `B < 8 * 2^32`, but is checked the same way),
  or a `uint128` overflow of the request's reward sum or of `reward_sum`;
- `get_tap`: a level total above `u64::MAX` (TVM `tapData` is `uint64[]`),
  which includes an `amount` above `u64::MAX`, or a `uint128` overflow of
  `reward_adjustment * 330` when the call creates an epoch record.

The reference's other branches cannot be reached on the AVM: `B` and the tap
vector both have 200 entries (lists of different length give 0 in TVM), and a
level is below `PRICES.len() + 1 ≤ 200`, so the clamp of a level at or above
the list length to the last one never applies.

Example: `basic_reward=100`, seller A has two portions `(level=2,g=1)`, seller
B one `(level=0,g=1)`, `B[2]=3*2^32`, `B[0]=2^32`. Then `D=7*2^32`;
A gets `floor(300/7)+floor(300/7)=84`, B gets `floor(100/7)=14`.
Combining A's portions would incorrectly give 85. The 2-unit remainder stays
at root; it is neither minted nor redistributed.

All native effects use M G6/G8/G11. The Wallet sends `BOOSTS_DEPLOY_FUNDING` = 26,000,000,000 base units to its canonical Boosts at Wallet Init and funds the 2 SHELL route under M W1. The fixed 26 SHELL child operating/deployment value is not increased by a separate migration surcharge. Actual remaining balance depends on the native Init and join costs, reserve credits, any applicable migration transition and rent. Generic `MINING_FUEL` is 2 SHELL and `BOOSTS_ROUTE` = `MINING_ROUTE` is 3 SHELL; use the dedicated measured reserve and derived route for each named paid work, credit, Root tap, reward and membership operation. The Stream pays actual positive seller payment and actual epoch work delivery. A fresh owner purchase supplies fixed BOOSTS_BUY_FUNDING of 30,000,000 SHELL base units (0.03 SHELL); replay requires no second operation funding. Each forwarded boosts.paid supplies fixed BOOSTS_ROOT_FUNDING of 30,000,000 SHELL base units (0.03 SHELL) plus the immediate Root tap route from the seller wallet. The Boosts supplies its separately protected future claim funding from its own working balance. These funding amounts do not change actual native tap, transition or recorded-work claim costs; already accepted work retains its actual claim funding. Accrued rent is additional to the fixed funding amount but is combined with an actual Boosts message as described below, not sent by a separate transfer. The wallet pays only accrued rent at the pre-operation rate, with no one-hour advance or per-portion storage deposit. Attach it to the first actual Wallet-to-Boosts message: a counts notification already required by count changes or an earned interval, otherwise the paid or owner command itself. If counts goes first, later business messages carry their own fixed funding without a second rent charge. Do not send a separate rent-only receive. A sale, invoice or other wallet operation that sends no Boosts message does not advance boosts_at; rent accrues until the next real funded message. Advance that clock only with the committed funded actual message, not with a failed preflight. The runtime keeps actual rent already collected and returns remaining value on an ordinary native refusal; do not add a rent acknowledgment, retry or clock-rollback protocol. Boosts pays its legitimate operational routes, root tariffs and native rent from its own SHELL balance, protecting the actual claims of already accepted work once. The owner may top up SHELL by ordinary receive. Boosts accepts user NACKL deposits only from its canonical Wallet through `boosts.migration_fund` while it awaits the migration key, record or funding. Known unaffordable work delivery is dropped as before. Root refusal codes and the system-minter designation requirement are unchanged. Stream close funding follows M G8/S5, without a new fixed post-close storage window.

Withdrawal by the wallet owner (boosts.withdraw) returns only the withdrawable locked NACKL to its wallet, resets the Mamaboard to level 0 with its existing generation change, and keeps unspent Boosts and already accepted work. No SHELL is paid to the owner: the entire SHELL balance stays in Boosts except for legitimate operational payments and native charges. There is no fixed SHELL withdrawal reserve or per-portion deposit to calculate. Votes and pending reclaims do not block withdrawal of available funds: committed NACKL stays held until the result, and later returns stay locked at the reset level. Root.total_locked decreases only by recognized funds actually released. Preserve actual recorded-work claim funding and the vote-custody business checks; do not retain money for hypothetical future operations. This is an ordinary native NACKL transfer and reset, with no Withdrawal receipt object, confirmation wait, error recovery or repeated-payout protocol.

`avm.code_upgrade` is a reserved runtime selector, not an ordinary ACAB method
(SDK rejects reserved `avm.*` names). Its handler is checked separately by
`check_abi.py`, native authorization tests and the stand's actual same-package
code switch, which preserves the root state.

## 6. Events (for indexers)

Every state change emits an event with sorted fields, ≤ 500 bytes, except two:
the move of the current portions into the previous slot at the first action of a
new epoch, and the times that the root notes for the eligibility window of a
provider with each message:
`tee.boosts.created`, `tee.boosts.counters` (accrued, accruing, deals, offers),
`tee.boosts.credited` (seconds, balance; only completed verified intervals), `tee.boosts.level` (balance,
level_after, level_before, price, root_sent), `tee.boosts.paid` (amount, cached,
commission, free_shell, input, mining_epoch,
model_hash, output, paid_n, refused_n, stream: one delivered portion, replacing
`tee.tokens.recorded`), `tee.boosts.dropped` (amount, epoch, free_shell, portions, reason:
1 epoch full, 3 no route, 4 no confirmed effective epoch level; 2 is retired;
5 paid minute outside an admitted provider window; 6 missing, invalid or incomplete
native provider history or an unknown minute interval; 7 legacy paid report without
minute bounds; 8 paid coverage end beyond the receiver's actual second + 1;
9 Root readiness or migration membership is not configured.
For 5, 6 and 8, `amount` and `portions` describe only omitted nonzero-amount
minute buckets; 7 describes the original aggregate report. An independently
failed accepted part uses reason 1 or 3 for that part only. Paid terminal coverage
is exclusive and may include the current actual second; native transition times
and idle coverage are unchanged). In both paid/dropped, `free_shell: U128`
is the available SHELL balance after native pre-execution rent/charge, this
execution's scheduled payments, and protection of accepted claim/membership
liabilities; later native unused reserve credit is not included.
`tee.boosts.synced` (join, level),
`tee.boosts.claim` (amount, epoch, portions: a reward request sent and its
work deleted), `tee.boosts.nackl` (amount, epoch, locked, portions),
`tee.boosts.withdrawn` (amount, level_before, shell; shell is always 0 because owner withdrawal returns only NACKL). The wallet adds
`tee.wallet.boosts_dropped{stream, amount}` when its own balance cannot
cover a work delivery; there is no deferred event or queue.

Root events (class 1300; fields in bytewise sorted order):
`tee.mining_root.reward{calc_reward_num,min_reward_period,network_start,reward_adjustment,reward_last_time,reward_period,reward_sum}`,
`tee.mining_root.reward_ready{configured}` (internal only; `configured:u64=1`, sole topic Root full address, event class `u64le(BLAKE3(ASCII exact event name)[0..8])`; every successful `set_params`),
`tee.mining_root.epoch{basic_reward,created,epoch}`,
`tee.mining_root.tap{amount:u128,boosts:Address,epoch:u64,level:u64}` for each immediate tap,
`tee.mining_root.level{boosts,join,new_level,old_level}`,
`tee.mining_root.counts{count:u64,level:u64,negative:u64}` on each global
counter change (the root's address is the only topic). `count` is the absolute
value and `negative` its sign: out-of-order delivery can temporarily make a
counter negative; after all canonical transitions arrive, they converge to
nonnegative participant counts. A join directly at level N emits the final
changed counts, not its transient +1/−1 at level zero. Each event is ≤500 bytes.
Indexers can read the current `levels` state or replay these counter events.
`tee.mining_root.share{B:u64,D:u128,amount:u128,basic_reward:u128,boosts:Address,epoch:u64,level:u64,portions:u64,work:u128}`
per level of a request (the sum of separate per-portion floors), and
`tee.mining_root.paid{amount:u128,boosts:Address,epoch:u64,portions:u64,reward_sum:u128}`
for the claim calculation and its mint and forward;
`tee.mining_root.outdated{amount:u128,boosts:Address,code:bytes,epoch:u64}` for
work refused because its Boosts code is not accepted (idle: `amount` is seconds,
`epoch` 0), and `tee.mining_root.boosts_codes{codes:bytes}` (concatenated
32-byte ids) when the multisig replaces the list; the Boosts receipt is `tee.boosts.nackl`. A valid
`tap_reward` for an accepted code with no history for the requested epoch makes no payout and emits no claim event. If the
reward recalculation is due, it still emits `tee.mining_root.reward` (section 5). They are declared in `contracts/gen_abi.py` and checked against built
ACABs.

## 7. Open

- AVM block rate (3 blocks/s?) for the 1000-block epoch.
- Producer-proof randomness (#70); actual native system-mint designation of mining root (§5).

### TVM parity notes

The AVM carries `g` as SHELL `u128` on the wire; the root stores the level
totals as `u64` like TVM `tapData` and narrows `g` and `basicReward` to `u64`
in a claim exactly like `CALCMINERREWARD`, with checked `i128` arithmetic. The
copied functions are in `contracts/mining_root/src/math.rs`; `math_tests.rs`
compares `to_umbnlst`, `build_bclst`, `boost_coef_fp`/integrals, `compute_rmv`
and the root's per-portion `share` to a transcription of the whole
`CALCMINERREWARD` in `math_oracle.rs`, including the narrowings and the
overflow panics, on edge values (`2^64 ± k`, `i128` overflow, `tap = 1`, zero
totals, level clamping).

The AVM root prunes at most five epochs on the first `getTap` of a newer
epoch, retaining the TVM `MinerRewardDelay=6000` window. `basicReward` is
fixed when an epoch record is created, from the TVM reward adjustment. B[e] is
fixed at that same record creation and reused unchanged by every claim of that
epoch. Like
TVM `Miner`, a Boosts requests the previous epoch only when
`_epochStartOld + MinerRewardPeriod < currentEpochStart`, so work of epoch
`e` is requested on the first action at or after `e + 2000`, while the root
holds it until `e + 6000`.

K4 (24.11): the GOSH multisig may irreversibly `lock_code{}` on mining_root.
Init leaves `code_locked` false; the first lock emits
`tee.code.locked{selected_code_id}` and persists the lock. Repeated locks
change nothing, and subsequent CODE_UPGRADE returns `unauthorized`.

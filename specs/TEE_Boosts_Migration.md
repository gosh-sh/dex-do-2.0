# TVM Boost and PopitGame migration

Local implementation draft for the one-time transfer to AVM Boosts.

## Scope and data sources

The migration has two parts: a network-wide switch of mining rewards from the TVM mining Root to the already deployed canonical AVM mining Root, followed by each user's one-time import into their canonical AVM Boosts.

The user's TVM snapshot is the data installed in AVM Boosts: the achieved Mamaboard level, the unspent Boost count from our existing TVM WebApp Boosts database, and the required NACKL amount from PopitGame, bound to the verified source and destination. The developer uses that existing database; its product, schema and access details, and the migration service's API routing are implementation details outside this document's scope. The service signing key is assumed to remain available throughout migration.

## Network mining cutover

### Stop TVM rewards and preserve their accounting state

Before enabling AVM mining rewards, the authorized owner uses the TVM mining Root's owner keys to upgrade that existing Root so that every mining reward payout is always zero. In the inspected source this is `MobileVerifiersContractGameRoot`. The zero-reward behavior covers claims against already stored TVM epochs as well as newly received work. Existing PopitGame NACKL balances remain the users' assets and are not erased by this change.

The upgrade preserves the reward-accounting fields listed below. Disabling payouts does not mean clearing their historical values. Merely setting the current `reward_adjustment` to zero is insufficient: old TVM epoch records also contain their own `basicReward`. The upgraded payout behavior must remain zero for those records too.

After the zero-reward upgrade is finalized and its effect is confirmed, read all seven fields from one finalized state of that TVM Root. Retain the source Root identity and that state together with the copied values. These are the inputs for the AVM Root's existing `RewardConfig`:

| TVM field | AVM field | Type | Meaning to preserve |
|---|---|---|---|
| `_reward_sum` | `reward_sum` | `u128` | Cumulative mining rewards already issued in TVM. |
| `_reward_adjustment` | `reward_adjustment` | `u128` | Current reward-adjustment value used by the emission calculation. |
| `_reward_period` | `reward_period` | `u32` | Current measured reward-period duration. |
| `_min_reward_period` | `min_reward_period` | `u32` | Minimum interval before reward adjustment is recalculated. |
| `_reward_last_time` | `reward_last_time` | `u32` | Timestamp of the latest reward-adjustment calculation. |
| `_calc_reward_num` | `calc_reward_num` | `u32` | Number of reward-adjustment calculations accumulated so far. |
| `_networkStart` | `network_start` | `u32` | Original TVM network-start timestamp used by the emission schedule. |

Copy the values in their existing base units and chain-time units. In particular, do not reset `reward_sum` to zero or replace `network_start` with the AVM deployment time: the AVM reward calculation continues the existing emission history.

### Configure the already deployed AVM mining Root

Before the cutover, publish the Boosts code and have the GOSH multisig admit it through `mining_root.set_boosts_codes`. A newly admitted code becomes eligible at the next 1000-block epoch; ensure its recorded `from_epoch` has been reached before installing the transferred reward parameters. This prepares the existing code-admission rule in advance, not a new delay after `set_params`.

The canonical AVM mining Root is already deployed when the network is upgraded. After the TVM zero-reward cutover is confirmed, the GOSH multisig sends it an internal `mining_root.set_params` message containing all seven copied `RewardConfig` values. A successful `set_params` immediately enables AVM mining work and rewards. Validate the seven captured inputs and effective Boosts code admission before sending it; then read the finalized Root state and verify that the update installed those values. This confirmation is not a separate enabling operation. This configures the existing Root; it does not deploy another Root or change its address. No `RootStart` deployment is part of this migration.

The AVM Root uses its normal reward calculation; the TVM zero-payout behavior is not imported as a requirement to keep AVM rewards at zero. Its ordinary native NACKL system-minter designation and mining configuration follow [Boosts section 5](TEE_Boosts_NACKL.md#5-nackl-o).

`mining_root.set_params` replaces the reward configuration without clearing the existing Root's `total_locked`, Mamaboard level counts or native work history. Actual user activations add their recognized NACKL and level transitions once, including the full native balance locked by each activation. The copied `reward_sum` is not a value for `total_locked`, and TVM PopitGame balances are not credited to that aggregate merely because the reward parameters were copied.

TVM `_epochStart`, `_tapData` and mining-complexity fields are not `RewardConfig` inputs to `set_params`. The existing AVM Root retains its own native epoch and work history. This cutover does not reinterpret TVM block numbers or unpaid TVM tap records as AVM work. Existing and subsequent Wallets and Boosts continue to use the same canonical Root address. The legacy WebApp stops granting Boosts at the network upgrade as specified below.

## Choosing migration

All fresh operational Wallets use the registered native external `wallet.init_multisig` selector (`0xd1bea8e1a203bee5`). Its canonical deployment metadata commits the full owner address, unique nonce and `migrate_boosts` flag. That flag irrevocably selects both the stable Wallet identity and ordinary or pending migration Boosts constructor. Native method zero publishes an inert K2 Wallet copy; it does not create an operational Wallet or Boosts. The external submitter only funds the Init; the operational key starts absent and the exact immutable internal owner installs it. The shared `wallet_deploy_method` helper now describes only the child's Boosts constructor (`0` or `0x247d934b2c7f7f66`), never fresh Wallet deployment. Normal Wallet code upgrades preserve the mode.

A supported opt-in deployment requires valid K1 constructor data and sufficient Wallet and Boosts Init and route funding under M G6 and W1. The Wallet declares the configured Root ring read on the deploy to its sole canonical Boosts. If the child Init snapshot supplies a valid service key, Boosts captures it. Otherwise Init creates the sole canonical Boosts in `awaiting_key`, including when the read is absent, unavailable or invalid. The client confirms finalized Boosts Init before sending migration funds.

A child initialized in `awaiting_key` is a successfully created Boosts. Its owner checks the key through `boosts.migration_check_key`. [Wallet rules](TEE_Market.md#57-wallet).

## Service key and ownership

The GOSH DApp-root owner publishes a valid Ed25519 public key. The governance call `setBoostPublicKey` uses raw selector `0x198d642b9bf0924f`. The same handler is published in ACAB as `mining_root.set_boost_public_key` (`0x5853396dc9d5833d`) under the SDK's lowercase qualified-name grammar. The body is a single ABI bytes value containing the 32 key bytes.

Root publishes `tee.mining_root.boost_public_key` in its native internal event ring, with Root's full address as its sole topic and `public_key` as its sole field. An opted-in Boosts considers the latest event in the declared native snapshot from its configured full Root address. It checks the source, event class, name, topic and Ed25519 key before storing the key.

The owner can call `boosts.migration_check_key` through their canonical Wallet with an empty ABI bytes value. The Wallet declares the same Root ring read on that command. While in `awaiting_key`, a check with no valid result succeeds and leaves the phase unchanged. The first valid read captures the key and enters `awaiting_data`. The client checks the finalized Boosts state to confirm capture. The captured key stays fixed even if Root publishes a replacement. An ordinary Boosts or one whose migration is active or cancelled refuses the check with `not_ready`.

After the AVM Wallet and its Boosts have finalized Init and Boosts has captured its service key, the user submits an ownership request to the external migration service. The AVM Wallet owner and the TVM Multifactor's authorized signers authorize the same domain-separated bytes.

```text
"tee.market/tvm-boosts-migration/v1" || NUL || source_network[32]
|| multifactor[36] || root[64] || wallet[64] || boosts[64] || challenge[32]
```

The service checks both accounts' actual authorization, including the Multifactor's current signer policy and threshold. It verifies the signatures and the service challenge for the exact source and destination. Each party keeps its private keys.

## Permanent source-to-destination binding

After verifying ownership of both sides, the service binds the TVM Multifactor in its source network to one specific AVM Wallet and that Wallet's sole canonical Boosts. This binding is set once and is final. The service must not replace the destination with another AVM Wallet or authorize a migration of that Multifactor's data to a different destination, including after cancellation of the migration in the original Boosts.

A repeated request cannot overwrite the binding or authorize another import. The service retains and enforces the binding; cancellation, withdrawal or reset of the destination Mamaboard does not release it. The canonical Boosts' one-time record and terminal states separately prevent another import into that same contract. A Boosts cannot detect that the same TVM source was imported into a different Wallet's Boosts. Preventing that reuse across destinations is the external service's obligation; this protocol adds no on-chain global source registry.

## Legacy WebApp Boost cutoff

When the network is upgraded to AVM, the legacy WebApp must stop granting Boosts to all users. This cutoff is tied to the network upgrade, not to an individual user's migration or activation. The existing unspent Boost balances remain in the database as the source for the one-time import; the cutoff does not erase those balances.

## Source capture and AVM confirmation before withdrawal

The source data must be captured before the user withdraws from PopitGame or resets the legacy level. The service obtains the finalized PopitGame NACKL balance, the achieved TVM Boost level before its reset, and the unspent Boost count from our existing TVM WebApp Boosts database. It verifies the source links, binds the source and database revisions to the user's AVM Wallet and its canonical Boosts, and enforces one use of the source.

The `required_nackl` amount is fixed from the actual native NACKL balance of PopitGame at the captured source state. It is not the cumulative historical rewards counter and is not increased by later receipts into PopitGame. Once stored, the import record's required amount, Mamaboard level and Boost count do not change because of those receipts.

Later NACKL receipts remain the user's funds and may follow the ordinary withdrawal and bridge-transfer path to the bound AVM Wallet. They do not authorize a second import of the Mamaboard or database Boost balance. If they are included in funding the pending Boosts, they form part of its full balance locked at activation under the rules below. This does not add a new deposit path after migration activation or cancellation.

The service signs the import record and submits it to that AVM Boosts before the PopitGame withdrawal. Before the user proceeds with the withdrawal, the service reads the finalized state of the destination Boosts and verifies that the migration record has actually been stored. It checks the destination binding, the source identities and revisions, the imported Mamaboard level, the database Boost count and the required NACKL amount against the captured data. A submitted message or a server response alone does not establish that the parameters were installed. If the record is absent, cancelled or does not match, the user must not proceed with the migration withdrawal.

Only after this confirmation does the user withdraw the NACKL from PopitGame to the source TVM Multifactor. The user transfers those NACKL through the bridge to the AVM Wallet permanently bound to that Multifactor. That AVM Wallet then deposits the NACKL into its sole canonical Boosts using `boosts.migration_fund`. This order preserves the legacy parameters in AVM before a source withdrawal can reset them. Confirmation that the migration record is stored is distinct from activation of the imported level and Boost count; activation follows the funding rules below.

Old mining rewards are disabled globally by the TVM Root upgrade above. Source withdrawal and level-reset notifications follow the actual deployed TVM contracts; the migration does not require each linked TVM Miner to be separately shut down before AVM activation. That activation still waits only for NACKL after the valid record is installed. A bridge reference can be included for correlation. The signed record is submitted and its stored parameters are confirmed before the source withdrawal, so the bridge transfer need not be complete at record submission.

## Signed import record

The service signs the following bytes with the key whose public half Root published.

```text
"tee.market/boosts-migration-record/v1" || NUL || root[64] || wallet[64] || boosts[64]
|| wallet_key[32] || wallet_package_id[32] || wallet_init_hash[32]
|| source_network[32] || multifactor[36] || popit_game[36] || tvm_boost[36]
|| source_state[32] || database_revision[32] || bridge_reference[32]
|| level:u8 || boost_count:u128le || required_nackl:u128le
```

Each AVM address is its DApp id followed by its account id. Each TVM address is its signed 32-bit little-endian workchain followed by its 32-byte account id. The Wallet package, native Init hash and key open its existing canonical K1 address.

The `boost_count` is the user's unspent Boost balance in the database revision bound to the verified Multifactor. At activation, one database Boost is credited as one AVM Boost unit. Boosts already spent on the legacy Mamaboard are not credited again; the achieved Mamaboard level is imported separately. The Boost balance is not converted into NACKL. NACKL uses native base units.

Any internal sender can relay `boosts.migration_set`. Its single ABI bytes value contains the 365 bytes from `wallet_key` through `required_nackl` followed by the 64-byte Ed25519 signature. Boosts verifies the captured service key against its own full Root, Wallet and Boosts addresses and those exact bytes. A record submission returns `not_ready` while the key is unset. Only the first valid record is stored. Its wallet key must equal the recorded constructor key. The record remains pending until the native funding condition holds.

## Funding, activation and cancellation

The owner Wallet sends bridged NACKL to its Boosts using `boosts.migration_fund` with an empty ABI bytes value. Deposits may precede key capture and the record, and may arrive in parts. Once a valid signed record is stored, activation waits only for the actual native NACKL balance of Boosts to reach `required_nackl`; equality suffices. It does not wait for confirmation of the TVM withdrawal, source-level reset, linked Miner retirement or any further service approval. If the balance already satisfies the amount when the valid record is accepted, activation occurs immediately. A valid zero-amount record therefore activates immediately.

At activation, the entire actual native NACKL balance held in Boosts becomes recognized locked NACKL, including any amount above `required_nackl`. The recorded amount is a minimum activation threshold, not a cap on the lock. The full recognized balance contributes to voting and Root's `total_locked` and remains owned by the user under the normal withdrawal rules.

Activation installs the approved Mamaboard level and credits the database Boost count once. The idle-credit watermark starts at the activation time. Root receives the existing level transition with the full newly recognized NACKL balance as its positive imported delta, or no positive delta when that balance is zero. The account already registered at level zero in Init. Activation moves that existing member to the imported level and recognizes the actual imported NACKL through the same serialized transition; if its initial join is in flight, queue that adjustment until the join has been confirmed. No additional join occurs, including for a level-zero or zero-NACKL import. The unextended transition body remains valid. The bridge and native custody supply the assets.

A pending Boosts accepts ordinary SHELL funding and diagnostic counts. Until activation or cancellation, it immediately refuses purchases, work, idle grant deliveries, rewards, votes, proposals, reclaims and withdrawals with `not_ready`. It queues none of those calls. The owner Wallet can cancel a migration awaiting its key, record or funding with `boosts.migration_cancel` and an empty ABI bytes value. This terminal state keeps the zero Mamaboard and credits zero database Boosts. It also retains the constructor wallet key and its existing pending or confirmed level-zero membership; cancellation does not join or remove the participant. Deposited NACKL becomes withdrawable through the normal owner withdrawal. Cancellation does not release an established Multifactor-to-Wallet binding or permit migration to a different Wallet.

After activation or cancellation, withdrawal returns the native NACKL available in Boosts and resets the Mamaboard. Root's aggregate decreases only for the recognized amount withdrawn. NACKL already held in a proposal remains there until result and reclaim and is locked again at the current reset level when returned. The original constructor and terminal states prevent a second import.

`tee.boosts.migration_pending` reports the actual held balance, whether the record arrived and the required amount if present. `tee.boosts.migration_activated{boost_count,held,level,required}` reports the full held balance that became recognized locked NACKL, the fixed activation threshold, the installed level and the credited Boost count. `tee.boosts.migration_cancelled` reports the held balance at cancellation.

## Failure handling

The service reports the failed or unresolved business step and preserves the permanent binding and captured data. A timeout, disconnected client or missing response does not establish whether an on-chain operation committed. Recovery reads the relevant finalized state and continues the same migration. It does not choose another destination, recreate already installed parameters or infer a new zero-valued snapshot from a source that has already been reset. No timer, automatic cancellation or separate transaction-status protocol is introduced here.

| Failure or interruption | Required handling |
|---|---|
| TVM zero-reward upgrade is refused or not yet confirmed | Do not apply an assumed TVM cutover state or enable AVM mining rewards. Establish the finalized TVM result and complete the same zero-reward step before copying the reward state. |
| Reading or copying the TVM Root parameters fails | Keep the preserved source accounting data and repeat the unfinished read. Do not substitute fresh-network reward defaults. |
| The response to `mining_root.set_params` is lost | Establish whether the update committed from the existing Root's finalized state and its authenticated reward publication. Continue after a confirmed update; repeat only a definitively unapplied update under the existing native rules. Do not deploy another Root or overwrite subsequent legitimate reward accounting merely to reapply the old snapshot. |
| Database access or service execution fails | Retain any established binding and captured snapshot. Resume that same record when the unfinished step can continue; do not direct the user to withdraw PopitGame before AVM installation is verified. |
| Submitting the signed user record has an unknown outcome | Read the destination Boosts. A matching stored record supplies the required confirmation; a definitive native refusal with no installed record allows the unfinished submission to be attempted under the existing native rules. |
| Stored parameters are absent, cancelled or different | Report that state and do not proceed to the migration withdrawal. Do not overwrite an accepted record or rebind the Multifactor to another Wallet. |
| PopitGame withdrawal, bridge transfer or AVM funding is interrupted | Establish the completed steps from the relevant finalized state and the bridge's existing status. Continue only the unfinished step; do not blindly repeat a withdrawal, bridge transfer or deposit because its response was lost. |
| The pending Boosts has insufficient NACKL | Preserve the stored parameters and actual partial balance. The owner can supply the remaining NACKL through the same funding path; reaching the threshold locks the full balance once. |
| The owner cancels after withdrawing from TVM | Apply the existing terminal cancellation and normal AVM withdrawal rules. Cancellation neither releases the permanent binding nor restores a reset TVM level or restarts TVM mining rewards. |

After a service restart, recover its saved bindings and captured values, then reconcile them with the relevant finalized contract states before directing the next dependent user action. A completed user activation and its Root accounting effect are not repeated. Any native funding refusal follows the existing AVM rules and ordinary top-up paths; it does not add another service approval to activation.

## Completion checks

The network cutover is checked by confirming zero TVM mining payouts, preservation of the source reward-accounting values, and the committed `mining_root.set_params` update whose seven reward fields match that captured state when the successful `set_params` opens AVM mining; there is no separate enabling switch. The canonical AVM Root address and its existing participant and custody accounting are preserved. The old WebApp has stopped granting Boosts while retaining the existing unspent database balances for import.

For each user, confirm the final binding, the matching stored AVM parameters before PopitGame withdrawal, and the agreed asset-transfer route. A valid record with insufficient NACKL remains pending; reaching the recorded threshold activates it once and locks the full native balance, including any excess. Zero requirements and sufficient prefunding activate immediately without another service or TVM confirmation.

A reported successful user migration requires the finalized active Boosts with the agreed level, one-to-one unspent Boost credit and actual recognized NACKL lock, together with the corresponding committed Root level and NACKL accounting effect. Observing that Root effect is a completion check, not an additional condition for Boosts activation. Cancellation and interrupted-step recovery must preserve the permanent binding and prevent duplicate imports or accounting effects.

## Native funding

With AVM 1.2 the Wallet attaches `BOOSTS_DEPLOY_FUNDING` = 26 SHELL to the child deploy and funds the paid Init route of 2 SHELL (`BOOSTS_INIT_FUEL` = 1 SHELL, delivery = 1 SHELL), for 28 SHELL in total (M W1). The fixed child startup value remains 26 SHELL in both constructors; no extra 4 SHELL is added to it for migration. The measured Root initial join receiver reserve is 1 SHELL, so the unused startup allocation remains in Boosts. Activation uses one unchanged `ROOT_FEE` of 0.01 SHELL, the 1 SHELL transition receiver reserve, delivery and callback fees from Boosts' operating balance (3.01 SHELL total). Commercial fee and migration record threshold are unchanged; actual available balance still depends on runtime costs and accrued rent. The migration state occupies exactly 306 additional native storage bytes in every phase. The key slot uses canonical zeros until a key is captured. The record fields contain canonical zeros before the record arrives and after cancellation. The Wallet's accrued-rent calculation includes those actual 306 bytes only for opted-in Wallets. Ordinary SHELL top-ups are available if additional operating funds are needed.

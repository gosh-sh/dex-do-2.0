# TVM Boost and PopitGame migration

Local implementation draft for the one-time transfer to AVM Boosts.

## Choosing migration

The native deploy of a Wallet chooses its sole canonical Boosts' mode. The normal method selector `0` permanently declines migration. The opt-in deploy uses `wallet.init_with_migration` (`0x247d934b2c7f7f66`) and deploys a pending Boosts. Wallet Init accepts only these two selectors and returns `malformed` on any other selector. AVM runs Init for a message carrying the native deploy flag. Wallet and Boosts use their existing K1 deploy envelopes and address preimages in both modes. Normal Wallet code upgrades preserve the mode.

The Wallet Init requires the native external signature of the Wallet owner in both modes. The signer must be the public key in the Wallet's K1 salt. The helper `wallet_deploy_method` supplies the mode selector for a native SDK deploy builder. The pinned SDK's ordinary `network-deploy` CLI uses selector zero. Clients that opt in use the SDK canonical external-operation builder with the deploy flag, the selected method and the committed Wallet deploy envelope.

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

The service obtains the finalized PopitGame NACKL balance, the achieved TVM Boost level before its reset, and the linked database Boost count. It verifies the source links, ties the source and database revisions to this destination, enforces one use of the source, and ensures retirement of the source level and linked Miner. Those obligations belong to the external service and bridge integrations. A bridge reference can be included for correlation. The user can submit the signed record before funding the bridge transfer.

## Signed import record

The service signs the following bytes with the key whose public half Root published.

```text
"tee.market/boosts-migration-record/v1" || NUL || root[64] || wallet[64] || boosts[64]
|| wallet_key[32] || wallet_package_id[32] || wallet_init_hash[32]
|| source_network[32] || multifactor[36] || popit_game[36] || tvm_boost[36]
|| source_state[32] || database_revision[32] || bridge_reference[32]
|| level:u8 || boost_count:u128le || required_nackl:u128le
```

Each AVM address is its DApp id followed by its account id. Each TVM address is its signed 32-bit little-endian workchain followed by its 32-byte account id. The Wallet package, native Init hash and key open its existing canonical K1 address. The Boost count uses the same units as the Mamaboard catalog and NACKL uses native base units.

Any internal sender can relay `boosts.migration_set`. Its single ABI bytes value contains the 365 bytes from `wallet_key` through `required_nackl` followed by the 64-byte Ed25519 signature. Boosts verifies the captured service key against its own full Root, Wallet and Boosts addresses and those exact bytes. A record submission returns `not_ready` while the key is unset. Only the first valid record is stored. The record remains pending until the native funding condition holds.

## Funding, activation and cancellation

The owner Wallet sends bridged NACKL to its Boosts using `boosts.migration_fund` with an empty ABI bytes value. Deposits may precede key capture and the record, and may arrive in parts. Only the actual native NACKL balance of Boosts can satisfy the amount, and equality suffices. A valid zero-amount record activates immediately. Only `required_nackl` becomes recognized locked NACKL and contributes to voting and Root's `total_locked`. Any excess stays in Boosts and belongs to the owner.

Activation installs the approved Mamaboard level and credits the database Boost count once. The idle-credit watermark starts at the activation time. Root receives the existing level transition with an optional positive imported NACKL delta. This moves the Root population and recognized NACKL once through the same message. The unextended transition body remains valid. The bridge and native custody supply the assets.

A pending Boosts accepts ordinary SHELL funding and diagnostic counts. Until activation or cancellation, it immediately refuses purchases, work, idle grant deliveries, rewards, votes, proposals, reclaims and withdrawals with `not_ready`. It queues none of those calls. The owner Wallet can cancel a migration awaiting its key, record or funding with `boosts.migration_cancel` and an empty ABI bytes value. This terminal state keeps the zero Mamaboard and credits zero database Boosts. Deposited NACKL becomes withdrawable through the normal owner withdrawal.

After activation or cancellation, withdrawal returns the native NACKL available in Boosts and resets the Mamaboard. Root's aggregate decreases only for the recognized amount withdrawn. NACKL already held in a proposal remains there until result and reclaim and is locked again at the current reset level when returned. The original constructor and terminal states prevent a second import.

`tee.boosts.migration_pending` reports the actual held balance, whether the record arrived and the required amount if present. `tee.boosts.migration_activated` reports the held and recognized amounts, installed level and Boost count. `tee.boosts.migration_cancelled` reports the held balance at cancellation.

## Native funding

The Wallet uses the existing Boosts start funding of 5 SHELL plus the child Init fee. Wallet Init funds the child deploy and its paid route with `MINING_FUEL` = 100,000 SHELL base units and `MINING_ROUTE` = 100,001 base units (M W1). Activation uses one `ROOT_FEE` and one Root route from Boosts' operating balance for the actual level transition. The migration state occupies exactly 306 additional native storage bytes in every phase. The key slot uses canonical zeros until a key is captured. The record fields contain canonical zeros before the record arrives and after cancellation. The Wallet's accrued-rent calculation includes those actual 306 bytes only for opted-in Wallets. Ordinary SHELL top-ups are available if additional operating funds are needed.

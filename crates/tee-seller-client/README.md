# DEX.DO Seller SDK

Use `tee_seller_client::sdk::SellerClient` to connect your Miner, set provider credentials, sell inference capacity, configure your Sandbox service, mine NACKL and vote. The SDK does not order new machines or supply provider API keys.

## Install

Add these dependencies to your Rust application using the corresponding paths in a checkout of this repository:

```toml
[dependencies]
tee-seller-client = { path = "../teeminer/crates/tee-seller-client" }
tee-seller = { path = "../teeminer/crates/tee-seller" }
zeroize = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Use the Rust version in the [workspace manifest](../../Cargo.toml). The SDK runs inside a Tokio runtime, on the same systems and with the same build tools as the [buyer SDK](../tee-buyer/README.md#install).

## Connect

Prepare your deployment's trusted network configuration, seller wallet and its signing credentials, owner key, and approved Miner verification policy. Read the trusted settings from the directory of the deployment's `network.json` with `tee_seller::network::Start::client(directory)`, and create `tee_seller::network::NetworkChain::client(settings, &books, &accounts)`, which signs your messages in your own process. A Miner must already have been ordered or deployed.

```rust,no_run
use std::sync::Arc;
use tee_seller::network::NetworkChain;
use tee_seller_client::{ChipVendor, Https};
use tee_seller_client::sdk::{Config, Error, SellerClient};

async fn connect(config: Config, chain: Arc<NetworkChain>) -> Result<SellerClient, Error> {
    let vendor = Arc::new(ChipVendor::new().map_err(Error::Unavailable)?);
    let https = Arc::new(Https::new().map_err(Error::Unavailable)?);
    SellerClient::connect(config, chain, vendor, https).await
}
```

Set up `Config` from your deployment:

| Field | Value |
|---|---|
| `seller` (`tee_seller_client::Seller`) | Wallet address and key, verifier/release/Nitro contract addresses, deployment operator and order (or provider-returned machine address), complete desired model configuration, approved verifier WASM |
| `network` | Trusted network value used for the owner binding |
| `owner` | Owner signing key |
| `policy` | Trusted verification policy for the Miner release |
| `sandbox` | Approved Sandbox release identifying this seller's service, or `None` |
| `restore` | `None` for first binding; saved binding proof for reconnecting |
| `last_seq` | 0 for first binding; the last `Status::last_seq` you saved for reconnecting |
| `credentials` | For each provider endpoint, the key last given to `set_provider`, `None` after a revocation; empty for first binding |
| `on_bound` | Receives the binding proof right after a first binding; save it there, because a later step of `connect` can still fail |

`SellerClient::connect` takes the deployment configuration and three transport adapters. The
chain adapter reads and submits native operations, the chip vendor fetches attestation
collateral, and the operator API connects to the Miner.

For a new seller, use an empty JSON object for `seller.models`. On reconnect, use the complete intended model configuration and the original binding proof that `on_bound` or `status().await?.binding` gave. The client checks the machine's attestation and HTTPS identity before sending credentials. Keep the owner and wallet keys in your application's secret storage. Do not enable the test certificate feature in production.

Set the Wallet address with `NetworkChain::with_wallet`. The owner account, deployment nonce and Boosts migration flag determine the address. Anyone can submit Init. Only the owner account can install or clear the operational key. Use `vote_on_network CONFIG address OWNER NONCE fresh|migrate` to check the configured address and obtain the funding amount and owner call. After funding, use `init` with the same arguments, then have the owner execute the call.

The running seller pauses new sales and signing when authority changes. Check `Status::signing_status` and `Status::boosts_warning`. The sell command rereads the file. SDK applications call `SellerClient::refresh_wallet_key` with the current key bytes while keeping their binding and client.

The wallet key is the AVM SDK's key file, 64 hex digits, or its JSON form with `public` and `secret`. `tee_seller::network::read_key` reads both.

## Registration and its cost

The client keeps the Miner's collateral current while it runs, and the Miner registers and renews with it. For AMD SEV-SNP the client puts the original certificates in the Miner's configuration, so the seller wallet pays only `CALL_FEE` (0.01 SHELL) with each of the challenge and verify calls, plus network fees. For Intel TDX the client first stores a cache entry in the verifier contract with one `tee.prepare_collateral` call of 100 SHELL at each start and whenever the entry needs a refresh; while the wallet holds less, the client says so in its log and waits for funds.

The client repeats a failed chain read, and a request that the Miner or the chip vendor could not answer (no connection, HTTP 429 or 5xx), after a pause of 1 s that grows by 1 s with each failure in a row. A definitive refusal stops it; `Status::stopped` then gives the reason. Fix it and connect again before the registration expires.

## List providers and sell inference

The network example accepts `sell MODEL RATES SLOTS [CONTEXT]`. For token pricing, if the provider reports no context length, supply a positive token limit as the last argument, for example `sell my-model 1,2,3 4 8192`. Without either limit the model stays off the book and status reports `context`. A seller-supplied limit must fit the actual context when known.

Grant your provider credentials with `set_provider`. The client signs the canonical form of the endpoint: `https://`, the host in lower case, no default port and no trailing slash. `models()` lists discovered models with their readiness, context limits, qualification and provider capacity.

```rust,no_run
use tee_seller_client::sdk::{Error, Sale, SellOptions, SellerClient};
use zeroize::Zeroizing;

async fn sell(
    client: &SellerClient,
    endpoint: &str,
    api_key: Zeroizing<String>,
    model: &str,
    prices: [u64; 3],
    slots: u32,
) -> Result<Sale, Error> {
    let models = client.set_provider(endpoint, Some(api_key)).await?;
    if !models.iter().any(|entry| entry.model == model) {
        return Err(Error::Unavailable("model not discovered".into()));
    }
    client.sell(SellOptions {
        model: model.to_owned(),
        endpoint: endpoint.to_owned(),
        rates: prices.into(),
        slots,
        context_length: None,
    }).await
}
```

`rates` holds two cache times in seconds and one to three rows, each with `up_to`, the largest number of input tokens it is for, and five prices in SHELL base units per million tokens: input, cached input, short cache write, long cache write and output. The `up_to` of the last row is `None`: the offered context length. An array of three prices, `[input, cached, output]`, becomes one row whose write prices are the input price, without cache times. `slots` is the total requested concurrent sale capacity for this pair, not an increment. Choose it from the available qualified capacity. `context_length: None` uses the provider's limit.

Call `sell` again to change a pair's rates or slot cap. Repeat for other models and providers; rates are independent per pair. `sell` with 0 slots only stops new sales. `withdraw(model, endpoint).await` removes only that pair: the seller withdraws its offer and closes its open deals, and an answer certified before stays payable. When the miner may be gone, start with `SellerClient::connect_to_withdraw`: it returns `None` once the seller wallet has taken the offer down in the order book without the miner. Revoke a provider grant with `set_provider(endpoint, None).await`.

A wallet has one machine. The calls return `Identity` once the miner of this client is replaced: another miner answers at its address, the wallet's next order has its machine at the same IP address, or another miner of the wallet is registered. Call `finish_replacement().await` then: it takes the offers of the replaced miner down in the order books, unless another miner is registered, whose seller program does that. A request without an answer replaces no miner, however long the silence lasts.

A successful configuration is not proof that all requested slots are on sale. Inspect `Sale::accepted`, `Sale::applied`, `Sale::allocation` and `client.offers().await` to separate accepted settings from funded, orderable offers.

## Configure Sandbox rentals

Supply the approved Sandbox release in `Config::sandbox` and use an eligible profile. This configures an existing Service account via your wallet. Deploy that account first: `tee_seller::network::NetworkChain::deploy_service` does it once, with code that the network already has. Until then `configure_sandboxes` returns `Unavailable` and sends nothing.

```rust,no_run
use tee_seller_client::sdk::{Error, Profile, SandboxConfigure, SellerClient};

async fn configure(
    client: &SellerClient,
    profile: Profile,
    min_price_per_second: u128,
    slots: u64,
    enabled: bool,
) -> Result<SandboxConfigure, Error> {
    client.configure_sandboxes(SandboxConfigure {
        enabled,
        profile,
        min_price_per_second,
        slots,
    }).await
}
```

`Profile` specifies `vcpu`, `ram_mib` and `disk_mib`. Use a profile supported by the deployment. The minimum price is in SHELL base units per second. Set `enabled: false` to disable new rentals while existing paid rentals keep their intervals. `Status::sandbox` shows the latest observed Service configuration. A cancelled call stays under observation in the same client. Until the client has observed that the wallet executed the original send, a subsequent call reports `Unresolved` without submitting. An executed send without an answer does not block the next call: the Service gets the wallet's sends in nonce order, and each one sets the whole configuration. A Service configuration resolves the call only when it names the original wallet send's native nonce with the same configuration; a matching configuration without that nonce leaves the call unresolved. A native refusal identifies the original nonce. A fresh reader on reconnect can replay the visible native sends. The outcome of an earlier enqueue that never reached that history remains unknown.

`Status::sandbox_hosting_ready` is `None` with the current release Seller, which exposes no authenticated read for applied settings, provisioning, occupancy or cleanup. The local stand uses a hosting fixture. Rental history covers only orders the adapter can verify and follow through the existing event reader. An empty list means no order was observed. Missing delivery, close and refund fields are unknown. A refund event records the Order's native refund intent.

The deployment module returns a rental's refund directly to the seller's existing mining wallet. A pending purchase must be reconciled against its original order before another purchase of that rental.

## Mine NACKL and vote

Paid work of your Miner earns NACKL, and the NACKL locked in your wallet's Boosts votes on which providers earn it. Every call below that changes something is one signed send of the seller wallet; `propose` and `vote` make two. It returns after the contracts answered: with their result, or with `Refused` and the status code of the refusal. A call that costs more than the wallet holds is not sent and returns `Unavailable`.

```rust,no_run
use tee_seller_client::sdk::{Error, SellerClient};

/// Admits `endpoint` to the mining list with votes of `nackl` base units.
async fn admit(client: &SellerClient, endpoint: &str, nackl: u128) -> Result<u64, Error> {
    let mining = client.mining().await?;
    println!("level {}, {} NACKL locked", mining.level, mining.locked);
    client.propose(endpoint, true, nackl).await
}

/// Seven days later.
async fn close(client: &SellerClient, id: u64) -> Result<bool, Error> {
    let accepted = client.finalize_vote(id).await?;
    client.reclaim_votes(id).await?;
    Ok(accepted)
}
```

`mining()` only reads. It gives the Mamaboard level, the Boosts, the locked and the free NACKL, your votes and the claimable reward. Work counts now only if all three are true: `code_listed` (the network accepts the code of your Boosts), `rewards_set` (the network has reward parameters) and the entry of the endpoint in `endpoints` (the endpoint is on the mining list). Whether work counts never changes your SHELL payment.

All amounts are base units, 10^9 per SHELL or NACKL. The SHELL that a call attaches is a fixed constant of `tee-market-api`:

| Call | SHELL attached | Also takes |
|---|---|---|
| `buy_levels(levels, max_boosts)` | `BOOSTS_BUY_ATTACHMENT` | the catalog price in Boosts; above `max_boosts` it sends nothing |
| `claim_reward()` | `ROOT_CLAIM_FUNDING` per finished epoch, at most two; nothing without a reward | |
| `withdraw_nackl()` | `BOOSTS_ROUTE + BOOSTS_MEMBERSHIP_FUNDING` | the Mamaboard level |
| `propose(endpoint, admit, nackl)` | `provider_funding::PROPOSE_ATTACHMENT`; 1000 SHELL of it are the fee of the proposal and never come back | votes yes with `nackl`, held like a vote |
| `vote(id, yes, nackl)` | `BOOSTS_VOTE_FUNDING` | holds `nackl`, at least 1 NACKL, until `reclaim_votes` |
| `finalize_vote(id)` | `provider_funding::FINALIZE_FUNDING`; nothing if the result is there | |
| `reclaim_votes(id)` | `BOOSTS_VOTE_FUNDING` per side you voted | |
| the migration calls | none | `fund_migration` moves the given NACKL |

With each send the wallet also pays the network fees, `WALLET_CALL_COST` (8 SHELL), and the storage of its Boosts since the last send.

**Never repeat a paid call blindly.** After a time limit, an `Unresolved` or a restart the call may still run, up to 300 seconds after it was signed. First read `mining()` and `proposals()`: a second `vote` adds its NACKL to the first, a second `buy_levels` buys the next levels, and a second `fund_migration` deposits again.

`propose` guards its 1000 SHELL itself. Its first send, without SHELL, is a call that Boosts always refuses. The wallet's sends run in their order, so after that refusal each earlier one has reached Boosts or can never run, also one from before a restart. Then `propose` sends nothing in two cases:

- `Unresolved`: an earlier proposal has no answer yet, or an earlier call may still run. Call it again.
- `Invalid` with the id of a proposal: a vote on the same endpoint and action is open, whoever opened it. The network would take a second one, but one vote is enough: call `vote` with that id, or `finalize_vote` once its seven days are over.

This leaves one case that pays twice: another seller, or another program with the same wallet key, proposes the same in the moment between this check and the send. The seller in the Miner never proposes.

`vote` makes the same check first. While an earlier vote on the same proposal has no answer it returns `Unresolved` and sends no second one.

**When a call does not return.** The network has no answer for a send that the wallet itself refuses or that was lost on its way. So a call waits on if its message was lost before a node answered, or if the wallet can no longer pay it: another send took the money first, or the money does not cover the storage that its Boosts owes. Such a call returns `Refused` as soon as the wallet ran any later send, also one of the seller in the Miner. Some calls can wait on after the wallet ran them:

- `vote` and `reclaim_votes`: the proposal refused the call, and Boosts changed again before the client could read that.
- `finalize_vote`: the mining root refused what the proposal asked of it. No event shows that.
- `buy_levels`, `withdraw_nackl` and the migration calls: they find their answer by the block of its event, so they wait until the Block Manager serves that block.

A `propose` that paid comes back: when the mining root refuses it, the 1000 SHELL stay in your Boosts, and the client sees them there.

While a call waits, the other sends of the client wait too. Put your own time limit around it. After that the next call that sends returns `Unresolved` without sending until the wallet ran the earlier one or it is known that it never can. If the message was lost before a node answered and the wallet sends nothing else, this does not end: wait until the chain time is 300 seconds past the call, then connect a new client. A new client does not know the earlier call, so first read `mining()` and `proposals()`.

- **Levels.** Up to level 72 a call buys the next `levels` levels and cannot cross 72. Above it a call is one attempt at one level: a failed attempt keeps the price and lowers the level. `Levels` shows the level before and after.
- **Reward.** The work of an epoch of 1000 blocks can be claimed once the next epoch has ended. The network mints the reward into the lock, where it votes. If the network refuses the claim, the reward of its epochs is lost.
- **Votes.** A vote takes seven days of chain time (`MiningProposal::closes_at`). Then anyone may call `finalize_vote`. The proposal is accepted if yes is more than no and ten times yes is at least all NACKL locked on the network plus eight times no. So without votes against it needs 10% of all locked NACKL. An accepted vote changes the list with an event of the provider's own account, and work counts from the time of that event. `proposals()` lists every proposal with its votes and result, `mining_providers()` every admission.

### Bring NACKL from the earlier network

A wallet can import a Mamaboard level, Boosts and NACKL once, only if it was created for it. Fund the new wallet's address with `NetworkChain::wallet_init_funding()` SHELL and create the wallet with `NetworkChain::init_wallet(descriptor, &seed)` after setting `descriptor.migrate` to true. An existing wallet cannot switch. Then connect with this wallet and:

1. `check_migration_key()` if `mining().migration` is `AwaitingKey`; it is not needed otherwise. The Boosts keeps the first service key that it reads for good, and it takes only a record signed with that key.
2. `submit_migration_record(&record)` with the signed record of the migration service.
3. `fund_migration(nackl)` with the bridged NACKL of the wallet, in one part or more, before or after the record. It returns `true` once the import is active; then the NACKL is locked. It votes once the mining root has counted it, normally a few blocks later; until then `propose` and `vote` return `Unavailable`, send no vote, and can be called again.

Deposit at least the NACKL that the record requires. The import locks all NACKL that the Boosts then holds, also what is above it. It comes back only with `withdraw_nackl()`, which also sets the Mamaboard to level 0.

`cancel_migration()` ends an import that is not active yet for good; `withdraw_nackl()` then returns the deposit. Until the import is active or cancelled every other mining call is refused with status 1005.

## API at a glance

| Method | Result |
|---|---|
| `connect(config, chain, vendor, api).await` | Attest, bind or restore the Miner and start the client |
| `set_provider(endpoint, key).await` | Grant, replace or revoke a credential; discovered models |
| `models().await` | `Vec<ModelInfo>`: pairs, readiness, limits and qualification |
| `sell(options).await` | `Sale`: accepted/applied sequence and observed allocation |
| `withdraw(model, endpoint).await` | Remove a pair; `Sale` |
| `offers().await` | `Vec<OfferInfo>`: currently orderable offers |
| `configure_sandboxes(config).await` | Committed `SandboxConfigure` |
| `sandboxes()` | `Vec<Rental>`: verified funded orders, committed terms and observed lifecycle |
| `mining().await` | `Mining`: level, Boosts, NACKL, votes, reward and each condition of a reward |
| `buy_levels(levels, max_boosts).await` | `Levels`: the level before and after, the price and the Boosts left |
| `claim_reward().await` | The NACKL minted into the lock |
| `withdraw_nackl().await` | The locked NACKL returned to the wallet |
| `mining_providers().await` | `Vec<MiningProvider>`: every admission with the chain times of its start and its end |
| `propose(endpoint, admit, nackl).await` | The id of the new proposal |
| `proposals().await` | `Vec<MiningProposal>`: terms, votes and result |
| `vote(id, yes, nackl).await` | The vote is counted |
| `finalize_vote(id).await` | Whether the proposal was accepted |
| `reclaim_votes(id).await` | The NACKL back in the lock |
| `check_migration_key().await`, `submit_migration_record(&record).await`, `fund_migration(nackl).await`, `cancel_migration().await` | The one-time import; whether it is active |
| `status().await` | `Status`: binding, registration, wallet balance, request closures, capacity, Sandbox settings, rentals and why the client stopped |

`Allocation` reports requested, reserved, offered and active slots. `Status::available` is shared qualified capacity not reserved by any pair; it is a snapshot, not a promise. Unknown counts are `None`, not zero. `ModelInfo::slots` is the endpoint's qualified limit.

`Status::wallet_balance` is native SHELL from the existing authenticated account read. It is `None` when the account or read is unavailable. `Status::request_closures` contains the settlement reports observed in followed Books. Each `RequestClosure::amount` is the SHELL paid to the seller. `RequestClosure::commission` is the actual SHELL the Stream attached to the Book report, including an explicit `Some(0)` when zero was reported. Older reports without the field have `None`. `offers()` returns the authenticated Book terms, including context length and expiry, alongside the Miner's orderable slot count. It returns `Unavailable` while a positive count lacks matching standing terms. Adapters or deployments without those authenticated reads leave that evidence unavailable. These observations can arrive separately from the Miner's capacity snapshot.

Save the binding proof, your last complete intended model configuration and, after each `set_provider`, `Status::last_seq` for reconnecting. The host of a Miner can restart it from an older sealed state, which holds older credentials. Its `last_seq` is then lower than yours: connect again with the saved values, and `connect` sends `credentials` and the wallet key again. To a Miner that kept its state it sends neither. If `connect` fails after it began to send them, call `set_provider` again for each endpoint once it succeeds. Dropping `SellerClient` stops its local background task; it does not withdraw offers or close paid obligations.

Handle errors: `Invalid` means fix the inputs; `Identity` means the Miner did not match the expected trust or binding; `Unavailable` means a resource or connection is not ready; `Refused` is a definitive refusal; `Unresolved` means reconcile the earlier action before a dependent change. Never blindly resend a configuration or paid operation after an unknown outcome.

Complete programs show the SDK on a network: [`sell_on_network`](examples/sell_on_network.rs), [`vote_on_network`](examples/vote_on_network.rs) for the vote on the mining providers and, for the buyer, [`buy_on_network`](../tee-buyer/examples/buy_on_network.rs). [`rent_on_network`](../sandbox-client/examples/rent_on_network.rs) is the customer of a Sandbox rental. [`deploy/sandbox/README.md`](../../deploy/sandbox/README.md) lists the steps that come before the first rental.

See the [market rules](../../specs/TEE_Market.md) and [technical specification](../../specs/TEE_Miner_Technical_Specification.md) for the underlying contract and Miner behavior.

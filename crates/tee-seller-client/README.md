# DEX.DO Seller SDK

Use `tee_seller_client::sdk::SellerClient` to connect your Miner, set provider credentials, sell inference capacity and configure your Sandbox service. The SDK does not order new machines, create wallets or supply provider API keys.

## Install

Add these dependencies to your Rust application using the corresponding paths in a checkout of this repository:

```toml
[dependencies]
tee-seller-client = { path = "../teeminer/crates/tee-seller-client" }
tee-seller = { path = "../teeminer/crates/tee-seller" }
zeroize = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Use the Rust version in the [workspace manifest](../../Cargo.toml). The SDK runs inside a Tokio runtime.

## Connect

Prepare your deployment's trusted network configuration, seller wallet and its signing credentials, owner key, and approved Miner verification policy. Create `tee_seller::network::NetworkChain::new(settings, &books, &accounts, proof)` with the deployment's trusted settings and event proof verifier. A Miner must already have been ordered or deployed.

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
| `on_bound` | Receives the binding proof right after a first binding; save it there, because a later step of `connect` can still fail |

`SellerClient::connect` takes the deployment configuration and three transport adapters. The
chain adapter reads and submits native operations, the chip vendor fetches attestation
collateral, and the operator API connects to the Miner.

For a new seller, use an empty JSON object for `seller.models`. On reconnect, use the complete intended model configuration and the original binding proof that `on_bound` or `status().await?.binding` gave. The client checks the machine's attestation and HTTPS identity before sending credentials. Keep the owner and wallet keys in your application's secret storage. Do not enable the test certificate feature in production.

The wallet key is the AVM SDK's key file, 64 hex digits, or its JSON form with `public` and `secret`. `tee_seller::network::read_key` reads both.

## Registration and its cost

The client keeps the Miner's collateral current while it runs, and the Miner registers and renews with it. For AMD SEV-SNP the client puts the original certificates in the Miner's configuration, so the seller wallet pays only `CALL_FEE` (0.01 SHELL) with each of the challenge and verify calls, plus network fees. For Intel TDX the client first stores a cache entry in the verifier contract with one `tee.prepare_collateral` call of 100 SHELL at each start and whenever the entry needs a refresh; while the wallet holds less, the client says so in its log and waits for funds.

The client repeats a failed chain read, and a request that the Miner or the chip vendor could not answer (no connection, HTTP 429 or 5xx), after a pause of 1 s that grows by 1 s with each failure in a row. A definitive refusal stops it; `Status::stopped` then gives the reason. Fix it and connect again before the registration expires.

## List providers and sell inference

Grant your provider credentials with `set_provider`. Use a canonical supported endpoint. `models()` lists discovered models with their readiness, context limits, qualification and provider capacity.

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
        prices,
        slots,
        context_length: None,
    }).await
}
```

`prices` contains input, cached input and output prices, in that order, in SHELL base units per million tokens. `slots` is the total requested concurrent sale capacity for this pair, not an increment. Choose it from the available qualified capacity. `context_length: None` uses the provider's limit.

Call `sell` again to change a pair's prices or slot cap. Repeat for other models and providers; prices are independent per pair. `withdraw(model, endpoint).await` removes only that offer; existing deals retain their obligations. Revoke a provider grant with `set_provider(endpoint, None).await`.

A successful configuration is not proof that all requested slots are on sale. Inspect `Sale::accepted`, `Sale::applied`, `Sale::allocation` and `client.offers().await` to separate accepted settings from funded, orderable offers.

## Configure Sandbox rentals

Supply the approved Sandbox release in `Config::sandbox` and use an eligible profile. This configures an existing Service account via your wallet. Deploy that account first: `tee_seller::network::NetworkChain::deploy_service` does it once, with code that the network already has. Until then `configure_sandboxes` returns `Unavailable` and sends nothing.

```rust,no_run
use tee_seller_client::sdk::{Error, Profile, SandboxConfigure, SellerClient};

async fn configure(
    client: &SellerClient,
    profile: Profile,
    min_price_per_minute: u128,
    slots: u64,
    enabled: bool,
) -> Result<SandboxConfigure, Error> {
    client.configure_sandboxes(SandboxConfigure {
        enabled,
        profile,
        min_price_per_minute,
        slots,
    }).await
}
```

`Profile` specifies `vcpu`, `ram_mib` and `disk_mib`. Use a profile supported by the deployment. The minimum price is in SHELL base units per minute. Set `enabled: false` to disable new rentals while existing paid rentals keep their intervals. `Status::sandbox` shows the latest observed Service configuration. A cancelled call stays under observation in the same client. Until the client has observed that the wallet executed the original send, a subsequent call reports `Unresolved` without submitting. An executed send without an answer does not block the next call: the Service gets the wallet's sends in nonce order, and each one sets the whole configuration. A Service configuration resolves the call only when it names the original wallet send's native nonce with the same configuration; a matching configuration without that nonce leaves the call unresolved. A native refusal identifies the original nonce. A fresh reader on reconnect can replay the visible native sends. The outcome of an earlier enqueue that never reached that history remains unknown.

`Status::sandbox_hosting_ready` is `None` with the current release Seller, which exposes no authenticated read for applied settings, provisioning, occupancy or cleanup. The local stand uses a hosting fixture. Rental history covers only orders the adapter can verify and follow through the existing event reader. An empty list means no order was observed. Missing delivery, close and refund fields are unknown. A refund event records the Order's native refund intent.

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
| `status().await` | `Status`: binding, registration, wallet balance, request closures, capacity, Sandbox settings, rentals and why the client stopped |

`Allocation` reports requested, reserved, offered and active slots. `Status::available` is shared qualified capacity not reserved by any pair; it is a snapshot, not a promise. Unknown counts are `None`, not zero. `ModelInfo::slots` is the endpoint's qualified limit.

`Status::wallet_balance` is native SHELL from the existing authenticated account read. It is `None` when the account or read is unavailable. `Status::request_closures` contains the settlement reports observed in followed Books. Each `RequestClosure::amount` is the SHELL paid to the seller. `RequestClosure::commission` is the actual SHELL the Stream attached to the Book report, including an explicit `Some(0)` when zero was reported. Older reports without the field have `None`. `offers()` returns the authenticated Book terms, including context length and expiry, alongside the Miner's orderable slot count. It returns `Unavailable` while a positive count lacks matching standing terms. Adapters or deployments without those authenticated reads leave that evidence unavailable. These observations can arrive separately from the Miner's capacity snapshot.

Save the binding proof and your last complete intended model configuration for reconnecting. Dropping `SellerClient` stops its local background task; it does not withdraw offers or close paid obligations.

Handle errors: `Invalid` means fix the inputs; `Identity` means the Miner did not match the expected trust or binding; `Unavailable` means a resource or connection is not ready; `Refused` is a definitive refusal; `Unresolved` means reconcile the earlier action before a dependent change. Never blindly resend a configuration or paid operation after an unknown outcome.

Two complete programs show the SDK on a network: [`sell_on_network`](examples/sell_on_network.rs) and, for the buyer, [`buy_on_network`](../tee-buyer/examples/buy_on_network.rs). [`rent_on_network`](../sandbox-client/examples/rent_on_network.rs) is the customer of a Sandbox rental. [`deploy/sandbox/README.md`](../../deploy/sandbox/README.md) lists the steps that come before the first rental.

See the [market rules](../../specs/TEE_Market.md) and [technical specification](../../specs/TEE_Miner_Technical_Specification.md) for the underlying contract and Miner behavior.

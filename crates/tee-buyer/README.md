# DEX.DO Buyer SDK

Use `tee_buyer::sdk::Client` to buy inference, send OpenAI-compatible chat requests and manage purchased sessions. You can let the SDK choose a seller or pick an offer yourself.

## The ready program

[`buy_on_network`](examples/buy_on_network.rs) talks to a model from a terminal. It needs no code of yours, only a wallet and a JSON file. [Buy inference on Shellnet](../../shellnet/README.md#buy-inference) has every command for the test network, from the clone to the first answer.

| Field of the JSON file | Value |
|---|---|
| `network_dir` | The directory with the network's `network.json` and contract files. The one of Shellnet is [`shellnet/network`](../../shellnet/network) |
| `wallet_key` | The key file of your deployed and funded buyer wallet |
| `state` | A private directory that you keep |
| `key_dir` | A private directory on a memory-only filesystem, such as one under `/dev/shm` |

The program runs the AVM SDK's `avm-local-stand`: set `AVM_SDK` to the unpacked SDK, unless the network directory has it.

```sh
cargo build --locked --release -p tee-buyer --example buy_on_network
./target/release/examples/buy_on_network buyer.json offers "$MODEL"           # list the offers; spends nothing
./target/release/examples/buy_on_network buyer.json chat "$MODEL" 512         # answer each line that you type
./target/release/examples/buy_on_network buyer.json chat "$MODEL" 512 'Hello' # answer one prompt and end
./target/release/examples/buy_on_network buyer.json close "$MODEL"            # close the deal and print its costs
```

The answers go to the standard output as they arrive, everything else to the standard error. `512` is the limit of each answer in tokens. The end of the input or Ctrl-C ends `chat` and leaves its deal open.

**A deal stays open between requests and between starts.** The first prompt buys a deal, which takes a few blocks. Every later prompt uses it at once, also after a restart with the same `state`. No program has to close a deal after a request:

- The SDK chooses the seller, buys the deal and tops it up from your wallet while the program runs. If the seller cannot serve, it moves to another one and closes the old deal.
- A deal closes by itself `stream_idle_s` after its last funding, paid answer or refusal: 60 minutes at the starting value. You or its seller may close it then. Its unspent money returns to your wallet, and the next prompt buys a new deal.
- `close` ends it earlier. It waits until the deal has ended on the chain: `closing_s`, 20 minutes at the starting value, and a few blocks more. If you interrupt it, run it again.

**You see what happens to your money.** All amounts are SHELL base units, 1000000000 for one SHELL.

- `chat` tells each payment from your wallet into a deal and what comes back from an ended one. An order and each top-up also cost 10000000 for the Book, and the network's fees.
- `close` prints what each request cost and, for the whole deal, what went in, what came back and what was spent.
- If you stop `chat` while it buys a deal, its order may already be out. The next `chat` or `close` closes that deal, and its unspent money returns to your wallet. `close` also waits for such an order. If its deal could not start, the program claims the money back, and `close` waits until it is there.
- A message that the network does not confirm, for example because the node was not reached, can still run until 5 minutes after it was sent. The program sends no other order before that, so nothing is paid twice. Then the prompt goes to another seller. Without one it fails; type it again to order again. If the network refuses an order, the program names the network's error. If your wallet holds less than an order takes, the program says so and sends nothing.

A failed request is reported and not sent again; type the prompt again if you want to. `402 not_covered` means that the money of the deal does not cover the request yet; the running program tops the deal up. Only the deal survives a restart, not the text of the conversation.

Use a wallet with one `state` and one running program at a time. A second start on the same `state` is refused while the first one runs. A second `state` is no way around it: the SDK closes every open deal of the wallet whose keys are not in its `state`.

The rest of this page is about the library, for a program of your own. A deal that `chat` opens without a session behaves in the same way there.

## Install

Add these dependencies to your Rust application's `Cargo.toml`, using the corresponding paths in a checkout of this repository:

```toml
[dependencies]
tee-buyer = { path = "../teeminer/crates/tee-buyer" }
tee-seller = { path = "../teeminer/crates/tee-seller" }
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Use the Rust version in the [workspace manifest](../../Cargo.toml). The SDK runs inside a Tokio runtime.

## Connect

You need an existing, funded buyer wallet, its seed, and the trusted market and network settings for the deployment. Create `tee_seller::network::NetworkChain::new(settings, &books, &accounts, proof)` with the deployment's `Settings`, trusted event proof verifier and accounts to follow. Use the same wallet and persistent state directory when restarting.

```rust,no_run
use std::{path::PathBuf, sync::Arc};
use tee_buyer::sdk::Client;
use tee_seller::{k1::PackageIds, network::NetworkChain, Fees};

async fn connect(
    chain: Arc<NetworkChain>,
    wallet_seed: &[u8; 32],
    packages: PackageIds,
    gosh: [u8; 32],
    fees: Fees,
    state_dir: PathBuf,
) -> Client {
    Client::connect(chain, wallet_seed, packages, gosh, fees, state_dir).await
}
```

`connect` does not deploy or fund your wallet. `Client::start(transport, setup)` is the alternative for an application with its own implementation of `tee_buyer::Wallet`.

## Send a chat request

Pass a standard Chat Completions JSON body and the model's market identifier. With no explicit session, selection and funding are automatic.

```rust,no_run
use serde_json::json;
use tee_buyer::sdk::{Answer, Client, Error};

async fn chat(client: &Client, model: &str) -> Result<(), Error> {
    let (request, answer) = client.chat(json!({
        "model": model,
        "messages": [{"role": "user", "content": "Hello"}],
        "stream": false
    }), None).await?;

    if let Answer::Json(status, body) = answer {
        println!("Request {}: HTTP {} {}", request.n, status, body);
    }
    Ok(())
}
```

For streaming, set `"stream": true`. Match `Answer::Stream(mut stream)` and call `stream.chunk().await?` until it returns `None`. Feed the raw bytes to an SSE parser; a chunk is not necessarily a complete event or token. `Answer::Json(status, body)` can also contain a provider or application error, including for a streaming request.

## Pick an offer and buy

`client.offers(model).await` returns the verified orderable offers at block time `at`. An available read can return an empty list. If the read is unavailable, `available` is false and no offers are returned. Each offer includes its seller wallet, provider, prices, context limit, expiry and available deal slots. Listing offers does not spend money. An offer is a snapshot, not a reservation.

```rust,no_run
use tee_buyer::sdk::{Client, Error, Funding, OfferInfo, Selection, Session};

async fn buy(
    client: &Client,
    offer: OfferInfo,
    amount: u128,
) -> Result<Session, Error> {
    let model = offer.model.clone();
    client.buy(&model, Selection::Direct(Box::new(offer)), Funding::Manual(amount)).await
}
```

Choose the `OfferInfo` from the returned `Offers::offers` list, for example by seller, provider and price. Keep that value rather than constructing a new offer. A direct purchase refuses changed or unavailable terms; it never substitutes another offer.

For automatic selection, use `Selection::Auto` instead. For automatic funding, use `Funding::Auto`.

To limit which offers any listing or choice may use, set your own filter. It applies before ranking and has no fallback to an excluded offer:

```rust
use std::sync::Arc;
use tee_buyer::sdk::Client;

fn only_one_endpoint(client: &Client) {
    client.allow(Some(Arc::new(|_model, offer, _body| {
        tee_buyer::origin(&offer.provider) == Some("https://api.example.com")
    })));
}
```

`client.require_protected(true)` restricts choices to protected offers with a live qualification.

| Selection | Funding | Automatic seller change | Automatic top-up |
|---|---|---|---|
| Auto | Auto | Yes, under the market rules | Yes |
| Auto | Manual(amount) | No | No |
| Direct(offer) | Auto | No | Yes, on the selected deal |
| Direct(offer) | Manual(amount) | No | No |

Prices are input, cached input and output prices in SHELL base units per million tokens. Funding amounts are SHELL base units, not token prices. Manual funding is the exact deal amount before native effects; existing fees are separate. A below-minimum purchase returns `Error::Insufficient { minimum }`. It is not a wallet-wide spending limit.

## Use, fund and recover a session

```rust,no_run
use serde_json::json;
use tee_buyer::sdk::{Answer, Client, Error, Session};

async fn use_session(
    client: &Client,
    session: &Session,
    extra_funding: u128,
) -> Result<(), Error> {
    // Only for a manually funded session, when additional funding is wanted.
    client.fund(session, extra_funding).await?;

    let (_, answer) = client.chat(json!({
        "model": session.model(),
        "messages": [{"role": "user", "content": "Continue"}]
    }), Some(session)).await?;
    if let Answer::Json(status, body) = answer {
        println!("{status}: {body}");
    }
    Ok(())
}
```

Save the session's `id()` and `model()` in your application. Reconnect using the original wallet, network configuration and state directory; retrieve the handle with `client.session(id, model)`. Protect the state directory: it contains the deal keys and recovery data. Call `client.close(&session)` to stop using and close a deal. Closing initiates settlement; it is not confirmation of a refund. `client.shutdown()` (or dropping the client) stops the local client without requesting deal closure.

## API at a glance

The facade includes the nine market operations and also exposes transport initialization,
selection and protection controls, and session lookup.

| Method | Result |
|---|---|
| `connect(...)` / `start(transport, setup)` | Connect or restore a client |
| `wallet().await` | Wallet address and known balance, if available |
| `sort(Some(Sort::Price))` (or `Speed`, `Latency`); `sort(None)` | Automatic selection preference; reset to default with None (`tee_buyer::Sort`) |
| `allow(Some(filter))`; `allow(None)` | Your own offer filter (`tee_buyer::Allow`), applied before ranking |
| `require_protected(true)` | Choose only protected offers |
| `offers(model).await` | `Offers`, with `OfferInfo` entries |
| `buy(model, selection, funding).await` | `Session` |
| `chat(body, session).await` | `(Request, Answer)` |
| `fund(session, amount).await` | Add funds to a manual deal |
| `receipt(&request)` | Local protected inference evidence (`Receipt`), not payment status |
| `session(id, model)` | Look up a live or eligible automatic-purchase session handle |
| `close(session)` | Request deal closure |
| `view()` | `View`: the events of the client's last read of the chain |
| `news(trouble, block, say).await` | Tells each payment into a deal, what comes back from an ended one and each new reason why a message had no effect; it never ends |
| `shutdown()` | Stop the client, leaving deal state for recovery |

A `Request` identifies the original stream and request number. `Receipt` is `NotApplicable`, `Pending`, `Incomplete` or `Kept(bytes)` (verified package). Retain the request reference if you need protected inference evidence.

Handle errors deliberately: `NoOffer` or `Unavailable` means inspect the market again; `UnknownSession` or `Closed` means do not reuse that handle (a closed purchase stays closed, also after a restart); `Insufficient` reports the minimum; `Invalid` means fix the input; `Pending` means an earlier funding action is unresolved. `NoAnswer(Some(request))`, `Failed` and `Transport` are never proof that a submitted operation did not happen. After `Failed`, `NetworkChain::send_error()` gives the reason if the last message did not go out or the node refused it. Do not blindly retry paid operations. In manual mode, an uncovered chat request can return `402 not_covered`; decide explicitly whether to fund or stop.

See the [market rules](../../specs/TEE_Market.md) for purchase, funding and settlement semantics.

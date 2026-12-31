# DEX.DO Buyer SDK

Use `tee_buyer::sdk::Client` to buy inference, send OpenAI-compatible chat requests and manage purchased sessions. You can let the SDK choose a seller or pick an offer yourself.

## Deploy and activate a Wallet

For Shellnet use a deployed owner account that you control. The owner sends an internal call.
A fresh deployment needs a persistent nonce in hex. On a test network with an open minter run

```sh
bash shellnet/create_wallet.sh "$OWNER" "$NONCE" fresh "$WORK" --prepare
```

The program quotes the address and funding, then sends Init. It writes the Wallet address, stable ID
and owner call to `quote.json`. Submit `owner_call` through the owner account, using its destination,
method ID and body hex. Run the same command without `--prepare` to check the finalized operational
key. Set `wallet_address` to `address` and `wallet_key` to the path of `wallet.key`. Keep your
owner's credentials with the owner. For an isolated test owner the repository supplies
[the exchange multisig](../../contracts/test-support/exchange-multisig-avm/README.md).
The Rust example accepts the same owner, nonce and mode after the network directory and contracts
file, followed by a key path and funding in base units.

When the owner clears or replaces the key, `Client::signing_paused()` gives the reason. Replace the
key file with the active key to resume. Keep the same state directory across key changes.

## The ready program

[`buy_on_network`](examples/buy_on_network.rs) talks to a model from a terminal. It needs no code of yours, only a wallet and a JSON file. [Buy inference on Shellnet](../../shellnet/README.md#buy-inference) has every command for the test network, from the clone to the first answer.

| Field of the JSON file | Value |
|---|---|
| `network_dir` | The directory with the network's `network.json`. The one of Shellnet is [`shellnet/network`](../../shellnet/network) |
| `wallet_address` | Full deployed Wallet address, DApp and account in hex separated by a colon |
| `wallet_key` | Path to the current operational key file |
| `state` | A private directory that you keep |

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
- Automatic funding covers one million tokens at the offer's highest token price, plus commission and native costs. With no token prices the buyer brings the price of the requested units. You pay for actual usage. When free money cannot cover another request, the buyer restores the shortfall in the background. A parallel request can be refused before the money arrives.
- A deal in which no answer runs ends by itself 20 minutes after its seller's last message to it, such as a bill. Its seller then sends his last bill, or this client closes it. Its unspent money returns to your wallet, and the next prompt buys a new deal.
- `close` ends it earlier. The seller finishes the running answers and sends his last bill; with it the rest of the money returns at once. If the seller is silent for more than 20 minutes, `close` ends the deal itself. It prints what it waits for. If you interrupt it, run it again.

**You see what happens to your money.** Each amount is printed in SHELL and in its base units: 1000000000 units are one SHELL.

- `chat` tells each payment from your wallet into a deal and what comes back from an ended one. An order also costs 2.01 SHELL and each top-up 5.01 SHELL for the Book and its messages, and both cost the network's fees.
- `chat` prints the tokens of each answer as the provider reported them. If the seller's TEE signed other numbers, which are the ones that you pay, `chat` tells both.
- `close` prints what each request cost and, for the whole deal, all that you paid, with the calls of the Book, what came back and what was spent: for the answers with the market's commission, and for the network, which are the deal's creation, its storage and its messages. What a message leaves of its fees stays in the deal and comes back to you at the end, also from the seller's messages, so after several bills the network's part, and even the whole, can be below zero: more came back than you paid.
- `bill "$MODEL" STREAM` prints the same for one deal that has ended, also long ago or before a later deal of the same session. `STREAM` is the whole address of the deal. If the network does not give the whole history of a deal now, `close` and `bill` say so and name no costs.
- Each command prints the balance of your wallet, which also pays the network's fees of its own messages. `close` prints these fees for its own time, unless another deal moved money too.
- If you stop `chat` while it buys a deal, its order may already be out. The next `chat` or `close` closes that deal, and its unspent money returns to your wallet. `close` also waits for such an order. If its deal could not start, the program claims the money back, and `close` waits until it is there.
- A message that the network does not confirm, for example because the node was not reached, can still run until 5 minutes after it was sent. The program sends no other order before that, so nothing is paid twice. Then the prompt goes to another seller. Without one it fails; type it again to order again. If the network refuses an order, the program names the network's error. If your wallet holds less than an order takes with the network's fees and the wallet's own storage, the program tells both amounts and sends nothing. Send a little more than what is missing: the storage costs a bit more with each second.

The end of `close` after one short prompt, from the events of a local market run; the balances are left out:

```text
deal e345d944 has ended
  paid in all: 41.884248681 SHELL (41884248681 units)
    of it to the Book for the order and the top-ups: 7.02 SHELL (7020000000 units)
  came back: 23.172723587 SHELL (23172723587 units)
  spent: 18.711525094 SHELL (18711525094 units)
    for the answers with their commission: 0.000001822 SHELL (1822 units)
    for the network, less the unused fees that came back: 18.711523272 SHELL (18711523272 units)
```

A deal is named by the first 8 digits of its account; the events of the model's Book hold its whole address.

A failed request is reported and not sent again; type the prompt again if you want to. `402 not_covered` means that the money of the deal does not cover the request yet; the running program tops the deal up. `chat` with a `TEXT`, or at the end of the input, ends once the deal has the money that it needs then. Only the deal survives a restart, not the text of the conversation.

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

It runs on Linux (x86-64, arm64), macOS (arm64, x86-64) and Windows (x86-64), and needs no AVM SDK program. The build needs a C compiler: on macOS the Xcode Command Line Tools, on Windows the Visual Studio Build Tools and `git config --global core.longpaths true`. On Windows keep the state directory and the key file inside your user profile, which other users cannot read.

## Connect

Supply the deployed Wallet address and a path to the operational key. The owner can replace or clear the key. While signing is paused the client keeps reading the same Wallet and its deals. Replace the file with the active key to resume. Keep the same state directory across key changes.

```rust,no_run
use std::{path::PathBuf, sync::Arc};
use tee_buyer::sdk::Client;
use tee_seller::{k1::PackageIds, network::NetworkChain, Fees};

async fn connect(
    chain: Arc<NetworkChain>,
    key_file: PathBuf,
    address: [u8; 64],
    packages: PackageIds,
    gosh: [u8; 32],
    fees: Fees,
    state_dir: PathBuf,
) -> Result<Client, String> {
    Client::connect(chain, key_file, address, packages, gosh, fees, state_dir).await
}
```

`Client::open(&Config::read(path)?, models, true)` does all of this from the JSON file of the [ready program](#the-ready-program). With `false` the client only reads: it sends no message. `connect` does not deploy or fund your wallet. On a test network [`create_wallet_on_network`](examples/create_wallet_on_network.rs) does both ([Shellnet](../../shellnet/README.md#create-a-wallet-on-another-system)).

`Client::start(transport, setup)` is the alternative for an application with its own implementation of `tee_buyer::Wallet`. If yours is a wrapper around `tee_buyer::network::NetworkWallet`, for example to count your spending, forward every method of the trait, also those with a default:

| Method | Without it |
|---|---|
| `send_allocated`, `allocates`, `not_consumed` | An order that the end of your program interrupted and that opens no deal stays `Ordering` for ever |
| `shortfall` | A wallet that holds too little gives `Failed` instead of `NoFunds` |

## Send a chat request

Pass a standard Chat Completions JSON body and the model's market identifier. With no explicit session, selection and funding are automatic.

A program that speaks the Responses or the Messages format can use the [local chat APIs](../../clients/README.md), which translate both to `POST /v1/chat/completions`.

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

## Use a model that is no chat

`client.operation` sends the request of any operation that an offer of the model sells, for example `/responses`, `/completions`, `/embeddings`, `/rerank`, `/images/generations`, `/images/edits`, `/audio/speech` (with `"stream_format": "sse"` if the model is sold by tokens), `/audio/transcriptions` and `/audio/translations`. The body is the one that the provider documents, with the market identifier as its model. A model that is not sold by tokens has another Book for each pricing method: call `client.price_by(model, method)` first.

```rust,no_run
use tee_buyer::{sdk::{Answer, Client, Error}, Operation};

async fn picture(client: &Client, model: &str) -> Result<Vec<u8>, Error> {
    let body = serde_json::json!({"model": model, "prompt": "A red boat"});
    let (_request, answer) = client.operation(Operation {
        path: "/images/generations".into(),
        content_type: "application/json".into(),
        body: body.to_string().into_bytes(),
    }, None).await?;
    let mut whole = Vec::new();
    if let Answer::Stream(mut stream) = answer {
        while let Some(chunk) = stream.chunk().await? {
            whole.extend(chunk);
        }
    }
    Ok(whole)
}
```

An answer with status 200 comes as a stream, exactly as the provider sent it; `stream.content_type()` tells what it is. A form with a file has the content type `multipart/form-data` with its boundary.

## Read the tokens of a request

`client.usage(&request)?` returns the `usage` object that the provider sent with the answer of `request`, from the end of the answer on, also after a restart. It is `None` before the end, and if the provider sent none.

| Field of `Usage` | Value |
|---|---|
| `reported` | The object exactly as the provider sent it |
| `input` | Its `prompt_tokens` |
| `cached` | Its `prompt_tokens_details.cached_tokens` |
| `cache_write` | Its `prompt_tokens_details.cache_write_tokens` |
| `output` | Its `completion_tokens` |
| `certified` | `input`, `cached`, `output`, `write_short` and `write_long` of the request's `tee.request.closed` event, or `None` before that event |

- **0 is not "not reported".** `Some(0)` means that the provider reported 0, `None` that it did not report the number.
- `cached` and `cache_write` are parts of `input`. The total is `input + output`. The plain input is `input - cached - cache_write`, but only if both are reported and their sum is not above `input`; otherwise it is unknown.
- **The object is not a signed fact.** It is what the seller passed on. The seller's TEE signed the numbers of `certified`, and you pay for those. `usage.differs()` tells whether they are others, and `news` tells each such request. The certificate splits the cache writes: `write_short` + `write_long` is `cache_write`, or 0 if the provider does not report it.
- If your program drops an answer before its end, the SDK reads it to its end in the background and keeps its usage: the deal pays for the whole answer anyway. It stops when the connection breaks, the deal is over or the client shuts down. It does not do this for a request to a protected offer, whose package (`receipt`) holds the usage.
- **An answer that is cut off has no usage.** This also happens if your program crashes or ends, or its client shuts down, in the middle of the answer.
- The SDK keeps the usage beside the record of the deal and deletes both when the deal has ended. To keep it until you have stored it, [give the call your own ID](#account-for-every-request).

## Pick an offer and buy

`client.offers(model).await` returns the verified orderable offers at block time `at`. An available read can return an empty list. If the read is unavailable, `available` is false and no offers are returned. Each offer includes its seller wallet, provider, rates, expiry and available deal slots. Listing offers does not spend money. An offer is a snapshot, not a reservation. The first listing of a model may be the view that the client has already read; `at` is its block time.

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

`buy` uses the view that the client's background reading brought last; it waits for the next read only if the last one failed or is out of date. If the offer left the Book after that reading, the Book refuses the order, the order's money returns to the Wallet and `buy` returns `Error::Refused(1301)`.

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

`client.require_protected(true)` restricts choices to protected offers with a live qualification. The buyer checks each offer against the exact verifier code that the network selects, which it reads from the block that published it. When no Block Manager gives that block, `Settings::verifiers` can hold the code instead: `tee_seller::network::Start::open` takes it from `verifier.wasm` of a network directory.

| Selection | Funding | Automatic seller change | Automatic top-up |
|---|---|---|---|
| Auto | Auto | Yes, under the market rules | Yes |
| Auto | Manual(amount) | No | No |
| Direct(offer) | Auto | No | Yes, on the selected deal |
| Direct(offer) | Manual(amount) | No | No |

`rates` holds two cache times in seconds, 0 if the seller states none, and one to three rows, each with `up_to`, the largest number of input tokens it is for, and five prices in SHELL base units per million tokens: input, cached input, short cache write, long cache write and output. The input tokens of a request select one row, whose prices hold for all its tokens. The last row ends at the context limit, `rates.context_length()`. Funding amounts are SHELL base units, not token prices. Automatic funding uses the deposit described above. Manual funding is the exact deal amount before native effects; existing fees are separate. A below-minimum purchase returns `Error::Insufficient { minimum }`. It is not a wallet-wide spending limit.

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

## Account for every request

`client.chat_with_id(id, body, session).await` is `chat` with your own ID of the call, 1 to 256 bytes. The ID never leaves your computer. Before each request of the call goes out, the SDK writes a `Record` of it to the state directory: also before a request to another seller, and for a call that ends without an answer or is cancelled. A record stays after the end of its deal and until you acknowledge it, so **acknowledge every record, or the state directory grows for ever**. Requests without an ID have no record.

`client.records()?` lists all records, also those of an earlier process:

| Field of `Record` | Value |
|---|---|
| `id` | Your ID; the records with the same ID are the attempts of one call |
| `request` | The deal and the number of the request |
| `usage` | `Pending` while the answer can still come. Then `Kept(usage)`, the [`Usage`](#read-the-tokens-of-a-request), or `Lost`: the request was refused, its answer broke off or had no usage, or your program ended before it was on the disk |
| `certified` | `input`, `cached`, `output`, `write_short` and `write_long` of the request's `tee.request.closed` event, also if the usage is lost |
| `paid` | What your deal paid for the request with the commission, in SHELL base units; 0 for a refused request, and for one that was not billed when its deal ended; `None` while that is open, the chain is not read yet or a part of the deal's history is missing |

After a start, and then from time to time, take over what is settled. After a crash inside `buy` you have no handle, and the order can still open a deal. This function also tells whether it is safe to buy again:

```rust,no_run
use tee_buyer::sdk::{Client, Record, RecordedUsage, SessionState};

/// `store` writes a record to your database, which keeps one for each `request`. If it fails, the
/// record is not acknowledged, and the next call gives it again.
fn reconcile(
    client: &Client,
    mut store: impl FnMut(&Record) -> std::io::Result<()>,
) -> std::io::Result<bool> {
    for record in client.records()? {
        if record.usage != RecordedUsage::Pending && record.paid.is_some() {
            store(&record)?;
            // If the program ends here, the next call stores the record again.
            client.acknowledge(&record.request)?;
        }
    }
    let open = |state| matches!(state, SessionState::Unread | SessionState::Ordering);
    Ok(!client.sessions()?.into_iter().any(|(_, state)| open(state)))
}
```

`client.sessions()?` lists each session with an order or a deal that has not ended, with its handle and its state. `client.session_state(id, model)?` is the state of one session:

| `SessionState` | Meaning |
|---|---|
| `Unread` | The session has an order or a deal, and the client has not read the chain since its start |
| `Ordering` | An order has no outcome yet, or its deal is not ready |
| `Open { stream, rates, free }` | The deal takes calls; `free` is the money that no request without an outcome needs, by the last balance that the background read |
| `Closing { stream, rates }` | The deal takes no new call; the seller ends it with his last bill, and the unspent money returns |
| `Ended` | No order and no deal: ended, or never opened |

The order of a crashed or cancelled `buy` is `Ordering` until the chain shows its outcome: a deal, a refusal, or that its message expired, 300 seconds after it was made, and never ran. If the program had the ready deal before its end, the deal is `Open`, and you can use its handle. **A deal that became ready only after the end of the program, or after you cancelled `buy`, is always closed by the client**: it is `Closing`, and its money returns.

Only an order that v1.0.16 or an earlier version left without a deal at its end stays `Ordering` for ever: that version did not keep what its outcome can be read by. Its message cannot run any more 300 seconds after that program ended, so from then on this order is no reason not to buy again. To remove it, stop your program and delete its record: the file without an extension in the state directory whose JSON has the `id()` of that handle as `session` and `null` as `stream`.

## API at a glance

The facade includes the nine market operations and also exposes transport initialization,
selection and protection controls, and session lookup.

| Method | Result |
|---|---|
| `connect(...)` / `start(transport, setup)` | Connect or restore a client |
| `Config::read(path)`, `open(&config, models, spends).await` | `Opened`: the client, its `NetworkChain` and the block time, from the JSON file |
| `call(body, x_session_id).await` | `(Request, Answer)`, as `chat(body, None)`, in the session of the application's header `x-session-id` |
| `book(model)` | The address of the model's Book |
| `wallet().await` | Wallet address and known balance, if available |
| `sort(Some(Sort::Price))` (or `Speed`, `Latency`); `sort(None)` | Automatic selection preference; reset to default with None (`tee_buyer::Sort`) |
| `minimum_speed(Some(tokens_per_second))`; `minimum_speed(None)` | Put offers with a lower median speed behind the others, apart from the market's small recovery share; off by default |
| `typical_request(Some([input, cached, write_short, write_long, output]))?`; `typical_request(None)?` | The tokens of your typical request; `cached`, `write_short` and `write_long` are the parts of `input` that the provider reads from its cache and writes to it for the short and for the long time. At least one input token must be outside of these three and at least one output token is needed, else `Error::Invalid`. Offers are then compared by what exactly this request costs, and an offer whose context length cannot hold it is left out. By default they are compared by one typical request of the market with 88,000 input tokens, 80,000 of them from the cache, 5,000 written for the short and 1,000 for the long time, and 1,000 output tokens; it leaves no offer out. State your own when your requests look different, for example `[2_000, 0, 0, 0, 500]` for short questions |
| `allow(Some(filter))`; `allow(None)` | Your own offer filter (`tee_buyer::Allow`), applied before ranking |
| `require_protected(true)` | Choose only protected offers |
| `offers(model).await` | `Offers`, with `OfferInfo` entries |
| `OfferInfo::tokens_per_second`, `OfferInfo::first_token_ms` | Median speed and time to the first token (`Measured`: `median`, rounded down, and the number of `answers`) over the market's rank window, or None without a measured answer; from the Book's `tee.request.closed` events, whose numbers the seller's TEE signed |
| `buy(model, selection, funding).await` | `Session` |
| `chat(body, session).await` | `(Request, Answer)` |
| `chat_with_id(id, body, session).await` | As `chat`, with a [record](#account-for-every-request) of each request under your own ID |
| `records()`, `acknowledge(&request)` | The [records](#account-for-every-request) that you have not acknowledged; delete one |
| `sessions()`, `session_state(id, model)` | The [state](#account-for-every-request) of each session with an order or a deal, or of one session |
| `fund(session, amount).await` | Add funds to a manual deal |
| `receipt(&request)` | Local protected inference evidence (`Receipt`), not payment status |
| `usage(&request)` | [`Usage`](#read-the-tokens-of-a-request): the tokens that the provider reported and the certified ones, until the deal ends or, for a request with your ID, until `acknowledge` |
| `session(id, model)` | Look up a live or eligible automatic-purchase session handle |
| `close(session)` | Request deal closure |
| `view()` | `View`: the events of the client's last read of the chain |
| `news(trouble, block, say).await` | Tells each payment into a deal, what comes back from an ended one, each request whose certified tokens are others than the reported ones, each new reason why a message had no effect and, once, that the program must be updated; it never ends |
| `shell(units)`, `short(stream)` | The words of `news`, functions of `sdk`: an amount in SHELL and in its base units, the short name of a deal |
| `settle().await` | Wait until the deals have the top-ups that they need after your calls so far. The client tops up only while it runs, so a program that ends after one call awaits this before `shutdown()`; otherwise its deal is never topped up and its calls get `402 not_covered` |
| `shutdown()` | Stop the client, leaving deal state for recovery |

A `Request` identifies the original stream and request number. `Receipt` is `NotApplicable`, `Pending`, `Incomplete` or `Kept(bytes)` (verified package). Retain the request reference if you need protected inference evidence.

Handle errors deliberately: `NoOffer` or `Unavailable` means inspect the market again; `UnknownSession` or `Closed` means do not reuse that handle (a closed purchase stays closed, also after a restart); `Insufficient` reports the minimum; `NoFunds { needed, balance }` means that the wallet does not hold what the order, the funding or the order of a call takes with the network's fees and the wallet's storage until the end of the message, so nothing went out: fund the wallet and try again, with a little more than what is missing, because `needed` grows with each second; `Refused(status)` means that the Book refused the order, so no deal opened and its money returned to the Wallet: inspect the market again; `Outdated` means that the network has retired the miner release with which this SDK was published, so no order and no funding goes out: update the SDK (`sdk::UPDATE` has the words for your user), while your open deals still serve calls, close and return their money; `Invalid` means fix the input; `Pending` means an earlier funding action is unresolved. `NoAnswer(Some(request))`, `Failed` and `Transport` are never proof that a submitted operation did not happen. After `Failed`, `NetworkChain::send_error()` may give the reason: it keeps why the newest message handed to the AVM SDK, a background one included, had no effect. After `NoOffer` or an empty listing with `require_protected(true)`, `NetworkChain::verifier_error()` names the verifier code that the network directory lacks, without which no protected offer is taken. Do not blindly retry paid operations. In manual mode, an uncovered chat request can return `402 not_covered`; decide explicitly whether to fund or stop.

**Upgrade from v1.0.16:** `Error::NoFunds` and `Error::Refused` are new. A `match` over `Error` that names every variant and has no `_` arm does not compile until you add one for each. Until v1.0.16 both cases were `Failed`. `Error::Outdated` came after them.

See the [market rules](../../specs/TEE_Market.md) for purchase, funding and settlement semantics.

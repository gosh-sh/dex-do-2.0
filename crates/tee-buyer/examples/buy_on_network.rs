//! Buys inference from the sellers on a network:
//!
//! ```sh
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG offers MODEL
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG chat MODEL MAX_TOKENS [TEXT]
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG close MODEL
//! ```
//!
//! `offers` spends nothing. `chat` answers each line of the standard input, or only `TEXT`: the
//! answers go to the standard output as they arrive, everything else to the standard error. All
//! prompts, also those of later starts with the same `state`, use one open deal. The SDK chooses the
//! seller, buys the deal at the first prompt, tops it up while the program runs and moves to another
//! seller when it has to; the program tells each payment into a deal and what comes back. The end of
//! the input or Ctrl-C leaves the deal open; an unused deal closes by itself after its idle time. A
//! stop while the program buys a deal can leave an order behind, whose deal the next start closes.
//! `close` closes the deal at once, waits until it and such an order have ended and the money of a
//! deal that did not start is back, and prints what went in, what came back and what each request
//! cost.
//!
//! A start remembers its own conversation. Each byte of the messages counts as one token, and the
//! oldest prompts with their answers are dropped while the messages and `MAX_TOKENS` exceed the
//! smallest context of the offers listed at the start. A failed request is reported and never sent
//! again; its prompt leaves the conversation.
use ed25519_dalek::SigningKey;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;
use serde_json::{json, Value};
use tee_buyer::{
    events,
    network::NetworkWallet,
    sdk::{Answer, Client, Error, Offers, Setup, Stream},
};
use tee_market_api::BOOK_FEE;
use tee_seller::{
    k1,
    network::{read_key, NetworkChain, Start},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    /// The network directory: `network.json` with the contract files that the client reads. The AVM
    /// SDK's command and profile are in it too, or in the SDK's bundle that the variable `AVM_SDK`
    /// names.
    network_dir: PathBuf,
    /// The file of the buyer wallet's key. The wallet is deployed and holds SHELL.
    wallet_key: PathBuf,
    state: PathBuf,
    /// A directory on a memory-only filesystem, such as one under `/dev/shm`: the AVM SDK reads the
    /// wallet key from a file there during each call, and the client refuses a disk.
    key_dir: PathBuf,
}

const USAGE: &str =
    "usage: buy_on_network CONFIG offers MODEL | chat MODEL MAX_TOKENS [TEXT] | close MODEL";

/// W1: a message can run until 300 s after its nonce.
const UNCONFIRMED: &str =
    "an order that the network does not confirm is given up 5 minutes after it was sent";

/// What the Book reports of each request.
const REQUEST: [&str; 8] = [
    "n",
    "status",
    "code",
    "input",
    "cached",
    "output",
    "amount",
    "commission",
];

/// The extension of the record of a claim.
const CLAIM: &str = "reclaim";

/// The session of every call: with the same `state` it is the same open deal, also after a restart.
const SESSION: &str = "buy_on_network";

fn read(path: &PathBuf) -> Result<Zeroizing<Vec<u8>>, String> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// The `error` of a prompt with its reason, if the network took no message of the wallet.
pub fn failed(error: String, network: Option<String>) -> String {
    match network {
        Some(reason) => format!("{error}; the network took no message of the wallet: {reason}"),
        None => error,
    }
}

/// The pause after a read that failed for `reason`: 1 s, each further one in a row 1 s longer.
async fn pause(seconds: &mut u64, reason: Option<String>) {
    eprintln!("a read failed: {}", reason.as_deref().unwrap_or("no view"));
    *seconds += 1;
    tokio::time::sleep(Duration::from_secs(*seconds)).await;
}

/// The offers of `model`, again after a failed read.
async fn offers(client: &Client, chain: &NetworkChain, model: &str) -> Offers {
    let mut failed = 0;
    loop {
        let offers = client.offers(model).await;
        if offers.available {
            return offers;
        }
        pause(&mut failed, chain.view_error()).await;
    }
}

/// The conversation of one start.
pub struct Chat {
    pub model: String,
    pub max_tokens: u32,
    /// The tokens of a request and its answer together.
    pub context: usize,
    /// Each answered prompt with its answer.
    pub messages: Vec<Value>,
}

impl Chat {
    /// Sends one request and writes its answer to `out` as it arrives; returns its status line.
    pub async fn ask(
        &mut self,
        client: &Client,
        prompt: &str,
        out: &mut impl Write,
    ) -> Result<String, String> {
        self.messages
            .push(json!({"role": "user", "content": prompt}));
        let size = |messages: &[Value]| messages.iter().map(|m| m.to_string().len()).sum::<usize>();
        while self.messages.len() > 1
            && size(&self.messages) + self.max_tokens as usize > self.context
        {
            self.messages.drain(..2);
        }
        let answered = self.send(client, out).await;
        match answered {
            Ok((answer, status)) => {
                self.messages
                    .push(json!({"role": "assistant", "content": answer}));
                Ok(status)
            }
            Err(error) => {
                self.messages.pop();
                Err(error)
            }
        }
    }

    async fn send(
        &self,
        client: &Client,
        out: &mut impl Write,
    ) -> Result<(String, String), String> {
        let body = json!({
            "model": self.model,
            "session_id": SESSION,
            "messages": self.messages,
            "max_tokens": self.max_tokens,
            "stream": true,
        });
        let (request, answer) = client.chat(body, None).await.map_err(|error| match error {
            Error::NoAnswer(None) => "no seller could be used and no request went out".into(),
            Error::NoAnswer(Some(request)) => format!(
                "deal {}, request {}: no answer; its outcome is unknown",
                hex::encode(request.stream),
                request.n
            ),
            error => format!("no answer: {error:?}"),
        })?;
        let name = format!(
            "deal {}, request {}",
            hex::encode(request.stream),
            request.n
        );
        let mut stream = match answer {
            Answer::Stream(stream) => stream,
            Answer::Json(status, body) => return Err(format!("{name}: HTTP {status} {body}")),
        };
        let written = write_answer(&mut stream, out).await;
        writeln!(out).map_err(|error| error.to_string())?;
        let (answer, end) = written.map_err(|error| format!("{name}: {error}"))?;
        Ok((answer, format!("{name}: {end}")))
    }
}

/// Writes the text of `stream` as it arrives; returns the text, and why it ended with its usage.
async fn write_answer(
    stream: &mut Stream,
    out: &mut impl Write,
) -> Result<(String, String), String> {
    let (mut lines, mut answer) = (Vec::new(), String::new());
    let (mut finish, mut usage) = (Value::Null, Value::Null);
    while let Some(chunk) = stream
        .chunk()
        .await
        .map_err(|_| "the answer broke off".to_owned())?
    {
        lines.extend(chunk);
        // A chunk can end inside a line.
        let Some(end) = lines.iter().rposition(|byte| *byte == b'\n') else {
            continue;
        };
        for event in events(&lines[..end]) {
            if event["error"].is_object() {
                return Err(event.to_string());
            }
            let choice = &event["choices"][0];
            if let Some(text) = choice["delta"]["content"].as_str() {
                answer += text;
                out.write_all(text.as_bytes())
                    .and_then(|()| out.flush())
                    .map_err(|error| error.to_string())?;
            }
            for (seen, value) in [
                (&mut finish, &choice["finish_reason"]),
                (&mut usage, &event["usage"]),
            ] {
                if !value.is_null() {
                    *seen = value.clone();
                }
            }
        }
        lines.drain(..=end);
    }
    Ok((answer, format!("finish_reason {finish}, usage {usage}")))
}

/// The records of what the wallet still has in the session of `model`: a deal with its Stream, an
/// order whose outcome is not known yet without one, and the claim of the money of a deal that did
/// not start. The client keeps each in `state` until the chain has ended it.
pub type Deals = BTreeMap<PathBuf, Option<String>>;

pub fn deals(state: &Path, model: &str, book: &[u8; 64]) -> Result<Deals, String> {
    let mut deals = Deals::new();
    for file in fs::read_dir(state).map_err(|error| error.to_string())? {
        let path = file.map_err(|error| error.to_string())?.path();
        // The running client can remove a record at any time.
        let record = fs::read(&path).ok();
        let record = record.and_then(|record| serde_json::from_slice::<Value>(&record).ok());
        let Some(record) = record else { continue };
        let ending = path
            .extension()
            .is_some_and(|name| name == "close" || name == CLAIM);
        if ending {
            // A claim that the Book refused for good has ended.
            if record["book"] == hex::encode(book) && record["refusal"].is_null() {
                let stream = path.file_stem().unwrap_or_default();
                let stream = stream.to_string_lossy().into_owned();
                deals.insert(path, Some(stream));
            }
        } else if record["session"] == SESSION && record["model"] == model {
            deals.insert(path, record["stream"].as_str().map(str::to_owned));
        }
    }
    Ok(deals)
}

/// The `deals`, and each deal that did not start and whose money is not back: the client records its
/// claim only when it sends it, after the record of the deal is gone.
pub fn open_deals(
    client: &Client,
    state: &Path,
    model: &str,
    book: &[u8; 64],
) -> Result<Deals, String> {
    let mut open = deals(state, model, book)?;
    for stream in client.unreturned(model).iter().map(hex::encode) {
        let claim = state.join(&stream).with_extension(CLAIM);
        open.insert(claim, Some(stream));
    }
    Ok(open)
}

/// Closes the session of `model` and waits until all that is `open` has ended, also an order without
/// an outcome yet, the deal that it opens and the claim of the money of a deal that did not start;
/// returns the Streams of the ended deals.
pub async fn close(
    client: &Client,
    state: &Path,
    model: &str,
    book: &[u8; 64],
    mut open: Deals,
    block: Duration,
) -> Result<BTreeSet<String>, String> {
    let (mut streams, mut ordered) = (BTreeSet::new(), false);
    while !open.is_empty() {
        for (path, stream) in &open {
            let Some(stream) = stream else { continue };
            if !streams.insert(stream.clone()) {
                continue;
            }
            match path.extension().is_some_and(|name| name == CLAIM) {
                true => println!("deal {stream} did not start: waiting until its money is back"),
                false => {
                    println!("closing deal {stream}: waiting until its closing time has passed")
                }
            }
        }
        if streams.is_empty() && !ordered {
            ordered = true;
            println!("waiting for the outcome of an order; {UNCONFIRMED}");
        }
        // The client gives the session once it has read the chain; a deal can also be closing already.
        if let Some(session) = client.session(SESSION, model) {
            client.close(&session).ok();
        }
        tokio::time::sleep(block).await;
        open = open_deals(client, state, model, book)?;
    }
    Ok(streams)
}

/// A field of an event; the chain link gives an amount of money as a decimal string.
fn field(data: &Value, name: &str) -> String {
    let value = &data[name];
    value.as_str().map_or(value.to_string(), str::to_owned)
}

/// The lines of the standard input that are not empty, or only `text`. The input has its own thread:
/// a pending read of the terminal must not hold the end of the program.
fn prompts(text: Option<String>) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (send, prompts) = tokio::sync::mpsc::unbounded_channel();
    match text {
        Some(text) => {
            send.send(text).ok();
        }
        None => {
            std::thread::spawn(move || {
                let lines = std::io::stdin().lines().map_while(Result::ok);
                for line in lines.filter(|line| !line.trim().is_empty()) {
                    if send.send(line).is_err() {
                        break;
                    }
                }
            });
        }
    }
    prompts
}

fn show(listed: &Offers) {
    for offer in &listed.offers {
        println!(
            "{}: prices {:?}, context {}, slots {}, expires {}, seller {}",
            offer.provider,
            offer.prices,
            offer.context_length,
            offer.slots,
            offer.expires_at,
            hex::encode(&offer.seller_wallet[32..])
        );
    }
}

/// What an ended deal cost: each request, and the money that went in, came back and was spent.
pub async fn paid(
    client: &Client,
    (wallet, book): ([u8; 64], [u8; 64]),
    stream: &str,
    block: Duration,
) -> String {
    let mut account = [0; 64];
    if hex::decode_to_slice(stream, &mut account).is_err() {
        return format!("deal {stream}: an invalid record");
    }
    let mut told = false;
    let (view, back) = loop {
        let view = client.view();
        // S5: the execution that ends the deal also reports to the wallet what it sent back.
        let ended = view.newest(wallet, "tee.deal.ended", |data| data["stream"] == stream);
        if let Some(back) = ended.map(|ended| field(&ended.data, "refunded")) {
            break (view, back.parse().unwrap_or(0));
        }
        let mut events = view.of_deal(book, account);
        if events.any(|event| event.name == "tee.stream.reclaimed") {
            return format!("deal {stream} did not start; its money is back in the wallet");
        }
        // `close` has waited for the claim.
        let mut events = view.of_deal(book, account);
        if events.any(|event| event.name == "tee.stream.failed") {
            return format!("deal {stream} did not start; the Book refused the claim of its money");
        }
        if !told {
            told = true;
            println!("waiting for the report of what came back to the wallet");
        }
        tokio::time::sleep(block).await;
    };
    let (mut costs, mut money, mut fees) = (String::new(), 0u128, 0);
    for event in view.of_deal(book, account) {
        if event.name == "tee.stream.funded" {
            money += field(&event.data, "amount").parse().unwrap_or(0);
            fees += BOOK_FEE;
        }
        if event.name == "tee.request.closed" {
            for name in REQUEST {
                costs += &format!("{name} {}, ", field(&event.data, name));
            }
            costs += "in SHELL base units\n";
        }
    }
    costs
        + &format!(
            "deal {stream}: {money} SHELL base units went in, {back} came back, {} were spent; \
             its payments also cost {fees} for the Book and the network's fees",
            money.saturating_sub(back)
        )
}

enum Command {
    Offers,
    Chat(u32, Option<String>),
    Close,
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [config, command, model, rest @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let command = match (command.as_str(), rest) {
        ("offers", []) => Command::Offers,
        ("close", []) => Command::Close,
        ("chat", [max_tokens, text @ ..]) if text.len() < 2 => {
            let max_tokens = max_tokens.parse().map_err(|_| "invalid MAX_TOKENS")?;
            Command::Chat(max_tokens, text.first().cloned())
        }
        _ => return Err(USAGE.into()),
    };
    let inputs: Inputs =
        serde_json::from_slice(&read(&config.into())?).map_err(|error| error.to_string())?;
    let network = &inputs.network_dir;
    for directory in [&inputs.state, &inputs.key_dir] {
        fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    }
    // C8: two programs on one `state` would give the same request number twice.
    let running = fs::File::create(inputs.state.join("running.lock"));
    let running = running.map_err(|error| error.to_string())?;
    if running.try_lock().is_err() {
        let state = inputs.state.display();
        return Err(format!("another running program uses the state {state}"));
    }
    let start = if network.join("avm-local-stand").exists() {
        Start::open(network, &inputs.key_dir)?
    } else {
        let sdk = std::env::var_os("AVM_SDK");
        let sdk = PathBuf::from(sdk.ok_or("set AVM_SDK to the unpacked AVM SDK bundle")?);
        Start::with_sdk(network, &sdk, &inputs.key_dir)?
    };
    let (gosh, packages) = (start.settings.gosh, start.settings.packages);
    let block = Duration::from_millis(start.settings.block_production_ms);
    let book = k1::book(&packages, &gosh, model);
    // What `close` waits for, before the client drops the deals that have ended meanwhile.
    let mut open = deals(&inputs.state, model, &book)?;
    // The first view reads the Book of the model with the wallet.
    let chain = Arc::new(NetworkChain::new(
        start.settings,
        &[book],
        &[],
        start.proof,
    )?);
    let seed = read_key(&inputs.wallet_key)?;
    let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let wallet = k1::wallet(&packages, &gosh, &key);
    let transport = NetworkWallet::new(chain.clone(), &seed, wallet);
    if matches!(command, Command::Offers) {
        // Without the key nothing is sent, not even the top-up of an open deal.
        transport.close();
    }
    let setup = Setup {
        address: wallet,
        parameters: k1::parameters(&packages, &gosh),
        packages,
        gosh,
        fees: start.fees,
        disk: inputs.state.clone(),
    };
    let client = Client::start(Arc::new(transport), setup).await;
    // Only the chain names a deal that did not start, and the first read can fail.
    let mut seconds = 0;
    while matches!(command, Command::Close) && client.view().now == 0 {
        pause(&mut seconds, chain.view_error()).await;
    }
    open.extend(open_deals(&client, &inputs.state, model, &book)?);
    if matches!(command, Command::Close) && open.is_empty() {
        println!("no open deal and no order of {model}");
        return Ok(());
    }

    let trouble = || chain.send_error().or_else(|| chain.view_error());
    let news = client.news(trouble, block, |line| eprintln!("{line}"));
    let before = client.wallet().await.1;
    eprintln!(
        "wallet {}:{}, balance {before:?}",
        hex::encode(&wallet[..32]),
        hex::encode(&wallet[32..])
    );
    if matches!(command, Command::Close) {
        let closed = async {
            let closed = close(&client, &inputs.state, model, &book, open, block).await?;
            if closed.is_empty() {
                println!("the order opened no deal");
            }
            for stream in closed {
                println!("{}", paid(&client, (wallet, book), &stream, block).await);
            }
            let after = client.wallet().await.1;
            println!("wallet balance {before:?} before the close, {after:?} after it");
            Ok(())
        };
        return tokio::select! {
            closed = closed => closed,
            () = news => Ok(()),
        };
    }

    let listed = offers(&client, &chain, model).await;
    eprintln!("{} offers of {model} at {}", listed.offers.len(), listed.at);
    let Command::Chat(max_tokens, text) = command else {
        show(&listed);
        return Ok(());
    };

    let contexts = listed.offers.iter().map(|offer| offer.context_length);
    let mut chat = Chat {
        model: model.clone(),
        max_tokens,
        context: contexts.min().unwrap_or(u32::MAX) as usize,
        messages: Vec::new(),
    };
    let once = text.is_some();
    let mut prompts = prompts(text);
    let talk = async {
        while let Some(prompt) = prompts.recv().await {
            if client.session(SESSION, model).is_none() {
                eprintln!("no open deal: this prompt buys one in a few blocks; {UNCONFIRMED}");
            }
            match chat.ask(&client, &prompt, &mut std::io::stdout()).await {
                Ok(status) => eprintln!("{status}"),
                Err(error) => {
                    let error = failed(error, chain.send_error());
                    if once {
                        return Err(error);
                    }
                    eprintln!("{error}");
                }
            }
        }
        Ok(())
    };
    let ended = tokio::select! {
        ended = talk => ended,
        () = news => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    client.shutdown();
    ended
}

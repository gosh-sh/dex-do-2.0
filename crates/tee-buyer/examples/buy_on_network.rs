//! Buys inference from the sellers on a network:
//!
//! ```sh
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG offers MODEL
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG chat MODEL MAX_TOKENS [TEXT]
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG close MODEL
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG bill MODEL STREAM
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG update CONTRACTS
//! ```
//!
//! `offers` spends nothing. `chat` answers each line of the standard input, or only `TEXT`: the
//! answers go to the standard output as they arrive, everything else to the standard error. All
//! prompts, also those of later starts with the same `state`, use one open deal. The SDK chooses the
//! seller, buys the deal at the first prompt, tops it up while the program runs and moves to another
//! seller when it has to; the program tells each payment into a deal and what comes back. The end of
//! the input, which waits for a top-up that the deal needs, or Ctrl-C leaves the deal open; an unused
//! deal closes by itself after 20 minutes. A stop while the program buys a deal can leave an order behind, whose deal the next start closes.
//! `close` closes the deal at once, tells until when it waits, and waits until it and such an order
//! have ended and the money of a deal that did not start is back. Then it prints what was paid, what
//! came back, and what the answers, the network and the wallet's messages cost. `bill` prints the same
//! for one deal that has ended, also long ago; `STREAM` is its whole address. `update` moves
//! the wallet and its Boosts to the version that the market uses now, which the contracts file
//! `CONTRACTS` of that release lists.
//!
//! A start remembers its own conversation. Each byte of the messages counts as one token, and the
//! oldest prompts with their answers are dropped while the messages and `MAX_TOKENS` exceed the
//! smallest context of the offers listed at the start. A failed request is reported and never sent
//! again; its prompt leaves the conversation.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{json, Value};
use tee_buyer::{
    events, opened_terms,
    sdk::{
        funding, funding_cost, shell, short, Answer, Client, Config, Error, Offers, Opened, Stream,
        UPDATE,
    },
    View,
};
use tee_miner_provider_api::prices::{kind, PriceList as _};
use tee_seller::{
    k1,
    network::{NetworkChain, Start, INCOMPLETE},
    Event,
};

const USAGE: &str = "usage: buy_on_network CONFIG offers MODEL | \
    chat MODEL MAX_TOKENS [TEXT] | close MODEL | bill MODEL STREAM | update CONTRACTS";

/// W1: a message can run until 300 s after its nonce.
const UNCONFIRMED: &str =
    "an order that the network does not confirm is given up 5 minutes after it was sent";

/// The extension of the record of a claim.
const CLAIM: &str = "reclaim";

/// The session of every call: with the same `state` it is the same open deal, also after a restart.
const SESSION: &str = "buy_on_network";

fn balance(units: Option<u128>) -> String {
    units.map_or("unknown".into(), shell)
}

/// A time of the chain on the local clock.
pub fn clock(unix: u64) -> String {
    let time = i64::try_from(unix).ok();
    let time = time.and_then(|unix| chrono::DateTime::from_timestamp(unix, 0));
    time.map_or(unix.to_string(), |time| {
        let time = time.with_timezone(&chrono::Local);
        time.format("%Y-%m-%d %H:%M:%S").to_string()
    })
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

/// The wallet and its balance, read again after a failed read: an open deal shows that it exists.
async fn wallet(client: &Client, chain: &NetworkChain) -> ([u8; 64], u128) {
    let mut failed = 0;
    loop {
        if let (wallet, Some(balance)) = client.wallet().await {
            return (wallet, balance);
        }
        pause(&mut failed, chain.view_error()).await;
    }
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
                short(&hex::encode(request.stream)),
                request.n
            ),
            Error::Outdated => UPDATE.into(),
            error => format!("no answer: {error:?}"),
        })?;
        let name = format!(
            "deal {}, request {}",
            short(&hex::encode(request.stream)),
            request.n
        );
        let mut stream = match answer {
            Answer::Stream(stream) => stream,
            Answer::Json(status, body) => return Err(format!("{name}: HTTP {status} {body}")),
        };
        let written = write_answer(&mut stream, out).await;
        writeln!(out).map_err(|error| error.to_string())?;
        let (answer, finish) = written.map_err(|error| format!("{name}: {error}"))?;
        let used = match client.usage(&request) {
            Ok(Some(usage)) => usage.to_string(),
            Ok(None) => "the provider reported no tokens".into(),
            Err(error) => error.to_string(),
        };
        Ok((answer, format!("{name}: {used}, finish_reason {finish}")))
    }
}

/// The certified tokens of a request.
fn tokens([input, cached, output]: [u128; 3]) -> String {
    format!("{input} input tokens ({cached} cached), {output} output tokens")
}

/// Writes the text of `stream` as it arrives; returns the text and why it ended.
async fn write_answer(
    stream: &mut Stream,
    out: &mut impl Write,
) -> Result<(String, String), String> {
    let (mut lines, mut answer) = (Vec::new(), String::new());
    let mut finish = "unknown".to_owned();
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
            let text = tee_buyer::text(&choice["delta"]);
            if !text.is_empty() {
                answer += &text;
                out.write_all(text.as_bytes())
                    .and_then(|()| out.flush())
                    .map_err(|error| error.to_string())?;
            }
            if let Some(reason) = choice["finish_reason"].as_str() {
                finish = reason.into();
            }
        }
        lines.drain(..=end);
    }
    Ok((answer, finish))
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

/// What `close` waits for: the outcome of an order without a `stream` yet, the money of a deal that
/// did not start, or the end of a deal, S5: its seller's last bill.
pub fn waiting(view: &View, stream: Option<&str>, claim: bool) -> String {
    let Some(stream) = stream else {
        return format!("waiting for the outcome of an order; {UNCONFIRMED}");
    };
    let deal = short(stream);
    if claim {
        return format!("deal {deal} did not start: waiting until its money is back");
    }
    let of = |event: &&Event| hex::encode(event.source) == stream;
    let mut events = view.events.iter().filter(of);
    if events.any(|event| event.name == "tee.stream.closing") {
        format!("deal {deal}: waiting for the last bill of its seller")
    } else {
        format!("closing deal {deal}")
    }
}

/// What `close` waits for of all that is `open`. The record of an order without a `stream` stays until
/// its deal has ended, so it is not told once `book` has opened a deal with its key.
pub fn waits(view: &View, book: &[u8; 64], open: &Deals) -> Vec<String> {
    let events = view.events.iter().filter(|event| event.source == *book);
    let opened = events.filter_map(|event| opened_terms(*book, event));
    let opened: BTreeSet<_> = opened.map(|terms| hex::encode(&terms[192..224])).collect();
    let resolved = |path: &Path| {
        let key = path.file_name().unwrap_or_default().to_str();
        key.is_some_and(|key| opened.contains(key))
    };
    let open = open
        .iter()
        .filter(|(path, stream)| stream.is_some() || !resolved(path));
    let lines = open.map(|(path, stream)| {
        let claim = path.extension().is_some_and(|name| name == CLAIM);
        waiting(view, stream.as_deref(), claim)
    });
    lines.collect()
}

/// Closes the session of `model` and waits until all that is `open` has ended, also an order without
/// an outcome yet, the deal that it opens and the claim of the money of a deal that did not start;
/// tells each minute what it waits for; returns the Streams of the ended deals.
pub async fn close(
    client: &Client,
    state: &Path,
    model: &str,
    book: &[u8; 64],
    mut open: Deals,
    block: Duration,
) -> Result<BTreeSet<String>, String> {
    let (mut streams, mut told) = (BTreeSet::new(), BTreeSet::new());
    while !open.is_empty() {
        let view = client.view();
        streams.extend(open.values().flatten().cloned());
        for line in waits(&view, book, &open) {
            if told.insert(line.clone()) {
                println!("{line}");
            }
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
            "{}
  prices of 1000000 units:",
            offer.provider
        );
        for line in &offer.rates.lines {
            let name = kind::NAMES[usize::from(line.kind)];
            let (size, variant) = (line.size, line.variant);
            print!("    {name}: {}", shell(line.price.into()));
            if (size, variant) != (0, 0) {
                print!(", size {size}, variant {variant}");
            }
            match line.up_to {
                u32::MAX => println!(),
                up_to => println!(", up to {up_to} input tokens"),
            }
        }
        println!(
            "  context {} tokens, free deals {}, valid until {}, seller {}",
            offer.rates.context_length(),
            offer.slots,
            clock(offer.expires_at),
            hex::encode(&offer.seller_wallet[32..])
        );
    }
}

/// T 12.3: the outcome of a request.
fn outcome(status: u128) -> &'static str {
    match status {
        1 => "answered",
        3 => "refused, the seller was busy",
        4 => "refused before the answer",
        5 => "broken off in the answer",
        6 => "answered with an unreadable tool call",
        _ => "of an unknown outcome",
    }
}

/// The network's fees of the wallet's messages between its balances `before`, read right after the
/// block time `since`, and `after`: what the money that came back does not explain. None when a deal
/// got money meanwhile, or when `after` does not hold all that came back yet.
pub fn message_fees(view: &View, since: u64, [before, after]: [u128; 2]) -> Option<u128> {
    let new = |name| {
        let new = move |e: &&Event| since > 0 && e.block_time > since && e.name == name;
        view.events.iter().filter(new)
    };
    let back = new("tee.deal.ended").map(|event| field(&event.data, "refunded").parse().ok());
    let back: Vec<u128> = back.collect::<Option<_>>()?;
    let fees = (before + back.iter().sum::<u128>()).checked_sub(after)?;
    (new("tee.stream.funded").next().is_none() && fees < *back.iter().min()?).then_some(fees)
}

/// The lines of what an ended deal cost: the buyer paid `paid`, of it `book` for the calls of the Book, `back` came
/// back and the bills name `answers`. A call leaves the rest of its fees in the deal, also a call of the seller, and the
/// end of the deal gives it to the buyer, so what the network cost him can be below zero.
pub fn totals(paid: u128, book: u128, back: u128, answers: u128) -> String {
    let less = |from: u128, part: u128| match from.checked_sub(part) {
        Some(rest) => shell(rest),
        None => format!("-{}", shell(part - from).replace('(', "(-")),
    };
    [
        ("paid in all", shell(paid)),
        (
            "  of it to the Book for the order and the top-ups",
            shell(book),
        ),
        ("came back", shell(back)),
        ("spent", less(paid, back)),
        ("  for the answers with their commission", shell(answers)),
        (
            "  for the network, less the unused fees that came back",
            less(paid, back + answers),
        ),
    ]
    .map(|(name, amount)| format!("\n  {name}: {amount}"))
    .concat()
}

/// What an ended deal cost: each request, what the buyer paid, what came back, and what the rest was
/// spent for.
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
    let deal = short(stream);
    let incomplete = || {
        format!(
            "deal {deal}: settlement history incomplete, so its costs are not known; \
             ask again later: bill MODEL {stream}"
        )
    };
    let mut told = false;
    let (view, back, money) = loop {
        let view = client.view();
        // S5: the execution that ends the deal also reports to the wallet what it sent back.
        let ended = view.newest(wallet, "tee.deal.ended", |data| data["stream"] == stream);
        let money = view.of_deal(book, account).try_fold(0, |sum, event| {
            Some(match event.name.as_str() {
                "tee.stream.funded" => sum + funding(&view, event)?,
                _ => sum,
            })
        });
        let back = ended.map(|ended| field(&ended.data, "refunded"));
        // B6: the Book has told every bill of the deal before its end.
        let closed = view.newest(book, "tee.stream.ended", |data| data["stream"] == stream);
        if closed.is_some_and(|closed| closed.data[INCOMPLETE] == true) {
            return incomplete();
        }
        let back = back.filter(|_| closed.is_some());
        if let Some((back, money)) = back.zip(money) {
            let back = back.parse().unwrap_or(0);
            break (view, back, money);
        }
        let mut events = view.of_deal(book, account);
        if events.any(|event| event.name == "tee.stream.reclaimed") {
            return format!("deal {deal} did not start; its money is back in the wallet");
        }
        // `close` has waited for the claim.
        let mut events = view.of_deal(book, account);
        if events.any(|event| event.name == "tee.stream.failed") {
            return format!("deal {deal} did not start; the Book refused the claim of its money");
        }
        if !told {
            told = true;
            println!("waiting for the report of what came back to the wallet");
        }
        tokio::time::sleep(block).await;
    };
    let (mut told, mut fees, mut requests) = (String::new(), 0, 0u128);
    for event in view.of_deal(book, account) {
        let number = |name: &str| field(&event.data, name).parse::<u128>().unwrap_or(0);
        if event.name == "tee.stream.funded" {
            fees += funding_cost(&view, event);
        }
        if event.name == "tee.request.closed" {
            if !event.data["n"].is_u64() {
                return incomplete();
            }
            let (amount, commission) = (number("amount"), number("commission"));
            requests += amount + commission;
            // Keep the verified signed order for reconciliation against the
            // single publication, including requests that earned zero.
            if event.data["report_hash"].is_string() {
                told += &format!("settlement {}\n", event.data);
            }
            told += &format!(
                "request {}: {} (HTTP {}), {}, cost {} and {} commission\n",
                number("n"),
                outcome(number("status")),
                number("code"),
                tokens(["input", "cached", "output"].map(number)),
                shell(amount),
                shell(commission)
            );
        }
    }
    told += &format!("deal {deal} has ended");
    told + &totals(money + fees, fees, back, requests)
}

/// The command `bill`: what the ended deal `stream` of `model` cost. The first read of the Book has to
/// know the deal, else it has only the results of the last `RANK_WINDOW` (M 3.1).
pub async fn bill(config: &Config, model: &String, stream: [u8; 64]) -> Result<String, String> {
    let network = Start::client(&config.network_dir)?.settings;
    let book = k1::book(&network.packages, &network.gosh, model, 0);
    if stream[..32] != book[..32] {
        return Err("the stream belongs to another Book".into());
    }
    let models = std::slice::from_ref(model);
    let opened = Client::open_with_deals(config, models, false, &[stream]).await?;
    let (client, chain) = (opened.client, opened.chain);
    let wallet = client.wallet().await.0;
    let mut seconds = 0;
    while !client
        .view()
        .of_deal(book, stream)
        .any(|event| event.name == "tee.stream.funded")
    {
        pause(&mut seconds, chain.view_error()).await;
    }
    let address = hex::encode(stream);
    Ok(paid(&client, (wallet, book), &address, opened.block).await)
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
    if let ("update", contracts, []) = (command.as_str(), model, rest) {
        let config = Config::read(Path::new(config))?;
        let update = tee_seller::update::run(
            &config.network_dir,
            &config.wallet_address,
            &config.wallet_key,
            contracts,
        );
        println!("{}", update.await?);
        return Ok(());
    }
    // S5: a replacement can finish the previous deal before close reads its record.
    if let ("bill", [stream]) = (command.as_str(), rest) {
        let mut address = [0; 64];
        hex::decode_to_slice(stream, &mut address).map_err(|_| USAGE)?;
        let config = Config::read(Path::new(config))?;
        println!("{}", bill(&config, model, address).await?);
        return Ok(());
    }
    let command = match (command.as_str(), rest) {
        ("offers", []) => Command::Offers,
        ("close", []) => Command::Close,
        ("chat", [max_tokens, text @ ..]) if text.len() < 2 => {
            let max_tokens = max_tokens.parse().map_err(|_| "invalid MAX_TOKENS")?;
            Command::Chat(max_tokens, text.first().cloned())
        }
        _ => return Err(USAGE.into()),
    };
    let config = Config::read(Path::new(config))?;
    let network = Start::client(&config.network_dir)?.settings;
    let book = k1::book(&network.packages, &network.gosh, model, 0);
    // What `close` waits for, before the client drops the deals that have ended meanwhile.
    let mut open = deals(&config.state, model, &book)?;
    let spends = matches!(command, Command::Close | Command::Chat(..));
    let Opened {
        client,
        chain,
        block,
    } = Client::open(&config, std::slice::from_ref(model), spends).await?;
    // Only the chain names a deal that did not start, and the first read can fail.
    let mut seconds = 0;
    while matches!(command, Command::Close) && client.view().now == 0 {
        pause(&mut seconds, chain.view_error()).await;
    }
    open.extend(open_deals(&client, &config.state, model, &book)?);
    if matches!(command, Command::Close) && open.is_empty() {
        println!("no open deal and no order of {model}");
        return Ok(());
    }

    let trouble = || chain.send_error().or_else(|| chain.view_error());
    let news = client.news(trouble, block, |line| eprintln!("{line}"));
    let since = client.view().now;
    let (address, before) = if matches!(command, Command::Close) {
        let (address, balance) = wallet(&client, &chain).await;
        (address, Some(balance))
    } else {
        client.wallet().await
    };
    eprintln!(
        "wallet {}:{}, balance {}",
        hex::encode(&address[..32]),
        hex::encode(&address[32..]),
        balance(before)
    );
    if matches!(command, Command::Close) {
        let closed = async {
            let closed = close(&client, &config.state, model, &book, open, block).await?;
            if closed.is_empty() {
                println!("the order opened no deal");
            }
            for stream in closed {
                println!("{}", paid(&client, (address, book), &stream, block).await);
            }
            let after = Some(wallet(&client, &chain).await.1);
            println!("wallet balance before the close: {}", balance(before));
            println!("wallet balance after it: {}", balance(after));
            let balances = before.zip(after).map(|(before, after)| [before, after]);
            let fees = balances.and_then(|both| message_fees(&client.view(), since, both));
            if let Some(fees) = fees {
                println!(
                    "the network's fees of the wallet's messages in between: {}",
                    shell(fees)
                );
            }
            Ok(())
        };
        return tokio::select! {
            closed = closed => closed,
            () = news => Ok(()),
        };
    }

    let listed = offers(&client, &chain, model).await;
    eprintln!(
        "offers of {model} at {}: {}",
        clock(listed.at),
        listed.offers.len()
    );
    let Command::Chat(max_tokens, text) = command else {
        show(&listed);
        return Ok(());
    };

    let contexts = listed.offers.iter();
    let contexts = contexts.map(|offer| offer.rates.context_length());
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
    let mut ended = Ok(());
    let talk = async {
        ended = talk.await;
        // C10: the next start needs the money in the deal.
        client.settle().await;
    };
    tokio::select! {
        () = talk => {}
        () = news => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    client.shutdown();
    ended
}

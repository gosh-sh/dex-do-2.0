//! Buys inference from a seller on a network:
//!
//! ```sh
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG offers MODEL
//! cargo run --release -p tee-buyer --example buy_on_network -- CONFIG chat MODEL TEXT MAX_TOKENS
//! ```
//!
//! `offers` spends nothing. `chat` opens one deal with the smallest funding that its offer takes,
//! sends one request, closes the deal and prints what it cost. The deal is not funded again, and
//! the rest of its money comes back when it ends, so `chat` runs until then. `state` keeps the keys
//! of the deal: after an interruption run the program again with the same `state`.
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use serde::Deserialize;
use serde_json::json;
use tee_buyer::sdk::{Answer, Client, Error, Funding, Offers, Selection, Session};
use tee_seller::network::{read_key, NetworkChain, Start};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    /// The network inputs of the miner image: `network.json` and the files that it names.
    network_dir: PathBuf,
    /// The file of the buyer wallet's key. The wallet is deployed and holds SHELL.
    wallet_key: PathBuf,
    state: PathBuf,
    /// A directory on a memory-only filesystem, such as one under `/dev/shm`: the AVM SDK reads the
    /// wallet key from a file there during each call, and the client refuses a disk.
    key_dir: PathBuf,
}

const USAGE: &str = "usage: buy_on_network CONFIG offers MODEL | chat MODEL TEXT MAX_TOKENS";

fn read(path: &PathBuf) -> Result<Zeroizing<Vec<u8>>, String> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|error| format!("{}: {error}", path.display()))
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

/// `Client::buy`, again after `Error::Transport`, which it gives only before it sends anything.
async fn buy(
    client: &Client,
    chain: &NetworkChain,
    model: &str,
    funding: u128,
) -> Result<Session, Error> {
    let mut failed = 0;
    loop {
        let bought = client.buy(model, Selection::Auto, Funding::Manual(funding));
        match bought.await {
            Err(Error::Transport) => pause(&mut failed, chain.view_error()).await,
            bought => return bought,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [config, command, model, rest @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let chat = match (command.as_str(), rest) {
        ("offers", []) => None,
        ("chat", [text, max_tokens]) => {
            let max_tokens: u32 = max_tokens.parse().map_err(|_| "invalid MAX_TOKENS")?;
            Some((text, max_tokens))
        }
        _ => return Err(USAGE.into()),
    };
    let inputs: Inputs =
        serde_json::from_slice(&read(&config.into())?).map_err(|error| error.to_string())?;
    let network = &inputs.network_dir;
    for directory in [&inputs.state, &inputs.key_dir] {
        fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    }
    let start = Start::read(
        &read(&network.join("network.json"))?,
        network,
        &inputs.key_dir,
    )?;
    let (gosh, packages) = (start.settings.gosh, start.settings.packages);
    let block = Duration::from_millis(start.settings.block_production_ms);
    let chain = Arc::new(NetworkChain::new(start.settings, &[], &[], start.proof)?);
    let seed = read_key(&inputs.wallet_key)?;
    let client = Client::connect(
        chain.clone(),
        &seed,
        packages,
        gosh,
        start.fees,
        inputs.state.clone(),
    )
    .await;

    let (wallet, before) = client.wallet().await;
    println!(
        "wallet {}:{}, balance {before:?}",
        hex::encode(&wallet[..32]),
        hex::encode(&wallet[32..])
    );
    let listed = offers(&client, &chain, model).await;
    println!("{} offers of {model} at {}", listed.offers.len(), listed.at);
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
    let Some((text, max_tokens)) = chat else {
        return Ok(());
    };

    // A purchase below the minimum is refused with that minimum before anything is sent.
    let funding = match buy(&client, &chain, model, 1).await {
        Err(Error::Insufficient { minimum }) => minimum,
        other => return Err(format!("no purchase: {:?}", other.err())),
    };
    println!("ordering one deal funded with {funding}");
    let session = buy(&client, &chain, model, funding)
        .await
        .map_err(|error| format!("the purchase failed: {error:?}"))?;
    println!("session {}", session.id());
    let body = json!({
        "model": model,
        "messages": [{"role": "user", "content": text}],
        "max_tokens": max_tokens,
    });
    // Whatever the answer is, the deal is closed.
    match client.chat(body, Some(&session)).await {
        Ok((request, Answer::Json(status, body))) => {
            println!("request {}: HTTP {status} {body}", request.n)
        }
        Ok((request, Answer::Stream(_))) => println!("request {}: a stream", request.n),
        Err(error) => println!("no answer: {error:?}"),
    }
    client
        .close(&session)
        .map_err(|error| format!("the close failed: {error:?}"))?;

    // The client keeps `<deal>.close` in its state until the deal has ended on the chain.
    let closing = || -> Result<Vec<String>, String> {
        let files = fs::read_dir(&inputs.state).map_err(|error| error.to_string())?;
        Ok(files
            .filter_map(|file| file.ok()?.file_name().into_string().ok())
            .filter_map(|name| name.strip_suffix(".close").map(str::to_owned))
            .collect())
    };
    let deals = closing()?;
    println!("closing {deals:?}");
    while !closing()?.is_empty() {
        tokio::time::sleep(block).await;
    }
    let book = tee_seller::k1::book(&packages, &gosh, model);
    let mut failed = 0;
    let closed = loop {
        match chain
            .proved_events(&book, Some("tee.request.closed"), None)
            .await
        {
            Ok((closed, _)) => break closed,
            Err(reason) => pause(&mut failed, Some(reason)).await,
        }
    };
    for (event, _) in closed {
        let value = |name: &str| {
            let field = event.fields.iter().find(|field| field.name == name);
            field.and_then(|field| field.value.as_deref())
        };
        let deal = value("stream").map(|stream| stream.replace(':', ""));
        if deal.is_some_and(|deal| deals.contains(&deal)) {
            for name in [
                "n",
                "status",
                "code",
                "input",
                "cached",
                "output",
                "amount",
                "commission",
            ] {
                print!("{name} {}, ", value(name).unwrap_or("-"));
            }
            println!("in SHELL base units");
        }
    }
    let after = client.wallet().await.1;
    println!("wallet balance {after:?}");
    if let (Some(before), Some(after)) = (before, after) {
        println!("spent with network fees: {}", before.saturating_sub(after));
    }
    Ok(())
}

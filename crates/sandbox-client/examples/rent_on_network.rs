//! Rents one sandbox from a seller on a network:
//!
//! ```sh
//! cargo run --release -p sandbox-client --example rent_on_network -- CONFIG run COMMAND
//! cargo run --release -p sandbox-client --example rent_on_network -- CONFIG close
//! cargo run --release -p sandbox-client --example rent_on_network -- CONFIG update CONTRACTS
//! ```
//!
//! `run` orders the sandbox, waits for its delivery, connects to it over attested TLS, runs
//! `COMMAND` there, closes the lease and prints the bill that the order's proved close names.
//! The seller is paid for the seconds from the delivery to the close, at most the ordered seconds;
//! the close returns the rest of the rent and what is left of `native_fees`. When the seller's module
//! cannot deliver the sandbox, or nobody has delivered it when more than the ordered seconds have passed
//! since the payment, `run` closes the order and prints the reason and the refund. `state` keeps the order's nonce
//! and access key from before the order is funded: after an interruption run the program again
//! with the same configuration, and it continues the same order. `close` closes that order.
//! `update` moves the customer wallet and its Boosts to the version that the market uses now, which
//! the contracts file `CONTRACTS` of that release lists.
//!
//! With `inference` in the configuration a command in the sandbox can buy inference. The sandbox has a
//! Wallet of its own for that, which belongs to the customer's Wallet; the program prints its address.
//! After the delivery it gets its key and `balance`, once, and then `COMMAND` starts:
//!
//! ```json
//! "inference": {"policy": "policy.json", "recovery_secret": "recovery.key", "balance": 120000000000}
//! ```
//!
//! `policy` is what the sandbox may buy, a file of exactly these members in this order, without spaces and
//! without a line end, the numbers as strings; prices are SHELL base units per million tokens, `max_total_spend` the base units of all
//! orders together, and `providers` the HTTPS addresses of the provider's API as the seller offers them:
//!
//! ```json
//! {"max_cached_price":"500000000","max_input_price":"1000000000","max_output_price":"4000000000","max_tokens_per_request":"1000","max_total_spend":"200000000000","models":["MODEL"],"providers":["https://PROVIDER/v1"],"receipt_required":false,"secure_required":false}
//! ```
//!
//! `recovery_secret` is an X25519 private key of the customer, 32 bytes in hex. `balance` is in SHELL base
//! units; without it the program puts no money into the Wallet and the sandbox buys nothing. In the sandbox
//! the command sends a chat request over HTTP to the Unix socket `/run/inference/inference.sock`, path
//! `/v1/chat/completions`. After the close the program ends the deal of the sandbox and brings what is left
//! back to the customer's Wallet. `order.json` stays in `state` until then, so the next start goes on.
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use sandbox_client::{
    connection::Tls,
    envd::Output,
    order::{self, Features, Prepared, Request},
    sandbox::{Chain, Client, Network, OrderArtifacts, Sandbox},
    Error,
};
use sandbox_records::{NetworkRelease, Profile, Record};
use serde::{Deserialize, Serialize};
use tee_buyer::{network::NetworkWallet, sdk, Sent, View, Wallet, SELLER_SILENCE_S};
use tee_seller::{
    daughter::Trust,
    daughter_chain::session_wallet_id,
    k1,
    network::{read_key, NetworkChain, Start},
    sandbox::Closed,
    ACCOUNT_MINIMUM, ACCOUNT_START,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    /// The network inputs of the miner image: `network.json` and `verifier.wasm`.
    network_dir: PathBuf,
    /// The canonical `network-release.json` and the `daughter-manifest.json` files of the Sandbox
    /// release, and the `target/avm` directory of the release build of `contracts/sandbox-order`.
    network_release: PathBuf,
    daughter_manifests: Vec<PathBuf>,
    order_code: PathBuf,
    /// `TEE_Market.md` K4: the `policy_critical_at` of the release that this client accepts.
    #[serde(default)]
    policy_critical_at: u64,
    /// The file of the customer wallet's key. The wallet is deployed and holds SHELL.
    wallet_key: PathBuf,
    customer_key: PathBuf,
    funding_wallet: PathBuf,
    /// The wallet of the seller, `<dapp_id>:<account_id>`, and the terms that its service takes.
    seller_wallet: String,
    vcpu: u64,
    ram_mib: u64,
    disk_mib: u64,
    seconds: u64,
    /// In SHELL base units, as `native_fees`, the order's own network fees beside the rent.
    price_per_second: u128,
    native_fees: u128,
    state: PathBuf,
    inference: Option<Inference>,
}

/// The canonical policy file and the customer's X25519 recovery key file.
/// Omit balance to run commands without installing or funding the inference key.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inference {
    policy: PathBuf,
    recovery_secret: PathBuf,
    balance: Option<u128>,
}

/// The order that `state` keeps until it is closed.
#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub order: String,
    pub nonce: [u8; 32],
    pub access_key: Zeroizing<[u8; 32]>,
}

const USAGE: &str = "usage: rent_on_network CONFIG run COMMAND | close | update CONTRACTS";

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// The pause after a read that failed for `reason`: 1 s, each further one in a row 1 s longer, at
/// most 30 s, while the paid time runs.
async fn pause(seconds: &mut u64, reason: &Error) {
    match reason {
        Error::Unresolved => eprintln!("waiting until the chain shows the call"),
        reason => eprintln!("a read failed: {reason}"),
    }
    *seconds = (*seconds + 1).min(30);
    tokio::time::sleep(Duration::from_secs(*seconds)).await;
}

/// Whether `error` decides nothing: no answer of the network or of the sandbox, or a Block Manager
/// whose view is behind an earlier one.
fn unanswered(error: &Error) -> bool {
    matches!(
        error,
        Error::Transport(_)
            | Error::Status(429 | 500..)
            | Error::Unverified("incomplete authority view" | "regressing chain time")
    )
}

/// The running sandbox of `request`: a new order, or the one that an earlier run left. The library
/// gives the error of a failed read only where nothing unresolved was sent, so the order is read
/// again.
pub async fn open<C: Chain>(
    client: &Client<C>,
    request: &Request,
    access: &SigningKey,
) -> Result<Sandbox, Error> {
    let order = order::prepare(&client.release, request)?;
    let (mut failed, mut told) = (0, false);
    loop {
        let info = client.get_info(&order).await;
        let waits = match &info {
            Err(error) => *error == Error::State("absent"),
            Ok(info) => ["awaiting_funding", "pending"].contains(&info.state),
        };
        if waits && !told {
            println!(
                "waiting for the seller to deliver the sandbox; without a delivery the order is closed \
                 and refunded once more than {} s have passed since its payment",
                request.seconds
            );
            told = true;
        }
        let opened = match info {
            Err(Error::State("absent")) => client.create(request, access).await,
            Ok(info) if info.state == "awaiting_funding" => client.resume(&order, access).await,
            Ok(info) if info.state == "pending" => match client.undelivered(&order).await {
                Ok(Some(reason)) => match client.close_undelivered(&order, reason).await {
                    Ok(()) => continue,
                    Err(error) => Err(error),
                },
                Ok(None) => {
                    tokio::time::sleep(client.chain.block_production()).await;
                    continue;
                }
                Err(error) => Err(error),
            },
            Ok(_) => client.connect(&order, access).await,
            Err(error) => Err(error),
        };
        match opened {
            Err(error) if unanswered(&error) => pause(&mut failed, &error).await,
            opened => return opened,
        }
    }
}

/// Closes the order once and gives its proved close.
pub async fn close<C: Chain>(client: &Client<C>, order: &Prepared) -> Result<Closed, Error> {
    let mut failed = 0;
    loop {
        match client.kill(order).await {
            Err(error) if unanswered(&error) => pause(&mut failed, &error).await,
            closed => return closed,
        }
    }
}

/// Whether `error` is one of a call to the inference Wallet whose outcome is not known yet.
fn pending(error: &Error) -> bool {
    let waits = matches!(
        error,
        Error::Unresolved | Error::Unverified("buyer wallet init")
    );
    waits || unanswered(error)
}

/// Gives the machine's own Wallet its key and `balance` in one call of the customer's Wallet, never
/// twice, and returns once the chain shows it.
pub async fn fund<C: Chain>(
    client: &Client<C>,
    sandbox: &Sandbox,
    recovery_secret: &[u8; 32],
    balance: u128,
) -> Result<(), Error> {
    let mut failed = 0;
    loop {
        match client
            .fund_inference(sandbox, recovery_secret, balance)
            .await
        {
            Err(error) if pending(&error) => pause(&mut failed, &error).await,
            funded => return funded,
        }
    }
}

/// After the close: the inference Wallet once `key` alone spends its money, none when nobody ever
/// funded it.
pub async fn take<C: Chain>(
    client: &Client<C>,
    order: &Prepared,
    key: &[u8; 32],
) -> Result<Option<[u8; 64]>, Error> {
    let mut failed = 0;
    loop {
        match client.take_inference(order, key).await {
            Err(error) if pending(&error) => pause(&mut failed, &error).await,
            taken => return taken,
        }
    }
}

/// A deal: its Book and its Stream.
type Deal = ([u8; 64], [u8; 64]);

/// How many deals the Wallet `own` has in `books`, and those that still hold their money.
fn deals(view: &View, books: &[[u8; 64]], own: [u8; 64]) -> (usize, Vec<Deal>) {
    let (mut deals, mut open) = (0, Vec::new());
    for event in &view.events {
        let opened = books.contains(&event.source).then_some(event.source);
        let terms = opened.and_then(|book| tee_buyer::opened_terms(book, event));
        let Some(terms) = terms.filter(|terms| terms[128..192] == own) else {
            continue;
        };
        deals += 1;
        let back = view.events.iter().any(|end| {
            let back = end.source == own && end.name == "tee.deal.ended"
                || end.source == event.source && end.name == "tee.stream.reclaimed";
            back && tee_buyer::field(&end.data, "stream") == terms[..64]
        });
        if !back {
            let stream = terms[..64].try_into().expect("S1 stream address");
            open.push((event.source, stream));
        }
    }
    (deals, open)
}

/// What the close of the deal `stream` that is due takes, and the smaller balance of the Wallet `own`: the
/// first close, and after the seller's silence the last one (S5).
pub async fn lacks(
    view: &View,
    wallet: &dyn Wallet,
    own: [u8; 64],
    (book, stream): Deal,
) -> Option<(u128, u128)> {
    let calls = |name: &str| {
        let of = view
            .events
            .iter()
            .filter(|e| e.source == own && e.name == name);
        of.filter(|e| tee_buyer::field(&e.data, "to") == stream)
            .count()
    };
    let closing = view
        .of_deal(book, stream)
        .any(|e| e.name == "tee.stream.closing");
    let heard = view.of_deal(book, stream).map(|e| e.block_time).max()?;
    if closing && view.now <= heard.saturating_add(SELLER_SILENCE_S)
        || calls("tee.wallet.sent") > calls("tee.call.failed") + usize::from(closing)
    {
        return None;
    }
    let value = wallet.close_funding(stream, view.now).await?;
    wallet.shortfall(value).await
}

/// How many deals the orders of the inference Wallet opened.
async fn ordered<C: Chain>(client: &Client<C>, wallet: &[u8; 64], failed: &mut u64) -> usize {
    loop {
        match client.inference_deals(wallet).await {
            Err(error) => pause(failed, &error).await,
            Ok(deals) => return deals,
        }
    }
}

/// Sends to `main` the rest of the inference Wallet of `buyer`, once its deals gave their money back: the
/// client closes each deal of the Wallet, because it has no keys of them. The Wallet keeps 2 SHELL, because
/// storage rent lowers its balance continuously (M G8), and what the network holds for the call. A second start
/// finds nothing more to send. Returns what it sent.
pub async fn return_rest<C: Chain>(
    client: &Client<C>,
    buyer: &sdk::Client,
    wallet: &dyn Wallet,
    models: &[String],
    [own, main]: [[u8; 64]; 2],
    block: Duration,
) -> u128 {
    /// More than any Wallet holds, so that the Wallet always tells what a call takes beside it.
    const ALL: u128 = u128::MAX / 2;
    let books: Vec<_> = models.iter().map(|model| buyer.book(model)).collect();
    let (mut told, mut failed) = (false, 0);
    // The balance can be newer than the view, so only a Wallet that lacks SHELL twice does.
    let mut lacked = 0;
    loop {
        let view = buyer.view();
        if view.now > 0 {
            // The Books can still lack a deal that the Wallet paid for.
            let (deals, open) = deals(&view, &books, own);
            if open.is_empty() && deals >= ordered(client, &own, &mut failed).await {
                break;
            }
            for deal in open {
                let Some((needed, held)) = lacks(&view, wallet, own, deal).await else {
                    continue;
                };
                lacked += 1;
                if lacked == 2 {
                    println!(
                        "the inference wallet {}:{} holds {held} SHELL base units and the close of its deal needs \
                         {needed}: send it {} more, the program goes on waiting",
                        hex::encode(&own[..32]),
                        hex::encode(&own[32..]),
                        needed - held
                    );
                }
            }
            if !told {
                println!("waiting until the deal of the sandbox has ended");
                told = true;
            }
        }
        tokio::time::sleep(block).await;
    }
    loop {
        let Some((needed, held)) = wallet.shortfall(ALL).await else {
            tokio::time::sleep(block).await;
            continue;
        };
        // `needed` leaves the Wallet the minimum balance.
        let kept = needed - ALL + (ACCOUNT_START - ACCOUNT_MINIMUM);
        let rest = held.saturating_sub(kept);
        if rest == 0 {
            return 0;
        }
        let sent = wallet.send(main, "receive", b"{}".to_vec(), rest);
        let Sent::Unknown(Some(nonce)) = sent.await else {
            tokio::time::sleep(block).await;
            continue;
        };
        loop {
            let view = buyer.view();
            if view.events.iter().any(|event| {
                event.source == own
                    && event.name == "tee.wallet.sent"
                    && event.data["nonce"] == nonce
            }) {
                return rest;
            }
            if wallet.not_consumed(nonce, main).await {
                break;
            }
            tokio::time::sleep(block).await;
        }
    }
}

/// The order kept in `file`, or a new one that is kept there before anything is funded.
pub fn saved(
    file: &Path,
    prepare: impl Fn(&Saved) -> Result<Prepared, String>,
) -> Result<Saved, String> {
    if file.exists() {
        let saved: Saved =
            serde_json::from_slice(&read(file)?).map_err(|_| "invalid saved order")?;
        if hex::encode(prepare(&saved)?.address) != saved.order {
            return Err("the saved order has other terms: run with its configuration".into());
        }
        return Ok(saved);
    }
    let mut saved = Saved {
        order: String::new(),
        nonce: [0; 32],
        access_key: Zeroizing::new([0; 32]),
    };
    OsRng.fill_bytes(&mut saved.nonce);
    OsRng.fill_bytes(&mut *saved.access_key);
    saved.order = hex::encode(prepare(&saved)?.address);
    let text = Zeroizing::new(serde_json::to_vec(&saved).map_err(|error| error.to_string())?);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(file)
        .and_then(|mut file| file.write_all(&text).and_then(|()| file.sync_all()))
        .map_err(|error| format!("{}: {error}", file.display()))?;
    Ok(saved)
}

/// Runs `command` in the sandbox, after its own Wallet got the `balance` of `inference`. The outer result is
/// an error that leaves the order open.
async fn work(
    client: &Client<Network>,
    mut sandbox: Sandbox,
    inference: Option<&Inference>,
    command: &str,
) -> Result<Result<(), String>, String> {
    if let Some(Inference {
        recovery_secret,
        balance: Some(balance),
        ..
    }) = inference
    {
        let secret = read_key(recovery_secret)?;
        let funded = fund(client, &sandbox, &secret, *balance).await;
        funded.map_err(|e| format!("inference funding: {e}; reconnect or close the order"))?;
    }
    println!("connected to {}", sandbox.endpoint.text());
    let mut output = Output {
        stdout: &mut |bytes| drop(std::io::stdout().write_all(bytes)),
        stderr: &mut |bytes| drop(std::io::stderr().write_all(bytes)),
    };
    // Whatever the command gives, the lease is closed.
    let outcome = sandbox
        .run(None, command, &BTreeMap::new(), None, &mut output)
        .await;
    println!("{outcome:?}");
    Ok(outcome.map(drop).map_err(|error| error.to_string()))
}

/// Brings what is left in the inference Wallet of the closed `order` back to the customer's Wallet. The key
/// of that Wallet takes the place of the machine's, so this needs no machine and goes on at any later start.
async fn give_back(
    client: &Client<Network>,
    order: &Prepared,
    inputs: &Inputs,
    models: &[String],
) -> Result<(), String> {
    let key = SigningKey::from_bytes(&*read_key(&inputs.wallet_key)?);
    let taken = take(client, order, &key.verifying_key().to_bytes()).await;
    let Some(wallet) = taken.map_err(|error| error.to_string())? else {
        println!("nothing went into the inference wallet");
        return Ok(());
    };
    let start = Start::client(&inputs.network_dir)?;
    let (packages, gosh) = (start.settings.packages, start.settings.gosh);
    let block = Duration::from_millis(start.settings.block_production_ms);
    let book = |model: &String| k1::book(&packages, &gosh, model, 0);
    let books: Vec<_> = models.iter().map(book).collect();
    let chain = Arc::new(NetworkChain::client(start.settings, &books, &[])?);
    let own = Arc::new(NetworkWallet::new(
        chain,
        inputs.wallet_key.clone(),
        wallet,
    )?);
    let setup = sdk::Setup {
        address: wallet,
        parameters: k1::parameters(&packages, &gosh),
        packages,
        gosh,
        fees: start.fees,
        disk: inputs.state.join(hex::encode(wallet)),
    };
    let buyer = sdk::Client::start(own.clone(), setup).await;
    let rest = return_rest(client, &buyer, &*own, models, [wallet, order.payer], block).await;
    println!("inference wallet returned {rest} SHELL base units");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (config, command) = match args.as_slice() {
        [config, run, command] if run == "run" || run == "update" => (config, Some(command)),
        [config, close] if close == "close" => (config, None),
        _ => return Err(USAGE.into()),
    };
    let inputs: Inputs =
        serde_json::from_slice(&read(config.as_ref())?).map_err(|error| error.to_string())?;
    let funding =
        sandbox_records::LeaseFundingWallet::from_canonical(&read(&inputs.funding_wallet)?)
            .map_err(|_| "invalid Wallet descriptor")?;
    let release = NetworkRelease::from_canonical(&read(&inputs.network_release)?)
        .map_err(|_| "invalid network release")?;
    let payer = release
        .seller_wallet(&funding.wallet_id)
        .map_err(|_| "invalid payer")?;
    let network = &inputs.network_dir;
    if let [_, update, contracts] = args.as_slice() {
        if update == "update" {
            let address = hex::encode(payer);
            let update = tee_seller::update::run(network, &address, &inputs.wallet_key, contracts);
            println!("{}", update.await?);
            return Ok(());
        }
    }
    fs::create_dir_all(&inputs.state).map_err(|error| error.to_string())?;
    let mut seller_wallet = [0; 64];
    hex::decode_to_slice(inputs.seller_wallet.replace(':', ""), &mut seller_wallet)
        .map_err(|_| "invalid seller_wallet")?;

    let deploy = read_key(&inputs.customer_key)?;
    let customer_pubkey = SigningKey::from_bytes(&deploy).verifying_key().to_bytes();
    let inference = inputs
        .inference
        .as_ref()
        .map(|options| -> Result<_, String> {
            use hpke::{kem::X25519HkdfSha256 as K, Deserializable, Kem, Serializable};
            let secret = read_key(&options.recovery_secret)?;
            let private = <K as Kem>::PrivateKey::from_bytes(&secret[..])
                .map_err(|_| "invalid recovery key")?;
            let recovery_key = K::sk_to_pk(&private).to_bytes().into();
            let inference_policy =
                sandbox_records::InferencePolicy::from_canonical(&read(&options.policy)?)
                    .map_err(|_| "invalid inference policy")?;
            Ok(sandbox_records::TermsInference {
                recovery_key,
                inference_policy,
            })
        })
        .transpose()?;
    let request = |saved: &Saved| Request {
        funding_wallet: funding.clone(),
        customer_pubkey,
        access_key: SigningKey::from_bytes(&saved.access_key)
            .verifying_key()
            .to_bytes(),
        profile: Profile {
            vcpu: inputs.vcpu,
            ram_mib: inputs.ram_mib,
            disk_mib: inputs.disk_mib,
        },
        seconds: inputs.seconds,
        price_per_second: inputs.price_per_second,
        seller_wallet,
        inference: inference.clone(),
        native_fees: inputs.native_fees,
        features: Features {
            inference: inference.is_some(),
            ..Features::default()
        },
        nonce: saved.nonce,
    };
    let start = Start::client(network)?;
    let code = |name| inputs.order_code.join(name);
    let manifests = inputs.daughter_manifests.iter().map(|path| read(path));
    let tls = Tls::new()?;
    let client = Client {
        nitro_verifier_wasms: start.nitro_verifier_wasms,
        trust: BTreeMap::from([(
            start.platform,
            Trust {
                critical_at: inputs.policy_critical_at,
                verifier_wasm: start.verifier_wasm.unwrap_or_default(),
            },
        )]),
        chain: Network::new(
            NetworkChain::client(start.settings, &[], &[])?,
            inputs.wallet_key.clone(),
            release
                .seller_wallet(&funding.wallet_id)
                .map_err(|_| "invalid payer")?,
            Zeroizing::new(hex::encode(*deploy).into_bytes()),
            OrderArtifacts {
                wasm: code("contract.wasm"),
                acab: code("contract.acab"),
                descriptor: code("contract.descriptor"),
            },
        ),
        release,
        connector: Arc::new(tls),
        manifests: manifests.collect::<Result<_, _>>()?,
        proved: sandbox_client::sandbox::ProvedEvents::with_funding_dir(inputs.state.clone()),
    };

    let file = inputs.state.join("order.json");
    if command.is_none() && !file.exists() {
        return Err("no saved order".into());
    }
    let prepare = |saved: &Saved| {
        order::prepare(&client.release, &request(saved)).map_err(|error| error.to_string())
    };
    let saved = saved(&file, prepare)?;
    let order = prepare(&saved)?;
    println!("order {}, rent {}", saved.order, order.rent);
    if inference.is_some() {
        let id = session_wallet_id(&order.payer, &order.address);
        let wallet = client.release.seller_wallet(&id);
        let wallet = wallet.map_err(|_| "invalid inference wallet")?;
        println!(
            "inference wallet {}:{}",
            hex::encode(&wallet[..32]),
            hex::encode(&wallet[32..])
        );
    }
    let mut result: Result<(), String> = Ok(());
    if let Some(command) = command {
        let access = SigningKey::from_bytes(&saved.access_key);
        let opened = open(&client, &request(&saved), &access).await;
        if let Err(error @ Error::Undelivered { .. }) = &opened {
            fs::remove_file(&file).map_err(|error| format!("{}: {error}", file.display()))?;
            return Err(error.to_string());
        }
        result = match opened {
            // An earlier start closed it, or its paid time is over: the close and the return go on.
            Err(Error::State("closed" | "not active" | "expired")) => {
                Err("the rental has ended and COMMAND did not run".into())
            }
            opened => {
                let sandbox =
                    opened.map_err(|error| format!("{error}; run again, or close the order"))?;
                work(&client, sandbox, inputs.inference.as_ref(), command).await?
            }
        };
    }
    let closed = match close(&client, &order).await {
        // The order was never deployed: nothing of it is on the chain to close.
        Err(Error::State("absent")) if command.is_none() => {
            return Err("the order is not deployed: `run` continues it".into())
        }
        closed => closed.map_err(|error| format!("the close failed: {error}; close it again"))?,
    };
    println!(
        "closed at {}, delivered {}, refund {} SHELL base units: rent paid {}, rent returned {}",
        closed.closed_at, closed.delivered, closed.refund, closed.paid, closed.rent_refund
    );
    if let Some(inference) = &inference {
        let models = &inference.inference_policy.models;
        give_back(&client, &order, &inputs, models)
            .await
            .map_err(|error| {
                format!("the rest of the inference wallet did not come back: {error}; run `close`")
            })?;
    }
    fs::remove_file(&file).map_err(|error| format!("{}: {error}", file.display()))?;
    result
}

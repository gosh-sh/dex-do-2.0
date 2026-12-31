//! Sells inference through a delivered miner on a network:
//!
//! ```sh
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG models
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sell MODEL RATES SLOTS [CONTEXT]
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG withdraw MODEL
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sandbox-service FUNDING
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sandbox VCPU,RAM_MIB,DISK_MIB PRICE SLOTS
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sandbox off
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG update CONTRACTS
//! ```
//!
//! The first run binds the miner to the seller. `sell` then keeps running, because the client also
//! delivers the collateral with which the seller registers and renews; stop it with Ctrl-C.
//! `RATES` is `INPUT,CACHED,OUTPUT` in SHELL base units per million tokens, whose cache writes cost
//! the input price, or the JSON of `rates` with the cache times and rows of five prices:
//! `{"cache_short_s":300,"cache_long_s":3600,"rows":[{"up_to":null,"prices":[INPUT,CACHED,SHORT_WRITE,LONG_WRITE,OUTPUT]}]}`.
//! `withdraw` removes one model at the configured endpoint, also when the miner is gone: the seller
//! wallet then takes the offer down in the order book itself. Stop the running seller first,
//! run `withdraw`, then restart the seller for open deals and other models. Use the same sequence
//! after the last deal closes to revoke an idle key.
//! `sandbox-service` lets the seller wallet deploy the seller's Sandbox service once and brings its
//! address to `FUNDING` SHELL base units, at least 12 SHELL: the network takes 10 SHELL for a new
//! account, the rest is the service's balance. Run it before the first `sandbox`. `sandbox` rents sandboxes out at `PRICE`
//! SHELL base units per second and keeps running like `sell`. The seller wallet pays the machine of each
//! rental when its order comes; while it cannot, `status` and the running program say how much SHELL it lacks.
//! `update` moves the seller wallet and its Boosts to the version that the market uses now, which the
//! contracts file `CONTRACTS` of that release lists; stop `sell` and `sandbox` for it.
//! `state` keeps the public binding proof, the models and the miner's last secret sequence for the
//! next run, which sends the provider's key again to a miner restored from an older state.
use std::{
    fs,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use sandbox_records::{sbc3, LeaseFundingWallet, Record, Terms};
use serde::Deserialize;
use serde_json::{json, Value};
use tee_seller::{
    avm_events::Event,
    daughter_chain, k1,
    network::{read_key, BookArtifacts, NetworkChain, Start},
    sandbox::{self, VerifiedOrder},
    Chain, WalletCall, ACCOUNT_MINIMUM,
};
use tee_seller_client::sdk::SaleCapacity;
use tee_seller_client::{
    sdk::{
        Config, Error, NetworkRelease, PairRates, Profile, Rental, SandboxConfigure, SellOptions,
        SellerClient, Status, NOT_DEPLOYED, NO_SEQUENCE,
    },
    ChipVendor, Https, Seller,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    /// The directory of the network's `network.json`.
    network_dir: PathBuf,
    /// The verification policy of the delivered miner release.
    policy: PathBuf,
    /// The seller wallet, `<dapp_id>:<account_id>`, and the files of its key and the owner key.
    wallet: String,
    wallet_key: PathBuf,
    owner_key: PathBuf,
    /// The number of the owner's deployment order.
    order: u64,
    /// The contracts of the network's market.
    verifier_snp: String,
    /// The provider's API base URL and the file of its key.
    endpoint: String,
    api_key: PathBuf,
    state: PathBuf,
    /// For the sandbox commands: the canonical `network-release.json` of the Sandbox release and
    /// the `target/avm` directory of the release build of `contracts/sandbox-service`.
    sandbox: Option<SandboxInputs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxInputs {
    network_release: PathBuf,
    service_code: PathBuf,
}

const USAGE: &str =
    "usage: sell_on_network CONFIG status | models | sell MODEL RATES SLOTS [CONTEXT] | \
    withdraw MODEL | sandbox-service FUNDING | \
    sandbox VCPU,RAM_MIB,DISK_MIB PRICE SLOTS | sandbox off | update CONTRACTS";

fn rates_of(text: &str) -> Result<PairRates, String> {
    if text.starts_with('{') {
        return serde_json::from_str(text).map_err(|e| format!("invalid rates: {e}"));
    }
    let prices: Result<Vec<u64>, _> = text.split(',').map(str::parse).collect();
    let prices: Option<[u64; 3]> = prices.ok().and_then(|prices| prices.try_into().ok());
    Ok(prices
        .ok_or("three prices or the JSON of rates are required")?
        .into())
}

fn address(text: &str) -> Result<[u8; 64], String> {
    let mut address = [0; 64];
    hex::decode_to_slice(text.replace(':', ""), &mut address).map_err(|_| "invalid address")?;
    Ok(address)
}

fn read(path: &PathBuf) -> Result<Zeroizing<Vec<u8>>, String> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// The provider's API key of the file at `path`.
fn provider_key(path: &PathBuf) -> Result<Zeroizing<String>, String> {
    let key = read(path)?;
    let key = std::str::from_utf8(&key).map_err(|_| "invalid provider key")?;
    Ok(Zeroizing::new(key.trim().to_owned()))
}

/// The state of the next run: the binding proof, the models and the miner's `last_seq`.
fn save(file: &PathBuf, binding: &Value, models: &Value, seq: Option<u64>) -> Result<(), String> {
    let state = json!({"binding":binding,"models":models,"last_seq":seq});
    fs::write(file, state.to_string()).map_err(|error| error.to_string())
}

/// Makes a call again while its outcome is unknown. Each call sets a whole value or reads one, and
/// the client first reads what became of the former attempt.
async fn answered<T>(
    client: &SellerClient,
    mut call: impl AsyncFnMut() -> Result<T, Error>,
) -> Result<T, Error> {
    let since = std::time::Instant::now();
    loop {
        let reason = match call().await {
            Err(Error::Unavailable(reason)) if ![NOT_DEPLOYED, NO_SEQUENCE].contains(&&*reason) => {
                reason
            }
            Err(Error::Unresolved(reason)) => reason,
            other => return other,
        };
        if let Some(stopped) = client.status().await.ok().and_then(|s| s.stopped) {
            return Err(Error::Refused(stopped));
        }
        let waited = since.elapsed().as_secs();
        eprintln!("no outcome for {waited} s, trying again: {reason}");
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// Sets the Sandbox configuration; one that the service already holds needs no further send.
async fn configure(
    client: &SellerClient,
    config: SandboxConfigure,
) -> Result<SandboxConfigure, Error> {
    answered(client, async || {
        match client.configure_sandboxes(config).await {
            Err(Error::Unresolved(reason)) => match client.status().await {
                Ok(status) if status.sandbox == Some(config) => Ok(config),
                _ => Err(Error::Unresolved(reason)),
            },
            other => other,
        }
    })
    .await
}

/// GOSH Sandbox §3, M G8: what the miner wants to find in the seller wallet before it orders the machine
/// of a rental: the price of the operator's current hosting entry with the call, the later deletion and
/// the minimum balance. `events` are those of the operator's order contract. None while it serves no sandbox.
fn machine_cost(
    release: &NetworkRelease,
    operator: [u8; 32],
    events: &[Event],
    now: u64,
) -> Option<u128> {
    let (network, vector) = (&release.network, &release.market_package_vector);
    let contract = sbc3::operator_order(network, vector, &operator).ok()?;
    let admitted = events
        .iter()
        .filter(|event| event.event_name == daughter_chain::ORDER_ADMITTED);
    let purchase = admitted.clone().rev().find_map(|event| {
        let id = daughter_chain::bytes(event.field("release_id", "data")?)?;
        let serving = daughter_chain::serving(release, &contract, &id, events, now)?;
        let mut entries = serving.hosting.iter();
        entries.find_map(|entry| sandbox::purchase(&serving, operator, id, entry.number, [0; 32]))
    })?;
    // The cost follows from the length of the call, which is the same for every rental.
    let terms = Terms {
        customer_pubkey: [0; 32],
        profile: Profile {
            vcpu: 0,
            ram_mib: 0,
            disk_mib: 0,
        },
        seconds: 0,
        price_per_second: 0,
        access_key: [0; 32],
        byop: false,
        seller_wallet: [0; 64],
        inference: None,
        referral_policy: Default::default(),
    };
    let order = VerifiedOrder {
        payer: [0; 64],
        funding_wallet: LeaseFundingWallet {
            deployment_nonce: [0; 32],
            migrate_boosts: false,
            owner: [0; 64],
            wallet_id: [0; 32],
        },
        order: [0; 64],
        terms_sha256: [0; 32],
        terms,
        rent: 0,
        nonce: [0; 32],
        init_hash: [0; 32],
    };
    let (key, id) = (SigningKey::from_bytes(&[1; 32]), [0; 32]);
    let call = sandbox::daughter_order(release, &order, &purchase, &key, &id, 1, &id);
    let deletion = WalletCall {
        to: contract,
        method: "miner.order.delete_machine".into(),
        body: json!({"order":u64::MAX}),
        value: 0,
    };
    let fuel = tee_market_api::machine_fuel(admitted.count());
    let call = call.ok()?.1.cost_with_fuel(fuel).ok()?;
    let cleanup = tee_market_api::MINER_ORDER_CLEANUP_FUEL;
    let deletion = deletion.cost_with_fuel(cleanup).ok()?;
    call.checked_add(deletion)?.checked_add(ACCOUNT_MINIMUM)
}

/// When the money for a machine is read: at the start, when a rental without a machine is new, and with
/// the 300 s at which the program of the owner reads the balances of its accounts (M G8).
#[derive(Default)]
struct Reads {
    waiting: Vec<[u8; 64]>,
    last: Option<Instant>,
}

impl Reads {
    fn due(&mut self, rentals: &[Rental], now: Instant) -> bool {
        let open = |r: &&Rental| r.delivered != Some(true) && r.closed.is_none();
        let waiting: Vec<_> = rentals.iter().filter(open).map(|r| r.order).collect();
        let new = waiting.iter().any(|order| !self.waiting.contains(order));
        self.waiting = waiting;
        let step = |last| now.duration_since(last) >= Duration::from_secs(300);
        let due = new || self.last.is_none_or(step);
        if due {
            self.last = Some(now);
        }
        due
    }
}

/// Whether the seller wallet can pay the machine of the next rental.
struct Machine {
    chain: Arc<NetworkChain>,
    release: NetworkRelease,
    operator: [u8; 32],
    wallet: [u8; 64],
    events: Vec<Event>,
    after: Option<String>,
    /// What was said last.
    short: bool,
}

impl Machine {
    /// What the wallet must hold for the machine and what it holds.
    async fn read(&mut self) -> Result<(u128, u128), String> {
        let (network, vector) = (&self.release.network, &self.release.market_package_vector);
        let contract = sbc3::operator_order(network, vector, &self.operator);
        let contract = contract.map_err(|_| "invalid network release")?;
        let read = self.chain.events(Some(&contract), None, self.after.clone());
        let (events, after) = read.await?;
        daughter_chain::read_on(&mut self.events, events);
        self.after = after.or(self.after.take());
        let now = self.chain.newest_block_time().await?;
        let cost = machine_cost(&self.release, self.operator, &self.events, now)
            .ok_or("the deployment module offers no machine for a sandbox")?;
        let funds = self.chain.contract_funds(&self.wallet).await?;
        let (held, rent) = funds.ok_or("the seller wallet is not deployed")?;
        Ok((cost + rent.owed(now).unwrap_or(rent.due), held))
    }

    /// The line for the owner when the wallet stopped to be able to pay a machine or can pay one again.
    fn told(&mut self, (needed, held): (u128, u128)) -> Option<String> {
        let short = held < needed;
        if std::mem::replace(&mut self.short, short) == short {
            return None;
        }
        Some(if short {
            format!(
                "the seller wallet cannot pay the machine of a sandbox: it holds {held} SHELL base units and \
                 needs {needed}: send it {} more. The miner orders the machine of a waiting rental as soon as \
                 the money is there; an order without a machine is refunded after its ordered time",
                needed - held
            )
        } else {
            "the seller wallet can pay the machine of a sandbox".into()
        })
    }
}

fn failed(error: Error, order: u64) -> String {
    match error {
        Error::Identity(reason) if reason == "the miner TLS key changed" => {
            format!("this server now runs another miner: your miner of order {order} was replaced")
        }
        other => format!("{other:?}"),
    }
}

async fn refresh_signer(client: &SellerClient, file: &std::path::Path) {
    match read_key(file) {
        Ok(seed) => {
            if let Err(error) = client
                .refresh_wallet_key(Zeroizing::new(hex::encode(*seed).into_bytes()))
                .await
            {
                eprintln!("Wallet key refresh: {error:?}");
            }
        }
        Err(_) => eprintln!("The operational key file cannot be read"),
    }
}

/// Keeps the client running, whose collateral the registration needs, and prints each new state.
async fn watch(
    client: &SellerClient,
    order: u64,
    file: &std::path::Path,
    mut machine: Option<Machine>,
) -> Result<(), String> {
    let mut last = String::new();
    let mut reads = Reads::default();
    loop {
        // Before the registration there is no sale capacity, so a failed read is a state.
        refresh_signer(client, file).await;
        let status = client.status().await;
        if let Err(error @ Error::Identity(_)) = status {
            return Err(failed(error, order));
        }
        let offers = client.offers().await;
        if let Err(Error::Identity(_)) = &offers {
            return Err(failed(offers.unwrap_err(), order));
        }
        let due = matches!(&status, Ok(status) if status.sandbox.is_some_and(|s| s.enabled)
            && reads.due(&status.rentals, Instant::now()));
        if let Some(machine) = machine.as_mut().filter(|_| due) {
            // A failed read decides nothing: the next one follows.
            if let Some(line) = machine
                .read()
                .await
                .ok()
                .and_then(|read| machine.told(read))
            {
                println!("{line}");
            }
        }
        let now = match status {
            Ok(Status {
                sealed,
                signing_status,
                boosts_warning,
                registration,
                stopped,
                sale,
                sale_blocked,
                sandbox,
                rentals,
                ..
            }) => format!(
                "sealed {sealed}, Wallet {signing_status}, Boosts warning {boosts_warning:?}, registration {registration:?}, stopped {stopped:?}, sale {sale:?}, sale_blocked {sale_blocked:?}, \
                 offers {offers:?}, sandbox {sandbox:?}, rentals {rentals:?}"
            ),
            Err(error) => format!("{error:?}"),
        };
        if now != last {
            println!("{now}");
            last = now;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

// B3, P8, T §9.1: the applied snapshot reports funded offers and reservations separately.
// An idle open deal still reserves a slot even when it has no active request.
fn withdrawn(
    capacity: &SaleCapacity,
    accepted: Option<u64>,
    pair: &(String, String),
) -> Option<(u32, bool)> {
    let (applied, pairs) = capacity;
    if Some(*applied) != accepted {
        return None;
    }
    let reserved = match pairs.get(pair) {
        None => 0,
        Some(p) if p.requested == Some(0) && p.offered == Some(0) => p.reserved?,
        _ => return None,
    };
    // The snapshot includes configured models and reservations from earlier withdrawals.
    let keep_key = pairs.keys().any(|(_, endpoint)| endpoint == &pair.1);
    Some((reserved, keep_key))
}

fn remove_pair(models: &mut Value, model: &str, endpoint: &str) {
    let Some(models) = models.as_object_mut() else {
        return;
    };
    if let Some(endpoints) = models.get_mut(model).and_then(Value::as_object_mut) {
        endpoints.remove(endpoint);
        if endpoints.is_empty() {
            models.remove(model);
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [config, command, rest @ ..] = args.as_slice() else {
        return Err(USAGE.into());
    };
    let inputs: Inputs =
        serde_json::from_slice(&read(&config.into())?).map_err(|error| error.to_string())?;
    let network = &inputs.network_dir;
    if let ("update", [contracts]) = (command.as_str(), rest) {
        let update =
            tee_seller::update::run(network, &inputs.wallet, &inputs.wallet_key, contracts);
        println!("{}", update.await?);
        return Ok(());
    }
    fs::create_dir_all(&inputs.state).map_err(|error| error.to_string())?;
    let start = Start::client(network)?;
    let (gosh, packages) = (start.settings.gosh, start.settings.packages);
    let nitro = k1::nitro_verifier(&packages, &gosh);
    let releases = k1::code_store(&packages, &gosh);
    let verifier = address(&inputs.verifier_snp)?;
    let sandbox = match &inputs.sandbox {
        None => None,
        Some(files) => Some(
            NetworkRelease::from_canonical(&read(&files.network_release)?)
                .map_err(|_| "invalid network release")?,
        ),
    };
    let chain = Arc::new(
        NetworkChain::client(start.settings, &[], &[nitro, verifier, releases])?
            .with_service(sandbox)
            .with_wallet(address(&inputs.wallet)?),
    );
    match chain.working_balance().await {
        Ok(Some(warning)) | Err(warning) => eprintln!("Boosts working balance: {warning}"),
        Ok(None) => {}
    }
    let saved = inputs.state.join("seller.json");
    let state: Value = match fs::read(&saved) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "invalid saved state")?,
        Err(_) => json!({"binding":null,"models":{}}),
    };
    if command == "status" && !state["binding"].is_object() {
        return Err("status requires a saved owner binding".into());
    }
    let mut models = state["models"].clone();
    // The provider's key while a pair is sold.
    let sold = models.as_object().is_some_and(|models| !models.is_empty());
    let granted = sold.then(|| provider_key(&inputs.api_key)).transpose()?;
    let wallet_key = read_key(&inputs.wallet_key)?;
    if command == "sandbox" && sandbox.is_none() {
        return Err("the command needs `sandbox` in CONFIG".into());
    }
    if command == "sandbox-service" {
        let (Some(release), Some(files), [funding]) = (&sandbox, &inputs.sandbox, rest) else {
            return Err("sandbox-service needs `sandbox` in CONFIG and FUNDING".into());
        };
        let code = |name| files.service_code.join(name);
        let artifacts = BookArtifacts {
            wasm: code("contract.wasm"),
            acab: code("contract.acab"),
            descriptor: code("contract.descriptor"),
        };
        let key = Zeroizing::new(hex::encode(*wallet_key).into_bytes());
        let funding = funding.parse().map_err(|_| "invalid FUNDING")?;
        let service = chain
            .deploy_service(&key, &artifacts, release, funding)
            .await
            .map_err(|error| format!("{error:?}"))?;
        println!("service {}", hex::encode(service));
        return Ok(());
    }
    let seller = Seller {
        wallet: address(&inputs.wallet)?,
        wallet_key: Zeroizing::new(hex::encode(*wallet_key).into_bytes()),
        verifier,
        releases,
        nitro,
        operator: gosh,
        order: inputs.order,
        models: models.clone(),
        address: None,
        verifier_wasm: start.verifier_wasm,
    };
    let config = Config {
        seller,
        network: gosh,
        owner: SigningKey::from_bytes(&*read_key(&inputs.owner_key)?),
        policy: serde_json::from_slice(&read(&inputs.policy)?)
            .map_err(|_| "invalid verification policy")?,
        sandbox,
        restore: Some(state["binding"].clone()).filter(|binding| !binding.is_null()),
        last_seq: state["last_seq"].as_u64().unwrap_or(0),
        credentials: [(inputs.endpoint.clone(), granted)].into(),
        on_bound: Some({
            let (saved, models) = (saved.clone(), models.clone());
            Box::new(move |binding| {
                if let Err(error) = save(&saved, binding, &models, None) {
                    println!("{}: {error}; keep the binding {binding}", saved.display());
                }
            })
        }),
    };
    let machine = sandbox.map(|release| Machine {
        chain: chain.clone(),
        release,
        operator: gosh,
        wallet: config.seller.wallet,
        events: Vec::new(),
        after: None,
        short: false,
    });
    let vendor = Arc::new(ChipVendor::new()?.with_state(&inputs.state));
    let api = Arc::new(Https::new()?);
    let connected = match (command.as_str(), rest) {
        ("withdraw", [model]) => {
            let pair = (model.as_str(), inputs.endpoint.as_str());
            SellerClient::connect_to_withdraw(config, chain, vendor, api, pair).await
        }
        _ => SellerClient::connect(config, chain, vendor, api)
            .await
            .map(Some),
    };
    let Some(mut client) = connected.map_err(|error| failed(error, inputs.order))? else {
        let model = &rest[0];
        remove_pair(&mut models, model, &inputs.endpoint);
        save(
            &saved,
            &state["binding"],
            &models,
            state["last_seq"].as_u64(),
        )?;
        println!(
            "withdrawn: {model} by the seller wallet alone; the miner was not reached. If it still \
             runs it can offer the model again: run withdraw again when it answers"
        );
        return Ok(());
    };
    let command = (command.as_str(), rest);
    let result = run(&client, &inputs, &saved, &mut models, command, machine).await;
    if result.is_err() {
        client.finish_replacement().await;
    }
    result
}

async fn run(
    client: &SellerClient,
    inputs: &Inputs,
    saved: &PathBuf,
    models: &mut Value,
    (command, rest): (&str, &[String]),
    mut machine: Option<Machine>,
) -> Result<(), String> {
    let failed = |error| failed(error, inputs.order);
    let status = answered(client, async || client.status().await)
        .await
        .map_err(failed)?;
    println!(
        "connected: owner bound {}, registration {:?}",
        status.owner_bound, status.registration
    );
    println!("sealed {}", status.sealed);
    for (model, reason) in &status.sale_blocked {
        println!("sale_blocked {model:?} {reason}");
    }
    if !status.sealed {
        eprintln!(
            "Warning: miner state is not sealed. A restart can lose the keys and owner binding."
        );
    }
    if command == "status" && rest.is_empty() {
        let offered = status.sandbox.is_some_and(|sandbox| sandbox.enabled);
        if let Some(machine) = machine.as_mut().filter(|_| offered) {
            match machine.read().await {
                Ok(read) => machine
                    .told(read)
                    .iter()
                    .for_each(|line| println!("{line}")),
                Err(error) => eprintln!("the cost of a sandbox machine is not known: {error}"),
            }
        }
        return Ok(());
    }
    let save = |models: &Value, seq| save(saved, &json!(status.binding), models, seq);
    let last_seq = async || {
        let status = answered(client, async || client.status().await).await;
        status.map(|status| status.last_seq).map_err(failed)
    };
    save(models, status.last_seq)?;
    let endpoint = inputs.endpoint.clone();

    match (command, rest) {
        ("models", []) => {
            let key = provider_key(&inputs.api_key)?;
            let discovered = answered(client, async || {
                client.set_provider(&endpoint, Some(key.clone())).await
            })
            .await;
            for model in discovered.map_err(failed)? {
                println!("{model:?}");
            }
            save(models, last_seq().await?)?;
        }
        ("sell", [model, rates, slots, rest @ ..]) if rest.len() <= 1 => {
            let context_length = rest
                .first()
                .map(|value| {
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or("invalid context length")
                })
                .transpose()?;
            let rates = rates_of(rates)?;
            let slots = slots.parse().map_err(|_| "invalid slots")?;
            models[model][&endpoint] = json!({"rates":rates,"deals":slots});
            if let Some(length) = context_length {
                models[model][&endpoint]["context_length"] = json!(length);
            }
            save(models, status.last_seq)?;
            // Without the key the miner discovers no model of the endpoint and offers nothing.
            let mut known = answered(client, async || client.models().await)
                .await
                .map_err(failed)?;
            if !known.iter().any(|m| m.endpoint == endpoint && m.ready) {
                let key = provider_key(&inputs.api_key)?;
                known = answered(client, async || {
                    client.set_provider(&endpoint, Some(key.clone())).await
                })
                .await
                .map_err(failed)?;
                save(models, last_seq().await?)?;
            }
            if rates.is_tokens()
                && context_length.is_none()
                && !known.iter().any(|entry| {
                    entry.endpoint == endpoint
                        && entry.model == *model
                        && entry.context_length.is_some()
                })
            {
                println!("The model is not offered without a context length. Repeat sell with CONTEXT if the provider reports none.");
            }
            let options = SellOptions {
                model: model.clone(),
                endpoint,
                rates,
                slots,
                context_length,
            };
            let sale = answered(client, async || client.sell(options.clone()).await)
                .await
                .map_err(failed)?;
            println!("{sale:?}");
            watch(client, inputs.order, &inputs.wallet_key, machine).await?;
        }
        ("sandbox", [off]) if off == "off" => {
            let current = status.sandbox.ok_or("no Sandbox configuration")?;
            let config = SandboxConfigure {
                enabled: false,
                ..current
            };
            println!("{:?}", configure(client, config).await.map_err(failed)?);
        }
        ("sandbox", [profile, price, slots]) => {
            let profile: Vec<u64> = profile.split(',').filter_map(|p| p.parse().ok()).collect();
            let [vcpu, ram_mib, disk_mib] = profile[..] else {
                return Err("VCPU,RAM_MIB,DISK_MIB are required".into());
            };
            let config = SandboxConfigure {
                enabled: true,
                profile: Profile {
                    vcpu,
                    ram_mib,
                    disk_mib,
                },
                min_price_per_second: price.parse().map_err(|_| "invalid price")?,
                slots: slots.parse().map_err(|_| "invalid slots")?,
            };
            let config = configure(client, config).await.map_err(failed)?;
            println!("{config:?}");
            watch(client, inputs.order, &inputs.wallet_key, machine).await?;
        }
        ("withdraw", [model]) => {
            let sale = answered(client, async || client.withdraw(model, &endpoint).await)
                .await
                .map_err(failed)?;
            println!("{sale:?}");
            let pair = (model.clone(), endpoint.clone());
            let (reserved, keep_key) = loop {
                refresh_signer(client, &inputs.wallet_key).await;
                let status = client.status().await;
                if matches!(status, Err(Error::Identity(_))) {
                    status.as_ref().map_err(|e| failed(e.clone()))?;
                }
                if let Ok(Status {
                    sale: Some(capacity),
                    config_seq,
                    ..
                }) = status
                {
                    if let Some(result) = withdrawn(&capacity, config_seq, &pair) {
                        break result;
                    }
                }
                println!("waiting for withdrawal of {model} at {endpoint}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            };
            remove_pair(models, model, &endpoint);
            save(models, last_seq().await?)?;
            if reserved > 0 {
                println!("withdrawn: {model} at {endpoint} still has {reserved} reserved slots for open deals or pending settlement");
            } else {
                if !keep_key {
                    answered(client, async || client.set_provider(&endpoint, None).await)
                        .await
                        .map_err(failed)?;
                    save(models, last_seq().await?)?;
                }
                println!("withdrawn");
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

#[cfg(test)]
use tee_seller::{avm_events::EventField, method_id, sandbox::Closed as SandboxClosed};
#[cfg(test)]
#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

#[cfg(test)]
mod tests {
    use super::*;
    use tee_seller_client::sdk::Allocation;

    fn network_release() -> NetworkRelease {
        NetworkRelease {
            network: [0x41; 32],
            market_package_vector: [0x61; 352].into(),
            service_package: [0x62; 32],
            order_package: [0x63; 32],
            order_selected_code_id: [0x64; 32],
            order_code_hash: [0x65; 32],
            order_descriptor_hash: [0x66; 32],
        }
    }

    /// The events of the operator's order contract that offer a machine at `price`.
    fn hosting(price: u128) -> Vec<Event> {
        let release = network_release();
        let (network, vector) = (&release.network, &release.market_package_vector);
        let contract = sbc3::operator_order(network, vector, &[0x71; 32]).unwrap();
        let (profile, binding) = ([0x72; 32], release.service_binding().to_canonical());
        let list = format!(
            r#"[{{"number":2,"name":"vpsbg","price":{price},"profile_sha256":"{}"}}]"#,
            hex::encode(profile)
        );
        let digest = |bytes: &[u8]| sandbox_records::crypto::sha256(bytes);
        let listed = fx::data("hosting_sha256", &digest(list.as_bytes()));
        let mut offer = fx::event(&contract, "miner.order.hosting_v2", &[listed], 1);
        fx::numbered(&mut offer, "miner.order.hosting_list", list.as_bytes(), &[]);
        let fields = [
            fx::data("hosting_profile_sha256", &profile),
            fx::num("module_generation", 3),
            fx::data("module_release_id", &[0x73; 32]),
            fx::data("provider_name", b"vpsbg"),
            fx::data("release_id", &[0x74; 32]),
            fx::data("service_binding_sha256", &digest(&binding)),
        ];
        let admitted = daughter_chain::ORDER_ADMITTED;
        vec![offer, fx::event(&contract, admitted, &fields, 2)]
    }

    /// GOSH Sandbox §3: the owner reads the balance at which the miner orders a machine. The same
    /// amount beside the price is that of the miner's own check of its wallet.
    #[test]
    fn the_machine_of_a_sandbox_costs_what_the_miner_needs() {
        let release = network_release();
        let cost = |price| machine_cost(&release, [0x71; 32], &hosting(price), 1_000);
        assert_eq!(cost(5_000), Some(5_000 + BESIDE_THE_PRICE));
        assert_eq!(cost(7_000), Some(7_000 + BESIDE_THE_PRICE));
        // Without a hosting entry or its admitted release there is no price.
        for row in 0..2 {
            let events = &hosting(5_000)[row..=row];
            assert_eq!(machine_cost(&release, [0x71; 32], events, 1_000), None);
        }
    }
    const BESIDE_THE_PRICE: u128 = 132_500_000_000;

    /// M G8: the passes of `watch` between two readings of the balance ask the network nothing.
    #[test]
    fn the_money_for_a_machine_is_read_at_the_start_for_a_new_rental_and_every_300_s() {
        let rental = |order, delivered| Rental {
            order: [order; 64],
            terms_sha256: [0; 32],
            terms: None,
            order_sha256: None,
            delivered,
            starts_at: None,
            ends_at: None,
            rent: 0,
            closed: None,
            refund_sent: None,
        };
        let (mut reads, start) = (Reads::default(), Instant::now());
        let mut due = |rentals: &[Rental], s| reads.due(rentals, start + Duration::from_secs(s));
        assert!(due(&[], 0));
        assert!(!due(&[], 5));
        assert!(due(&[rental(1, None)], 10));
        assert!(!due(&[rental(1, None)], 15));
        // A rental that has its machine needs no money.
        assert!(!due(&[rental(1, Some(true)), rental(2, Some(true))], 20));
        assert!(!due(&[], 309));
        assert!(due(&[], 310));
        assert!(!due(&[], 315));
    }

    #[test]
    fn withdraw_only_the_named_pair() {
        let pair = ("a".into(), "url".into());
        let offer = Allocation {
            requested: Some(1),
            reserved: Some(1),
            offered: Some(1),
            active: Some(0),
        };
        let mut capacity = (
            7,
            [
                (("b".into(), "url".into()), offer),
                (("a".into(), "other".into()), offer),
            ]
            .into(),
        );
        assert_eq!(withdrawn(&capacity, Some(6), &pair), None);
        assert_eq!(withdrawn(&capacity, Some(7), &pair), Some((0, true)));
        capacity.1.remove(&("b".into(), "url".into()));
        assert_eq!(withdrawn(&capacity, Some(7), &pair), Some((0, false)));
        capacity.1.insert(
            pair.clone(),
            Allocation {
                requested: Some(0),
                ..offer
            },
        );
        assert_eq!(withdrawn(&capacity, Some(7), &pair), None);
        capacity.1.get_mut(&pair).unwrap().offered = Some(0);
        assert_eq!(withdrawn(&capacity, Some(7), &pair), Some((1, true)));
    }

    #[test]
    fn save_the_remaining_models() {
        let mut models = json!({"a":{"url":1,"other":2},"b":{"url":3}});
        remove_pair(&mut models, "a", "url");
        assert_eq!(models, json!({"a":{"other":2},"b":{"url":3}}));
        remove_pair(&mut models, "b", "url");
        assert_eq!(models, json!({"a":{"other":2}}));
    }
}

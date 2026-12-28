//! Sells inference through a delivered miner on a network:
//!
//! ```sh
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG models
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sell MODEL INPUT,CACHED,OUTPUT SLOTS
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG withdraw MODEL
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sandbox-service FUNDING
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sandbox VCPU,RAM_MIB,DISK_MIB PRICE SLOTS
//! cargo run --release -p tee-seller-client --example sell_on_network -- CONFIG sandbox off
//! ```
//!
//! The first run binds the miner to the seller. `sell` then keeps running, because the client also
//! delivers the collateral with which the seller registers and renews; stop it with Ctrl-C.
//! `withdraw` removes one model at the configured endpoint. Stop the running seller first,
//! run `withdraw`, then restart the seller for open deals and other models. Use the same sequence
//! after the last deal closes to revoke an idle key.
//! `sandbox-service` deploys the seller's Sandbox service once with `FUNDING` SHELL base units from
//! the seller wallet; run it before the first `sandbox`. `sandbox` rents sandboxes out at `PRICE`
//! SHELL base units per minute and keeps running like `sell`.
//! `state` keeps the public binding proof and the models for the next run.
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

use ed25519_dalek::SigningKey;
use sandbox_records::Record;
use serde::Deserialize;
use serde_json::{json, Value};
use tee_seller::{
    k1,
    network::{read_key, BookArtifacts, NetworkChain, Start},
};
use tee_seller_client::sdk::SaleCapacity;
use tee_seller_client::{
    sdk::{Config, NetworkRelease, Profile, SandboxConfigure, SellOptions, SellerClient, Status},
    ChipVendor, Https, Seller,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    /// The network inputs of the miner image: `network.json` and the files that it names.
    network_dir: PathBuf,
    /// The verification policy of the ordered miner release.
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
    /// A directory on a memory-only filesystem, such as one under `/dev/shm`: the AVM SDK reads the
    /// wallet key from a file there during each call, and the client refuses a disk.
    key_dir: PathBuf,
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

const USAGE: &str = "usage: sell_on_network CONFIG status | models | sell MODEL INPUT,CACHED,OUTPUT SLOTS | \
    withdraw MODEL | sandbox-service FUNDING | sandbox VCPU,RAM_MIB,DISK_MIB PRICE SLOTS | sandbox off";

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

/// The state of the next run: the binding proof and the models.
fn save(file: &PathBuf, binding: &Value, models: &Value) -> Result<(), String> {
    let state = json!({"binding":binding,"models":models});
    fs::write(file, state.to_string()).map_err(|error| error.to_string())
}

/// Keeps the client running, whose collateral the registration needs, and prints each new state.
fn failed(error: tee_seller_client::sdk::Error, order: u64) -> String {
    match error {
        tee_seller_client::sdk::Error::Identity(reason)
            if reason == "the miner TLS key changed" =>
        {
            format!("this server now runs another miner: your miner of order {order} was replaced")
        }
        other => format!("{other:?}"),
    }
}

async fn watch(client: &SellerClient, order: u64) -> Result<(), String> {
    let mut last = String::new();
    loop {
        // Before the registration there is no sale capacity, so a failed read is a state.
        let status = client.status().await;
        if let Err(error @ tee_seller_client::sdk::Error::Identity(_)) = status {
            return Err(failed(error, order));
        }
        let offers = client.offers().await;
        if let Err(tee_seller_client::sdk::Error::Identity(_)) = &offers {
            return Err(failed(offers.unwrap_err(), order));
        }
        let now = match status {
            Ok(Status {
                sealed,
                registration,
                stopped,
                sale,
                sale_blocked,
                sandbox,
                rentals,
                ..
            }) => format!(
                "sealed {sealed}, registration {registration:?}, stopped {stopped:?}, sale {sale:?}, sale_blocked {sale_blocked:?}, \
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
    for directory in [&inputs.state, &inputs.key_dir] {
        fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    }
    let start = Start::open(network, &inputs.key_dir)?;
    let (gosh, packages) = (start.settings.gosh, start.settings.packages);
    let nitro = k1::nitro_verifier(&packages, &gosh);
    let releases = k1::code_store(&packages, &gosh);
    let verifier = address(&inputs.verifier_snp)?;
    let chain = Arc::new(NetworkChain::new(
        start.settings,
        &[],
        &[nitro, verifier, releases],
        start.proof,
    )?);
    let saved = inputs.state.join("seller.json");
    let state: Value = match fs::read(&saved) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|_| "invalid saved state")?,
        Err(_) => json!({"binding":null,"models":{}}),
    };
    if command == "status" && !state["binding"].is_object() {
        return Err("status requires a saved owner binding".into());
    }
    let mut models = state["models"].clone();
    let wallet_key = read_key(&inputs.wallet_key)?;
    let sandbox = match &inputs.sandbox {
        None => None,
        Some(files) => Some(
            NetworkRelease::from_canonical(&read(&files.network_release)?)
                .map_err(|_| "invalid network release")?,
        ),
    };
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
    let mut client = SellerClient::connect(
        Config {
            seller,
            network: gosh,
            owner: SigningKey::from_bytes(&*read_key(&inputs.owner_key)?),
            policy: serde_json::from_slice(&read(&inputs.policy)?)
                .map_err(|_| "invalid verification policy")?,
            sandbox,
            restore: Some(state["binding"].clone()).filter(|binding| !binding.is_null()),
            on_bound: Some({
                let (saved, models) = (saved.clone(), models.clone());
                Box::new(move |binding| {
                    if let Err(error) = save(&saved, binding, &models) {
                        println!("{}: {error}; keep the binding {binding}", saved.display());
                    }
                })
            }),
        },
        chain,
        Arc::new(ChipVendor::new()?.with_state(&inputs.state)),
        Arc::new(Https::new()?),
    )
    .await
    .map_err(|error| failed(error, inputs.order))?;
    let result = run(&client, &inputs, &saved, &mut models, command, rest).await;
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
    command: &str,
    rest: &[String],
) -> Result<(), String> {
    let failed = |error| failed(error, inputs.order);
    let status = client.status().await.map_err(failed)?;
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
        return Ok(());
    }
    let save = |models: &Value| save(saved, &json!(status.binding), models);
    save(models)?;
    let endpoint = inputs.endpoint.clone();

    match (command, rest) {
        ("models", []) => {
            let key = provider_key(&inputs.api_key)?;
            let models = client.set_provider(&endpoint, Some(key)).await;
            for model in models.map_err(failed)? {
                println!("{model:?}");
            }
        }
        ("sell", [model, prices, slots]) => {
            let prices: Vec<u64> = prices.split(',').filter_map(|p| p.parse().ok()).collect();
            let prices = prices.try_into().map_err(|_| "three prices are required")?;
            let slots = slots.parse().map_err(|_| "invalid slots")?;
            models[model][&endpoint] = json!({"prices":prices,"deals":slots});
            save(models)?;
            // Without the key the miner discovers no model of the endpoint and offers nothing.
            let known = client.models().await.map_err(failed)?;
            if !known.iter().any(|m| m.endpoint == endpoint && m.ready) {
                let key = provider_key(&inputs.api_key)?;
                client
                    .set_provider(&endpoint, Some(key))
                    .await
                    .map_err(failed)?;
            }
            let sale = client
                .sell(SellOptions {
                    model: model.clone(),
                    endpoint,
                    prices,
                    slots,
                    context_length: None,
                })
                .await
                .map_err(failed)?;
            println!("{sale:?}");
            watch(client, inputs.order).await?;
        }
        ("sandbox", [off]) if off == "off" => {
            let current = status.sandbox.ok_or("no Sandbox configuration")?;
            let config = SandboxConfigure {
                enabled: false,
                ..current
            };
            println!(
                "{:?}",
                client.configure_sandboxes(config).await.map_err(failed)?
            );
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
                min_price_per_minute: price.parse().map_err(|_| "invalid price")?,
                slots: slots.parse().map_err(|_| "invalid slots")?,
            };
            let config = client.configure_sandboxes(config).await.map_err(failed)?;
            println!("{config:?}");
            watch(client, inputs.order).await?;
        }
        ("withdraw", [model]) => {
            let sale = client.withdraw(model, &endpoint).await.map_err(failed)?;
            println!("{sale:?}");
            let pair = (model.clone(), endpoint.clone());
            let (reserved, keep_key) = loop {
                let status = client.status().await;
                if matches!(status, Err(tee_seller_client::sdk::Error::Identity(_))) {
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
            save(models)?;
            if reserved > 0 {
                println!("withdrawn: {model} at {endpoint} still has {reserved} reserved slots for open deals or pending settlement");
            } else {
                if !keep_key {
                    client.set_provider(&endpoint, None).await.map_err(failed)?;
                }
                println!("withdrawn");
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tee_seller_client::sdk::Allocation;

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

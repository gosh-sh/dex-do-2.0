//! Votes on the providers of the mining list with the NACKL of a seller wallet, one call per run:
//!
//! ```sh
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG address
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG init
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG status
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG check-key
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG record FILE
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG fund NACKL
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG cancel
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG propose ENDPOINT NACKL
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG vote ID yes|no NACKL
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG finalize ID
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG reclaim ID
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG sync MODEL
//! ```
//!
//! CONFIG is the file of `sell_on_network`, and `state` is shared with it. End that program first:
//! one program at a time sends with a wallet. NACKL is in base units.
//!
//! `address` prints the addresses of the key's wallet and of its Boosts, and the SHELL that `init`
//! takes. `init` creates the wallet with the choice to import NACKL, which a wallet created in
//! another way never gets. These two need no miner; until there is one, `order` is 0 and `wallet`
//! any text. Every other command connects to the miner of `order` and binds it on the first run.
//! With an Intel TDX miner each start that connects can take another 100 SHELL from the wallet, for
//! the miner's collateral in the verifier contract.
//!
//! `record` sends the record of the migration service with its signature, as raw bytes; `fund`
//! deposits its NACKL, `cancel` ends an import that is not active. `propose` opens the vote on the
//! admission of ENDPOINT with NACKL for it and costs 1000 SHELL, which never come back. After seven
//! days `finalize` applies the result, `reclaim` takes the votes back and `sync` brings the list to
//! the Book of MODEL.
//!
//! No command has a time limit. Ctrl-C ends the wait and not the call, so read `status` before you
//! repeat one: a second `vote` or `fund` adds to the first.
use std::{fs, path::PathBuf, sync::Arc};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use tee_seller::{
    k1,
    network::{read_key, NetworkChain, Start},
    Chain,
};
use tee_seller_client::{
    sdk::{Config, SellerClient},
    ChipVendor, Https, Seller,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Inputs {
    network_dir: PathBuf,
    policy: PathBuf,
    wallet: String,
    wallet_key: PathBuf,
    owner_key: PathBuf,
    order: u64,
    verifier_snp: String,
    state: PathBuf,
    key_dir: PathBuf,
}

fn address(text: &str) -> Result<[u8; 64], String> {
    let mut address = [0; 64];
    hex::decode_to_slice(text.replace(':', ""), &mut address).map_err(|_| "invalid address")?;
    Ok(address)
}

fn number<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    text.parse().map_err(|_| format!("not a number: {text}"))
}

fn debug<E: std::fmt::Debug>(error: E) -> String {
    format!("{error:?}")
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let [config, command @ ..] = &args[..] else {
        return Err("usage: vote_on_network CONFIG COMMAND".into());
    };
    let read = |path: &PathBuf| fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let inputs: Inputs = serde_json::from_slice(&read(&config.into())?).map_err(debug)?;
    for directory in [&inputs.state, &inputs.key_dir] {
        fs::create_dir_all(directory).map_err(debug)?;
    }
    let network = &inputs.network_dir;
    let start = Start::open(network, &inputs.key_dir)?;
    let (gosh, packages) = (start.settings.gosh, start.settings.packages);
    let nitro = k1::nitro_verifier(&packages, &gosh);
    let releases = k1::code_store(&packages, &gosh);
    let verifier = address(&inputs.verifier_snp)?;
    let watched = [nitro, verifier, releases];
    let chain = NetworkChain::new(start.settings, &[], &watched, start.proof)?;
    let chain = Arc::new(chain);
    let seed = read_key(&inputs.wallet_key)?;
    let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let wallet = chain.wallet_address(&key).ok_or("no wallet address")?;
    match command {
        ["address"] => {
            let market = chain.market().ok_or("no market packages")?;
            let boosts = tee_market_api::k1::boosts(&market, &tee_market_api::Address(wallet));
            println!(
                "wallet {}\nboosts {}",
                hex::encode(wallet),
                hex::encode(boosts.0)
            );
            println!("wallet key {}", hex::encode(key));
            let funding = chain.wallet_init_funding();
            println!("SHELL base units to create the wallet {funding}");
            return Ok(());
        }
        ["init"] => {
            chain
                .init_wallet_with_migration(&seed)
                .await
                .map_err(debug)?;
            println!("created {}", hex::encode(wallet));
            return Ok(());
        }
        _ => {}
    }
    if address(&inputs.wallet)? != wallet {
        return Err("CONFIG names another wallet than its key".into());
    }
    let saved = inputs.state.join("seller.json");
    let state: Value = match fs::read(&saved) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(debug)?,
        Err(_) => json!({"binding":null,"models":{}}),
    };
    let models = state["models"].clone();
    let seller = Seller {
        wallet,
        wallet_key: Zeroizing::new(hex::encode(*seed).into_bytes()),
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
        policy: serde_json::from_slice(&read(&inputs.policy)?).map_err(debug)?,
        sandbox: None,
        restore: Some(state["binding"].clone()).filter(|binding| !binding.is_null()),
        on_bound: Some(Box::new(move |binding| {
            let state = json!({"binding":binding,"models":models});
            if let Err(error) = fs::write(&saved, state.to_string()) {
                println!("{}: {error}; keep the binding {binding}", saved.display());
            }
        })),
    };
    let (vendor, api) = (
        Arc::new(ChipVendor::new()?.with_state(&inputs.state)),
        Arc::new(Https::new()?),
    );
    let client = SellerClient::connect(config, chain, vendor, api).await;
    let client = client.map_err(debug)?;
    println!("connected");
    match command {
        ["status"] => {
            println!("{:#?}", client.mining().await.map_err(debug)?);
            println!("{:#?}", client.proposals().await.map_err(debug)?);
        }
        ["check-key"] => client.check_migration_key().await.map_err(debug)?,
        ["record", file] => {
            let active = client.submit_migration_record(&read(&file.into())?).await;
            println!("active {}", active.map_err(debug)?);
        }
        ["fund", nackl] => {
            let active = client.fund_migration(number(nackl)?).await;
            println!("active {}", active.map_err(debug)?);
        }
        ["cancel"] => client.cancel_migration().await.map_err(debug)?,
        ["propose", endpoint, nackl] => {
            let id = client.propose(endpoint, true, number(nackl)?).await;
            println!("proposal {}", id.map_err(debug)?);
        }
        ["vote", id, side @ ("yes" | "no"), nackl] => {
            let voted = client.vote(number(id)?, *side == "yes", number(nackl)?);
            voted.await.map_err(debug)?;
        }
        ["finalize", id] => {
            let accepted = client.finalize_vote(number(id)?).await;
            println!("accepted {}", accepted.map_err(debug)?);
        }
        ["reclaim", id] => {
            let nackl = client.reclaim_votes(number(id)?).await;
            println!("returned {}", nackl.map_err(debug)?);
        }
        ["sync", model] => {
            client.sync_mining_providers(model).await.map_err(debug)?;
            println!("the Book holds the list");
        }
        _ => return Err("unknown command".into()),
    }
    Ok(())
}

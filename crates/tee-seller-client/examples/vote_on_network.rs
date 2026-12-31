//! Votes on the providers of the mining list with the NACKL of a seller wallet, one call per run:
//!
//! ```sh
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG address OWNER NONCE fresh|migrate
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG init OWNER NONCE fresh|migrate
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG status
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG check-key
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG record FILE
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG fund NACKL
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG cancel
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG propose ENDPOINT NACKL
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG vote ID yes|no NACKL
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG finalize ID
//! cargo run --release -p tee-seller-client --example vote_on_network -- CONFIG reclaim ID
//! ```
//!
//! CONFIG is the file of `sell_on_network`, and `state` is shared with it. End that program first:
//! one program at a time sends with a wallet. NACKL is in base units.
//!
//! The configured full Wallet address stays fixed. The key file holds its current signer.
//! With an Intel TDX miner each start that connects can take another 100 SHELL from the wallet, for
//! the miner's collateral in the verifier contract.
//!
//! `record` sends the record of the migration service with its signature, as raw bytes; `fund`
//! deposits its NACKL, `cancel` ends an import that is not active. `propose` opens the vote on the
//! admission of ENDPOINT with NACKL for it and costs 1000 SHELL, which never come back. After seven
//! days `finalize` applies the result and `reclaim` takes the votes back.
//!
//! No command has a time limit. Ctrl-C ends the wait and not the call, so read `status` before you
//! repeat one: a second `vote` or `fund` adds to the first.
use std::{fs, path::PathBuf, sync::Arc};

use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use tee_seller::{
    k1,
    network::{read_key, NetworkChain, Start, WalletDescriptor},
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
    fs::create_dir_all(&inputs.state).map_err(debug)?;
    let network = &inputs.network_dir;
    let start = Start::client(network)?;
    let (gosh, packages) = (start.settings.gosh, start.settings.packages);
    let nitro = k1::nitro_verifier(&packages, &gosh);
    let releases = k1::code_store(&packages, &gosh);
    let verifier = address(&inputs.verifier_snp)?;
    let watched = [nitro, verifier, releases];
    let wallet = address(&inputs.wallet)?;
    let chain = Arc::new(NetworkChain::client(start.settings, &[], &watched)?.with_wallet(wallet));
    let seed = read_key(&inputs.wallet_key)?;
    if let [action @ ("address" | "init"), owner, nonce, mode] = command {
        let descriptor = WalletDescriptor::from_args(owner, nonce, mode)?;
        let shared = chain.market().ok_or("invalid market")?;
        let expected = descriptor.address(&shared);
        if expected != wallet {
            return Err(format!("expected Wallet {}", hex::encode(expected)));
        }
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let quote = json!({
            "address":hex::encode(wallet),
            "funding":chain.wallet_init_funding().to_string(),
            "owner_call":descriptor.install_call(wallet,public),
        });
        if *action == "init" {
            chain.init_wallet(descriptor, &seed).await.map_err(debug)?;
        }
        println!("{quote}");
        return Ok(());
    }
    match chain.working_balance().await {
        Ok(Some(warning)) | Err(warning) => eprintln!("Boosts working balance: {warning}"),
        Ok(None) => {}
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
        // `sell_on_network`, which has the provider's key, compares the saved `last_seq`.
        last_seq: 0,
        credentials: Default::default(),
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
        _ => return Err("unknown command".into()),
    }
    Ok(())
}

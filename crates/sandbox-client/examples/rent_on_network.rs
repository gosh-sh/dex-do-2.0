//! Rents one sandbox from a seller on a network:
//!
//! ```sh
//! cargo run --release -p sandbox-client --example rent_on_network -- CONFIG run COMMAND
//! cargo run --release -p sandbox-client --example rent_on_network -- CONFIG close
//! ```
//!
//! `run` orders the sandbox, waits for its delivery, connects to it over attested TLS, runs
//! `COMMAND` there, closes the lease and prints the refund that the order's proved close names.
//! The seller is paid for the whole term at the delivery, so a close after it returns only what is
//! left of `native_fees`; a close before it also returns the rent. `state` keeps the order's nonce
//! and access key from before the order is funded: after an interruption run the program again
//! with the same configuration, and it continues the same order. `close` closes that order.
use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt,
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
use tee_seller::{
    daughter::Trust,
    network::{read_key, NetworkChain, Start},
    sandbox::Closed,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    /// The network inputs of the miner image: `network.json` and the files that it names.
    network_dir: PathBuf,
    /// The canonical `network-release.json` and the `daughter-manifest.json` files of the Sandbox
    /// release, and the `target/avm` directory of the release build of `contracts/sandbox-order`.
    network_release: PathBuf,
    daughter_manifests: Vec<PathBuf>,
    order_code: PathBuf,
    /// The DER certificates of the CAs that sign the sandboxes' certificates; the public roots
    /// without them. A sandbox of a test build needs its test CA here.
    #[serde(default)]
    daughter_tls_roots: Vec<PathBuf>,
    /// `TEE_Market.md` K4: the `policy_critical_at` of the release that this client accepts.
    #[serde(default)]
    policy_critical_at: u64,
    /// The file of the customer wallet's key. The wallet is deployed and holds SHELL.
    wallet_key: PathBuf,
    /// The wallet of the seller, `<dapp_id>:<account_id>`, and the terms that its service takes.
    seller_wallet: String,
    vcpu: u64,
    ram_mib: u64,
    disk_mib: u64,
    minutes: u64,
    /// In SHELL base units, as `native_fees`, the order's own network fees beside the rent.
    price_per_minute: u128,
    native_fees: u128,
    state: PathBuf,
    /// A directory on a memory-only filesystem, such as one under `/dev/shm`: the AVM SDK reads the
    /// wallet key from a file there during each call, and the client refuses a disk.
    key_dir: PathBuf,
}

/// The order that `state` keeps until it is closed.
#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub order: String,
    pub nonce: [u8; 32],
    pub access_key: Zeroizing<[u8; 32]>,
}

const USAGE: &str = "usage: rent_on_network CONFIG run COMMAND | close";

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// The pause after a read that failed for `reason`: 1 s, each further one in a row 1 s longer.
async fn pause(seconds: &mut u64, reason: &str) {
    eprintln!("a read failed: {reason}");
    *seconds += 1;
    tokio::time::sleep(Duration::from_secs(*seconds)).await;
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
    let mut failed = 0;
    loop {
        let opened = match client.get_info(&order).await {
            Err(Error::State("absent")) => client.create(request, access).await,
            Ok(info) if info.state == "pending" => {
                tokio::time::sleep(client.chain.block_production()).await;
                continue;
            }
            Ok(_) => client.connect(&order, access).await,
            Err(error) => Err(error),
        };
        match opened {
            Err(Error::Transport(reason)) => pause(&mut failed, &reason).await,
            opened => return opened,
        }
    }
}

/// Closes the order once and gives its proved close.
pub async fn close<C: Chain>(client: &Client<C>, order: &Prepared) -> Result<Closed, Error> {
    let mut failed = 0;
    loop {
        match client.kill(order).await {
            Err(Error::Transport(reason)) => pause(&mut failed, &reason).await,
            closed => return closed,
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
    options.write(true).create_new(true).mode(0o600);
    options
        .open(file)
        .and_then(|mut file| file.write_all(&text).and_then(|()| file.sync_all()))
        .map_err(|error| format!("{}: {error}", file.display()))?;
    Ok(saved)
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (config, command) = match args.as_slice() {
        [config, run, command] if run == "run" => (config, Some(command)),
        [config, close] if close == "close" => (config, None),
        _ => return Err(USAGE.into()),
    };
    let inputs: Inputs =
        serde_json::from_slice(&read(config.as_ref())?).map_err(|error| error.to_string())?;
    let network = &inputs.network_dir;
    for directory in [&inputs.state, &inputs.key_dir] {
        fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    }
    let release = NetworkRelease::from_canonical(&read(&inputs.network_release)?)
        .map_err(|_| "invalid network release")?;
    let mut seller_wallet = [0; 64];
    hex::decode_to_slice(inputs.seller_wallet.replace(':', ""), &mut seller_wallet)
        .map_err(|_| "invalid seller_wallet")?;
    let key = read_key(&inputs.wallet_key)?;
    let customer_pubkey = SigningKey::from_bytes(&key).verifying_key().to_bytes();
    let request = |saved: &Saved| Request {
        customer_pubkey,
        access_key: SigningKey::from_bytes(&saved.access_key)
            .verifying_key()
            .to_bytes(),
        profile: Profile {
            vcpu: inputs.vcpu,
            ram_mib: inputs.ram_mib,
            disk_mib: inputs.disk_mib,
        },
        minutes: inputs.minutes,
        price_per_minute: inputs.price_per_minute,
        seller_wallet,
        inference: None,
        native_fees: inputs.native_fees,
        features: Features::default(),
        nonce: saved.nonce,
    };
    let start = Start::read(
        &read(&network.join("network.json"))?,
        network,
        &inputs.key_dir,
    )?;
    let code = |name| inputs.order_code.join(name);
    let manifests = inputs.daughter_manifests.iter().map(|path| read(path));
    let roots = inputs.daughter_tls_roots.iter().map(|path| read(path));
    let tls = match roots.collect::<Result<Vec<_>, _>>()? {
        roots if roots.is_empty() => Tls::webpki()?,
        roots => Tls::new(&roots)?,
    };
    let client = Client {
        nitro_verifier_wasms: start.nitro_verifier_wasms,
        trust: BTreeMap::from([(
            start.platform,
            Trust {
                critical_at: inputs.policy_critical_at,
                verifier_wasm: start
                    .verifier_wasm
                    .ok_or("network_dir has no verifier.wasm")?,
            },
        )]),
        chain: Network {
            chain: Arc::new(NetworkChain::new(start.settings, &[], &[], start.proof)?),
            wallet_key: Zeroizing::new(hex::encode(*key).into_bytes()),
            artifacts: OrderArtifacts {
                wasm: code("contract.wasm"),
                acab: code("contract.acab"),
                descriptor: code("contract.descriptor"),
            },
        },
        release,
        connector: Arc::new(tls),
        manifests: manifests.collect::<Result<_, _>>()?,
        proved: Default::default(),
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
    let mut result = Ok(());
    if let Some(command) = command {
        let access = SigningKey::from_bytes(&saved.access_key);
        let mut sandbox = open(&client, &request(&saved), &access)
            .await
            .map_err(|error| format!("{error}; run again, or close the order"))?;
        println!(
            "connected to {}",
            sandbox.selected.delivery.manifest.endpoint.text()
        );
        let mut output = Output {
            stdout: &mut |bytes| drop(std::io::stdout().write_all(bytes)),
            stderr: &mut |bytes| drop(std::io::stderr().write_all(bytes)),
        };
        // Whatever the command gives, the lease is closed.
        let outcome = sandbox
            .run(None, command, &BTreeMap::new(), None, &mut output)
            .await;
        println!("{outcome:?}");
        result = outcome.map(drop).map_err(|error| error.to_string());
    }
    let closed = match close(&client, &order).await {
        // The order was never deployed: nothing of it is on the chain to close.
        Err(Error::State("absent")) if command.is_none() => {
            return Err("the order is not deployed: `run` continues it".into())
        }
        closed => closed.map_err(|error| format!("the close failed: {error}; close it again"))?,
    };
    println!(
        "closed at {}, delivered {}, refund {} SHELL base units",
        closed.closed_at, closed.delivered, closed.refund
    );
    fs::remove_file(&file).map_err(|error| format!("{}: {error}", file.display()))?;
    result
}

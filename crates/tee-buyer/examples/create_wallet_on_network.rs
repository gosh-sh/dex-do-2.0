//! Fund and deploy an owner-controlled Wallet on a test network with an open minter.
//! Run again after the owner has installed the printed operational key.
//! `KEY_FILE.funding-wallet.json` names the Wallet for `rent_on_network`.
use std::path::Path;

use sandbox_records::{LeaseFundingWallet, Record};
use serde_json::Value;
use tee_market_api::{wallet_account::multisig_identity, Address};
use tee_seller::{
    network::{create_key, read_key, wallet_public, NetworkChain, Start, WalletDescriptor},
    update::{listed, version},
    Chain,
};

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [network, contracts, owner, nonce, mode, key, amount] = args.as_slice() else {
        return Err("usage: create_wallet_on_network NETWORK_DIR CONTRACTS OWNER NONCE fresh|migrate KEY_FILE AMOUNT".into());
    };
    let descriptor = WalletDescriptor::from_args(owner, nonce, mode)?;
    let amount = amount.parse().map_err(|_| "invalid amount")?;
    let file = std::fs::read(contracts).map_err(|error| format!("{contracts}: {error}"))?;
    let file: Value = serde_json::from_slice(&file).map_err(|error| error.to_string())?;
    let package = listed(&file["contracts"], "wallet", "package_id")?;
    let code = version(&file, "wallet", package)?;
    let minter = listed(&file["system"], "SHELL minter", "account")?;
    let minter: Vec<u8> = [minter, minter].concat();

    let start = Start::client(Path::new(network))?;
    let chain = NetworkChain::client(start.settings, &[], &[])?;
    let key = Path::new(key);
    let seed = if key.exists() {
        read_key(key)?
    } else {
        create_key(key)?
    };
    let shared = chain.market().ok_or("invalid market")?;
    let expected = descriptor.address(&shared);
    let public = wallet_public(hex::encode(*seed).as_bytes())?;
    // The identity of this wallet as `rent_on_network` reads it (`funding_wallet`).
    let funding = LeaseFundingWallet {
        deployment_nonce: descriptor.nonce,
        migrate_boosts: descriptor.migrate,
        owner: descriptor.owner,
        wallet_id: multisig_identity(
            Address(descriptor.owner),
            &descriptor.nonce,
            descriptor.migrate,
        ),
    };
    let path = format!("{}.funding-wallet.json", key.display());
    std::fs::write(&path, funding.to_canonical()).map_err(|error| format!("{path}: {error}"))?;
    println!(
        "Wallet {}:{} needs {} SHELL base units for Init",
        hex::encode(&expected[..32]),
        hex::encode(&expected[32..]),
        chain.wallet_init_funding()
    );
    let wallet = chain
        .create_wallet(
            descriptor,
            &seed,
            &code,
            &minter.try_into().unwrap(),
            amount,
        )
        .await
        .map_err(|error| format!("no wallet: {error:?}"))?;
    println!(
        "wallet {}:{}",
        hex::encode(&wallet[..32]),
        hex::encode(&wallet[32..])
    );
    println!("{:?}", chain.account(&wallet).await?);
    println!(
        "Owner internal call: {}",
        descriptor.install_call(wallet, public)
    );
    let (current, generation) = chain.operational_key(&wallet).await?;
    if current != Some(public) {
        return Err("Awaiting owner installation. Repeat this command after finalization.".into());
    }
    println!("Operational key verified at generation {generation}");
    Ok(())
}

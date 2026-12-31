//! Quote and send the Wallet Init in the Shellnet funding script.
use serde_json::{json, Value};
use std::path::Path;
use tee_seller::{
    network::{read_key, NetworkChain, Start, WalletDescriptor},
    update::listed,
    Chain,
};

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [command, endpoint, node, key, directory, contracts, artifacts, owner, nonce, migration, mode @ ..] =
        args.as_slice()
    else {
        return Err("missing wallet inputs".into());
    };
    if command != "network-deploy" || endpoint != "--endpoint" {
        return Err("expected network-deploy --endpoint NODE".into());
    }
    let file: Value = serde_json::from_slice(&std::fs::read(contracts).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let mut start = Start::client(Path::new(directory))?;
    start.settings.nodes = vec![node.clone()];
    let chain = NetworkChain::client(start.settings, &[], &[])?;
    let market = chain.market().ok_or("invalid market packages")?;
    let package = market.ids.packages.wallet;
    let hash = |part: &str| {
        let bytes = std::fs::read(Path::new(artifacts).join(format!("contract.{part}")))
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(*blake3::hash(&bytes).as_bytes())
    };
    let code = tee_market_api::k1::selected_code(&package, &hash("wasm")?, &hash("descriptor")?);
    let field = |name| listed(&file["contracts"], "wallet", name);
    if package != field("package_id")? || code.selected_code_id != field("selected_code_id")? {
        return Err("Shellnet has another wallet code than this checkout builds".into());
    }
    let seed = read_key(Path::new(key))?;
    let descriptor = WalletDescriptor::from_args(owner, nonce, migration)?;
    let address = descriptor.address(&market);
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    match mode {
        [verify] if verify == "--verify" => {
            let (current, generation) = chain.operational_key(&address).await?;
            if current != Some(public) {
                return Err("Owner must install the operational key".into());
            }
            println!("Wallet key verified at generation {generation}");
        }
        [quote] if quote == "--quote-address" => {
            println!(
                "{}",
                json!({"wallet_id":hex::encode(tee_market_api::wallet_account::multisig_identity(tee_market_api::Address(descriptor.owner),&descriptor.nonce,descriptor.migrate)),"owner_call":descriptor.install_call(address,public),"funding":chain.wallet_init_funding().to_string(),"address":format!("{}:{}", hex::encode(&address[..32]),hex::encode(&address[32..])),
                                "code_hash":hex::encode(code.wasm_hash), "descriptor_hash":hex::encode(code.descriptor_hash),
                                "package_id":hex::encode(package), "selected_code_id":hex::encode(code.selected_code_id)})
            );
        }
        [time, created] if time == "--created-at" => {
            let time = created.parse().map_err(|_| "invalid creation time")?;
            let reply = chain
                .submit_wallet_init(descriptor, &seed, &code, time)
                .await
                .map_err(|e| format!("{e:?}"))?;
            std::io::Write::write_all(&mut std::io::stdout(), &reply).map_err(|e| e.to_string())?;
        }
        _ => return Err("expected --quote-address or --created-at SECONDS".into()),
    }
    Ok(())
}

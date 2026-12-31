//! K4: whether each Block Manager gives the code that a contract selected last. It prints, for
//! each, the height and the hash of the block that published the code and the BLAKE3 of the code
//! read from it, and fails when one of them does not give it. It only reads.
use std::path::Path;
use tee_seller::network::{NetworkChain, Start};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let usage = "usage: contract_code NETWORK_JSON DAPP:ACCOUNT";
    let mut arguments = std::env::args().skip(1);
    let (Some(facts), Some(address)) = (arguments.next(), arguments.next()) else {
        return Err(usage.into());
    };
    let bytes = std::fs::read(&facts).map_err(|_| "network facts unavailable")?;
    let dir = Path::new(&facts).parent().ok_or(usage)?;
    let mut contract = [0; 64];
    hex::decode_to_slice(address.replace(':', ""), &mut contract).map_err(|_| "bad address")?;
    let chain = NetworkChain::new(Start::read(&bytes, dir, dir)?.settings, &[], &[])?;
    let mut missing = false;
    for (origin, published) in chain.published_code(&contract).await? {
        match published {
            Some(found) => println!(
                "{origin} height {} block {} blake3 {} bytes {}",
                found.height,
                found.block,
                hex::encode(tee_market_api::blake3::hash(&found.code)),
                found.code.len()
            ),
            None => {
                missing = true;
                println!("{origin} does not give the code");
            }
        }
    }
    match missing {
        true => Err("a Block Manager does not give the code of the contract".into()),
        false => Ok(()),
    }
}

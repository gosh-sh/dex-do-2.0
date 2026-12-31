//! K4, U3: the owner moves its Wallet and its Boosts to the version that the market uses now. The
//! mining root names that version of the Boosts; the contracts file of the release that brought it
//! names the code of both.

use std::{path::Path, time::Duration};

use serde_json::Value;
use tee_market_api::{
    k1, method, wallet_account::WalletAccount, Address, Decode as _, Encode as _, Hash, SendArgs,
    StreamCode,
};
use zeroize::Zeroizing;

use crate::{
    mining::{epoch_of, Root},
    network::{read_key, NetworkChain, Start},
    state::{expire_at, EXTERNAL_EXPIRE_S},
    Chain, NativeAccount, SendError,
};

/// The 32 bytes of the hexadecimal `field` of the entry `name` in `list`, one of the lists of a
/// contracts file such as `shellnet/contracts.json`.
pub fn listed(list: &Value, name: &str, field: &str) -> Result<Hash, String> {
    let entries = list.as_array().into_iter().flatten();
    let entry = entries.into_iter().find(|entry| entry["name"] == name);
    let bytes = entry.and_then(|entry| hex::decode(entry[field].as_str()?).ok());
    bytes
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("the contracts file has no {field} of {name}"))
}

/// K4: the version of the package `package_id` whose code the contracts file lists as `name`.
pub fn version(contracts: &Value, name: &str, package_id: Hash) -> Result<StreamCode, String> {
    let wasm_hash = listed(&contracts["contracts"], name, "code_hash")?;
    let descriptor_hash = listed(&contracts["contracts"], name, "descriptor_hash")?;
    Ok(k1::selected_code(&package_id, &wasm_hash, &descriptor_hash))
}

/// K4, W1: the method and the body of the external message with which the owner of `wallet` moves
/// `to` to `code`: the wallet itself, or its Boosts, which only the wallet can move.
pub fn upgrade_call(
    wallet: &[u8; 64],
    to: &[u8; 64],
    code: &StreamCode,
    fuel: u128,
) -> (u64, Vec<u8>) {
    let parts = [
        b"ACUG",
        &code.selected_code_id[..],
        &code.wasm_hash,
        &[0; 4],
    ];
    let body = parts.concat();
    if to == wallet {
        return (method::CODE_UPGRADE, body);
    }
    let send = SendArgs {
        to: Address(*to),
        method: method::CODE_UPGRADE,
        value: Vec::new(),
        fuel,
        body,
    };
    (method::WALLET_SEND, send.to_body())
}

/// U3: moves the Wallet of `key` and then its Boosts to the version that the market uses now, each
/// only while it runs another code, and gives the names of what it moved. `contracts` is the
/// contracts file of the release that the market uses. A refusal says why; what was moved before it
/// stays moved, and a further run goes on from there.
pub async fn update(
    chain: &dyn Chain,
    address: [u8; 64],
    key: &[u8],
    contracts: &Value,
    now_ms: impl Fn() -> u64,
    pause: Duration,
) -> Result<Vec<&'static str>, String> {
    let market = chain.market().ok_or("the network names no market")?;
    let public = chain.wallet_public_key(key)?;
    let wallet = Address(address);
    let held = account(chain, "wallet", wallet.0).await?;
    let WalletAccount::MultisigWallet(state, auth) =
        WalletAccount::from_bytes(&held.data).map_err(|_| "invalid Wallet state")?
    else {
        return Err("expected owner account".into());
    };
    if state.shared != market
        || k1::wallet(&market, &state.key) != wallet
        || auth.operational_key != public
    {
        return Err("Wallet address or operational key mismatch".into());
    }
    let (wallet, boosts) = (wallet.0, k1::boosts(&market, &wallet).0);
    let packages = market.ids.packages;
    let wallet_code = version(contracts, "wallet", packages.wallet)?;
    let boosts_code = version(contracts, "boosts", packages.boosts)?;

    let root = account(chain, "mining root", k1::mining_root(&market).0).await?;
    let root =
        Root::read(&root.data, &market).map_err(|_| "the mining root has another form of state")?;
    let current = root.current_code();
    let (current, from) = current.ok_or("the market names no version of the Boosts yet")?;
    if current != boosts_code.selected_code_id {
        return Err(
            "the market uses another version than this contracts file: take the \
                    programs and the contracts file of the release that the market uses now"
                .into(),
        );
    }
    let block = chain.block_seq_no().await?;
    if epoch_of(block) < from {
        return Err(format!(
            "the market uses this version from block {from} on and is at block {block}: run this \
             again then"
        ));
    }
    let (mut moved, mut nonce) = (Vec::new(), 0);
    for (name, to, code) in [
        ("Wallet", wallet, wallet_code),
        ("Boosts", boosts, boosts_code),
    ] {
        if account(chain, name, to).await?.code == code.wasm_hash {
            continue;
        }
        nonce = now_ms().max(nonce + 1);
        let done = switched(chain, key, (wallet, to), &code, nonce, pause).await;
        done.map_err(|reason| format!("the {name} keeps its version: {reason}"))?;
        moved.push(name);
    }
    Ok(moved)
}

async fn account(chain: &dyn Chain, name: &str, at: [u8; 64]) -> Result<NativeAccount, String> {
    let account = chain.native_account(at).await?;
    account.ok_or_else(|| format!("the network has no {name} at its address"))
}

/// Sends the upgrade of `to` with this ingress nonce and waits until the chain shows its result:
/// one read per `pause`, at which a failed read decides nothing.
async fn switched(
    chain: &dyn Chain,
    key: &[u8],
    (wallet, to): ([u8; 64], [u8; 64]),
    code: &StreamCode,
    nonce: u64,
    pause: Duration,
) -> Result<(), String> {
    let queued = match chain.code_upgrade(key, nonce, to, code).await {
        Err(SendError::Refused(reason)) => return Err(reason),
        Err(SendError::Unknown {
            message_hash: Some(hash),
            node: Some(node),
        }) => Some((node, hash)),
        _ => None,
    };
    // The clock of the owner can be ahead of the chain.
    let from = (nonce / 1000).saturating_sub(EXTERNAL_EXPIRE_S);
    loop {
        let state = chain.native_account(wallet).await.ok().flatten();
        let target = chain.native_account(to).await.ok().flatten();
        if target.is_some_and(|account| account.code == code.wasm_hash) {
            return Ok(());
        }
        let refused = chain.account_events(wallet, "tee.call.failed", from, None);
        let mut refused = refused.await.unwrap_or_default().into_iter();
        if let Some(event) = refused.find(|event| event.data["nonce"] == nonce) {
            return Err(match event.data["status"].as_u64() {
                Some(12 | 56) => "it has too little SHELL for its storage rent".into(),
                Some(61) => "the network does not have the code of this version".into(),
                status => format!("it refused the call with status {status:?}"),
            });
        }
        if let Some((node, hash)) = &queued {
            if let Some(reason) = chain.message_status(node, hash).await {
                return Err(reason);
            }
        }
        let expired = state.is_some_and(|state| state.time_ms / 1000 > expire_at(nonce));
        // A self-upgrade is atomic. A forwarded upgrade can still be in flight.
        if expired && (wallet == to || never_sent(chain, wallet, nonce, from).await) {
            return Err(
                "the wallet did not run the call in its time; the network may not \
                        have the code of this version"
                    .into(),
            );
        }
        tokio::time::sleep(pause).await;
    }
}

/// W1: a completed event read after expiry covers all possible send times.
async fn never_sent(chain: &dyn Chain, wallet: [u8; 64], nonce: u64, from: u64) -> bool {
    chain
        .account_events(wallet, "tee.wallet.sent", from, None)
        .await
        .is_ok_and(|events| {
            events.iter().all(|event| {
                event.data["nonce"]
                    .as_u64()
                    .is_some_and(|sent| sent != nonce)
            })
        })
}

/// The command `update` of the seller's, the buyer's and the tenant's tools: `update` on the network
/// of `network_dir` with the key file and the contracts file at these paths, and what it did.
pub async fn run(
    network_dir: &Path,
    address: &str,
    key: &Path,
    contracts: &str,
) -> Result<String, String> {
    let file = std::fs::read(contracts).map_err(|error| format!("{contracts}: {error}"))?;
    let file: Value =
        serde_json::from_slice(&file).map_err(|error| format!("{contracts}: {error}"))?;
    let start = Start::client(network_dir)?;
    let address = crate::network::parse_wallet(address)?;
    let chain = NetworkChain::client(start.settings, &[], &[])?.with_wallet(address);
    let key = Zeroizing::new(hex::encode(*read_key(key)?).into_bytes());
    let now_ms = || {
        let now = std::time::UNIX_EPOCH.elapsed();
        now.map_or(0, |now| now.as_millis() as u64)
    };
    let moved = update(
        &chain,
        address,
        &key,
        &file,
        now_ms,
        chain.block_production(),
    )
    .await?;
    Ok(match moved.as_slice() {
        [] => "the Wallet and its Boosts have the version that the market uses".into(),
        moved => format!(
            "moved to the version that the market uses: {}",
            moved.join(", ")
        ),
    })
}

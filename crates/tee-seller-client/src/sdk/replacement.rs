use super::{read_chain, Chain, SellerClient, View};
use crate::{Seller, WalletNonce};
use serde_json::json;
use tee_seller::{SendError, WalletCall};

impl SellerClient {
    /// After a replacement, stop the registration writer before taking its nonce.
    pub async fn finish_replacement(&mut self) {
        if !self
            .admin
            .replaced
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return;
        }
        self.task.abort();
        let _ = (&mut self.task).await;
        let view = std::mem::take(&mut *self.view.lock().unwrap());
        withdraw(
            &*self.chain,
            &self.seller,
            self.admin.sign,
            view,
            &self.wallet_nonce,
            &self.admin.state.lock().await.config["models"],
            None,
        )
        .await;
    }
}

/// B3, P8: the offers of the replaced miner `old` leave their Books with the wallet's calls.
pub(super) async fn leave(chain: &dyn Chain, seller: &Seller, old: [u8; 32], read: &View) {
    let nonces = WalletNonce::default();
    nonces.observe(&read.events, &seller.wallet);
    let mut view = View::default();
    view.observe(&read.events, read.block_ms, &seller.wallet, None);
    if view.offers.is_empty() && !chain.incomplete() {
        println!("offers withdrawn: 0, refused: 0");
    } else {
        withdraw(chain, seller, old, view, &nonces, &seller.models, None).await;
    }
}

fn expired(offer: &tee_seller::Event, block_ms: u64) -> bool {
    let end = offer.data["expires_at"].as_u64();
    end.is_none_or(|end| end <= block_ms / 1000)
}

// B3, P8, W1. Book discovery includes models absent from the local configuration.
// The seller wallet signs the call and the provider digest identifies the offer. `only` limits it
// to one offer. True when the Book deleted every one of them. An offer in a missing part of the
// history is not known (M 3.1), so then it is true only for one offer that the Book deleted.
#[allow(clippy::too_many_arguments)]
pub(super) async fn withdraw(
    chain: &dyn Chain,
    seller: &Seller,
    miner: [u8; 32],
    mut view: View,
    wallet_nonce: &WalletNonce,
    models: &serde_json::Value,
    only: Option<([u8; 64], [u8; 32])>,
) -> bool {
    let (wallet, key) = (seller.wallet, hex::encode(miner));
    let mut withdrawn = 0;
    let mut refused = 0;
    let mut waits = String::new();
    let update = read_chain(chain).await;
    wallet_nonce.observe(&update.events, &wallet);
    view.observe(&update.events, update.block_time_ms, &wallet, None);
    'offers: loop {
        wallet_nonce.observe(&update.events, &wallet);
        view.observe(&update.events, update.block_time_ms, &wallet, None);
        if view
            .events
            .iter()
            .rev()
            .find(|e| e.name == "tee.registration_v2")
            .is_some_and(|e| e.data["miner_pubkey"] != key)
        {
            eprintln!("another miner is registered for this wallet; stopping withdrawals");
            refused += 1;
            break;
        }
        let Some((&pair, _)) = view.offers.iter().find(|(pair, e)| {
            only.is_none_or(|only| only == **pair)
                && e.name == "tee.offer.stored"
                && e.data["miner_pubkey"] == key
                && !expired(e, view.block_ms)
        }) else {
            break;
        };
        let Some(nonce) = wallet_nonce.next(view.block_ms) else {
            eprintln!("no next wallet nonce");
            refused += 1;
            break;
        };
        let (book, provider) = (hex::encode(pair.0), hex::encode(pair.1));
        let model = models
            .as_object()
            .and_then(|map| {
                map.keys().find(|name| {
                    let method = super::method_of(&models[name.as_str()]);
                    chain.book_address(name, method) == Some(pair.0)
                })
            })
            .map_or(book.as_str(), String::as_str);
        let call = WalletCall {
            to: pair.0,
            method: "withdraw".into(),
            body: json!({"provider":format!("sha256 {provider}")}),
            value: 0,
        };
        let fuel = tee_seller::message_fuel(call.method_id(), &[]);
        let Ok(needed) = call.cost_with_fuel(fuel) else {
            eprintln!("invalid withdrawal for model {model}");
            return false;
        };
        let Ok(shortfall) = chain.wallet_shortfall(wallet, needed).await else {
            eprintln!("withdrawal waits for the seller wallet balance");
            return false;
        };
        if let Some((needed, held)) = shortfall {
            eprintln!(
                "withdrawal waits for {} more SHELL base units",
                needed - held
            );
            return false;
        }
        let Ok(current) = wallet_nonce.signing_key(seller, chain).await else {
            eprintln!("Withdrawal paused: seller Wallet signing authority unavailable");
            return false;
        };
        let mut queued = match chain
            .wallet_send_with_fuel(&current, nonce, call, fuel)
            .await
        {
            Err(SendError::Refused(reason)) if tee_seller::retry_wallet_refusal(&reason) => {
                let text = format!(
                    "model {model} provider {provider}: the node refused the withdrawal \
                     ({reason}); it goes again after the next block. If this lasts, check this \
                     computer's clock."
                );
                if waits != text {
                    eprintln!("{text}");
                    waits = text;
                }
                let previous = view.block_ms;
                let mut pause = crate::Pause::default();
                while view.block_ms <= previous {
                    pause.next().await;
                    let update = read_chain(chain).await;
                    wallet_nonce.observe(&update.events, &wallet);
                    view.observe(&update.events, update.block_time_ms, &wallet, None);
                }
                continue;
            }
            Err(SendError::Refused(reason)) => {
                eprintln!("model {model} provider {provider}: withdrawal refused: {reason}");
                refused += 1;
                view.offers.remove(&pair);
                continue;
            }
            Err(SendError::Unknown {
                node: Some(node),
                message_hash: Some(hash),
            }) => Some((node, hash)),
            _ => None,
        };
        // A wallet send alone does not establish a Book deletion.
        loop {
            let update = read_chain(chain).await;
            wallet_nonce.observe(&update.events, &wallet);
            view.observe(&update.events, update.block_time_ms, &wallet, None);
            if view.offers[&pair].name == "tee.offer.deleted" {
                println!("model {model} provider {provider}: withdrawn");
                withdrawn += 1;
                continue 'offers;
            }
            let mut reason = None;
            for e in update
                .events
                .iter()
                .filter(|e| e.source == wallet && e.data["nonce"] == nonce)
            {
                if e.name == "tee.wallet.sent" {
                    queued = None;
                }
                if e.name == "tee.call.failed" && e.data["to"] == book {
                    reason = Some(if e.data["status"] == 31 {
                        format!("release error: withdraw ran out of its receiver reserve of {fuel} SHELL base units")
                    } else {
                        format!("native status {}", e.data["status"])
                    });
                }
            }
            if let Some(reason) = reason {
                eprintln!("model {model} provider {provider}: withdrawal refused: {reason}");
                refused += 1;
                view.offers.remove(&pair);
                continue 'offers;
            }
            // P19: an expired offer needs no withdrawal, and one that never ran goes again.
            if expired(&view.offers[&pair], view.block_ms) {
                continue 'offers;
            }
            let unrun = seller.refusal(
                chain,
                nonce,
                &pair.0,
                view.block_ms,
                wallet_nonce,
                queued.as_ref(),
            );
            if let Some(reason) = unrun.await {
                eprintln!("model {model} provider {provider}: the withdrawal goes again: {reason}");
                continue 'offers;
            }
        }
    }
    println!("offers withdrawn: {withdrawn}, refused: {refused}");
    let known = !chain.incomplete() || (only.is_some() && withdrawn > 0);
    if !known {
        eprintln!("a part of the events is missing: an offer in it can still be in its Book");
    }
    refused == 0 && known
}

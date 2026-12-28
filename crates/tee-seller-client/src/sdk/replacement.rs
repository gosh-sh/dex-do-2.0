use super::{read_chain, Chain, Seller, SellerClient, View};
use crate::WalletNonce;
use serde_json::json;
use tee_seller::{SendError, WalletCall};

impl SellerClient {
    /// After a TLS replacement, stop the registration writer before taking its nonce.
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
        )
        .await;
    }
}

// B3, P8, W1. Book discovery includes models absent from the local configuration.
// The seller wallet signs the call and the provider digest identifies the offer.
pub(super) async fn withdraw(
    chain: &dyn Chain,
    seller: &Seller,
    miner: [u8; 32],
    mut view: View,
    wallet_nonce: &WalletNonce,
    models: &serde_json::Value,
) {
    let wallet = seller.wallet;
    let key = hex::encode(miner);
    let mut withdrawn = 0;
    let mut refused = 0;
    let update = read_chain(chain).await;
    wallet_nonce.observe(&update.events, &wallet);
    view.observe(&update.events, update.block_time_ms, &wallet, None);
    'offers: loop {
        if view
            .events
            .iter()
            .rev()
            .find(|e| e.name == "tee.registration")
            .is_some_and(|e| e.data["miner_pubkey"] != key)
        {
            eprintln!("another miner is registered for this wallet; stopping withdrawals");
            break;
        }
        let Some((&pair, _)) = view.offers.iter().find(|(_, e)| {
            e.name == "tee.offer.stored"
                && e.data["miner_pubkey"] == key
                && e.data["expires_at"]
                    .as_u64()
                    .is_some_and(|end| end > view.block_ms / 1000)
        }) else {
            break;
        };
        let Some(nonce) = wallet_nonce.next(view.block_ms) else {
            eprintln!("no next wallet nonce");
            break;
        };
        let (book, provider) = (hex::encode(pair.0), hex::encode(pair.1));
        let model = models
            .as_object()
            .and_then(|map| {
                map.keys()
                    .find(|name| chain.book_address(name) == Some(pair.0))
            })
            .map_or(book.as_str(), String::as_str);
        let call = WalletCall {
            to: pair.0,
            method: "withdraw".into(),
            body: json!({"provider":format!("sha256 {provider}")}),
            value: 0,
        };
        let mut queued = match chain.wallet_send(&seller.wallet_key, nonce, call).await {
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
                    reason = Some(format!("native status {}", e.data["status"]));
                }
            }
            if let Some((node, hash)) = queued.as_ref().filter(|_| reason.is_none()) {
                reason = chain.message_status(node, hash).await;
            }
            if let Some(reason) = reason {
                eprintln!("model {model} provider {provider}: withdrawal refused: {reason}");
                refused += 1;
                view.offers.remove(&pair);
                continue 'offers;
            }
        }
    }
    println!("offers withdrawn: {withdrawn}, refused: {refused}");
}

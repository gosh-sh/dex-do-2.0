//! K4, U3: the owner's move of its Wallet and its Boosts against the contracts themselves.
use super::*;
use tee_seller::update::{update, version};

/// The contracts file of a release: these versions of the Wallet and of the Boosts.
pub(super) fn release(wallet: u8, boosts: u8) -> Value {
    let entry = |name: &str, version: u8| {
        json!({"name": name, "code_hash": hex::encode([version; 32]),
            "descriptor_hash": hex::encode([9; 32])})
    };
    json!({"contracts": [entry("wallet", wallet), entry("boosts", boosts)]})
}

impl Net {
    /// The version of the Boosts in a contracts file, by its code selection.
    fn boosts_of(&self, contracts: &Value) -> [u8; 32] {
        let package = self.market.ids.packages.boosts;
        version(contracts, "boosts", package)
            .unwrap()
            .selected_code_id
    }

    /// The network has the code `name` of a contracts file.
    fn publish(&self, contracts: &Value, name: &str) {
        let packages = self.market.ids.packages;
        let package = match name {
            "wallet" => packages.wallet,
            _ => packages.boosts,
        };
        let code = version(contracts, name, package).unwrap();
        let code = (code.selected_code_id, code.wasm_hash);
        self.ledger().published.push(code);
    }

    pub(super) async fn update(&self, contracts: &Value) -> Result<Vec<&'static str>, String> {
        let now_ms = || {
            let ledger = self.ledger();
            (ledger.nonce + 1).max(u64::from(ledger.time) * 1000)
        };
        let pause = std::time::Duration::from_millis(1);
        update(
            self,
            self.wallet().0,
            &wallet_key(),
            contracts,
            now_ms,
            pause,
        )
        .await
    }

    /// The codes of the Wallet and the Boosts.
    fn versions(&self) -> [u8; 2] {
        let ledger = self.ledger();
        [self.wallet(), self.boosts()].map(|at| ledger.accounts[&at.0].version[0])
    }

    /// The update of a call that never runs: the chain passes its end.
    async fn passed(&self, contracts: &Value) -> Result<Vec<&'static str>, String> {
        let end = async { self.ledger().time += 302 };
        answer(async { tokio::join!(self.update(contracts), end).0 }).await
    }
}

/// U3: the mining root names the version; the Wallet moves before the Boosts, both keep their state
/// and their money, and nothing is sent once they are there.
#[tokio::test]
async fn the_owner_moves_its_wallet_and_its_boosts_to_the_version_that_the_market_uses() {
    let net = Net::new();
    let client = client(&net).await;
    migrate(&net, &client, 100 * NACKL).await;
    let (first, next) = (release(1, 1), release(2, 2));
    let refused = net.update(&first).await.unwrap_err();
    assert!(refused.contains("names no version"), "{refused}");

    let codes = |list: &[&Value]| {
        let codes: Vec<_> = list.iter().map(|file| net.boosts_of(file)).collect();
        net.govern(method::ROOT_SET_BOOSTS_CODES, codes.to_body());
    };
    codes(&[&first]);
    net.advance(1_000, 0).await;
    let sent = net.ledger().nonce;
    assert_eq!(net.update(&first).await, Ok(vec![]));

    for name in ["wallet", "boosts"] {
        net.publish(&next, name);
    }
    codes(&[&first, &next]);
    net.advance(0, 0).await;
    let refused = net.update(&first).await.unwrap_err();
    assert!(refused.contains("another version"), "{refused}");
    let refused = net.update(&next).await.unwrap_err();
    assert!(refused.contains("from block 7000 on"), "{refused}");
    net.advance(1_000, 0).await;
    assert_eq!((net.versions(), net.ledger().nonce), ([1, 1], sent));

    let before = client.mining().await.unwrap();
    let state = |at: Address| net.ledger().accounts[&at.0].state.clone();
    let boosts = state(net.boosts());
    let moved = answer(net.update(&next)).await;
    assert_eq!(moved, Ok(vec!["Wallet", "Boosts"]));
    let wallet = |event: &Value| event["to"] == hex::encode(net.boosts().0);
    assert!(net.events("tee.wallet.sent").last().is_some_and(wallet));
    assert_eq!((net.versions(), state(net.boosts())), ([2, 2], boosts));
    assert_eq!(client.mining().await.unwrap(), before);
    let sent = net.ledger().nonce;
    assert_eq!(net.update(&next).await, Ok(vec![]));
    assert_eq!(net.ledger().nonce, sent);
}

/// U3, W1: each refusal names its reason, and the next run goes on where the last one ended.
#[tokio::test]
async fn a_refused_move_says_why_and_the_next_run_goes_on() {
    let net = Net::new();
    let _runs_the_chain = client(&net).await;
    let next = release(2, 2);
    let codes = vec![net.boosts_of(&release(1, 1)), net.boosts_of(&next)];
    net.govern(method::ROOT_SET_BOOSTS_CODES, codes.to_body());
    net.advance(1_000, 0).await;

    let refused = net.passed(&next).await.unwrap_err();
    let expected = "the Wallet keeps its version: the wallet did not run the call";
    assert!(refused.starts_with(expected), "{refused}");

    net.publish(&next, "wallet");
    let refused = answer(net.update(&next)).await.unwrap_err();
    let expected = "the Boosts keeps its version: the network does not have the code";
    assert!(refused.starts_with(expected), "{refused}");
    assert_eq!(net.versions(), [2, 1]);

    net.publish(&next, "boosts");
    net.lost.store(true, SeqCst);
    let refused = net.passed(&next).await.unwrap_err();
    assert!(refused.contains("did not run the call"), "{refused}");
    assert_eq!(answer(net.update(&next)).await, Ok(vec!["Boosts"]));
    assert_eq!(net.versions(), [2, 2]);
}

/// U3, W1: the seller in the TEE makes a later call with the same key. A move that no node took
/// still ends once it has expired, and one that the wallet ran waits for the Boosts.
#[tokio::test]
async fn a_lost_move_ends_also_after_a_later_call_of_the_same_wallet() {
    let net = Net::new();
    let _runs_the_chain = client(&net).await;
    let next = release(2, 2);
    let codes = vec![net.boosts_of(&release(1, 1)), net.boosts_of(&next)];
    net.govern(method::ROOT_SET_BOOSTS_CODES, codes.to_body());
    net.advance(1_000, 0).await;

    let (key, boosts) = (wallet_key(), net.boosts().0);
    let now_ms = || u64::from(net.ledger().time) * 1000;
    let run = async || {
        let update = update(
            &*net,
            net.wallet().0,
            &key,
            &next,
            now_ms,
            std::time::Duration::from_millis(1),
        );
        let seller = async {
            let nonce = now_ms() + 500;
            let call = WalletCall {
                to: boosts,
                method: "receive".into(),
                body: json!({}),
                value: 0,
            };
            net.wallet_send(&key, nonce, call).await.unwrap_err();
            while net.ledger().nonce < nonce {
                tokio::task::yield_now().await;
            }
            net.ledger().time += 302;
        };
        answer(async { tokio::join!(update, seller).0 }).await
    };

    net.publish(&next, "wallet");
    net.lost.store(true, SeqCst);
    let refused = run().await.unwrap_err();
    let expected = "the Wallet keeps its version: the wallet did not run the call";
    assert!(refused.starts_with(expected), "{refused}");
    assert_eq!(net.versions(), [1, 1]);
    run().await.unwrap_err();
    assert_eq!(net.versions(), [2, 1]);

    net.publish(&next, "boosts");
    net.lost.store(true, SeqCst);
    let refused = run().await.unwrap_err();
    let expected = "the Boosts keeps its version: the wallet did not run the call";
    assert!(refused.starts_with(expected), "{refused}");

    net.ledger().held.push(boosts);
    let late = async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(net.versions(), [2, 1]);
        net.ledger().held.clear();
        net.news.notify_one();
    };
    assert_eq!(tokio::join!(run(), late).0, Ok(vec!["Boosts"]));
    assert_eq!(net.versions(), [2, 2]);
}

#[tokio::test]
async fn old_wallet_is_refused_before_any_send() {
    let net = Net::new();
    let _runner = client(&net).await;
    let next = release(2, 2);
    net.publish(&next, "wallet");
    net.publish(&next, "boosts");
    let codes = vec![net.boosts_of(&release(1, 1)), net.boosts_of(&next)];
    net.govern(method::ROOT_SET_BOOSTS_CODES, codes.to_body());
    net.advance(1_000, 0).await;
    let nonce = net.ledger().nonce;
    // The old Shared stored the Root account after the package IDs.
    let at = 1 + 32 + k1::IDS_LEN;
    let wallet = net.wallet().0;
    net.ledger()
        .accounts
        .get_mut(&wallet)
        .unwrap()
        .state
        .splice(at..at, [0; 32]);
    let reason = answer(net.update(&next)).await.unwrap_err();
    assert!(reason.contains("invalid Wallet state"), "{reason}");
    assert_eq!(net.ledger().nonce, nonce);
}

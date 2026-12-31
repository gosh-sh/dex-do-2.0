//! What a private call leaves on the chain.

use super::*;
use sandbox_supervisor::test_buyer::TestBuyer;

/// X1: every account holds more than any purchase costs.
struct Rich;

#[async_trait]
impl Funds for Rich {
    async fn balance(&self) -> Option<u128> {
        Some(1 << 100)
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn account_balance(&self, _account: [u8; 64]) -> Option<u128> {
        Some(1 << 100)
    }
}

/// Extensions X4 "Never publish customer commands, file bytes, prompts, access tokens": a call
/// whose prompt, tool command and session id are marked buys its deal with a native message that
/// holds no mark, plain or in hex.
#[tokio::test]
async fn the_order_of_a_private_call_holds_nothing_of_it() {
    let market = protected_market(Some(verifier_wasm(7)), true).await;
    let native = Arc::new(
        tee_buyer::network::NetworkWallet::from_seed(
            market.chain.clone(),
            &[3; 32],
            origin_rules::wallet(),
        )
        .unwrap(),
    );
    let gate = Arc::new(Gate::default());
    gate.open();
    let secure = InferencePolicy {
        models: vec![TEE_MODEL.into()],
        providers: vec![TEE_ENDPOINT.into()],
        secure_required: true,
        ..policy()
    };
    let wallet = Arc::new(PolicyWallet::new(
        native.clone(),
        &secure,
        Arc::new(Rich),
        gate.clone(),
    ));
    let disk = tempfile::tempdir().unwrap();
    let buyer = tee_buyer::Buyer::start(
        wallet,
        origin_rules::wallet(),
        tee_seller::k1::parameters(&market.packages, &market.gosh),
        market.packages,
        market.gosh,
        market.fees,
        disk.path().into(),
    )
    .await;
    let test = TestBuyer::new(buyer, secure, gate, native);
    let marks = [
        "mark-of-the-prompt",
        "mark-of-the-command",
        "mark-of-the-session",
    ];
    let body = json!({
        "model": TEE_MODEL,
        "messages": [{"role": "user", "content": marks[0]}],
        "tools": [{"type": "function", "function": {"name": "run", "description": marks[1]}}],
        "session_id": marks[2],
    });
    let args = market.keys.path().join("args");
    let submitted = async {
        while !args.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = test.chat(body, None) => panic!("no order was submitted"),
        () = submitted => {}
    }
    test.stop();
    let message = std::fs::read_to_string(args).unwrap();
    assert!(message.contains(&market.listing[0]), "{message}");
    for mark in marks {
        assert!(!message.contains(mark) && !message.contains(&hex::encode(mark)));
    }
}

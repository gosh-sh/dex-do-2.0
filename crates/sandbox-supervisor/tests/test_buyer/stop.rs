//! The stop of the test buyer against a purchase that has already passed the gate.

use super::*;
use sandbox_supervisor::test_buyer::TestBuyer;
use tokio::sync::Notify;

/// X1: a balance read that waits until the test releases it.
#[derive(Default)]
struct Held {
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl Funds for Held {
    async fn balance(&self) -> Option<u128> {
        self.entered.notify_one();
        self.release.notified().await;
        Some(u128::MAX)
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
}

/// Test canon A13 "background purchase racing stop", GOSH Sandbox §5: a purchase that waits for its
/// balance read while the buyer stops signs and submits nothing on the network wallet afterwards.
#[tokio::test]
async fn a_purchase_racing_the_stop_is_never_submitted() {
    let market = protected_market(None, true).await;
    let args = market.keys.path().join("args");
    for stopped in [true, false] {
        let native = Arc::new(
            tee_buyer::network::NetworkWallet::from_seed(
                market.chain.clone(),
                &[3; 32],
                origin_rules::wallet(),
            )
            .unwrap(),
        );
        let (gate, funds) = (Arc::new(Gate::default()), Arc::new(Held::default()));
        gate.open();
        let wallet = Arc::new(PolicyWallet::new(
            native.clone(),
            &policy(),
            funds.clone(),
            gate.clone(),
        ));
        let disk = tempfile::tempdir().unwrap();
        let buyer = tee_buyer::Buyer::start(
            wallet.clone(),
            origin_rules::wallet(),
            [6; 64],
            market.packages,
            market.gosh,
            market.fees,
            disk.path().into(),
        )
        .await;
        let test = TestBuyer::new(buyer, policy(), gate, native);
        let purchase = wallet.clone();
        let sending = tokio::spawn(async move {
            let order = purchase.send(BOOK, "market.order", vec![1], 100);
            order.await
        });
        funds.entered.notified().await;
        if stopped {
            test.stop();
        }
        funds.release.notify_one();
        let sent = sending.await.unwrap();
        assert_eq!((sent == Sent::Refused, args.exists()), (stopped, !stopped));
        assert_eq!(wallet.spent(), if stopped { 0 } else { 100 });
        test.stop();
    }
}

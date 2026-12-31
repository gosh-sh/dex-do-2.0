#[path = "support/active.rs"]
mod fixture;
// X1: what the buyer's wallet on the network gives to the count of a deal's money.

#[path = "../../sandbox-client/tests/block_manager/mod.rs"]
#[allow(dead_code)]
mod block_manager;

use block_manager::{block_manager, refused_first, settings, state, state_with_data, with_wallet};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tee_buyer::{network::NetworkWallet, Money, Sent, Wallet};
use tee_market_api::{RateLine, Rates};
use tee_seller::{network::NetworkChain, Fees};

/// C10, X1: one server gives an error for the state of a deal and the other one answers late. The
/// deal is topped up meanwhile: its late balance from before does not top it up again.
#[tokio::test(flavor = "multi_thread")]
async fn a_deal_is_not_topped_up_twice_from_a_late_balance() {
    const DEAL: [u8; 64] = [5; 64];
    let line = |kind| RateLine {
        kind,
        size: 0,
        variant: 0,
        up_to: 4_096,
        price: 100,
    };
    let rates = Rates {
        text_sha256: [0; 32],
        lines: (0..5).map(line).collect(),
    };
    let mut money = Money::new(rates, 50, &Fees::market());
    let low = tee_market_api::ACCOUNT_MINIMUM;
    let mut top_up = |balance| {
        (money.balance, money.ready) = (balance, true);
        money.top_up()
    };
    let more = top_up(low).unwrap();

    let failing = Arc::new(Mutex::new((
        Duration::ZERO,
        500,
        json!({"code": "internal"}),
    )));
    let (status, body) = state(DEAL, low, true);
    let slow = Arc::new(Mutex::new((Duration::from_millis(100), status, body)));
    let there = || Arc::new(true.into());
    let managers = [
        block_manager(Vec::new(), json!([]), there(), failing.clone()).await,
        block_manager(Vec::new(), json!([]), there(), slow.clone()).await,
    ];
    let settings = settings(managers, "sdk".into(), "/dev/shm".into());
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    let wallet = NetworkWallet::new(Arc::new(chain), "key".into(), [6; 64]).unwrap();
    assert_eq!(wallet.funds(DEAL).await, None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (status, body) = state(DEAL, low + more, true);
    for server in [&failing, &slow] {
        *server.lock().unwrap() = (Duration::ZERO, status, body.clone());
    }
    let (balance, debt) = wallet.funds(DEAL).await.unwrap();
    assert_eq!((balance, debt), (low + more, 0));
    assert_eq!(top_up(balance), None);
}

/// W1, P19: a covered order whose nonce the network refused as a used one has bought nothing: the
/// wallet waits for a newer block and lets its caller sign the order again. Any other refusal ends it.
#[tokio::test]
async fn a_covered_order_with_a_refused_nonce_is_signed_again() {
    // W1: even an empty call with no value needs a funded sender.
    let settings_for_test = settings(
        [
            ("https://unused".into(), vec![]),
            ("https://unused".into(), vec![]),
        ],
        "node".into(),
        ".".into(),
    );
    let (address, state) = fixture::active(&settings_for_test, [8; 32]);
    let funded = || Arc::new(Mutex::new((Duration::ZERO, 200, state.clone())));
    let there = || Arc::new(true.into());
    for (reason, sent) in [("NonceReplay", None), ("BadSignature", Some(false))] {
        // The stand-in for the AVM SDK: the node refuses each message.
        let sdk = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(reason);
        let refused = json!({"outcome":{"status":"refused",
            "error":{"code":"MESSAGE_REJECTED","message":reason}}});
        std::fs::write(&sdk, format!("#!/bin/sh\necho '{refused}'\n")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&sdk, mode).unwrap();
        let managers = [
            block_manager(Vec::new(), json!([]), there(), funded()).await,
            block_manager(Vec::new(), json!([]), there(), funded()).await,
        ];
        let settings = settings(managers, sdk, "/dev/shm".into());
        let chain = NetworkChain::new(settings, &[], &[]).unwrap();
        let path =
            std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{reason}.signer"));
        std::fs::write(&path, hex::encode([8; 32])).unwrap();
        let wallet = NetworkWallet::new(Arc::new(chain), path.clone(), address).unwrap();
        // The small order exactly fits. A longer one would pay more for
        // the external message alone and must leave this nonce free.
        assert_eq!(
            wallet
                .submit_reserved(1, [5; 64], "market.order", vec![0; 2000], 0)
                .await,
            Some(false)
        );
        let malformed = String::new();
        for key in [malformed, hex::encode([7; 32])] {
            std::fs::write(&path, &key).unwrap();
            assert_eq!(
                wallet
                    .submit_reserved(1, [5; 64], "market.order", Vec::new(), 0)
                    .await,
                Some(false)
            );
            assert!(wallet.signer_status().is_some());
            if !key.is_empty() {
                assert!(wallet.signer_status().unwrap().contains("replaced"))
            }
        }
        std::fs::write(&path, hex::encode([8; 32])).unwrap();
        let order = wallet.submit_reserved(1, [5; 64], "market.order", Vec::new(), 0);
        assert_eq!(order.await, sent, "{reason}");
        assert_eq!(wallet.signer_status(), None);
    }
}

/// The Wallet of the seed [8; 32] at two Block Managers that give `answer` for each account, and
/// with `payer` the state of the Wallet itself; the node takes each message.
async fn opened(name: &str, payer: bool, answer: (u16, serde_json::Value)) -> NetworkWallet {
    let sdk = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let taken = json!({"outcome":{"status":"consumed"}});
    std::fs::write(&sdk, format!("#!/bin/sh\necho '{taken}'\n")).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&sdk, mode).unwrap();
    let key = sdk.with_extension("signer");
    std::fs::write(&key, hex::encode([8; 32])).unwrap();
    let (address, data) = fixture::wallet(&identity(), [8; 32]);
    let payer = payer.then_some((address, data));
    let account = Arc::new(Mutex::new((Duration::ZERO, answer.0, answer.1)));
    let there = || Arc::new(true.into());
    let managers = [
        with_wallet(payer.clone(), vec![], json!([]), there(), account.clone()).await,
        with_wallet(payer, vec![], json!([]), there(), account).await,
    ];
    let settings = settings(managers, sdk, "/dev/shm".into());
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    NetworkWallet::new(Arc::new(chain), key, address).unwrap()
}

/// The settings that name the market of `opened`.
fn identity() -> tee_seller::network::Settings {
    let unused = || ("https://unused".into(), vec![]);
    settings([unused(), unused()], "node".into(), ".".into())
}

const BOOK: [u8; 64] = [5; 64];

/// W7: a read of the Boosts account that no Block Manager answers does not refuse the order, which goes
/// out once the network answers; a Boosts account without the money does.
#[tokio::test]
async fn an_order_waits_for_the_read_of_the_boosts_account() {
    let (identity, name) = (identity(), "order-after-boosts");
    let (address, _) = fixture::wallet(&identity, [8; 32]);
    let (gosh, packages) = (&identity.gosh, identity.packages.as_ref());
    let market = tee_market_api::k1::shared_from_init(gosh, packages).unwrap();
    let at = tee_market_api::k1::boosts(&market, &tee_market_api::Address(address));
    let boosts = (0..1000)
        .map(|zeros| [vec![tee_market_api::ROLE_BOOSTS], vec![0; zeros]].concat())
        .find(|state| tee_seller::mining::Boosts::read(state).is_ok())
        .unwrap();
    let ready = Sent::Unknown(Some(1));
    for (shell, refused, expected) in [
        (u128::MAX / 2, 0, ready),
        (u128::MAX / 2, 2, ready),
        (u128::MAX / 2, 9, ready),
        (1, 2, Sent::Refused),
    ] {
        let account = state_with_data(at.0, shell, true, &boosts);
        let wallet = opened(name, true, refused_first(refused, account)).await;
        let (fuel, allocated) = (tee_market_api::FUEL, &mut |_| true);
        let sent = wallet.send_order(BOOK, Vec::new(), 0, fuel, Some(1), allocated);
        assert_eq!(sent.await, Some(expected), "{refused} refused");
    }
}

/// W1: a read of the operational key that no Block Manager answers does not refuse the send.
#[tokio::test]
async fn a_send_waits_for_the_read_of_the_operational_key() {
    let (_, state) = fixture::active(&identity(), [8; 32]);
    for refused in [0, 2, 9] {
        // The read of the balance is answered, those of the key after it are not.
        let (status, later) = refused_first(refused, (200, state.clone()));
        let mut first = state.clone();
        first["then"] = json!([status, later]);
        let wallet = opened("send-after-key", false, (200, first)).await;
        let sent = wallet.submit_reserved(1, BOOK, "market.order", Vec::new(), 0);
        assert_eq!(sent.await, Some(true), "{refused} refused");
        assert_eq!(wallet.signer_status(), None);
    }
}

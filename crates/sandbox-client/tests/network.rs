//! Security Protocol S2, M 3.1: the customer's network link decides no authority from a history with a
//! missing part.

#[allow(dead_code)]
mod block_manager;

use block_manager::{artifacts, block_manager, row, settings};
use sandbox_client::sandbox::{Chain, Network};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tee_seller::daughter_chain::{DAUGHTER_ADMITTED, DAUGHTER_RETIRING, RELEASE_RETIRING};
use tee_seller::network::NetworkChain;
use zeroize::Zeroizing;

const CODE_STORE: [u8; 64] = [7; 64];

/// A release is retired in the part that only the Block Manager without an answer has: the read
/// fails until that one answers, and then it gives the retirement.
#[tokio::test]
async fn a_retirement_in_missing_events_is_never_left_out() {
    let rows = [
        row("0000000901", DAUGHTER_ADMITTED),
        row("0000000915", DAUGHTER_RETIRING),
        row("0000000950", RELEASE_RETIRING),
    ];
    let there = Arc::new(AtomicBool::new(false));
    let gap = json!([{"after_chain_order": "0000000910", "before_chain_order": "0000000920"}]);
    let gapped = vec![rows[0].clone(), rows[2].clone()];
    let absent = || Arc::new(Mutex::new((Duration::ZERO, 404, json!({}))));
    let first = block_manager(gapped, gap, Arc::new(true.into()), absent()).await;
    let second = block_manager(rows.to_vec(), json!([]), there.clone(), absent()).await;
    let settings = settings([first, second], "sdk".into(), "/dev/shm".into());
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    let network = Network::new(
        chain,
        Default::default(),
        [1; 64],
        Zeroizing::new(Vec::new()),
        artifacts(),
    );
    let read = || network.account_events(&CODE_STORE, None, None);
    assert!(read().await.is_err());
    there.store(true, SeqCst);
    let events = loop {
        if let Ok((events, _)) = read().await {
            break events;
        }
    };
    let names: Vec<_> = events.iter().map(|event| &*event.event_name).collect();
    assert_eq!(
        names,
        [DAUGHTER_ADMITTED, DAUGHTER_RETIRING, RELEASE_RETIRING]
    );
}

//! No identifier from a caller can name another console path.

use super::harness::*;
use crate::{Console, Vpsbg};
use tee_miner_provider_api::ConsolePlugin;

/// Machine IDs that are not exact positive integers: zero, a sign, a path, a
/// query, a percent-encoded `..` and a decimal form of 1.
const MACHINE_IDS: [&str; 6] = ["0", "-1", "1/../2", "1?x=1", "%2e%2e", "1.0"];

/// Image IDs with a `/`.
const IMAGE_IDS: [&str; 3] = ["456/1", "/456", "../456"];

/// Technical specification section 22.2: "For VPSBG, validate the exact positive
/// machine ID, inspect it and, if it is running, submit at most one
/// `POST /v1/servers/{id}/stop` through the pinned console origin and captured
/// session." and "Wrong IDs, malformed states, failed requests or exhaustion of
/// either bound are errors." Section 22.3, item 7, refuses a `server_id` "that is
/// not a positive integer" before any mutation. Every such ID is an error before
/// any request reaches the console.
#[tokio::test]
async fn identifiers_that_are_not_exact_positive_integers_reach_no_console() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    let console = Console::new(&net, &session).unwrap();
    for id in MACHINE_IDS {
        failed(Vpsbg.inspect(&net, &session, id).await);
        failed(Vpsbg.stop(&net, &session, id).await);
        failed(Vpsbg.check_reuse(&net, &session, id).await);
        failed(Vpsbg.delete_machine(&net, &session, id).await);
        failed(
            console
                .select(id, IMAGE_ID, IP, std::time::Duration::ZERO)
                .await,
        );
    }
    for id in MACHINE_IDS.into_iter().chain(IMAGE_IDS) {
        failed(Vpsbg.delete_image(&net, &session, id).await);
        failed(
            console
                .select(SERVER_ID, id, IP, std::time::Duration::ZERO)
                .await,
        );
    }
    assert_eq!(dummy.connection_count(), 0);
}

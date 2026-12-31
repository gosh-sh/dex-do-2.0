//! The paid-end and current-authority guard (GOSH Sandbox §1, §5; EP-07).

use sandbox_supervisor::authority::Authority;
use std::time::Duration;
use tokio::time::Instant;

#[tokio::test(start_paused = true)]
async fn bound_is_anchor_plus_elapsed_rounded_up() {
    let start = Instant::now();
    let authority = Authority::new(1_000, 900, start);
    assert_eq!(authority.bound(start), 900);
    assert_eq!(authority.bound(start + Duration::from_millis(1)), 901);
    assert_eq!(authority.bound(start + Duration::from_secs(99)), 999);
    assert!(authority.current());
}

#[tokio::test(start_paused = true)]
async fn authority_ends_at_paid_end() {
    let authority = Authority::new(1_000, 900, Instant::now());
    let mut watch = authority.subscribe();
    tokio::time::advance(Duration::from_secs(99)).await;
    assert!(authority.current());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!authority.current());
    watch.changed().await.unwrap();
    assert!(!*watch.borrow());
    // Never comes back once ended.
    authority.anchor(0, Instant::now());
    assert!(!authority.current());
}

#[tokio::test(start_paused = true)]
async fn expire_completes_at_paid_end_without_any_rpc() {
    let authority = Authority::new(1_000, 900, Instant::now());
    let start = Instant::now();
    authority.expire().await;
    assert_eq!(Instant::now() - start, Duration::from_secs(100));
    assert!(!*authority.subscribe().borrow());
}

/// The order accepts any end that fits u64 chain seconds; `expire` waits for it without
/// a panic and still ends on revocation.
#[tokio::test(start_paused = true)]
async fn expire_with_the_largest_end_waits_and_ends_on_revocation() {
    let authority = Authority::new(u64::MAX, 0, Instant::now());
    let waiting = authority.clone();
    let task = tokio::spawn(async move { waiting.expire().await });
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!task.is_finished());
    authority.revoke();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn revoke_stops_at_once() {
    let authority = Authority::new(1_000, 900, Instant::now());
    authority.revoke();
    assert!(!authority.current());
    authority.expire().await;
}

#[tokio::test(start_paused = true)]
async fn a_later_anchor_never_lowers_the_bound() {
    let start = Instant::now();
    let authority = Authority::new(1_000, 900, start);
    tokio::time::advance(Duration::from_secs(50)).await;
    // An older chain time than the bound already reached is ignored.
    authority.anchor(920, Instant::now());
    assert_eq!(authority.bound(Instant::now()), 950);
    // A newer one raises it.
    authority.anchor(990, Instant::now());
    assert_eq!(authority.bound(Instant::now()), 990);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(!authority.current());
}

#[tokio::test(start_paused = true)]
async fn already_past_end_is_never_current() {
    let authority = Authority::new(1_000, 1_000, Instant::now());
    assert!(!authority.current());
}

/// GOSH Sandbox S3: a known cutoff before the paid end ends the authority there; a
/// later one never extends it.
#[tokio::test(start_paused = true)]
async fn a_known_cutoff_ends_before_the_paid_end_and_is_never_extended() {
    let start = Instant::now();
    let authority = Authority::new(1_000, 900, start);
    authority.limit(950);
    authority.limit(1_000);
    let waiting = authority.clone();
    let task = tokio::spawn(async move { waiting.expire().await });
    tokio::time::advance(Duration::from_secs(49)).await;
    assert!(authority.current());
    tokio::time::advance(Duration::from_secs(1)).await;
    task.await.unwrap();
    assert!(!authority.current());
    // A cutoff already reached ends it at once.
    let late = Authority::new(1_000, 900, Instant::now());
    late.limit(900);
    assert!(!late.current());
}

/// Security Protocol S3, test canon EP-07 "no separate freshness timeout": without any new chain
/// time the authority holds up to the paid end, however long that is, and ends there.
#[tokio::test(start_paused = true)]
async fn an_hour_without_a_new_chain_time_ends_only_at_the_paid_end() {
    let authority = Authority::new(4_500, 900, Instant::now());
    let watch = authority.subscribe();
    tokio::time::advance(Duration::from_secs(3_599)).await;
    assert!(authority.current() && *watch.borrow());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!authority.current() && !*watch.borrow());
}

//! The paid-end and current-authority guard of one lease (GOSH Sandbox §1 "Enforce
//! paid-end, policy and current authority at the actual scheduling and I/O boundaries",
//! §5 "At paid expiry or verified CLOSED stop workload", EP-07).
//!
//! The bound `U` is a verified chain time plus the guest's elapsed time since that
//! anchor, rounded up to whole seconds, so `U` is never below the current chain time
//! while the anchor itself was not ahead of the chain (EP-07 "conservative bound
//! U >= current chain time"). Work runs only while `U < end`. Qualifying the guest
//! clock as host-independent across pause/resume is a hardware qualification item
//! (EP-07), not something this code can establish.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

pub struct Authority {
    /// The cutoff C, chain seconds (GOSH Sandbox S3): the committed paid end or an
    /// earlier known cutoff; it only ever decreases.
    end_s: AtomicU64,
    anchor: Mutex<(u64, Instant)>,
    /// `true` while the lease may run; once `false` it never returns to `true`.
    state: watch::Sender<bool>,
}

impl Authority {
    /// `chain_s` is a verified chain time observed at `at`.
    pub fn new(end_s: u64, chain_s: u64, at: Instant) -> Arc<Self> {
        let authority = Arc::new(Self {
            end_s: AtomicU64::new(end_s),
            anchor: Mutex::new((chain_s, at)),
            state: watch::channel(true).0,
        });
        authority.current();
        authority
    }

    /// The conservative chain-time bound `U` at `now`.
    pub fn bound(&self, now: Instant) -> u64 {
        let (chain_s, at) = *self.anchor.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now.saturating_duration_since(at);
        let seconds = elapsed
            .as_secs()
            .saturating_add(u64::from(elapsed.subsec_nanos() > 0));
        chain_s.saturating_add(seconds)
    }

    /// A newer verified chain time; one below the bound already reached is ignored,
    /// so the bound never decreases.
    pub fn anchor(&self, chain_s: u64, at: Instant) {
        let current = self.bound(at);
        if chain_s >= current {
            *self.anchor.lock().unwrap_or_else(|e| e.into_inner()) = (chain_s, at);
            // Wake `expire`, whose deadline may now be earlier.
            self.state.send_if_modified(|_| true);
        }
        self.current();
    }

    /// A known cutoff (GOSH Sandbox S3); one later than the current cutoff is ignored,
    /// so the cutoff never increases.
    pub fn limit(&self, cutoff_s: u64) {
        if self.end_s.fetch_min(cutoff_s, Ordering::SeqCst) > cutoff_s {
            // Wake `expire`, whose deadline is now earlier.
            self.state.send_if_modified(|_| true);
        }
        self.current();
    }

    /// Whether the lease may run now; ends the authority at `U >= end`.
    pub fn current(&self) -> bool {
        if *self.state.borrow() && self.bound(Instant::now()) >= self.end_s.load(Ordering::SeqCst) {
            self.state.send_replace(false);
        }
        *self.state.borrow()
    }

    /// A verified CLOSED order (GOSH Sandbox §5): stop at once.
    pub fn revoke(&self) {
        self.state.send_replace(false);
    }

    /// Ends this authority and returns its successor with the same state, cutoff and bound
    /// (Security Protocol S5): the lease goes on, what was admitted before does not.
    pub fn renew(&self) -> Arc<Self> {
        let next = Arc::new(Self {
            end_s: AtomicU64::new(self.end_s.load(Ordering::SeqCst)),
            anchor: Mutex::new(*self.anchor.lock().unwrap_or_else(|e| e.into_inner())),
            state: watch::channel(*self.state.borrow()).0,
        });
        self.revoke();
        next
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.state.subscribe()
    }

    /// Completes when the authority ends, at the paid end even without any request,
    /// so the caller stops the workload (GOSH Sandbox §5).
    pub async fn expire(&self) {
        let mut state = self.subscribe();
        loop {
            if !self.current() {
                return;
            }
            let (chain_s, at) = *self.anchor.lock().unwrap_or_else(|e| e.into_inner());
            // An end beyond the clock's range is reached only by a state change.
            let end_s = self.end_s.load(Ordering::SeqCst);
            match at.checked_add(Duration::from_secs(end_s.saturating_sub(chain_s))) {
                Some(deadline) => tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {}
                    _ = state.changed() => {}
                },
                None => {
                    let _ = state.changed().await;
                }
            }
        }
    }
}

//! The authorizations of two covered purchases (Sandbox Extensions X7.1).

use super::*;

/// A wallet whose reserved nonces only grow, over a book that installs the last signed purchase.
/// The network refuses its first B4 for good.
struct Reserved {
    chain: Arc<Recorder>,
    during: bool,
    reject_first: bool,
    gaps: std::sync::atomic::AtomicUsize,
    nonce: std::sync::atomic::AtomicU64,
    signed: Mutex<Vec<sandbox_records::Purchase>>,
    log: Mutex<Vec<(String, u64)>>,
    /// The Order runs out of the reserve of each authorization.
    out_of_fuel: bool,
    reserves: Mutex<Vec<u128>>,
}

const LEASE: [u8; 64] = [0x0d; 64];
/// The orders that the lease authorized before.
const AUTHORIZED: usize = 1_000;

impl crate::Cover for Reserved {
    fn authorize(&self, purchase: &sandbox_records::Purchase) -> Option<([u8; 64], Vec<u8>)> {
        let mut log = self.log.lock().unwrap();
        log.push(("signature".into(), purchase.nonce));
        self.signed.lock().unwrap().push(purchase.clone());
        Some((LEASE, purchase.authorization_id.to_vec()))
    }
}

#[async_trait::async_trait]
impl Wallet for Reserved {
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], method: &str, _: Vec<u8>, _: u128) -> Sent {
        panic!("{method} goes at its reserved nonce alone")
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.chain.balance(account).await
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.chain.events().await
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        self.chain.event_view().await
    }
    fn admission_ready(&self) -> bool {
        if self.during && self.signed.lock().unwrap().is_empty() {
            return true;
        }
        self.gaps
            .fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .is_err()
    }
    async fn reserve(&self, count: u64) -> Option<(u64, u128)> {
        if !self.during {
            assert_eq!(self.gaps.load(SeqCst), 0, "history before funding");
        }
        Some((self.nonce.fetch_add(count, SeqCst), 9))
    }
    async fn send_at(
        &self,
        nonce: u64,
        _: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        _: u128,
    ) -> bool {
        let mut log = self.log.lock().unwrap();
        log.push((method.into(), nonce));
        if method == "market.order" {
            let signed = self.signed.lock().unwrap();
            let last = signed.last().unwrap();
            let suffix = [&last.authorization_id[..], &nonce.to_le_bytes()].concat();
            assert!(fields.ends_with(&suffix), "the B4 of this authorization");
            self.chain.sent.notify_waiters();
            return !self.reject_first || signed.len() > 1;
        }
        true
    }
    async fn submit_funded(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
    ) -> Option<bool> {
        self.reserves.lock().unwrap().push(fuel);
        let sent = self.send_at(nonce, to, method, fields, value).await;
        if self.out_of_fuel {
            let failed = json!({"nonce":nonce,"to":hex::encode(to),"status":31});
            self.chain.push(WALLET, "tee.call.failed", failed);
        }
        Some(sent)
    }
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        use tee_market_api::book::RetainedBookRecord;
        if account == LEASE {
            // Phase, network, vector, 498 fixed bytes, then the authorizations.
            let packages = packages();
            let parts: [&[u8]; 4] = [
                &[1; 33],
                packages.as_ref(),
                &[0; 498],
                &[0; 33 * AUTHORIZED],
            ];
            return Some(parts.concat());
        }
        if self.out_of_fuel {
            return Some(book_data(Vec::new()));
        }
        let signed = self.signed.lock().unwrap();
        let mut retained = Vec::new();
        if let Some(purchase) = signed.last() {
            let key: [u8; 32] = Sha256::new()
                .chain_update(WALLET)
                .chain_update(purchase.authorization_id)
                .finalize()
                .into();
            let binding = Sha256::new()
                .chain_update(key)
                .chain_update(sandbox_records::Record::sha256(purchase))
                .finalize()
                .into();
            retained = vec![
                RetainedBookRecord::ReferralPurchase {
                    binding,
                    lease: [0x0d; 32],
                    ends_at: NOW + 3_600,
                    consumed: false,
                },
                RetainedBookRecord::ReferralAuthorization {
                    key,
                    beneficiary: [0x0e; 32],
                    ends_at: NOW + 3_600,
                },
            ];
        }
        Some(book_data(retained))
    }
}

/// X7.1 "authorization_id is a fresh independent 32-byte id", "signs ... before W1" and "If native
/// ingress has definitively rejected that nonce, a new eligible purchase requires a new
/// authorization/id": the rejected B4 is not sent again, and the next purchase signs its own
/// authorization, under a new id and nonces, before anything of it goes out.
#[tokio::test]
async fn x7_1_a_rejected_covered_order_is_followed_by_a_new_authorization() {
    purchase(false, 0).await;
}

#[tokio::test]
async fn send88_fifty_gaps_before_reservation_pay_only_once() {
    purchase(false, 50).await;
}

#[tokio::test]
async fn send88_fifty_gaps_after_funding_pay_only_once() {
    purchase(true, 50).await;
}

async fn purchase(during: bool, gaps: usize) {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let wallet = Arc::new(Reserved {
        chain: chain.clone(),
        during,
        reject_first: gaps == 0,
        gaps: gaps.into(),
        nonce: 100.into(),
        signed: Mutex::default(),
        log: Mutex::default(),
        out_of_fuel: false,
        reserves: Mutex::default(),
    });
    let running = Arc::new(start(wallet.clone(), disk.path()).await);
    *running.buyer().cover.lock().unwrap() = Some(wallet.clone());
    let caller = running.clone();
    let calls = tokio::spawn(async move {
        loop {
            let body = json!({"model":MODEL,"messages":[],"session_id":"covered"});
            let _ = caller.chat(body, None).await;
            tokio::task::yield_now().await;
        }
    });
    within(async {
        loop {
            let sent = chain.sent.notified();
            let orders = |log: &[(String, u64)]| {
                log.iter()
                    .filter(|(what, _)| what == "market.order")
                    .count()
            };
            let expected = if wallet.reject_first { 2 } else { 1 };
            if orders(&wallet.log.lock().unwrap()) >= expected {
                break;
            }
            sent.await;
        }
    })
    .await;
    calls.abort();
    let reserve = tee_seller::sandbox_fuel("sandbox.authorize_order", AUTHORIZED);
    assert_eq!(reserve, 7_800_000_000);
    let reserves = wallet.reserves.lock().unwrap().clone();
    assert!(reserves.iter().all(|fuel| *fuel == reserve));
    let step = |what: &str, nonce| (what.to_owned(), nonce);
    let slot = 1;
    if !wallet.reject_first {
        assert_eq!(
            *wallet.log.lock().unwrap(),
            [
                step("signature", 100 + slot),
                step("sandbox.authorize_order", 100),
                step("market.order", 100 + slot),
            ]
        );
        assert_eq!(wallet.signed.lock().unwrap().len(), 1);
        assert_eq!(wallet.gaps.load(SeqCst), 0);
        return;
    }
    assert_eq!(
        wallet.log.lock().unwrap()[..6],
        [
            step("signature", 100 + slot),
            step("sandbox.authorize_order", 100),
            step("market.order", 100 + slot),
            step("signature", 101 + 2 * slot),
            step("sandbox.authorize_order", 101 + slot),
            step("market.order", 101 + 2 * slot),
        ]
    );
    let signed = wallet.signed.lock().unwrap();
    assert_ne!(signed[0].authorization_id, signed[1].authorization_id);
}

/// M G11: an authorization whose reserve was too small is not sent again, and no order follows it.
/// The call goes on with the other offer (C1), which needs an authorization of its own.
#[tokio::test]
async fn x7_1_an_authorization_out_of_fuel_is_not_sent_again() {
    let disk = tempfile::tempdir().unwrap();
    let (chain, _, _) = chain();
    let wallet = Arc::new(Reserved {
        chain: chain.clone(),
        during: false,
        reject_first: false,
        gaps: 0.into(),
        nonce: 100.into(),
        signed: Mutex::default(),
        log: Mutex::default(),
        out_of_fuel: true,
        reserves: Mutex::default(),
    });
    let running = Arc::new(start(wallet.clone(), disk.path()).await);
    *running.buyer().cover.lock().unwrap() = Some(wallet.clone());
    let body = json!({"model":MODEL,"messages":[],"session_id":"covered"});
    let _ = within(running.chat(body, None)).await;
    let log = wallet.log.lock().unwrap();
    let count = |method: &str| log.iter().filter(|(name, _)| name == method).count();
    assert_eq!(count("sandbox.authorize_order"), 2, "{log:?}");
    assert_eq!(count("signature"), 2);
    assert_eq!(count("market.order"), 0);
}

/// K1, X7.1: the Order keeps the whole package vector of its market before its authorizations, 352
/// bytes on a fresh market and 388 on one with a retained Root. The refusal is found in both.
#[test]
fn x7_1_a_refused_authorization_is_found_in_the_order_of_both_kinds_of_market() {
    let retained = [&[7; 352][..], b"ROOT", &[9; 32]].concat();
    for vector in [vec![7; 352], retained] {
        let packages = k1::PackageIds::parse(&vector).unwrap();
        // Phase, network, vector, 498 fixed bytes, then the authorizations.
        let mut state = [&[1][..], &[8; 32], &vector, &[0; 498]].concat();
        assert_eq!(
            crate::refused_authorization(&state, &packages, &[6; 32]),
            None
        );
        for (order, refused) in [([5; 32], 1), ([6; 32], 1), ([4; 32], 0)] {
            state.extend(order);
            state.push(refused);
        }
        let slot = |order| crate::refused_authorization(&state, &packages, &[order; 32]);
        assert_eq!([slot(5), slot(6), slot(4)], [Some(0), Some(1), None]);
    }
}

#[test]
fn x7_1_a_referral_refusal_names_the_order_book_and_exact_slot() {
    let (chain, _, _) = chain();
    let lease = [0x0d; 64];
    let row = |method, status| json!({"method":method,"status":status,"to":hex::encode(book())});
    chain.push(WALLET, "tee.call.failed", row(2, 31));
    chain.push(lease, "tee.call.failed", row(1, 31));
    chain.push(lease, "tee.call.failed", row(2, 0));
    let view = || View {
        events: chain.events.lock().unwrap().clone(),
        now: NOW,
    };
    assert!(view().referral_failure(lease, book(), 2).is_none());
    for status in [31_u64, 56, 1803] {
        chain.push(lease, "tee.call.failed", row(2, status));
        assert_eq!(view().referral_failure(lease, book(), 2).unwrap().1, status);
    }
    assert!(view().referral_failure(lease, [7; 64], 2).is_none());
}

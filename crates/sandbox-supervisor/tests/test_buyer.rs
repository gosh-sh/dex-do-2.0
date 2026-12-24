//! The daughter's test buyer under the committed InferencePolicy (GOSH Sandbox §5).

use async_trait::async_trait;
use sandbox_records::InferencePolicy;
use sandbox_supervisor::inference::request_reserve;
use sandbox_supervisor::test_buyer::{
    allows, request_body, CallRefusal, ChainClock, Funds, Gate, Native, PolicyWallet,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tee_buyer::{Deal, Keys, Offer, Sent, Wallet};
use tee_market_api::{economics, Prices, BOOK_FEE, SHELL_CURRENCY_ID};
use tee_seller::{
    network::{BookArtifacts, EventProof, NetworkChain, Settings},
    Event,
};

const MODEL: &str = "llama-3.1-8b-instant";
const PROVIDER: &str = "https://api.groq.com/openai/v1";

fn policy() -> InferencePolicy {
    InferencePolicy {
        models: vec![MODEL.into()],
        providers: vec![PROVIDER.into()],
        max_input_price: 1_000_000,
        max_cached_price: 250_000,
        max_output_price: 4_000_000,
        max_total_spend: u128::MAX,
        max_tokens_per_request: 4096,
        secure_required: false,
        receipt_required: false,
    }
}

fn offer(provider: &str, prices: [u64; 3], context_length: u32) -> Offer {
    Offer {
        seller_wallet: [1; 64],
        wallet_pubkey: [2; 32],
        miner_pubkey: [3; 32],
        tls_spki_sha256: [4; 32],
        prices,
        provider: provider.into(),
        context_length,
        signed_at: 0,
        offer_sig: [0; 64],
        expires_at: u64::MAX,
        add_slots: 1,
        slot_backing: 0,
        boost: [0; 2],
        protected: None,
    }
}

fn allows4(p: &InferencePolicy, model: &str, offer: &Offer) -> bool {
    allows(p, model, offer, None)
}

#[test]
fn an_offer_is_checked_against_the_calls_own_limit() {
    let p = policy();
    let small = offer(PROVIDER, [1_000_000, 250_000, 4_000_000], 1_000);
    assert!(!allows(&p, MODEL, &small, None));
    assert!(allows(&p, MODEL, &small, Some(1_000)));
    assert!(!allows(&p, MODEL, &small, Some(1_001)));
}

#[test]
fn only_an_offer_of_an_allowed_model_endpoint_rates_and_context_is_admitted() {
    let p = policy();
    let rates = [1_000_000, 250_000, 4_000_000];
    assert!(allows4(&p, MODEL, &offer(PROVIDER, rates, 8_192)));
    assert!(!allows4(&p, "other-model", &offer(PROVIDER, rates, 8_192)));
    assert!(!allows4(
        &p,
        MODEL,
        &offer("https://other.example/v1", rates, 8_192)
    ));
    assert!(!allows4(
        &p,
        MODEL,
        &offer(PROVIDER, [1_000_001, 250_000, 4_000_000], 8_192)
    ));
    assert!(!allows4(
        &p,
        MODEL,
        &offer(PROVIDER, [1_000_000, 250_000, 4_000_001], 8_192)
    ));
    // The context must hold the policy's output-token limit.
    assert!(!allows4(&p, MODEL, &offer(PROVIDER, rates, 4_095)));
    // Secure inference is required and the offer is not protected.
    let secure = InferencePolicy {
        secure_required: true,
        ..policy()
    };
    assert!(!allows4(&secure, MODEL, &offer(PROVIDER, rates, 8_192)));
}

#[test]
fn a_call_takes_the_policy_limit_and_refuses_a_wrong_model_or_limit() {
    let p = policy();
    let body = request_body(&p, json!({"model": MODEL, "messages": []})).unwrap();
    assert_eq!(body["max_tokens"], 4096);
    let body = request_body(&p, json!({"model": MODEL, "max_tokens": 7})).unwrap();
    assert_eq!(body["max_tokens"], 7);
    let refused = |body| request_body(&p, body).unwrap_err();
    assert_eq!(refused(json!({"model": "other"})), CallRefusal::Model);
    assert_eq!(refused(json!({"messages": []})), CallRefusal::Model);
    assert_eq!(
        refused(json!({"model": MODEL, "max_tokens": 4097})),
        CallRefusal::Limit
    );
    assert_eq!(
        refused(json!({"model": MODEL, "max_tokens": 0})),
        CallRefusal::Limit
    );
    assert_eq!(
        refused(json!({"model": MODEL, "max_tokens": "8"})),
        CallRefusal::Limit
    );
}

/// G8: the business amount at risk of one admitted request: its G3 reserve and commission.
fn quote() -> u128 {
    let prices = Prices {
        input: 1_000_000,
        cached: 250_000,
        output: 4_000_000,
    };
    let (_, reserve) = request_reserve(&policy(), &prices, 8_192, None).unwrap();
    reserve + economics::commission(reserve)
}

/// X1: a balance the test sets.
struct Balance(Mutex<Option<u128>>);

#[async_trait]
impl Funds for Balance {
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn balance(&self) -> Option<u128> {
        *self.0.lock().unwrap()
    }
}

const ME: [u8; 64] = [7; 64];
const BOOK: [u8; 64] = [9; 64];

/// A native wallet whose chain shows the events the test adds; its sends take nonces 1, 2, ...
#[derive(Default)]
struct Chain {
    sent: Mutex<Vec<(String, u128)>>,
    events: Mutex<Vec<Event>>,
    closed: Mutex<bool>,
}

#[async_trait]
impl Wallet for Chain {
    async fn deploy(&self) {}
    async fn send(&self, _to: [u8; 64], method: &str, _fields: Vec<u8>, value: u128) -> Sent {
        let mut sent = self.sent.lock().unwrap();
        sent.push((method.into(), value));
        Sent::Unknown(Some(sent.len() as u64))
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        // The event cursor yields each event once.
        let page = std::mem::take(&mut *self.events.lock().unwrap());
        (page, 1)
    }
}

impl Native for Chain {
    fn close(&self) {
        *self.closed.lock().unwrap() = true;
    }
}

impl Chain {
    fn add(&self, source: [u8; 64], name: &str, data: serde_json::Value) {
        let mut events = self.events.lock().unwrap();
        let id = vec![events.len() as u8];
        events.push(Event {
            id,
            source,
            name: name.into(),
            data,
            block_time: 1,
        });
    }
    /// W1: the wallet's `tee.wallet.sent` of the ingress nonce `nonce` with `value` to the Book.
    fn sent_event(&self, nonce: u64, value: u128) {
        let data = json!({"nonce": nonce, "to": hex::encode(BOOK), "value": value.to_string()});
        self.add(ME, "tee.wallet.sent", data);
    }
    fn sends(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
    /// W2: the wallet's own `tee.received` of `shell` SHELL from `from`.
    fn received(&self, from: [u8; 64], shell: u128) {
        let mut amounts = SHELL_CURRENCY_ID.to_le_bytes().to_vec();
        amounts.extend(shell.to_le_bytes());
        let data = json!({"from": hex::encode(from), "amounts": hex::encode(amounts)});
        self.add(ME, "tee.received", data);
    }
}

async fn guarded(p: &InferencePolicy, balance: Option<u128>) -> (Arc<Chain>, PolicyWallet) {
    let chain = Arc::new(Chain::default());
    let funds = Arc::new(Balance(Mutex::new(balance)));
    let gate = Arc::new(Gate::default());
    gate.open();
    let wallet = PolicyWallet::new(chain.clone(), p, funds, gate);
    wallet.events().await;
    (chain, wallet)
}

#[tokio::test]
async fn the_exact_funding_of_a_send_goes_out_and_one_less_does_not() {
    let quote = quote();
    for (balance, sent) in [(quote - 1, 0), (quote, 1)] {
        let (chain, wallet) = guarded(&policy(), Some(balance)).await;
        wallet.send(BOOK, "market.order", Vec::new(), quote).await;
        assert_eq!(chain.sends(), sent);
        assert_eq!(wallet.spent(), sent as u128 * quote);
    }
    // The commercial purchase cap bounds the order the same way.
    for (total, sent) in [(quote - 1, 0), (quote, 1)] {
        let p = InferencePolicy {
            max_total_spend: total,
            ..policy()
        };
        let (chain, wallet) = guarded(&p, Some(u128::MAX)).await;
        wallet.send(BOOK, "market.order", Vec::new(), quote).await;
        assert_eq!(chain.sends(), sent);
    }
}

#[tokio::test]
async fn unknown_funds_or_an_unknown_outcome_keep_the_spend() {
    let (chain, wallet) = guarded(&policy(), None).await;
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!(chain.sends(), 0);
    let p = InferencePolicy {
        max_total_spend: 200,
        ..policy()
    };
    let (chain, wallet) = guarded(&p, Some(u128::MAX)).await;
    for _ in 0..3 {
        wallet.send(BOOK, "market.next", Vec::new(), 100).await;
    }
    // Sends whose outcome is unknown stay counted: the third does not go out.
    assert_eq!(chain.sends(), 2);
    assert_eq!(wallet.spent(), 200);
}

/// GOSH Sandbox §5: an own send is counted once, by its value: its execution and later reads
/// change nothing.
#[tokio::test]
async fn an_own_send_is_counted_once() {
    let (chain, wallet, funds) = funded(&policy(), 1_000).await;
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    assert_eq!(wallet.spent(), 100);
    *funds.0.lock().unwrap() = Some(1_000 - 101);
    wallet.events().await;
    assert_eq!(wallet.spent(), 100);
    chain.sent_event(1, 100);
    wallet.events().await;
    wallet.events().await;
    assert_eq!(wallet.spent(), 100);
}

/// C12: the Book tariff is part of the measured buyer's attachment. The independent owner's
/// transfer and its native fee change only the actual balance.
#[tokio::test]
async fn the_book_tariff_is_counted_once_and_the_owners_send_is_excluded() {
    let order = 100 + BOOK_FEE;
    let policy = InferencePolicy {
        max_total_spend: order,
        ..policy()
    };
    let (chain, wallet, funds) = funded(&policy, order + 101).await;
    chain.sent_event(50, 100);
    *funds.0.lock().unwrap() = Some(order);
    wallet.events().await;
    wallet.send(BOOK, "market.order", Vec::new(), order).await;
    assert_eq!(chain.sends(), 1);
    assert_eq!(wallet.spent(), order);
    chain.sent_event(1, order);
    *funds.0.lock().unwrap() = Some(0);
    wallet.events().await;
    assert_eq!(wallet.spent(), order);
}

#[tokio::test]
async fn an_unavailable_native_balance_cannot_authorize_new_spending() {
    let (chain, wallet, funds) = funded(&policy(), 150).await;
    *funds.0.lock().unwrap() = None;
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    assert_eq!(chain.sends(), 0);
}

/// GOSH Sandbox §5, W2: no receipt is classified by its sender: neither a return from a deal's
/// peer nor the customer's funding changes the buyer's commercial spend.
#[tokio::test]
async fn no_receipt_changes_the_buyers_spending() {
    let (chain, wallet, funds) = funded(&policy(), 1_000).await;
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    chain.sent_event(1, 100);
    *funds.0.lock().unwrap() = Some(1_000 - 101);
    wallet.events().await;
    assert_eq!(wallet.spent(), 100);
    chain.received(BOOK, 60);
    *funds.0.lock().unwrap() = Some(1_000 - 41);
    wallet.events().await;
    assert_eq!(wallet.spent(), 100);
    chain.received([4; 64], 500);
    *funds.0.lock().unwrap() = Some(1_500 - 41);
    wallet.events().await;
    assert_eq!(wallet.spent(), 100);
}

/// GOSH Sandbox §5, row C12: the key holder's own sends and their fees are not the buyer's
/// spending and leave its cap whole; they lower only the actual balance.
#[tokio::test]
async fn a_key_holders_sends_and_fees_lower_the_funds_not_the_cap() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let (chain, wallet, funds) = funded(&p, 1_000).await;
    chain.sent_event(50, 300);
    chain.sent_event(51, 0);
    *funds.0.lock().unwrap() = Some(99);
    wallet.events().await;
    assert_eq!(wallet.spent(), 0);
    // 99 SHELL are left: a send of 100 exceeds them.
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    assert_eq!(chain.sends(), 0);
    *funds.0.lock().unwrap() = Some(100);
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    assert_eq!(chain.sends(), 1);
    assert_eq!(wallet.spent(), 100);
}

/// GOSH Sandbox §5, row C12: a credit, with or without its event in the page read, never restores
/// the cap a previous own send used.
#[tokio::test]
async fn an_unrelated_credit_does_not_restore_the_cap() {
    let p = InferencePolicy {
        max_total_spend: 199,
        ..policy()
    };
    let (chain, wallet, funds) = funded(&p, 1_000).await;
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    chain.sent_event(1, 100);
    *funds.0.lock().unwrap() = Some(1_000 - 101);
    wallet.events().await;
    *funds.0.lock().unwrap() = Some(1_000 - 101 + 500);
    wallet.events().await;
    chain.received([4; 64], 500);
    wallet.events().await;
    assert_eq!(wallet.spent(), 100);
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    assert_eq!(chain.sends(), 1);
}

/// GOSH Sandbox §5: only the commercial purchases `market.order` and `market.next` count
/// against the cap; any other send still needs the actual balance.
#[tokio::test]
async fn only_order_and_next_count_against_the_cap() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let (chain, wallet, _funds) = funded(&p, 1_000).await;
    wallet.send(BOOK, "market.reclaim", Vec::new(), 500).await;
    wallet.send(BOOK, "stream.close", vec![0], 0).await;
    assert_eq!((chain.sends(), wallet.spent()), (2, 0));
    wallet.send(BOOK, "market.reclaim", Vec::new(), 1_001).await;
    assert_eq!(chain.sends(), 2);
    wallet.send(BOOK, "market.next", Vec::new(), 100).await;
    assert_eq!((chain.sends(), wallet.spent()), (3, 100));
}

/// GOSH Sandbox §5: `max_total_spend` bounds the cumulative authorized purchases, executed or not.
#[tokio::test]
async fn the_total_spend_bounds_executed_and_pending_sends() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let (chain, wallet, funds) = funded(&p, 1_000).await;
    wallet.send(BOOK, "market.order", Vec::new(), 100).await;
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!(chain.sends(), 1);
    chain.sent_event(1, 100);
    *funds.0.lock().unwrap() = Some(1_000 - 101);
    wallet.events().await;
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!(chain.sends(), 1);
    wallet.send(BOOK, "market.order", Vec::new(), 0).await;
    assert_eq!(chain.sends(), 2);
}

async fn funded(p: &InferencePolicy, balance: u128) -> (Arc<Chain>, PolicyWallet, Arc<Balance>) {
    let chain = Arc::new(Chain::default());
    let funds = Arc::new(Balance(Mutex::new(Some(balance))));
    let gate = Arc::new(Gate::default());
    gate.open();
    let wallet = PolicyWallet::new(chain.clone(), p, funds.clone(), gate);
    wallet.events().await;
    (chain, wallet, funds)
}

/// W1, P13: the buyer's clock follows the chain reads forward only and runs on between them.
#[test]
fn the_buyer_clock_follows_chain_reads_forward_only() {
    let clock = ChainClock::default();
    assert_eq!(clock.now_ms(), None);
    clock.read(5_000);
    let first = clock.now_ms().unwrap();
    assert!((5_000..60_000).contains(&first));
    clock.read(1_000);
    assert!(clock.now_ms().unwrap() >= first);
    clock.read(1_000_000);
    assert!(clock.now_ms().unwrap() >= 1_000_000);
}

/// GOSH Sandbox §5: nothing goes out while the committed-lease gate is closed.
#[tokio::test]
async fn a_closed_gate_sends_nothing() {
    let chain = Arc::new(Chain::default());
    let funds = Arc::new(Balance(Mutex::new(Some(u128::MAX))));
    let gate = Arc::new(Gate::default());
    let wallet = PolicyWallet::new(chain.clone(), &policy(), funds, gate.clone());
    wallet.events().await;
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!((chain.sends(), wallet.spent()), (0, 0));
    gate.open();
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!(chain.sends(), 1);
}

/// GOSH Sandbox §5, X6.1: a policy that requires receipts admits only an offer with a
/// protected listing, which alone can supply the complete original package.
#[test]
fn a_policy_requiring_receipts_admits_only_a_protected_offer() {
    let p = InferencePolicy {
        receipt_required: true,
        ..policy()
    };
    let o = offer(PROVIDER, [1_000_000, 250_000, 4_000_000], 8_192);
    assert!(allows4(&policy(), MODEL, &o));
    assert!(!allows4(&p, MODEL, &o));
    let protected = Offer {
        protected: Some(Arc::new(tee_buyer::evidence::Listing {
            tee_profile_sha256: [1; 32],
            offer_evidence_sha256: [2; 32],
            evidence: Vec::new(),
            registration_sha256: [3; 32],
        })),
        ..o
    };
    assert!(allows4(&p, MODEL, &protected));
}

/// S2, S4: the sandbox buyer accepts a protected receipt only from its deal's miner key, for its
/// request and model.
#[test]
fn a_receipt_is_accepted_only_from_the_deals_miner() {
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};
    let miner = SigningKey::from_bytes(&[0x21; 32]);
    let deal = Deal {
        stream: [0x24; 64],
        model: MODEL.into(),
        miner: miner.verifying_key().to_bytes(),
        tls_spki_sha256: [0x13; 32],
        keys: Keys::fresh(),
    };
    let receipt = |key: &SigningKey, n: u64| {
        let mut preimage = b"TMU3".to_vec();
        preimage.extend(key.verifying_key().to_bytes());
        let context = [
            b"tee-market/v1/context\0".as_slice(),
            &deal.stream,
            &n.to_be_bytes(),
        ];
        preimage.extend(Sha256::digest(context.concat()));
        preimage.extend(Sha256::digest(MODEL));
        for tokens in [10u32, 5, 0, 7, 9] {
            preimage.extend(tokens.to_be_bytes());
        }
        preimage.extend([1, 0, 0]);
        let sig = key.sign(&Sha256::digest(&preimage)).to_bytes();
        json!({"preimage": hex::encode(&preimage), "sig": hex::encode(sig)})
    };
    let accepted = deal.certificate(3, &receipt(&miner, 3)).unwrap();
    assert_eq!(
        (accepted.input, accepted.output, accepted.status),
        (10, 5, 1)
    );
    let stranger = SigningKey::from_bytes(&[0x22; 32]);
    assert_eq!(
        deal.certificate(3, &receipt(&stranger, 3)).unwrap_err(),
        "signature"
    );
    assert_eq!(
        deal.certificate(4, &receipt(&miner, 3)).unwrap_err(),
        "context"
    );
    let mut forged = receipt(&miner, 3);
    forged["sig"] = json!(hex::encode([0u8; 64]));
    assert_eq!(deal.certificate(3, &forged).unwrap_err(), "signature");
}

/// GOSH Sandbox §5, S6: after its stop the real test buyer dispatches no call and its wallet sends
/// nothing; the key copy is wiped.
#[tokio::test]
async fn a_stopped_test_buyer_neither_dispatches_nor_sends() {
    use sandbox_supervisor::test_buyer::TestBuyer;
    let chain = Arc::new(Chain::default());
    let gate = Arc::new(Gate::default());
    gate.open();
    let funds = Arc::new(Balance(Mutex::new(Some(u128::MAX))));
    let native: Arc<dyn Native> = chain.clone();
    let wallet = Arc::new(PolicyWallet::new(
        native.clone(),
        &policy(),
        funds,
        gate.clone(),
    ));
    wallet.events().await;
    let disk = tempfile::tempdir().unwrap();
    let fees = tee_seller::Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: 0,
        work: 4,
        deploy: 11,
    };
    let buyer = tee_buyer::Buyer::start(
        wallet.clone(),
        ME,
        [6; 64],
        tee_seller::k1::PackageIds::Legacy([7; 320]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    let test = TestBuyer::new(buyer, policy(), gate.clone(), native);
    test.stop();
    assert!(!gate.is_open());
    assert!(*chain.closed.lock().unwrap());
    let body = json!({"model": MODEL, "messages": []});
    assert!(matches!(test.chat(body).await, Err(CallRefusal::Stopped)));
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!(chain.sends(), 0);
}

/// A chain whose every read yields once and is counted.
#[derive(Default)]
struct Counted(std::sync::atomic::AtomicUsize);

#[async_trait]
impl Wallet for Counted {
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], _: &str, _: Vec<u8>, _: u128) -> Sent {
        Sent::Refused
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        tokio::task::yield_now().await;
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (Vec::new(), 1)
    }
}

impl Native for Counted {
    fn close(&self) {}
}

/// GOSH Sandbox §5, C11: the test buyer's background duties follow the chain only under the
/// committed-lease gate and stop with it.
#[tokio::test]
async fn the_buyers_background_duties_stop_at_the_gate() {
    use sandbox_supervisor::test_buyer::TestBuyer;
    let chain = Arc::new(Counted::default());
    let gate = Arc::new(Gate::default());
    gate.open();
    let funds = Arc::new(Balance(Mutex::new(Some(u128::MAX))));
    let native: Arc<dyn Native> = chain.clone();
    let wallet = Arc::new(PolicyWallet::new(
        native.clone(),
        &policy(),
        funds,
        gate.clone(),
    ));
    let disk = tempfile::tempdir().unwrap();
    let fees = tee_seller::Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: 0,
        work: 4,
        deploy: 11,
    };
    let buyer = tee_buyer::Buyer::start(
        wallet,
        ME,
        [6; 64],
        tee_seller::k1::PackageIds::Legacy([7; 320]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    let reads = || chain.0.load(std::sync::atomic::Ordering::SeqCst);
    let started = reads();
    let test = TestBuyer::new(buyer, policy(), gate.clone(), native);
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(reads() > started, "the duties follow the chain");
    test.stop();
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    let stopped = reads();
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(reads(), stopped, "no read after the stop");
}

/// GOSH Sandbox §5: a policy that requires secure inference admits only a protected offer, and
/// the buyer then selects only an admitted profile and qualifies the deal before any prompt
/// (X6): no unqualified prompt and no ordinary fallback.
#[tokio::test]
async fn a_policy_requiring_secure_inference_takes_only_a_qualified_protected_route() {
    use sandbox_supervisor::test_buyer::TestBuyer;
    let secure = InferencePolicy {
        secure_required: true,
        ..policy()
    };
    let o = offer(PROVIDER, [1_000_000, 250_000, 4_000_000], 8_192);
    assert!(!allows4(&secure, MODEL, &o));
    let protected = Offer {
        protected: Some(Arc::new(tee_buyer::evidence::Listing {
            tee_profile_sha256: [1; 32],
            offer_evidence_sha256: [2; 32],
            evidence: Vec::new(),
            registration_sha256: [3; 32],
        })),
        ..o
    };
    assert!(allows4(&secure, MODEL, &protected));
    let chain = Arc::new(Counted::default());
    let gate = Arc::new(Gate::default());
    let funds = Arc::new(Balance(Mutex::new(Some(u128::MAX))));
    let native: Arc<dyn Native> = chain.clone();
    let wallet = Arc::new(PolicyWallet::new(
        native.clone(),
        &secure,
        funds,
        gate.clone(),
    ));
    let disk = tempfile::tempdir().unwrap();
    let fees = tee_seller::Fees {
        rent_per_day: 86_400,
        payout: 3,
        invoice_report: 0,
        work: 4,
        deploy: 11,
    };
    let buyer = tee_buyer::Buyer::start(
        wallet,
        ME,
        [6; 64],
        tee_seller::k1::PackageIds::Legacy([7; 320]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    let test = TestBuyer::new(buyer.clone(), secure, gate, native);
    assert!(buyer
        .protected
        .required
        .load(std::sync::atomic::Ordering::SeqCst));
    // An offer of a profile the buyer has not admitted is not selected.
    assert!(!buyer.supports(&protected));
    test.stop();
}

/// A native wallet whose every send reports its arrival and then waits until the test opens
/// it; the sends then go out to the inner chain.
struct Held {
    chain: Chain,
    seen: tokio::sync::mpsc::UnboundedSender<&'static str>,
    open: tokio::sync::Semaphore,
}

#[async_trait]
impl Wallet for Held {
    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        self.seen.send("send").unwrap();
        self.open.acquire().await.unwrap().forget();
        self.chain.send(to, method, fields, value).await
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.chain.events().await
    }
}

impl Native for Held {
    fn close(&self) {}
}

/// Formal case FR-09.P11, GOSH Sandbox section 5: concurrent purchase authorizations are each
/// counted once against `max_total_spend`, at authorization and before the native send. Twelve
/// concurrent orders of 100 under a cap of 500 and ample funds are held at the native send until
/// each of them has either reached the send or returned: exactly five reach it and seven are
/// refused, whatever the interleaving. Once released, the five go out, the cumulative
/// authorizations are exactly the cap and a further `market.next` of 1 is refused.
/// Oracle: 500 / 100 = 5.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn fr09_concurrent_purchases_are_each_counted_once_within_the_cap() {
    let p = InferencePolicy {
        max_total_spend: 500,
        ..policy()
    };
    let (seen, mut events) = tokio::sync::mpsc::unbounded_channel();
    let held = Arc::new(Held {
        chain: Chain::default(),
        seen: seen.clone(),
        open: tokio::sync::Semaphore::new(0),
    });
    let gate = Arc::new(Gate::default());
    gate.open();
    let funds = Arc::new(Balance(Mutex::new(Some(u128::MAX))));
    let wallet = Arc::new(PolicyWallet::new(held.clone(), &p, funds, gate));
    wallet.events().await;
    let tasks: Vec<_> = (0..12)
        .map(|_| {
            let (wallet, seen) = (wallet.clone(), seen.clone());
            tokio::spawn(async move {
                if let Sent::Refused = wallet.send(BOOK, "market.order", Vec::new(), 100).await {
                    seen.send("refused").unwrap();
                }
            })
        })
        .collect();
    // Every order either reaches the held send or is refused before it; a sent order cannot
    // return while the sends are held.
    let mut first = Vec::new();
    for _ in 0..12 {
        first.push(events.recv().await.unwrap());
    }
    let reached = first.iter().filter(|e| **e == "send").count();
    assert_eq!((reached, first.len() - reached), (5, 7));
    assert_eq!(wallet.spent(), 500);
    held.open.add_permits(12);
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(held.chain.sends(), 5);
    assert_eq!(wallet.spent(), 500);
    wallet.send(BOOK, "market.next", Vec::new(), 1).await;
    assert_eq!((held.chain.sends(), wallet.spent()), (5, 500));
}

/// A native wallet that refuses every send definitively: nothing goes out.
struct Refusing;

#[async_trait]
impl Wallet for Refusing {
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], _: &str, _: Vec<u8>, _: u128) -> Sent {
        Sent::Refused
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        (Vec::new(), 1)
    }
}

impl Native for Refusing {
    fn close(&self) {}
}

/// Formal case FR-09.N10, GOSH Sandbox section 5: a purchase that the native wallet refuses
/// definitively was not authorized, so it does not count against the cap; a purchase of the
/// whole cap then still fits the counter.
#[tokio::test]
async fn fr09_a_definitively_refused_purchase_is_not_counted() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let funds = Arc::new(Balance(Mutex::new(Some(1_000))));
    let gate = Arc::new(Gate::default());
    gate.open();
    let wallet = PolicyWallet::new(Arc::new(Refusing), &p, funds, gate);
    wallet.events().await;
    for _ in 0..3 {
        wallet.send(BOOK, "market.order", Vec::new(), 100).await;
        assert_eq!(wallet.spent(), 0);
    }
}

/// The network's transaction proofs: the inbound message of a stored offer is this `sell`.
struct Sell(Vec<u8>);

impl EventProof for Sell {
    fn linked_input(&self, _row: &Value, _block: &Value) -> Option<(u64, Vec<u8>)> {
        Some((tee_seller::method_id("market.sell"), self.0.clone()))
    }
}

/// A Block Manager at a local TLS address with the event `rows`, and its trust root.
async fn block_manager(rows: Vec<Value>) -> (String, Vec<u8>) {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let root = identity.cert.der().to_vec();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der()).into(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let answer = move |axum::extract::Json(request): axum::extract::Json<Value>| {
        let vars = &request["variables"];
        let blockchain = if vars["hash"].is_string() {
            json!({"block": {}})
        } else if vars.get("account").is_none() {
            json!({"blocks": {"edges": [{"node": {"gen_utime": 1}}]}})
        } else {
            let after = vars["after"].as_str().unwrap_or_default();
            let of = |row: &&Value| {
                row["src_account"] == vars["account"]
                    && row["chain_order"].as_str().unwrap() > after
            };
            let edges: Vec<_> = rows.iter().filter(of).map(|r| json!({"node": r})).collect();
            let end = edges.last().map(|edge| edge["node"]["chain_order"].clone());
            json!({"avm_events": {"edges": edges,
                "pageInfo": {"endCursor": end, "hasNextPage": false}}})
        };
        async move { axum::response::Json(json!({"data": {"blockchain": blockchain}})) }
    };
    let app = axum::Router::new().route("/graphql", axum::routing::post(answer));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                let tls = acceptor.accept(tcp).await.unwrap();
                let service = hyper_util::service::TowerToHyperService::new(app);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (url, root)
}

/// GOSH Sandbox §5, C1, C11: a Book that the test buyer follows over its policy wallet is a Book of
/// the network's view, so its stored offer comes opened from the original `sell`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_of_a_followed_book_is_visible_through_the_policy_wallet() {
    use sandbox_supervisor::test_buyer::{start, BuyerInputs};
    use sha2::{Digest, Sha256};
    use tee_seller::k1;
    let (packages, gosh) = (k1::PackageIds::Legacy([7; 320]), [8; 32]);
    let book = k1::book(&packages, &gosh, MODEL);
    let stored = offer(PROVIDER, [1_000_000, 250_000, 4_000_000], 8_192);
    let registration = [&stored.miner_pubkey[..], &stored.tls_spki_sha256, &[0; 49]].concat();
    let prices = stored.prices.map(u64::to_le_bytes).concat();
    let sell = [
        &stored.wallet_pubkey[..],
        &registration,
        &prices,
        &(PROVIDER.len() as u32).to_le_bytes(),
        PROVIDER.as_bytes(),
        &stored.context_length.to_le_bytes(),
        &stored.add_slots.to_le_bytes(),
        &stored.slot_backing.to_le_bytes(),
        &stored.expires_at.to_le_bytes(),
        &[0; 16],
        &stored.signed_at.to_le_bytes(),
        &stored.offer_sig,
    ]
    .concat();
    let sell = [&(sell.len() as u32).to_le_bytes()[..], &sell].concat();
    let field =
        |name: &str, kind: &str, value: String| json!({"name": name, "type": kind, "value": value});
    let data = |name: &str, bytes: &[u8]| field(name, "data", hex::encode(bytes));
    let number = |name: &str, value: u64| field(name, "u64", value.to_string());
    let row = |order: &str, name: &str, fields: Value| {
        json!({"chain_order": order, "block_id": order, "src_dapp_id": hex::encode(&book[..32]),
            "src_account": hex::encode(&book[32..]), "tx_hash": format!("{order:0>64}"),
            "lt": "1", "time": 1, "seq": 0, "kind": "EXTERNAL", "event_class": "1",
            "event_name": name, "topics": [], "fields": fields})
    };
    let seller = hex::encode(&stored.seller_wallet[..32]);
    let rows = vec![
        row(
            "01",
            "tee.book.created",
            json!([data("model_hash", &Sha256::digest(MODEL))]),
        ),
        row(
            "02",
            "tee.offer.stored",
            json!([
                field("seller_wallet", "address", format!("{seller}:{seller}")),
                data("wallet_pubkey", &stored.wallet_pubkey),
                data("miner_pubkey", &stored.miner_pubkey),
                data("tls_spki_sha256", &stored.tls_spki_sha256),
                data("prices", &stored.prices.map(u64::to_be_bytes).concat()),
                data("provider", &Sha256::digest(PROVIDER)),
                number("context_length", stored.context_length.into()),
                number("signed_at", stored.signed_at),
                data("offer_sig", &stored.offer_sig),
                number("expires_at", stored.expires_at),
            ]),
        ),
    ];
    let (block_manager, root) = block_manager(rows).await;
    let settings = Settings {
        block_manager,
        roots: vec![root],
        block_production_ms: 0,
        node: "http://node.invalid".into(),
        sdk: "/sdk".into(),
        wasmtime_profile: "/profile".into(),
        network_id: Some([5; 32]),
        wallet_acab: "/acab".into(),
        key_dir: "/keys".into(),
        max_message_execution_fuel: 1,
        fuel_per_shell: 1,
        gosh,
        packages,
        book: BookArtifacts {
            wasm: "/wasm".into(),
            acab: "/acab".into(),
            descriptor: "/descriptor".into(),
        },
    };
    let chain = NetworkChain::new(settings, &[], &[], Arc::new(Sell(sell))).unwrap();
    let disk = tempfile::tempdir().unwrap();
    let inputs = BuyerInputs {
        chain: Arc::new(chain),
        packages,
        gosh,
        fees: tee_seller::Fees::MARKET,
        disk: disk.path().into(),
    };
    let gate = Arc::new(Gate::default());
    gate.open();
    let test = start(&inputs, &[3; 32], policy(), gate).await;
    // The first call of a model follows its Book. No market value is known, so it buys nothing.
    let body = json!({"model": MODEL, "messages": []});
    assert!(test.chat(body).await.is_ok());
    let view = test.buyer.read().await;
    test.stop();
    let event = view
        .events
        .iter()
        .find(|event| event.name == "tee.offer.stored");
    let visible = Offer::stored(&event.unwrap().data).expect("an opened offer");
    assert_eq!(
        (visible.provider.as_str(), visible.id()),
        (PROVIDER, stored.id())
    );
}

/// A native wallet that answers what no default of the trait answers.
#[derive(Default)]
struct Answers(Mutex<Vec<([u8; 64], &'static str)>>);

const NETWORK: [u8; 32] = [5; 32];
const OPENING: ([u8; 32], [u8; 2]) = ([1; 32], [2, 3]);

#[async_trait]
impl Wallet for Answers {
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], _: &str, _: Vec<u8>, _: u128) -> Sent {
        Sent::Unknown(None)
    }
    async fn send_allocated(
        &self,
        _: [u8; 64],
        _: &str,
        _: Vec<u8>,
        _: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        match allocated(4) {
            true => Sent::Unknown(Some(4)),
            false => Sent::Refused,
        }
    }
    fn allocates(&self) -> bool {
        true
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        (Vec::new(), 1)
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        None
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        Some(NETWORK)
    }
    fn follow(&self, account: [u8; 64]) {
        self.0.lock().unwrap().push((account, "account"));
    }
    fn follow_book(&self, book: [u8; 64]) {
        self.0.lock().unwrap().push((book, "book"));
    }
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        Some((OPENING.0, OPENING.1.into()))
    }
}

impl Native for Answers {
    fn close(&self) {}
}

/// GOSH Sandbox §5: the policy wallet answers as the native wallet does wherever the policy has no
/// say, C9 and W1 among it: a failed read is no view (C11), the nonce of a message is known before it
/// goes out, X6 has its network and C2 the Init of a deal. A send with that nonce keeps the gate and
/// the cap.
#[tokio::test]
async fn the_policy_wallet_answers_as_its_native_wallet() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let native = Arc::new(Answers::default());
    let funds = Arc::new(Balance(Mutex::new(Some(1_000))));
    let gate = Arc::new(Gate::default());
    let wallet = PolicyWallet::new(native.clone(), &p, funds, gate.clone());
    assert!(wallet.event_view().await.is_none());
    assert_eq!(wallet.network_id(), Some(NETWORK));
    assert_eq!(
        wallet.initialized_stream(BOOK, ME, 1).await,
        Some((OPENING.0, OPENING.1.into()))
    );
    wallet.follow(ME);
    wallet.follow_book(BOOK);
    assert_eq!(*native.0.lock().unwrap(), [(ME, "account"), (BOOK, "book")]);
    assert!(wallet.allocates());
    let mut nonces = Vec::new();
    let mut order = async |value: u128, take: bool| {
        let mut allocated = |nonce| {
            nonces.push(nonce);
            take
        };
        let sent = wallet
            .send_allocated(BOOK, "market.order", Vec::new(), value, &mut allocated)
            .await;
        (sent, nonces.len(), wallet.spent())
    };
    assert_eq!(order(100, true).await, (Sent::Refused, 0, 0));
    gate.open();
    // The buyer did not take the nonce, so nothing went out.
    assert_eq!(order(100, false).await, (Sent::Refused, 1, 0));
    assert_eq!(order(100, true).await, (Sent::Unknown(Some(4)), 2, 100));
    assert_eq!(order(1, true).await, (Sent::Refused, 2, 100));
}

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
use tee_market_api::{economics, Encode, Rates, BOOK_FEE, SHELL_CURRENCY_ID};
use tee_miner_provider_api::prices::PriceList as _;
use tee_seller::{
    network::{BookArtifacts, NetworkChain, Settings},
    Event,
};

#[path = "test_buyer/chain_message.rs"]
mod chain_message;
#[path = "test_buyer/offered.rs"]
mod offered;
#[path = "test_buyer/stop.rs"]
mod stop;

const MODEL: &str = "llama-3.1-8b-instant";
const PROVIDER: &str = "https://api.groq.com/openai/v1";

#[path = "test_buyer/origin_rules.rs"]
mod origin_rules;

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

/// M P2: the one row of `[input, cached, output]` up to `length`, both write prices equal to the
/// input price.
fn one_row([input, cached, output]: [u64; 3], length: u32) -> Rates {
    let text = <sha2::Sha256 as sha2::Digest>::digest([]).into();
    Rates::chat(text, &[(length, [input, cached, input, input, output])])
}

fn offer(provider: &str, prices: [u64; 3], context_length: u32) -> Offer {
    Offer {
        seller_wallet: [1; 64],
        miner_pubkey: [3; 32],
        tls_spki_sha256: [4; 32],
        rates: one_row(prices, context_length),
        text: Vec::new(),
        ordered: 0,
        provider: provider.into(),
        signed_at: 0,
        expires_at: u64::MAX,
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
    // K1: the body keeps the whole name, the policy has its first 128 bytes.
    let long = InferencePolicy {
        models: vec!["m".repeat(128)],
        ..policy()
    };
    let whole = "m".repeat(130);
    let body = request_body(&long, json!({ "model": whole })).unwrap();
    assert_eq!(body["model"], whole);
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

/// GOSH Sandbox §5: a provider may answer up to `max_completion_tokens` instead of `max_tokens`, so
/// the policy's limit holds for it too, and the body keeps it as it is.
#[test]
fn a_call_with_max_completion_tokens_stays_within_the_policy_limit() {
    let p = policy();
    for limit in [json!(4097), json!(0), json!(-1), json!("8"), json!(1.5)] {
        for mut body in [json!({"max_tokens": 1}), json!({})] {
            body["model"] = json!(MODEL);
            body["max_completion_tokens"] = limit.clone();
            assert_eq!(
                request_body(&p, body).unwrap_err(),
                CallRefusal::Limit,
                "{limit}"
            );
        }
    }
    for limit in [json!(4096), json!(1), json!(null)] {
        for (mut body, max_tokens) in [(json!({"max_tokens": 1}), 1), (json!({}), 4096)] {
            body["model"] = json!(MODEL);
            body["max_completion_tokens"] = limit.clone();
            let mut sent = body.clone();
            sent["max_tokens"] = json!(max_tokens);
            assert_eq!(request_body(&p, body).unwrap(), sent);
        }
    }
}

/// G8: the business amount at risk of one admitted request: its G3 reserve and commission.
fn quote() -> u128 {
    let rates = one_row([1_000_000, 250_000, 4_000_000], 8_192);
    let (_, reserve) = request_reserve(&policy(), &rates, None).unwrap();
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

/// W1: the SDK doubles serve the same funded native wallet as the purchase fixtures.
fn funded_manager(funded: bool) -> axum::Router {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    async fn account(
        axum::extract::State(funded): axum::extract::State<bool>,
        axum::extract::Query(query): axum::extract::Query<Value>,
    ) -> axum::Json<Value> {
        let mut boc = vec![2, 0, 0, 0];
        for field in ["dapp_id", "account_id"] {
            boc.extend(hex::decode(query[field].as_str().unwrap()).unwrap());
        }
        let data = if boc[4..] == origin_rules::wallet() {
            origin_rules::wallet_state()
        } else {
            // The buyer's Boosts at Init with no work or membership routes.
            let mut init = vec![tee_market_api::ROLE_BOOSTS];
            init.extend(origin_rules::wallet());
            init.extend(
                [0; 64 + 4 + 4 + 8 + 16 + 16 + 1 + 16 + 1 + 1 + 8 + 8 + 2 + 2 + 64 + 1 + 4 + 1 + 8],
            );
            init
        };

        boc.extend([0; 17]);
        boc.extend(1u64.to_le_bytes());
        boc.extend(SHELL_CURRENCY_ID.to_le_bytes());
        boc.extend((u128::from(funded) << 100).to_le_bytes());
        let code = [&[1][..], &[7; 32]].concat();
        boc.extend(&code);
        boc.extend(1u32.to_le_bytes());
        boc.extend(code);
        boc.push(1);
        boc.extend(tee_market_api::blake3::hash(&data));
        boc.push(1);
        boc.extend((data.len() as u64).to_le_bytes());
        boc.extend(data);
        axum::Json(json!({"boc": STANDARD.encode(boc),"state_timestamp":1_700_000_000_000u64}))
    }
    axum::Router::new()
        .route("/v2/account", axum::routing::get(account))
        .with_state(funded)
}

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
    async fn send_at(
        &self,
        _nonce: u64,
        _to: [u8; 64],
        method: &str,
        _fields: Vec<u8>,
        value: u128,
    ) -> bool {
        self.sent.lock().unwrap().push((method.into(), value));
        true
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
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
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
            chain_order: String::new(),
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
    wallet.send(BOOK, "stream.close", vec![], 0).await;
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

/// GOSH Sandbox §5, X7: a send at a nonce taken earlier passes the gate, the balance and the cap as
/// any other, and counts as spent.
#[tokio::test]
async fn a_send_at_a_nonce_taken_earlier_passes_the_gate_the_balance_and_the_cap() {
    let p = InferencePolicy {
        max_total_spend: 100,
        ..policy()
    };
    let chain = Arc::new(Chain::default());
    let funds = Arc::new(Balance(Mutex::new(Some(60))));
    let gate = Arc::new(Gate::default());
    let wallet = PolicyWallet::new(chain.clone(), &p, funds.clone(), gate.clone());
    let send = async |value| {
        let fields = Vec::new();
        wallet.send_at(1, BOOK, "market.order", fields, value).await
    };
    assert!(!send(60).await, "the gate");
    gate.open();
    assert!(!send(61).await, "the balance");
    assert!(send(60).await);
    *funds.0.lock().unwrap() = Some(u128::MAX);
    assert!(!send(41).await, "the cap");
    assert!(send(40).await);
    assert_eq!((chain.sends(), wallet.spent()), (2, 100));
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
        let context = [
            b"tee-market/v1/context\0".as_slice(),
            &deal.stream,
            &n.to_be_bytes(),
        ];
        let preimage = tee_market_api::Tmu5 {
            miner_pubkey: key.verifying_key().to_bytes(),
            context: Sha256::digest(context.concat()).into(),
            model_hash: Sha256::digest(MODEL).into(),
            first_token_ms: 7,
            generation_ms: 9,
            status: 1,
            code: 0,
            usage: tee_market_api::InvoiceRow::chat(n, 10, 5, 0, 0, 0, 7, 9, 1, 0).usage,
        }
        .preimage();
        let sig = key.sign(&Sha256::digest(&preimage)).to_bytes();
        json!({"preimage": hex::encode(&preimage), "sig": hex::encode(sig)})
    };
    let accepted = deal.certificate(3, &receipt(&miner, 3)).unwrap();
    assert_eq!(
        accepted.usage,
        tee_market_api::InvoiceRow::chat(3, 10, 5, 0, 0, 0, 7, 9, 1, 0).usage
    );
    assert_eq!(accepted.status, 1);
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
        tee_seller::k1::PackageIds::fresh([7; 352]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    let test = TestBuyer::new(buyer, policy(), gate.clone(), native);
    // An offer's context holds the larger of a call's two output-token limits.
    let allow = test.buyer.allow.lock().unwrap().clone().unwrap();
    let small = offer(PROVIDER, [1_000_000, 250_000, 4_000_000], 1_000);
    let call = |limit| json!({"model": MODEL, "max_tokens": 1, "max_completion_tokens": limit});
    assert!(allow(MODEL, &small, &call(json!(null))));
    assert!(allow(MODEL, &small, &call(json!(1_000))));
    assert!(!allow(MODEL, &small, &call(json!(1_001))));
    test.stop();
    assert!(!gate.is_open());
    assert!(*chain.closed.lock().unwrap());
    let body = json!({"model": MODEL, "messages": []});
    assert!(matches!(
        test.chat(body, None).await,
        Err(CallRefusal::Stopped)
    ));
    wallet.send(BOOK, "market.order", Vec::new(), 1).await;
    assert_eq!(chain.sends(), 0);
}

/// A chain of these events whose every read yields once and is counted; it tells an order.
#[derive(Default)]
struct Counted {
    reads: std::sync::atomic::AtomicUsize,
    events: Vec<Event>,
    ordered: tokio::sync::Notify,
}

#[async_trait]
impl Wallet for Counted {
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], method: &str, _: Vec<u8>, _: u128) -> Sent {
        assert_eq!(method, "market.order");
        self.ordered.notify_one();
        Sent::Unknown(Some(1))
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        tokio::task::yield_now().await;
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (self.events.clone(), 1)
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
}

impl Native for Counted {
    fn close(&self) {}
}

/// The test buyer over `chain` with an open gate and any balance; it starts with the first read.
async fn counted_buyer(
    chain: &Arc<Counted>,
    disk: &tempfile::TempDir,
) -> sandbox_supervisor::test_buyer::TestBuyer {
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
        tee_seller::k1::PackageIds::fresh([7; 352]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    sandbox_supervisor::test_buyer::TestBuyer::new(buyer, policy(), gate, native)
}

/// GOSH Sandbox §5, C11: the test buyer's background duties follow the chain only under the
/// committed-lease gate and stop with it.
#[tokio::test]
async fn the_buyers_background_duties_stop_at_the_gate() {
    let chain = Arc::new(Counted::default());
    let disk = tempfile::tempdir().unwrap();
    let test = counted_buyer(&chain, &disk).await;
    let reads = || chain.reads.load(std::sync::atomic::Ordering::SeqCst);
    let started = reads();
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

/// GOSH Sandbox §5: no key or task survives the lease's authority. The stop meets a call whose
/// order is out and has no outcome yet: nothing then holds the buyer with the C2 keys of the order,
/// and the chain is read no more. The order's record stays on the disk for recovery.
#[tokio::test]
async fn a_stop_ends_the_work_of_an_order_without_an_outcome() {
    let (_, events) = offered::market(MODEL, PROVIDER, [1_000_000, 250_000, 4_000_000]);
    let chain = Arc::new(Counted {
        events,
        ..Default::default()
    });
    let disk = tempfile::tempdir().unwrap();
    let test = Arc::new(counted_buyer(&chain, &disk).await);
    let buyer = Arc::downgrade(&test.buyer);
    let caller = test.clone();
    let call = tokio::spawn(async move {
        let body = json!({"model": MODEL, "messages": []});
        caller.chat(body, None).await.map(|_| ())
    });
    chain.ordered.notified().await;

    test.stop();
    drop(test);
    assert!(matches!(call.await.unwrap(), Err(CallRefusal::Stopped)));
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert!(buyer.upgrade().is_none(), "a task holds the buyer");
    let reads = || chain.reads.load(std::sync::atomic::Ordering::SeqCst);
    let stopped = reads();
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(reads(), stopped, "no read after the stop");
    let kept = tee_buyer::Kept::read(disk.path());
    assert!(
        kept.len() == 1 && kept[0].stream.is_none(),
        "the order stays"
    );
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
        tee_seller::k1::PackageIds::fresh([7; 352]),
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
    assert!(!buyer.supports(MODEL, &protected));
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
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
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
    fn network_id(&self) -> Option<[u8; 32]> {
        None
    }
    fn verifier_code(&self, _: &[u8; 32]) -> Option<Arc<[u8]>> {
        None
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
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

/// The answers to the event queries of a request, each made by `answer` from its own query and
/// variables. The first pages of several accounts come in one request, as the fields `q0`, `q1`, ...
fn each_events(request: &Value, answer: impl Fn(&str, &Value) -> Value) -> Value {
    let (query, vars) = (request["query"].as_str().unwrap(), &request["variables"]);
    if vars["dapp0"].is_null() {
        return json!({"avm_events": answer(query, vars)});
    }
    let one = |at: usize| {
        let names = ["dapp", "account", "name", "after"];
        let of = names.map(|name| (name.to_owned(), vars[format!("{name}{at}")].clone()));
        (
            format!("q{at}"),
            answer(query, &Value::Object(of.into_iter().collect())),
        )
    };
    let count = (0..).take_while(|at| vars.get(format!("dapp{at}")).is_some());
    Value::Object(count.map(one).collect())
}

/// A Block Manager at a local TLS address with the event `rows` and its newest block at `now`, and
/// its trust root.
async fn block_manager(rows: Vec<Value>, now: u64, funded: bool) -> (String, Vec<u8>) {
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
        let blockchain = if vars.get("account").or(vars.get("account0")).is_none() {
            json!({"blocks": {"edges": [{"node": {"gen_utime": now}}]}})
        } else {
            each_events(&request, |query, vars| {
                let after = vars["after"].as_str().unwrap_or_default();
                let from = query.split_once("time_from: ").map_or(0, |(_, from)| {
                    let digits = from.split(|c: char| !c.is_ascii_digit()).next();
                    digits.unwrap().parse::<u64>().unwrap()
                });
                let of = |row: &&Value| {
                    row["src_account"] == vars["account"]
                        && row["chain_order"].as_str().unwrap() > after
                        && (vars["name"].is_null() || row["event_name"] == vars["name"])
                        && row["time"].as_u64().unwrap() >= from
                };
                let edges = rows.iter().filter(of).map(|r| json!({"node": r}));
                let mut edges: Vec<_> = edges.collect();
                if query.contains("last: 1") {
                    edges.drain(..edges.len().saturating_sub(1));
                }
                let end = edges.last().map(|edge| edge["node"]["chain_order"].clone());
                json!({"edges": edges, "pageInfo": {"endCursor": end, "hasNextPage": false}})
            })
        };
        async move { axum::response::Json(json!({"data": {"blockchain": blockchain}})) }
    };
    let app = funded_manager(funded);
    // The network's front answers 502 to the first and then to every tenth request.
    let came = std::sync::atomic::AtomicUsize::new(0);
    let refuse = move |request: axum::extract::Request, next: axum::middleware::Next| {
        let refused = came
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .is_multiple_of(10);
        async move {
            if refused {
                return axum::response::IntoResponse::into_response(
                    axum::http::StatusCode::BAD_GATEWAY,
                );
            }
            next.run(request).await
        }
    };
    let refuse = Arc::new(refuse);
    let refuse = move |request, next| refuse(request, next);
    let app = app
        .route("/graphql", axum::routing::post(answer))
        .layer(axum::middleware::from_fn(refuse));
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
/// the network's view, so its stored offer comes with its endpoint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_of_a_followed_book_is_visible_through_the_policy_wallet() {
    use sandbox_supervisor::test_buyer::{start, BuyerInputs};
    use sha2::{Digest, Sha256};
    use tee_seller::k1;
    let (packages, gosh) = (k1::PackageIds::fresh([7; 352]), [8; 32]);
    let book = k1::book(&packages, &gosh, MODEL, 0);
    let stored = offer(PROVIDER, [1_000_000, 250_000, 4_000_000], 8_192);
    let rates = stored.rates.to_bytes();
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
    // The endpoint is the next event of the transaction.
    let mut endpoint = row(
        "03",
        "tee.offer.endpoint",
        json!([
            data("endpoint", PROVIDER.as_bytes()),
            data("provider", &Sha256::digest(PROVIDER)),
            field("seller_wallet", "address", format!("{seller}:{seller}")),
            number("signed_at", stored.signed_at),
            number("slots", 3),
        ]),
    );
    endpoint["tx_hash"] = json!(format!("{:0>64}", "02"));
    let mut list = row(
        "04",
        "tee.offer.list",
        json!([data("data", &rates), number("part", 1), number("parts", 1)]),
    );
    list["tx_hash"] = endpoint["tx_hash"].clone();
    // C1/N2: discovery reads the canonical Parameters window before Book history.
    let parameters = k1::parameters(&packages, &gosh);
    let mut tuning = row(
        "00",
        "tee.params.tuning",
        json!([data("tuning", br#"{"rank_window_s":1800}"#)]),
    );
    tuning["src_dapp_id"] = json!(hex::encode(&parameters[..32]));
    tuning["src_account"] = json!(hex::encode(&parameters[32..]));
    let rows = vec![
        tuning,
        row(
            "01",
            "tee.book.created",
            json!([
                data("model_hash", &Sha256::digest(MODEL)),
                data("model_name", MODEL.as_bytes()),
                number("flags", 0),
            ]),
        ),
        row(
            "02",
            "tee.offer.stored",
            json!([
                field("seller_wallet", "address", format!("{seller}:{seller}")),
                data("miner_pubkey", &stored.miner_pubkey),
                data("tls_spki_sha256", &stored.tls_spki_sha256),
                data("rates_sha256", &Sha256::digest(&rates)),
                data("provider", &Sha256::digest(PROVIDER)),
                number("signed_at", stored.signed_at),
                number("expires_at", stored.expires_at),
            ]),
        ),
        endpoint,
        list,
    ];
    // A buyer reads the rank window before choosing the start of its Book history.
    let params = k1::parameters(&packages, &gosh);
    let mut tuning = row(
        "05",
        "tee.params.tuning",
        json!([data("tuning", br#"{"rank_window_s":1800}"#)]),
    );
    tuning["src_dapp_id"] = json!(hex::encode(&params[..32]));
    tuning["src_account"] = json!(hex::encode(&params[32..]));
    let mut rows = rows;
    rows.push(tuning);
    let (block_manager, root) = block_manager(rows, 1, false).await;
    let settings = Settings {
        block_managers: vec![block_manager],
        roots: vec![root],
        block_production_ms: 330,
        nodes: vec!["http://node.invalid".into()],
        sdk: "/sdk".into(),
        wasmtime_profile: "/profile".into(),
        network_id: Some([5; 32]),
        wallet_acab: "/acab".into(),
        key_dir: "/keys".into(),
        gosh,
        packages,
        book: BookArtifacts {
            wasm: "/wasm".into(),
            acab: "/acab".into(),
            descriptor: "/descriptor".into(),
        },
        verifiers: Vec::new(),
    };
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    let disk = tempfile::tempdir().unwrap();
    let inputs = BuyerInputs {
        chain: Arc::new(chain),
        packages,
        gosh,
        fees: tee_seller::Fees::market(),
        disk: disk.path().into(),
    };
    let gate = Arc::new(Gate::default());
    gate.open();
    let test = start(&inputs, [0x81; 32], &[3; 32], policy(), gate)
        .await
        .unwrap();
    // The first call of a model follows its Book. No market value is known, so it buys nothing.
    let body = json!({"model": MODEL, "messages": []});
    assert!(test.chat(body, None).await.is_ok());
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

/// X6: the endpoint, a model, the challenge and the capture time of the recorded router evidence.
const TEE_ENDPOINT: &str = "https://inference.tinfoil.sh/v1";
const TEE_MODEL: &str = "gpt-oss-120b";
const NONCE: &str = "3391921916b7d120235c4e80c9be294eef9acbf0a6c9141be5e815f48194862c";
const CAPTURED_AT: u64 = 1_797_883_081;
const ACCOUNT_INIT: &str = tee_seller::daughter_chain::ACCOUNT_INIT;

/// K4: a module whose only static data is its policy record.
fn verifier_wasm(effective_at: u8) -> Vec<u8> {
    let opening = format!(
        r#"{{"critical":false,"current":{{}},"effective_at":"{effective_at}","previous":{{}},"scope":"snp:*"}}"#
    );
    let length = (opening.len() as u32).to_le_bytes();
    let record = [b"tee.policy.v1\0", &length[..], opening.as_bytes()].concat();
    let size = u8::try_from(record.len()).unwrap();
    assert!(size + 3 < 128, "one-byte lengths");
    // One passive segment in the data section.
    let data = [11, size + 3, 1, 1, size];
    [b"\0asm\x01\0\0\0", &data[..], &record].concat()
}

/// A network whose Book holds one protected offer (X11.1) with the recorded evidence, of a seller
/// wallet that the SNP verifier registered with an admitted release.
struct ProtectedMarket {
    chain: Arc<NetworkChain>,
    packages: tee_seller::k1::PackageIds,
    gosh: [u8; 32],
    fees: tee_seller::Fees,
    /// The package of `verifier_wasm(7)`, which the network selects.
    package: String,
    /// The profile and evidence digests of the offer.
    listing: [String; 2],
    /// The test node records the signed wire message beside the in-memory keys.
    keys: tempfile::TempDir,
    _network: tempfile::TempDir,
}

/// The market read as a program reads it: over a network directory, here with `verifier` as its
/// `verifier.wasm`, or without that file. `null` is the network id of the public networks. The
/// verifier contract runs the code of its last upgrade, or never `upgraded` that of its deploy.
async fn protected_market(verifier: Option<Vec<u8>>, upgraded: bool) -> ProtectedMarket {
    market_with_funds(verifier, upgraded, true).await
}

async fn market_with_funds(
    verifier: Option<Vec<u8>>,
    upgraded: bool,
    funded: bool,
) -> ProtectedMarket {
    use sandbox_records::Record as _;
    use sha2::{Digest, Sha256};
    use tee_market_api::{blake3, Encode, Protected, Registration, Release};
    use tee_seller::{k1, network::Start};

    let snapshot = [0x44; 32];
    let (packages, gosh) = (k1::PackageIds::fresh([7; 352]), [8; 32]);
    let book = k1::book(&packages, &gosh, TEE_MODEL, 0);
    let (seller, miner) = ([1; 64], ed25519_dalek::SigningKey::from_bytes(&[9; 32]));
    let fixture = |name: &str| {
        let fixtures = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tee-confidential-verify/tests/fixtures/tinfoil-router-v3"
        );
        std::fs::read(std::path::Path::new(fixtures).join(name)).unwrap()
    };
    let (attestation, view) = tee_confidential_verify::reduce_tinfoil_answers(
        &fixture("attestation.json"),
        &fixture("proxy.json"),
        TEE_MODEL,
    )
    .unwrap();
    let evidence = tee_confidential_verify::encode_tinfoil_capture(
        &hex::decode(NONCE).unwrap().try_into().unwrap(),
        &fixture("leaf.der"),
        &attestation,
        &view,
    )
    .unwrap();
    let profile = tee_confidential_verify::release_profile(TEE_ENDPOINT, TEE_MODEL).unwrap();
    let protected = Protected {
        tee_profile_sha256: profile.profile.sha256(),
        offer_evidence_sha256: Sha256::digest(&evidence).into(),
    };
    let release = Release {
        release_id: [0x55; 32],
        measurements: b"{}".to_vec(),
    };
    let registration = Registration {
        miner_pubkey: miner.verifying_key().to_bytes(),
        tls_spki_sha256: [4; 32],
        platform: tee_market_api::platform::SNP,
        release_id: release.release_id,
        issued_at: CAPTURED_AT - 100,
        expires_at: CAPTURED_AT + 86_400,
    };
    let rates = one_row([1_000_000, 250_000, 4_000_000], 8_192);
    let (signed_at, expires_at) = (CAPTURED_AT - 50, CAPTURED_AT + 3_600);
    let code = blake3::hash(&verifier_wasm(7));
    let code_hash = hex::encode(code);
    // 3.1: the rows as the contracts emit them, each account's in its own order.
    let field =
        |name: &str, kind: &str, value: String| json!({"name": name, "type": kind, "value": value});
    let data = |name: &str, bytes: &[u8]| field(name, "data", hex::encode(bytes));
    let number = |name: &str, value: u64| field(name, "u64", value.to_string());
    let seller_wallet = format!("{0}:{0}", hex::encode([1; 32]));
    let provider = Sha256::digest(TEE_ENDPOINT);
    let row = |source: [u8; 64], order: u8, name: &str, fields: Value| {
        json!({"chain_order": format!("{order:02}"), "block_id": "b".repeat(64),
            "src_dapp_id": hex::encode(&source[..32]), "src_account": hex::encode(&source[32..]),
            "tx_hash": format!("{order:064}"), "lt": "1", "time": CAPTURED_AT - 60, "seq": 0,
            "kind": "EXTERNAL", "event_class": "1", "event_name": name, "topics": [],
            "fields": fields})
    };
    // A later event of the transaction that begins with the row `first`.
    let of_transaction = |first: u8, mut row: Value| {
        row["tx_hash"] = json!(format!("{first:064}"));
        row
    };
    let store = k1::code_store(&packages, &gosh);
    let verifier_contract = k1::verifier(&packages, &gosh, "snp").unwrap();
    let parameters = k1::parameters(&packages, &gosh);
    let market = r#"{"commission_bp":50}"#;
    let tuning = r#"{"pause_threshold":{"margin_points":5,"min_requests":10,"ratio_percent":200},"rank_window_s":1800,"recovery_share_percent":5}"#;
    let body = json!({"csp_ids": [], "measurements": {}, "module": false,
        "release_id": hex::encode(release.release_id)});
    let rows = vec![
        row(
            parameters,
            1,
            "tee.params.market",
            json!([data("market", market.as_bytes())]),
        ),
        row(
            parameters,
            2,
            "tee.params.tuning",
            json!([data("tuning", tuning.as_bytes())]),
        ),
        row(
            store,
            3,
            "tee.release.added",
            json!([
                data("snapshot_hash", &snapshot),
                data("module_release_id", &[0x45; 32])
            ]),
        ),
        row(
            store,
            4,
            "tee.release.admitted",
            json!([
                data("release_id", &release.release_id),
                data("platform", b"snp"),
                data(
                    "measurements_sha256",
                    &Sha256::digest(&release.measurements)
                ),
            ]),
        ),
        row(
            store,
            4,
            "tee.release.body",
            json!([
                data("data", body.to_string().as_bytes()),
                number("part", 1),
                number("parts", 1),
            ]),
        ),
        match upgraded {
            true => row(
                verifier_contract,
                5,
                "tee.code.selected",
                json!([
                    data("selected_code_id", &[0x46; 32]),
                    field("code_hash", "data", code_hash.clone()),
                ]),
            ),
            false => row(
                verifier_contract,
                5,
                ACCOUNT_INIT,
                json!([
                    data("package", &tee_seller::daughter_chain::package(&code)),
                    data("selected_code", &[0x46; 32])
                ]),
            ),
        },
        row(
            seller,
            6,
            "tee.registration_v2",
            json!([
                data("wallet_id", &[2; 32]),
                data("miner_pubkey", &registration.miner_pubkey),
                data("tls_spki_sha256", &registration.tls_spki_sha256),
                data("platform", b"snp"),
                data("release_id", &registration.release_id),
                number("issued_at", registration.issued_at),
                number("expires_at", registration.expires_at),
            ]),
        ),
        row(
            book,
            7,
            "tee.book.created",
            json!([
                data("model_hash", &Sha256::digest(TEE_MODEL)),
                data("model_name", TEE_MODEL.as_bytes()),
                number("flags", 0),
            ]),
        ),
        row(
            book,
            8,
            "tee.offer.stored",
            json!([
                field("seller_wallet", "address", seller_wallet.clone()),
                data("miner_pubkey", &registration.miner_pubkey),
                data("tls_spki_sha256", &registration.tls_spki_sha256),
                data("rates_sha256", &Sha256::digest(rates.to_bytes())),
                data("provider", &provider),
                number("signed_at", signed_at),
                number("expires_at", expires_at),
            ]),
        ),
        of_transaction(
            8,
            row(
                book,
                9,
                "tee.offer.endpoint",
                json!([
                    data("endpoint", TEE_ENDPOINT.as_bytes()),
                    data("provider", &provider),
                    field("seller_wallet", "address", seller_wallet.clone()),
                    number("signed_at", signed_at),
                    number("slots", 3),
                ]),
            ),
        ),
        of_transaction(
            8,
            row(
                book,
                10,
                "tee.offer.protected",
                json!([
                    data("offer_evidence_sha256", &protected.offer_evidence_sha256),
                    data("offer_sha256", &[0x47; 32]),
                    data("provider", &provider),
                    field("seller_wallet", "address", seller_wallet.clone()),
                    number("signed_at", signed_at),
                    data("tee_profile_sha256", &protected.tee_profile_sha256),
                ]),
            ),
        ),
    ];
    let mut rows = rows;
    let pieces: Vec<_> = evidence.chunks(326).collect();
    for (i, piece) in pieces.iter().enumerate() {
        let mut part = row(
            book,
            11,
            "tee.offer.evidence",
            json!([
                data("data", piece),
                number("part", i as u64 + 1),
                number("parts", pieces.len() as u64),
            ]),
        );
        part["chain_order"] = json!(format!("11-{i:04}"));
        rows.push(of_transaction(8, part));
    }
    let list = json!([
        data("data", &rates.to_bytes()),
        number("part", 1),
        number("parts", 1),
    ]);
    rows.push(of_transaction(8, row(book, 12, "tee.offer.list", list)));
    let (block_manager, root) = block_manager(rows, CAPTURED_AT, funded).await;

    let network = tempfile::tempdir().unwrap();
    // T §16, item 1: the key files of the SDK calls are on a memory-only filesystem.
    let keys = tempfile::tempdir_in("/dev/shm").unwrap();
    let file = |name: &str, bytes: &[u8]| std::fs::write(network.path().join(name), bytes).unwrap();
    for name in [
        "wasmtime-profile",
        "wallet.acab",
        "book.wasm",
        "book.acab",
        "book.descriptor",
    ] {
        file(name, b"");
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // The image reader still verifies the stand. A command send must fail this fixture.
    file("avm-local-stand", b"#!/bin/sh\nexit 1\n");
    let node = format!("http://{}", listener.local_addr().unwrap());
    let capture = keys.path().to_path_buf();
    let receive = axum::routing::post(move |axum::Json(rows): axum::Json<Value>| async move {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(rows[0]["body"].as_str().unwrap())
            .unwrap();
        let config = avm_config::network_execution_config([0; 32]);
        let message = avm_message_codec::parse_message_view(&bytes, &config).unwrap();
        let hash = hex::encode(avm_message_codec::message_hash(&message));
        assert_eq!(
            bytes[8..16],
            tee_seller::method_id("wallet.send").to_le_bytes()
        );
        let signed = hex::encode(&bytes);
        std::fs::write(
            capture.join("new"),
            format!("{signed}\n{}", String::from_utf8_lossy(&bytes)),
        )
        .unwrap();
        std::fs::rename(capture.join("new"), capture.join("args")).unwrap();
        axum::Json(json!({"result":{"message_hash":hash,"status":"consumed"},"error":null}))
    });
    let server = axum::Router::new().route("/v2/avm/messages", receive);
    tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    if let Some(wasm) = verifier {
        file("verifier.wasm", &wasm);
    }
    let inputs = json!({
        "block_managers": [block_manager], "roots": [hex::encode(root)], "nodes": [node],
        "network_id": null, "system_minters": [], "time_to_produce_block_millis": 1,
        "gosh": hex::encode(gosh),
        "packages": "07".repeat(352), "platform": "snp",
        "fees": {"rent_per_day": "1", "payout": "1", "work": "1", "deploy": "1"},
        "storage_attachment": "1", "storage_interval_s": 1,
    });
    file("network.json", inputs.to_string().as_bytes());
    let start = Start::open(network.path(), keys.path()).unwrap();
    ProtectedMarket {
        chain: Arc::new(NetworkChain::client(start.settings, &[], &[]).unwrap()),
        packages,
        gosh,
        fees: start.fees,
        package: hex::encode(tee_seller::daughter_chain::package(&code)),
        listing: [
            protected.tee_profile_sha256,
            protected.offer_evidence_sha256,
        ]
        .map(hex::encode),
        keys,
        _network: network,
    }
}

impl ProtectedMarket {
    /// A buyer that takes only protected offers, with its state on `disk`.
    async fn client(&self, disk: &tempfile::TempDir) -> tee_buyer::sdk::Client {
        let client = tee_buyer::sdk::Client::connect_with_seed(
            self.chain.clone(),
            &[3; 32],
            origin_rules::wallet(),
            self.packages,
            self.gosh,
            self.fees,
            disk.path().into(),
        )
        .await
        .unwrap();
        client.require_protected(true);
        client
    }
}

/// C1, X6, X6.1, K4: over the network's own directory and events the buyer's first choice finds the
/// protected offer, and its order with the offer's exact profile and evidence goes to the SDK.
#[tokio::test]
async fn x6_a_protected_offer_is_ordered_over_the_network_wallet() {
    ordered(protected_market(Some(verifier_wasm(7)), true).await).await;
}

/// Extensions X12: also when the verifier runs the code of its deploy, which no event but its
/// `avm.account.init` selects.
#[tokio::test]
async fn x12_a_protected_offer_is_ordered_under_a_verifier_that_was_never_upgraded() {
    ordered(protected_market(Some(verifier_wasm(7)), false).await).await;
}

async fn ordered(market: ProtectedMarket) {
    use tee_buyer::sdk::{Funding, Selection};
    let disk = tempfile::tempdir().unwrap();
    let client = market.client(&disk).await;
    let mut offers = client.offers(TEE_MODEL).await;
    assert!(offers.available);
    assert_eq!(offers.offers.len(), 1);
    assert_eq!(market.chain.verifier_error(), None);
    let offer = offers.offers.remove(0);
    assert!(offer.protected);
    let args = market.keys.path().join("args");
    let ordered = async {
        while !args.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    let selection = Selection::Direct(Box::new(offer));
    tokio::select! {
        bought = client.buy(TEE_MODEL, selection, Funding::Auto) => panic!("{:?}", bought.err()),
        () = ordered => {}
    }
    let order = std::fs::read_to_string(args).unwrap();
    for digest in &market.listing {
        assert!(order.contains(digest), "{digest} in {order}");
    }
}

/// GOSH Sandbox §5, X6: the daughter's test buyer under a policy that requires secure inference
/// takes that offer through its policy wallet.
#[tokio::test]
async fn x6_a_protected_offer_is_taken_through_the_policy_wallet() {
    use sandbox_supervisor::test_buyer::{start, BuyerInputs};
    let market = market_with_funds(Some(verifier_wasm(7)), true, false).await;
    let disk = tempfile::tempdir().unwrap();
    let inputs = BuyerInputs {
        chain: market.chain.clone(),
        packages: market.packages,
        gosh: market.gosh,
        fees: market.fees,
        disk: disk.path().into(),
    };
    let secure = InferencePolicy {
        models: vec![TEE_MODEL.into()],
        providers: vec![TEE_ENDPOINT.into()],
        secure_required: true,
        ..policy()
    };
    let gate = Arc::new(Gate::default());
    gate.open();
    let test = start(&inputs, [0x81; 32], &[3; 32], secure, gate)
        .await
        .unwrap();
    // The first call of a model follows its Book. The balance of the wallet is unknown (X1), so it
    // buys nothing.
    let body = json!({"model": TEE_MODEL, "messages": []});
    assert!(test.chat(body, None).await.is_ok());
    let view = test.buyer.read().await;
    test.stop();
    let mut events = view.events.iter();
    let event = events.find(|event| event.name == "tee.offer.stored");
    let offer = Offer::stored(&event.unwrap().data).expect("an opened offer");
    assert!(test.buyer.supports(TEE_MODEL, &offer));
}

/// K4, T §15, X6: without the exact executable that the network selects, whether the network
/// directory lacks the file or holds another code, no protected offer is taken, and the reason names
/// the code.
#[tokio::test]
async fn x6_a_missing_or_wrong_verifier_code_is_refused_by_its_name() {
    use tee_buyer::sdk::{Error, Funding, Selection};
    for verifier in [None, Some(verifier_wasm(8))] {
        let market = protected_market(verifier, true).await;
        let disk = tempfile::tempdir().unwrap();
        let client = market.client(&disk).await;
        let offers = client.offers(TEE_MODEL).await;
        assert!(offers.available && offers.offers.is_empty());
        let bought = client.buy(TEE_MODEL, Selection::Auto, Funding::Auto).await;
        assert_eq!(bought.err(), Some(Error::NoOffer));
        let reason = market.chain.verifier_error().unwrap();
        assert!(reason.contains("verifier.wasm"), "{reason}");
        assert!(reason.contains(&market.package), "{reason}");
    }
}

/// A native wallet that answers what no default of the trait answers.
#[derive(Default)]
struct Answers(Mutex<Vec<([u8; 64], &'static str)>>);

const NETWORK: [u8; 32] = [5; 32];
const OPENING: ([u8; 32], [u8; 2]) = ([1; 32], [2, 3]);
const VERIFIER: ([u8; 32], [u8; 2]) = ([6; 32], [7, 8]);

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
    fn verifier_code(&self, hash: &[u8; 32]) -> Option<Arc<[u8]>> {
        (*hash == VERIFIER.0).then(|| VERIFIER.1.into())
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
/// goes out, X6 has its network and its verifier code and C2 the Init of a deal. A send with that
/// nonce keeps the gate and the cap.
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
        wallet.verifier_code(&VERIFIER.0).as_deref(),
        Some(&VERIFIER.1[..])
    );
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

//! The daughter's test buyer (GOSH Sandbox §5 "Optional native inference policy and wallet"):
//! during backend development the market's test buyer client (`tee_buyer`, `TEE_Market.md`
//! C0-C11) runs inside the measured Sandbox over the daughter's inference wallet, under the
//! committed InferencePolicy. It is not a production buyer library, SDK or router.

use crate::{
    error::Refusal,
    inference::{admit, offer_allowed, request_reserve},
    lease::Lease,
};
use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::post,
    Router,
};
use futures_util::{Stream, StreamExt};
use sandbox_records::InferencePolicy;
use serde_json::{json, Value};
use std::{
    future::Future,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tee_buyer::{Allow, Buyer, Offer, Reply, Sent, Wallet};
use tee_miner_provider_api::endpoint::market_model;
use tee_seller::{
    k1,
    network::{Account, NetworkChain},
    Event, Fees,
};
use tokio::sync::watch;

/// Why the policy refuses a call before any order or dispatch.
#[derive(Debug, PartialEq, Eq)]
pub enum CallRefusal {
    /// The model is not in the policy's allowlist.
    Model,
    /// `max_tokens` or `max_completion_tokens` is not a positive integer within
    /// `max_tokens_per_request`.
    Limit,
    /// No current committed lease: before the committed Delivery, during a suspension or after a
    /// terminal stop.
    Stopped,
}

/// GOSH Sandbox §5: an offer the policy admits for `model` and a call's `max_tokens`: an allowed
/// model, provider and rates, and a context limit that holds the call's output-token limit (the
/// policy's when the call sets none) with its full reserve. A policy that requires secure
/// inference or receipts admits only an offer with a protected listing; the buyer then selects it
/// only for an admitted profile, qualifies the deal before any prompt, sends each request on that
/// qualified connection and reads, verifies and keeps each request's complete package (GOSH
/// Sandbox §5, Extensions X6, X6.1, X6.2): no unqualified prompt and no ordinary fallback.
pub fn allows(
    policy: &InferencePolicy,
    model: &str,
    offer: &Offer,
    max_tokens: Option<u64>,
) -> bool {
    let protected = offer.protected.is_some();
    offer_allowed(policy, model, &offer.provider, &offer.rates, protected)
        && (!policy.receipt_required || protected)
        && request_reserve(policy, &offer.rates, max_tokens).is_some()
}

/// GOSH Sandbox §5: the body the buyer sends for a call: an allowed model and `max_tokens`
/// within `max_tokens_per_request`, which is the default when the call sets none. A provider may
/// answer up to a `max_completion_tokens` instead, so the policy limits it too.
pub fn request_body(policy: &InferencePolicy, mut body: Value) -> Result<Value, CallRefusal> {
    // M K1: the policy has the market name.
    let model = market_model(body["model"].as_str().unwrap_or_default());
    if !policy.models.iter().any(|m| m == model) {
        return Err(CallRefusal::Model);
    }
    let limit = |name| match &body[name] {
        Value::Null => Ok(policy.max_tokens_per_request),
        value => value
            .as_u64()
            .filter(|limit| (1..=policy.max_tokens_per_request).contains(limit))
            .ok_or(CallRefusal::Limit),
    };
    limit("max_completion_tokens")?;
    body["max_tokens"] = json!(limit("max_tokens")?);
    Ok(body)
}

/// GOSH Sandbox §5, Interfaces §5: the current committed-lease authority of the test buyer. It
/// opens only after the committed W4 Delivery, pauses while the lease is suspended and closes for
/// good on a terminal stop; every native spend and private dispatch checks it.
#[derive(Default)]
pub struct Gate(watch::Sender<Phase>);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Closed,
    Open,
    Suspended,
}

impl Gate {
    pub fn open(&self) {
        self.0.send_replace(Phase::Open);
    }
    pub fn is_open(&self) -> bool {
        *self.0.borrow() == Phase::Open
    }
    pub(crate) fn close(&self) {
        self.0.send_replace(Phase::Closed);
    }
    /// Pauses the open gate until `resume`.
    pub(crate) fn suspend(&self) {
        self.turn(Phase::Open, Phase::Suspended)
    }
    /// Opens the gate again after `suspend`; a closed one stays closed.
    pub(crate) fn resume(&self) {
        self.turn(Phase::Suspended, Phase::Open)
    }
    fn turn(&self, from: Phase, to: Phase) {
        self.0.send_if_modified(|phase| {
            let turns = *phase == from;
            if turns {
                *phase = to;
            }
            turns
        });
    }
    /// Resolves once the gate is closed: the background work under it ends.
    async fn closed(&self) {
        let _ = self
            .0
            .subscribe()
            .wait_for(|phase| *phase == Phase::Closed)
            .await;
    }
    /// Resolves once the gate is not open, or was not since this wait began: the private
    /// exchange under it is cancelled.
    async fn interrupted(&self) {
        let mut phase = self.0.subscribe();
        if self.is_open() {
            let _ = phase.changed().await;
        }
    }
    /// The private delivery `answer`, which a suspension or a stop ends.
    fn guard<S: Stream>(self: Arc<Self>, answer: S) -> impl Stream<Item = S::Item> {
        answer.take_until(async move { self.interrupted().await })
    }
}

/// The market's test buyer client under the policy.
pub struct TestBuyer {
    pub buyer: Arc<Buyer>,
    policy: Arc<InferencePolicy>,
    gate: Arc<Gate>,
    native: Arc<dyn Native>,
}

impl TestBuyer {
    pub fn new(
        buyer: Arc<Buyer>,
        policy: InferencePolicy,
        gate: Arc<Gate>,
        native: Arc<dyn Native>,
    ) -> Self {
        let policy = Arc::new(policy);
        let admits = policy.clone();
        let allow: Allow = Arc::new(move |model, offer, body| {
            let limit = body["max_tokens"]
                .as_u64()
                .max(body["max_completion_tokens"].as_u64());
            allows(&admits, model, offer, limit)
        });
        *buyer.allow.lock().unwrap() = Some(allow);
        buyer.require_protected(policy.receipt_required || policy.secure_required);
        // C11: the buyer's background duties run only under the gate and end with it.
        let (follow, until) = (buyer.clone(), gate.clone());
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = until.closed() => {}
                () = follow.follow() => {}
            }
        });
        Self {
            buyer,
            policy,
            gate,
            native,
        }
    }

    /// C0: one call of the application, its body and its header `x-session-id`, under the policy,
    /// only under the current committed lease.
    pub async fn chat(&self, body: Value, session: Option<&str>) -> Result<Reply, CallRefusal> {
        let body = request_body(&self.policy, body)?;
        // A suspension or a stop cancels the private dispatch in flight.
        tokio::select! {
            biased;
            () = self.gate.interrupted() => Err(CallRefusal::Stopped),
            reply = self.buyer.chat(body, session) => Ok(reply),
        }
    }

    /// The committed-lease gate of the buyer's work.
    pub fn gate(&self) -> Arc<Gate> {
        self.gate.clone()
    }

    /// Security Protocol S6, GOSH Sandbox §5: a terminal stop ends the buyer's authority: no
    /// further native spend or private dispatch, and the wallet's key copy is dropped. The buyer's
    /// background work ends too, also that of a cancelled order, and with it its C2 keys. The
    /// submitted obligations stay on the disk for customer recovery.
    pub fn stop(&self) {
        self.gate.close();
        self.native.close();
        self.buyer.stop();
    }
}

/// X1: the buyer wallet's actual SHELL balance as the network reports it; none when unknown.
#[async_trait]
pub trait Funds: Send + Sync {
    async fn balance(&self) -> Option<u128>;
    /// X1: the data of `account` in the same authenticated account read; none when unknown.
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>>;
    /// X1: the native SHELL balance of `account` in the same authenticated account read; none
    /// when unknown.
    async fn account_balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
}

/// W1: the native inference wallet the policy wallet drives.
pub trait Native: Wallet {
    /// Drops the wallet's key copy: nothing is signed after it.
    fn close(&self);
}

/// GOSH Sandbox §5: `max_total_spend` caps the buyer's own cumulative commercial purchase
/// authorizations, `market.order` and `market.next`: each counts its value, the authorized
/// principal with the disclosed fixed tariffs it carries, once when it is authorized. Native
/// execution and storage fees are not commercial spend; the dedicated wallet is funded for them.
/// A wallet credit never resets the cap, and an independent holder of the exported key changes
/// only the actual balance. Every send goes out only while the lease gate is open and only when
/// the actual native balance of the wallet (X1) covers its value.
pub struct PolicyWallet {
    inner: Arc<dyn Native>,
    funds: Arc<dyn Funds>,
    gate: Arc<Gate>,
    max_total_spend: u128,
    /// The cumulative commercial purchase authorizations.
    spent: Mutex<u128>,
}

impl PolicyWallet {
    pub fn new(
        inner: Arc<dyn Native>,
        policy: &InferencePolicy,
        funds: Arc<dyn Funds>,
        gate: Arc<Gate>,
    ) -> Self {
        Self {
            inner,
            funds,
            gate,
            max_total_spend: policy.max_total_spend,
            spent: Mutex::new(0),
        }
    }

    /// The cumulative commercial purchase authorizations.
    pub fn spent(&self) -> u128 {
        *self.spent.lock().unwrap()
    }

    /// The one send `send` of `method` with `value`, under the gate, the balance and the cap.
    async fn effect(
        &self,
        method: &str,
        value: u128,
        send: impl Future<Output = Sent> + Send,
    ) -> Sent {
        let Some(balance) = self.funds.balance().await else {
            return Sent::Refused;
        };
        // After the read, which a suspension may outrun.
        if !self.gate.is_open() {
            return Sent::Refused;
        }
        let purchase = matches!(method, "market.order" | "market.next");
        {
            let mut spent = self.spent.lock().unwrap();
            let amount = if purchase { value } else { 0 };
            if admit(self.max_total_spend, *spent, amount, balance).is_err() || value > balance {
                return Sent::Refused;
            }
            *spent += amount;
        }
        let sent = send.await;
        // A definitive native refusal: the purchase was not authorized.
        if sent == Sent::Refused && purchase {
            *self.spent.lock().unwrap() -= value;
        }
        sent
    }
}

/// What the native wallet does itself is passed on: a default of the trait in its place answers for a
/// wallet that cannot.
#[async_trait]
impl Wallet for PolicyWallet {
    fn signer_status(&self) -> Option<String> {
        self.inner.signer_status()
    }

    async fn deploy(&self) {}
    async fn send(&self, to: [u8; 64], method: &str, fields: Vec<u8>, value: u128) -> Sent {
        let send = self.inner.send(to, method, fields, value);
        self.effect(method, value, send).await
    }
    async fn send_allocated(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        let send = self
            .inner
            .send_allocated(to, method, fields, value, allocated);
        self.effect(method, value, send).await
    }
    async fn send_funded(
        &self,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Sent {
        let send = self
            .inner
            .send_funded(to, method, fields, value, fuel, allocated);
        self.effect(method, value, send).await
    }

    async fn send_order(
        &self,
        book: [u8; 64],
        fields: Vec<u8>,
        value: u128,
        fuel: u128,
        reserved: Option<u64>,
        allocated: &mut (dyn FnMut(u64) -> bool + Send),
    ) -> Option<Sent> {
        let mut known = true;
        let send = async {
            self.inner
                .send_order(book, fields, value, fuel, reserved, allocated)
                .await
                .unwrap_or_else(|| {
                    known = false;
                    Sent::Unknown(reserved)
                })
        };
        let outcome = self.effect("market.order", value, send).await;
        known.then_some(outcome)
    }

    async fn order_shortfall(
        &self,
        value: u128,
        fuel: u128,
        fields: &[u8],
    ) -> Option<(u128, u128)> {
        self.inner.order_shortfall(value, fuel, fields).await
    }

    fn allocates(&self) -> bool {
        self.inner.allocates()
    }
    async fn balance(&self, account: [u8; 64]) -> Option<u128> {
        self.funds.account_balance(account).await
    }
    fn admission_ready(&self) -> bool {
        self.gate.is_open() && self.inner.admission_ready()
    }
    async fn reserve(&self, count: u64) -> Option<(u64, u128)> {
        self.inner.reserve(count).await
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
        let mut known = true;
        let send = async {
            match self
                .inner
                .submit_funded(nonce, to, method, fields, value, fuel)
                .await
            {
                Some(false) => Sent::Refused,
                result => {
                    known = result.is_some();
                    Sent::Unknown(Some(nonce))
                }
            }
        };
        let outcome = self.effect(method, value, send).await;
        known.then_some(outcome != Sent::Refused)
    }

    async fn send_at(
        &self,
        nonce: u64,
        to: [u8; 64],
        method: &str,
        fields: Vec<u8>,
        value: u128,
    ) -> bool {
        let send = async {
            if self.inner.send_at(nonce, to, method, fields, value).await {
                Sent::Unknown(Some(nonce))
            } else {
                Sent::Refused
            }
        };
        self.effect(method, value, send).await != Sent::Refused
    }
    async fn events(&self) -> (Vec<Event>, u64) {
        self.inner.events().await
    }
    async fn event_view(&self) -> Option<(Vec<Event>, u64)> {
        self.inner.event_view().await
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        self.inner.network_id()
    }
    fn verifier_code(&self, hash: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.inner.verifier_code(hash)
    }
    fn waiting_for_effect(&self, waiting: bool) {
        self.inner.waiting_for_effect(waiting)
    }
    fn follow(&self, account: [u8; 64]) {
        self.inner.follow(account)
    }
    fn follow_book(&self, book: [u8; 64]) {
        self.inner.follow_book(book)
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.funds.account_data(account).await
    }
    async fn initialized_stream(
        &self,
        book: [u8; 64],
        stream: [u8; 64],
        counter: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        self.inner.initialized_stream(book, stream, counter).await
    }
    async fn not_consumed(&self, nonce: u64, to: [u8; 64]) -> bool {
        self.inner.not_consumed(nonce, to).await
    }
}

/// X1: the balance of `address` on the network.
pub struct NetworkFunds {
    pub chain: Arc<NetworkChain>,
    pub address: [u8; 64],
}

#[async_trait]
impl Funds for NetworkFunds {
    async fn balance(&self) -> Option<u128> {
        match self.chain.account(&self.address).await.ok()? {
            Account::Initialized { shell } => Some(shell),
            _ => None,
        }
    }
    async fn account_data(&self, account: [u8; 64]) -> Option<Vec<u8>> {
        self.chain.account_data(&account).await.ok()?
    }
    async fn account_balance(&self, account: [u8; 64]) -> Option<u128> {
        match self.chain.account(&account).await.ok()? {
            Account::Initialized { shell } => Some(shell),
            _ => None,
        }
    }
}

/// W1: the daughter's inference wallet on the network is the buyer client's network Wallet.
pub use tee_buyer::network::{ChainClock, NetworkWallet};

impl Native for NetworkWallet {
    fn close(&self) {
        NetworkWallet::close(self)
    }
}

/// Interfaces §5 "Native inference test path": the C0 `POST /v1/chat/completions` handler of
/// the test buyer, served only on the private inference socket. The caller sends the ordinary C0
/// body; the buyer selects and authenticates the native session itself under the policy and the
/// current committed lease. Nothing else is reachable on it.
pub fn router(lease: Arc<Lease>) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(chat))
        .fallback(|| async { Refusal::NOT_FOUND.response() })
        .with_state(lease)
}

async fn chat(State(lease): State<Arc<Lease>>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(buyer) = lease.ready_buyer().await else {
        return Refusal::NOT_FOUND.response();
    };
    let Ok(body) = serde_json::from_slice::<Value>(&body) else {
        return Refusal::MALFORMED.response();
    };
    let session = headers.get("x-session-id").and_then(|v| v.to_str().ok());
    let reply = match buyer.chat(body, session).await {
        Ok(reply) => reply,
        Err(CallRefusal::Stopped) => return Refusal::NOT_READY.response(),
        Err(_) => return Refusal::MALFORMED.response(),
    };
    // C0: the collected answer or its error, or the stream from its start.
    let (status, content, body) = match reply {
        Reply::Json(status, value) => (status, "application/json", Body::from(value.to_string())),
        Reply::Stream(read, rest) => {
            let head = futures_util::stream::once(async move { Ok(Bytes::from(read)) });
            let body = Body::from_stream(buyer.gate().guard(head.chain(rest.bytes_stream())));
            (200, "text/event-stream", body)
        }
        Reply::Nothing => return Refusal::NOT_READY.response(),
    };
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content));
    response
}

/// The daughter's network inputs of its test buyer (`network.json`): its own network reading,
/// the package ids, the GOSH DApp, the fees and the directory of its deals (C9).
pub struct BuyerInputs {
    pub chain: Arc<NetworkChain>,
    pub packages: k1::PackageIds,
    pub gosh: [u8; 32],
    pub fees: Fees,
    pub disk: PathBuf,
}

/// GOSH Sandbox §5: the daughter's test buyer once S8.2 initialized its inference wallet: the
/// market's buyer client over that wallet under the policy, with the parameters contract and the
/// daughter's network inputs.
pub async fn start(
    inputs: &BuyerInputs,
    wallet_id: [u8; 32],
    seed: &[u8; 32],
    policy: InferencePolicy,
    gate: Arc<Gate>,
) -> Option<TestBuyer> {
    let BuyerInputs {
        chain,
        packages,
        gosh,
        fees,
        disk,
    } = inputs;
    let address = k1::wallet(packages, gosh, &wallet_id);
    let funds = Arc::new(NetworkFunds {
        chain: chain.clone(),
        address,
    });
    let network: Arc<dyn Native> =
        Arc::new(NetworkWallet::from_seed(chain.clone(), seed, address).ok()?);
    let wallet = Arc::new(PolicyWallet::new(
        network.clone(),
        &policy,
        funds,
        gate.clone(),
    ));
    let parameters = k1::parameters(packages, gosh);
    let buyer = Buyer::start(
        wallet,
        address,
        parameters,
        *packages,
        *gosh,
        *fees,
        disk.clone(),
    )
    .await;
    Some(TestBuyer::new(buyer, policy, gate, network))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{stream, FutureExt};

    /// GOSH Sandbox §5, Interfaces §5: an answer still streaming ends at a suspension and at a
    /// stop; one that goes on under the open gate is whole, also after a replacement.
    #[tokio::test]
    async fn a_suspension_ends_the_answer_in_flight() {
        let gate = Arc::new(Gate::default());
        let answer = || Box::pin(gate.clone().guard(stream::repeat(1)));
        assert_eq!(answer().next().await, None);
        gate.open();
        let mut early = answer();
        assert_eq!(early.next().await, Some(1));
        gate.suspend();
        assert_eq!(answer().next().await, None);
        gate.resume();
        // The replacement does not bring back an answer of before the suspension.
        assert_eq!(early.next().await, None);
        let mut late = answer();
        assert_eq!(late.next().await, Some(1));
        assert_eq!(late.next().await, Some(1));
        gate.close();
        assert_eq!(late.next().await, None);
    }

    /// GOSH Sandbox §5: only the stop ends the background work, and nothing opens the gate again.
    #[tokio::test]
    async fn only_a_stop_closes_the_gate_for_good() {
        let gate = Gate::default();
        gate.suspend();
        gate.resume();
        assert!(!gate.is_open(), "nothing opens it before the delivery");
        gate.open();
        gate.suspend();
        assert!(!gate.is_open());
        assert!(gate.closed().now_or_never().is_none());
        gate.resume();
        assert!(gate.is_open());
        gate.suspend();
        gate.close();
        gate.resume();
        assert!(!gate.is_open());
        assert!(gate.closed().now_or_never().is_some());
    }
}

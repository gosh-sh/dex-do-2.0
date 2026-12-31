//! M 3.1: no request is sure to get an answer. One rental from its order to its cleanup, in which each
//! request in turn, and each long run of them, goes without one: nothing is given up and nothing is
//! paid, ordered or deleted twice.

use super::*;
use std::ops::Range;

/// How a request goes without its answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// A front refuses it with 429 or 5xx: it has no effect.
    Refused,
    /// The connection breaks before the other side has it.
    Broken,
    /// The connection breaks after the other side did it.
    Lost,
}

/// The double's market, hosting route and daughters behind a network without the answers `faults`.
#[derive(Clone)]
struct Net {
    market: FakeMarket,
    hosting: FakeHosting,
    faults: Range<usize>,
    fault: Fault,
    state: Arc<Mutex<NetState>>,
}

#[derive(Default)]
struct NetState {
    requests: usize,
    /// The calls that never ran.
    lost: u64,
}

const LOST: u64 = 1_000_000;

impl Net {
    /// The fault of the next request.
    fn next(&self) -> Option<Fault> {
        let mut state = self.state.lock().unwrap();
        state.requests += 1;
        self.faults
            .contains(&(state.requests - 1))
            .then_some(self.fault)
    }
    fn read<T>(&self, answer: Result<T, String>) -> Result<T, String> {
        match self.next() {
            Some(fault) => Err(format!("{fault:?}")),
            None => answer,
        }
    }
    /// The outcome of a paid call; `run` executes it.
    async fn paid(&self, run: impl std::future::Future<Output = Submission>) -> Submission {
        let fault = self.next();
        if matches!(fault, Some(Fault::Refused | Fault::Broken)) {
            let mut state = self.state.lock().unwrap();
            state.lost += 1;
            return Submission {
                outcome: match fault {
                    Some(Fault::Refused) => Outcome::Refused,
                    _ => Outcome::Unknown,
                },
                nonce: Some(LOST + state.lost),
                status: None,
            };
        }
        let sent = run.await;
        match fault {
            Some(_) => Submission {
                outcome: Outcome::Unknown,
                ..sent
            },
            None => sent,
        }
    }
}

#[async_trait]
impl Market for Net {
    fn assignments(&self) -> &Assignments {
        self.market.assignments()
    }
    async fn save_assignments(&self) -> bool {
        self.market.save_assignments().await
    }

    async fn orders(
        &self,
        after: Option<String>,
    ) -> Result<(Vec<VerifiedOrder>, Option<String>), String> {
        self.read(self.market.orders(after).await)
    }
    async fn order_events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        self.read(self.market.order_events(order, after).await)
    }
    async fn call_failures(
        &self,
        wallet: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        self.read(self.market.call_failures(wallet, after).await)
    }
    async fn configured(
        &self,
        service: &A64,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        self.read(self.market.configured(service, after).await)
    }
    async fn send(&self, call: WalletCall) -> Submission {
        self.paid(self.market.send(call)).await
    }
    async fn funded_before(&self, wallet: &A64, to: &A64, since: u64) -> Result<bool, String> {
        self.read(self.market.funded_before(wallet, to, since).await)
    }
    async fn executed(
        &self,
        wallet: &A64,
        call: (u64, &A64),
        from: u64,
    ) -> Result<Option<bool>, String> {
        self.read(match call.0 > LOST {
            // The wallet's own state shows it after the expiry of the message.
            true => Ok(Some(false)),
            false => self.market.executed(wallet, call, from).await,
        })
    }
    async fn rent(&self, account: &A64) -> Result<Option<Rent>, String> {
        self.read(self.market.rent(account).await)
    }
    async fn funds(&self, order: &A64) -> Result<Option<(u128, Rent)>, String> {
        self.read(self.market.funds(order).await)
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        self.read(self.market.newest_block_time().await)
    }
    async fn sign(&self, request: Vec<u8>) -> Option<Vec<u8>> {
        match self.next() {
            Some(_) => None,
            None => self.market.sign(request).await,
        }
    }
    fn now_s(&self) -> u64 {
        self.market.now_s()
    }
    fn block_production(&self) -> std::time::Duration {
        self.market.block_production()
    }
    async fn registration(&self, wallet: &A64) -> Option<Registered> {
        match self.next() {
            Some(_) => None,
            None => self.market.registration(wallet).await,
        }
    }
    async fn buyer_wallet_init(&self, key: &[u8; 32]) -> Option<Checkpoint> {
        match self.next() {
            Some(_) => None,
            None => self.market.buyer_wallet_init(key).await,
        }
    }
    async fn current_nitro_epoch(&self) -> Option<u64> {
        match self.next() {
            Some(_) => None,
            None => self.market.current_nitro_epoch().await,
        }
    }
}

#[async_trait]
impl Hosting for Net {
    async fn find(&self, rental: &Rental) -> Result<Found, String> {
        self.read(self.hosting.find(rental).await)
    }
    async fn provision(&self, rental: &Rental) -> Outcome {
        let run = async {
            Submission {
                outcome: self.hosting.provision(rental).await,
                nonce: None,
                status: None,
            }
        };
        self.paid(run).await.outcome
    }
    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]> {
        self.hosting.co_sign(placed, assignment).await
    }
    async fn clean(&self, rental: &Rental, placed: Option<&Placed>) -> Result<bool, String> {
        match self.next() {
            None => self.hosting.clean(rental, placed).await,
            Some(Fault::Lost) => {
                self.hosting.clean(rental, placed).await?;
                Err("lost".into())
            }
            Some(_) => Err("no answer".into()),
        }
    }
    async fn connect(&self, rental: &Rental, endpoint: &Origin) -> Option<Box<dyn Connection>> {
        if self.next().is_some() {
            return None;
        }
        Some(Box::new(NetConnection {
            daughter: self.hosting.connect(rental, endpoint).await?,
            net: self.clone(),
            open: true,
        }))
    }
}

struct NetConnection {
    daughter: Box<dyn Connection>,
    net: Net,
    open: bool,
}

#[async_trait]
impl Connection for NetConnection {
    fn spki_sha256(&self) -> [u8; 32] {
        self.daughter.spki_sha256()
    }
    fn is_open(&self) -> bool {
        self.open
    }
    async fn post(&mut self, path: &str, body: Vec<u8>) -> Option<Vec<u8>> {
        assert!(self.open, "a request on a broken connection");
        let answer = match self.net.next() {
            None => return self.daughter.post(path, body).await,
            Some(Fault::Refused) => return None,
            Some(Fault::Lost) => self.daughter.post(path, body).await,
            Some(Fault::Broken) => None,
        };
        drop(answer);
        self.open = false;
        None
    }
}

/// The verifier's policy, which each pass reads.
struct NetAppraiser {
    net: Net,
    known: std::sync::atomic::AtomicBool,
    module: bool,
}

impl NetAppraiser {
    fn refresh(&self) {
        let known = self.net.next().is_none();
        self.known.store(known, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Appraiser for NetAppraiser {
    fn appraise(&self, e: &[u8], c: &[Vec<u8>], data: &[u8; 64]) -> Option<Daughter> {
        self.view(&[0; 32])?;
        match self.module {
            true => ModuleMachine.appraise(e, c, data),
            false => FakeAppraiser.appraise(e, c, data),
        }
    }
    fn view(&self, decision_block: &[u8; 32]) -> Option<AppraisalView> {
        let known = self.known.load(std::sync::atomic::Ordering::SeqCst);
        known.then(|| FakeAppraiser.view(decision_block))?
    }
    fn authority_until(&self, parent: &[u8; 32], until: u64) -> Option<u64> {
        FakeAppraiser.authority_until(parent, until)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    Vlek,
    Inference,
    Module,
}

/// The whole rental on `route` without the answers `faults`; the number of its requests.
async fn rental(route: Route, faults: Range<usize>, fault: Fault) -> usize {
    let case = format!("{route:?} {faults:?} {fault:?}");
    let a = match route {
        Route::Inference => inference_order(0x45),
        _ => order(0x44),
    };
    let (market, hosting) = fresh(std::slice::from_ref(&a));
    hosting.state().inference = route == Route::Inference;
    if route == Route::Module {
        hosting.state().creates = Some(of_epoch(0));
        market.state().orders_answer_releases = true;
    }
    market.configure(config(true, 1));
    let net = Net {
        market: market.clone(),
        hosting: hosting.clone(),
        faults: faults.clone(),
        fault,
        state: Arc::default(),
    };
    let appraiser = NetAppraiser {
        net: net.clone(),
        known: false.into(),
        module: route == Route::Module,
    };
    let life = Lifecycle::new(inputs());
    let (mut active, mut closing) = (0, false);
    for _ in 0..200 {
        appraiser.refresh();
        life.step(&net, &net, &appraiser).await;
        // The chain and the daughter do what reached them.
        let ran = market.state().sent.len() as u64;
        market.state().executed = (1..=ran).collect();
        if market.sends("receive") > 0 && !hosting.state().wallet_init {
            hosting.state().wallet_init = true;
            let init = Checkpoint {
                block_id: [0xb1; 32],
                transaction_id: [0xc1; 32],
                event_index: 2,
            };
            let key = wallet_key(&a.order);
            market.state().wallet_inits.insert(key, init);
        }
        if market.sends("sandbox.invoice") > 0 {
            active += 1;
            if active == 1 {
                market.event(delivered(&a.order, 3_700));
            }
            if active == 4 {
                market.state().now = 3_700;
            }
        }
        if !closing && market.sends("sandbox.close") > 0 {
            closing = true;
            market.event(closed(&a.order));
        }
        if life
            .state()
            .work
            .get(&a.order)
            .is_some_and(|w| w.phase == Phase::Done)
        {
            break;
        }
    }
    let phase = life.state().work.get(&a.order).map(|w| w.phase.clone());
    assert_eq!(phase, Some(Phase::Done), "{case}");
    assert_eq!(life.used(), 0, "{case}");
    assert_eq!(hosting.state().provisions, 1, "{case}");
    assert!(hosting.state().resources.is_empty(), "{case}");
    assert_eq!(hosting.state().assigned.len(), 1, "{case}");
    assert_eq!(market.sends("sandbox.invoice"), 1, "{case}");
    assert_eq!(market.sends("sandbox.close"), 1, "{case}");
    let module = usize::from(route == Route::Module);
    assert_eq!(market.sends("sandbox.release_daughter"), module, "{case}");
    assert!(market.sends("receive") <= 1, "{case}");
    let requests = net.state.lock().unwrap().requests;
    requests
}

#[tokio::test]
async fn a_rental_ends_well_without_any_one_answer_and_after_a_long_outage() {
    for route in [Route::Vlek, Route::Inference, Route::Module] {
        let requests = rental(route, 0..0, Fault::Refused).await;
        assert!(requests > 60, "{requests}");
        for at in 0..requests {
            for fault in [Fault::Refused, Fault::Broken, Fault::Lost] {
                rental(route, at..at + 1, fault).await;
            }
            rental(route, at..at + 200, Fault::Refused).await;
        }
    }
}

/// The connection to a silent machine has no time: it ends with its break. The other rentals go on
/// meanwhile (`a_silent_machine_holds_up_no_other_rental`).
#[tokio::test(start_paused = true)]
async fn a_connection_to_a_silent_machine_ends_with_its_break() {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = silent.local_addr().unwrap();
    let tls = crate::daughter_tls::Tls::new().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let started = tokio::time::Instant::now();
    let hours = std::time::Duration::from_secs(7_200);
    let machine = async {
        let (connection, _) = silent.accept().await.unwrap();
        tokio::time::sleep(hours).await;
        drop(connection);
    };
    let (connection, ()) = tokio::join!(tls.open_at(address, address.ip(), &key), machine);
    assert!(connection.is_err());
    assert!(started.elapsed() >= hours);
}

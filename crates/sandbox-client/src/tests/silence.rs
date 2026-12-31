//! The customer example when the network or the sandbox gives no answer to its requests.

use super::*;
use std::cell::Cell;

thread_local! {
    /// The requests of a rental so far, the first one without an answer, how many of them there
    /// are, and their status, 0 for a broken connection.
    static REFUSED: Cell<(usize, usize, usize, u16)> = Default::default();
}

/// Counts one request: its refusal, if it gets one.
fn refused() -> Option<u16> {
    let (asked, at, count, status) = REFUSED.get();
    REFUSED.set((asked + 1, at, count, status));
    (at..at + count).contains(&(asked + 1)).then_some(status)
}

fn answered() -> crate::Result<()> {
    refused().map_or(Ok(()), |status| {
        Err(Error::Transport(format!("HTTP {status}")))
    })
}

type Rows = Vec<Event>;
type Queued = Option<(String, String)>;

/// The chain double behind a network that can be silent. No node takes the first `lost` messages.
struct Silent {
    chain: Arc<FakeChain>,
    lost: Mutex<usize>,
    /// The rent payments that the customer sent.
    rents: Mutex<usize>,
    // No later command in this fixture. Only expiry can prove loss.
    submitted: Mutex<tokio::time::Instant>,
}

impl Silent {
    fn lost(&self) -> bool {
        let mut left = self.lost.lock().unwrap();
        let lost = *left > 0;
        *left -= usize::from(lost);
        if lost {
            *self.submitted.lock().unwrap() = tokio::time::Instant::now();
        }
        lost
    }
}

#[async_trait]
impl Chain for Silent {
    fn code_store(&self) -> A64 {
        self.chain.code_store()
    }
    fn order_code(&self) -> crate::Result<([u8; 32], [u8; 32])> {
        self.chain.order_code()
    }
    fn order_fees(&self) -> u128 {
        self.chain.order_fees()
    }
    async fn settled(&self, _to: &A64, _nonce: u64) -> bool {
        true
    }
    async fn fund(&self, to: &A64, value: u128) -> (Submission, Queued) {
        if self.lost() {
            return (Submission::Unknown, None);
        }
        self.chain.fund(to, value).await
    }
    async fn never_ran(&self, _to: &A64) -> bool {
        self.submitted.lock().unwrap().elapsed()
            > std::time::Duration::from_secs(tee_seller::expire_at(0))
    }
    async fn deploy(&self, order: &Prepared) -> (Submission, Queued) {
        if self.lost() {
            return (Submission::Unknown, None);
        }
        self.chain.deploy(order).await
    }
    async fn pay_rent(&self, order: &Prepared) -> (Submission, Option<u64>, Queued) {
        *self.rents.lock().unwrap() += 1;
        if self.lost() {
            return (Submission::Unknown, Some(2), None);
        }
        self.chain.pay_rent(order).await
    }
    async fn close(&self, order: &A64) -> (Submission, Option<u64>, Queued) {
        if self.lost() {
            return (Submission::Unknown, Some(1), None);
        }
        self.chain.close(order).await
    }
    async fn events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> crate::Result<(Rows, Option<String>)> {
        answered()?;
        self.chain.events(order, after).await
    }
    async fn account_events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> crate::Result<(Rows, Option<String>)> {
        answered()?;
        self.chain.account_events(account, name, after).await
    }
    async fn codes(
        &self,
        verifier: &A64,
        rows: &[Event],
        files: &[&[u8]],
    ) -> crate::Result<Vec<Arc<[u8]>>> {
        // The state of the verifier.
        answered()?;
        self.chain.codes(verifier, rows, files).await
    }
    async fn account(&self, address: &A64) -> crate::Result<crate::sandbox::Account> {
        answered()?;
        self.chain.account(address).await
    }
    async fn newest_block_time(&self) -> crate::Result<u64> {
        answered()?;
        self.chain.newest_block_time().await
    }
    fn block_production(&self) -> std::time::Duration {
        std::time::Duration::from_secs(1)
    }
    fn payer_address(&self) -> A64 {
        self.chain.payer_address()
    }
    fn wallet_pubkey(&self) -> crate::Result<[u8; 32]> {
        self.chain.wallet_pubkey()
    }
}

struct SilentOpens(Arc<Opens>);
struct SilentExchange(Box<dyn Exchange>);

#[async_trait]
impl Connector for SilentOpens {
    async fn open(&self, origin: &Origin, key: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        answered()?;
        let exchange = self.0.open(origin, key).await?;
        Ok(Box::new(SilentExchange(exchange)))
    }
}

#[async_trait]
impl Exchange for SilentExchange {
    fn spki_sha256(&self) -> [u8; 32] {
        self.0.spki_sha256()
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> crate::Result<u16> {
        match refused() {
            None => self.0.request(method, path, headers, body, sink).await,
            Some(0) => Err(Error::Transport("cut".into())),
            Some(status) => Ok(status),
        }
    }
}

fn silent(lost: usize) -> Client<Silent> {
    let (client, chain, _, opens) = client(Submission::Accepted, envd_answers());
    Client {
        nitro_verifier_wasms: client.nitro_verifier_wasms,
        chain: Silent {
            chain,
            lost: Mutex::new(lost),
            rents: Mutex::new(0),
            submitted: Mutex::new(tokio::time::Instant::now()),
        },
        release: client.release,
        connector: Arc::new(SilentOpens(opens)),
        trust: client.trust,
        manifests: client.manifests,
        proved: Default::default(),
    }
}

/// The transfers, the deploys and the closes that the chain took.
fn taken(client: &Client<Silent>) -> (usize, usize, usize) {
    let state = client.chain.chain.state.lock().unwrap();
    (state.funds.len(), state.deploys, state.closes)
}

/// One rental of the customer example from the start to its proved close, with the `count` requests
/// from number `at` refused, and the number of its requests.
async fn rented(at: usize, count: usize, status: u16) -> usize {
    REFUSED.set((0, at, count, status));
    let client = silent(0);
    let mut sandbox = rent_on_network::open(&client, &request(), &key(ACCESS))
        .await
        .unwrap();
    let mut output = Output {
        stdout: &mut |_| {},
        stderr: &mut |_| {},
    };
    // A command without its answer is not sent again; its lease is closed all the same.
    let _ = sandbox
        .run(None, "true", &BTreeMap::new(), None, &mut output)
        .await;
    let closed = rent_on_network::close(&client, &prepared()).await.unwrap();
    assert!(closed.delivered);
    assert_eq!(taken(&client), (1, 1, 1), "request {at}, status {status}");
    REFUSED.replace(Default::default()).0
}

/// `connect` to the paid sandbox, whose request number `at` is refused: whether it connected, and the
/// number of its requests. A refused one leaves the sandbox for the next `connect`.
async fn reconnected(at: usize) -> (bool, usize) {
    REFUSED.set(Default::default());
    let client = silent(0);
    let opened = rent_on_network::open(&client, &request(), &key(ACCESS)).await;
    drop(opened.unwrap());
    REFUSED.set((0, at, 1, 429));
    let connected = client.connect(&prepared(), &key(ACCESS)).await.map(drop);
    let asked = REFUSED.replace(Default::default()).0;
    let repeated = matches!(connected, Err(Error::Transport(_) | Error::Status(429)));
    assert!(connected.is_ok() || repeated, "request {at}: {connected:?}");
    let again = client.connect(&prepared(), &key(ACCESS)).await;
    assert!(again.is_ok(), "request {at}");
    (connected.is_ok(), asked)
}

/// M 3.1, K4: after the payment no failed read, also none of a verifier's state, is a final refusal
/// of the sandbox.
#[tokio::test(start_paused = true)]
async fn no_failed_read_of_a_connection_to_the_paid_sandbox_is_final() {
    let (connected, requests) = reconnected(0).await;
    assert!(connected);
    for at in 1..=requests {
        reconnected(at).await;
    }
}

/// No answer to any one request, or to all of them for long, ends the customer example or pays
/// twice: it goes on to the proved close.
#[test]
fn the_customer_example_goes_on_whichever_request_has_no_answer() {
    let rented = |at, count, status| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(rented(at, count, status))
    };
    let requests = rented(0, 0, 0);
    assert!(requests > 15, "{requests}");
    std::thread::scope(|scope| {
        for (count, status) in [(1, 0), (1, 429), (1, 500), (1, 502), (200, 502)] {
            for half in [1, 2] {
                scope.spawn(move || {
                    for at in (half..=requests).step_by(2) {
                        rented(at, count, status);
                    }
                });
            }
        }
    });
}

/// P19: a transfer, a deploy or a close that reached no node is sent again once the chain shows
/// that it did not run, and not before.
#[tokio::test(start_paused = true)]
async fn a_message_that_no_node_took_is_sent_again_after_its_end() {
    let life = std::time::Duration::from_secs(300);
    let client = silent(1);
    let begun = tokio::time::Instant::now();
    let order = prepared();
    // The transfer.
    let access = key(ACCESS);
    let opened = client.create(&request(), &access).await;
    assert!(matches!(opened.err(), Some(Error::Transport(_))));
    assert!(begun.elapsed() > life);
    assert_eq!(taken(&client), (0, 0, 0));
    // The deploy of the funded address.
    client
        .chain
        .chain
        .fund(&order.address, order.reserve())
        .await;
    *client.chain.lost.lock().unwrap() = 1;
    rent_on_network::open(&client, &request(), &access)
        .await
        .unwrap();
    assert!(begun.elapsed() > 2 * life);
    // The close.
    *client.chain.lost.lock().unwrap() = 1;
    rent_on_network::close(&client, &order).await.unwrap();
    assert!(begun.elapsed() > 3 * life);
    assert_eq!(taken(&client), (1, 1, 1));
}

/// §2, P19: an order that an earlier run of the program left without its rent. The next run waits
/// until the payment of that run is over: it pays again only once the chain shows that it did not
/// run, and an order that nothing was paid for at once.
#[tokio::test(start_paused = true)]
async fn an_order_left_before_its_rent_is_paid_once() {
    let life = std::time::Duration::from_secs(300);
    let (order, access, wanted) = (prepared(), key(ACCESS), request());
    for (sent, arrives) in [(false, false), (true, false), (true, true)] {
        let dir = tempfile::tempdir().unwrap();
        let mut first = silent(0);
        first.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
        let chain = first.chain.chain.clone();
        chain.fund(&order.address, order.reserve()).await;
        chain.deploy(&order).await;
        if sent {
            // The program ends while its payment is under way.
            *first.chain.lost.lock().unwrap() = 1;
            let opened = rent_on_network::open(&first, &wanted, &access);
            let ended = std::time::Duration::from_secs(10);
            assert!(tokio::time::timeout(ended, opened).await.is_err());
            assert_eq!(*first.chain.rents.lock().unwrap(), 1);
        }
        drop(first);
        let mut second = silent(0);
        second.chain.chain = chain.clone();
        second.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
        let begun = tokio::time::Instant::now();
        if arrives {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                chain.pay_rent(&prepared()).await;
            });
        }
        rent_on_network::open(&second, &wanted, &access)
            .await
            .unwrap();
        assert_eq!(begun.elapsed() > life, sent && !arrives);
        assert_eq!(*second.chain.rents.lock().unwrap(), usize::from(!arrives));
        assert_eq!(taken(&second), (1, 1, 0));
    }
}

/// G6: a rent payment without enough fuel for the order has no effect and is an error of the release.
/// The same amount is sent once by one program, and the next start can pay the order.
#[tokio::test(start_paused = true)]
async fn a_rent_payment_without_enough_fuel_is_not_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut client = silent(0);
    client.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
    let failed = client.chain.chain.world.close_failed(31, 0);
    client.chain.chain.state.lock().unwrap().rent_failures = vec![failed];
    let opened = rent_on_network::open(&client, &request(), &key(ACCESS)).await;
    assert!(matches!(opened, Err(Error::Failed(31))));
    assert_eq!(*client.chain.rents.lock().unwrap(), 1);
    let mut next = silent(0);
    next.chain.chain = client.chain.chain.clone();
    next.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
    drop(client);
    rent_on_network::open(&next, &request(), &key(ACCESS))
        .await
        .unwrap();
    assert_eq!(*next.chain.rents.lock().unwrap(), 1);
}

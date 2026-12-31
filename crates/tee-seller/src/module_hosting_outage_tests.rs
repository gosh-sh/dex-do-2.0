//! M 3.1: no request is sure to get an answer. One module machine from its purchase to its confirmed
//! deletion, in which each request in turn, and a long run of them, goes without one: it is bought,
//! paid and deleted once.

use super::*;
use std::ops::Range;

/// How a request goes without its answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// A front refuses it with 429 or 5xx: it has no effect.
    Refused,
    /// The connection breaks before the other side has it: the outcome of a call is unknown.
    Broken,
    /// The connection breaks after the other side did it.
    Lost,
}

struct Net {
    world: Arc<World>,
    faults: Range<usize>,
    fault: Fault,
    requests: Mutex<usize>,
}

impl Net {
    fn next(&self) -> Option<Fault> {
        let mut requests = self.requests.lock().unwrap();
        *requests += 1;
        self.faults.contains(&(*requests - 1)).then_some(self.fault)
    }
    fn read<T>(&self, answer: Result<T, String>) -> Result<T, String> {
        match self.next() {
            Some(fault) => Err(format!("{fault:?}")),
            None => answer,
        }
    }
    async fn paid(&self, run: impl std::future::Future<Output = Submission>) -> Submission {
        let gone = |outcome| Submission {
            outcome,
            nonce: None,
            status: None,
        };
        match self.next() {
            None => run.await,
            Some(Fault::Refused) => gone(Outcome::Refused),
            Some(Fault::Broken) => gone(Outcome::Unknown),
            Some(Fault::Lost) => {
                run.await;
                gone(Outcome::Unknown)
            }
        }
    }
}

#[async_trait]
impl OrderingChain for Net {
    async fn events(&self, account: &A64, name: Option<&str>) -> Result<Vec<Event>, String> {
        self.read(self.world.events(account, name).await)
    }
    async fn account(&self, address: &A64) -> Result<(Account, Option<Rent>), String> {
        self.read(self.world.account(address).await)
    }
    async fn fund(&self, call: WalletCall) -> Submission {
        self.paid(self.world.fund(call)).await
    }
    async fn not_consumed(&self, _node: &str, _message_hash: &str) -> bool {
        false
    }
    async fn finalized_time(&self) -> Result<u64, String> {
        self.read(self.world.finalized_time().await)
    }
    fn now_ms(&self) -> u64 {
        self.world.now_ms()
    }
}

/// The machine's whole life without the answers `faults`; the number of its requests.
async fn life(faults: Range<usize>, fault: Fault) -> usize {
    let case = format!("{faults:?} {fault:?}");
    let (world, rental) = (World::new(), rental());
    let net = Arc::new(Net {
        world: world.clone(),
        faults,
        fault,
        requests: Mutex::default(),
    });
    let target = Target {
        operator: OPERATOR,
        tenant: Some(TENANT),
        manifest: manifest(),
    };
    let tls = Tls::new().unwrap();
    let hosting = ModuleHosting::new(
        release(),
        target,
        seller(),
        stable_id(&seller()),
        net.clone(),
        tls,
    )
    .unwrap();
    let (mut placed, mut delivered, mut disposed) = (None, false, false);
    let mut cleaned = false;
    for _ in 0..400 {
        {
            // A minute from one pass to the next.
            let mut state = world.state();
            state.now += 60_000;
            state.finalized_time = Some(state.now / 1000);
        }
        if let Some(placed) = &placed {
            cleaned = hosting.clean(&rental, Some(placed)).await == Ok(true);
            if cleaned {
                break;
            }
            if !disposed && !world.sent("miner.order.delete_machine").is_empty() {
                world.disposed(1, 0, 3);
                disposed = true;
            }
            continue;
        }
        match hosting.find(&rental).await {
            Ok(Found::None) => {
                hosting.provision(&rental).await;
            }
            Ok(Found::Placed(found)) => placed = Some(*found),
            _ => {}
        }
        if !delivered && !world.sent("miner.order.order").is_empty() {
            world.deliver(&seller(), 1, "203.0.113.9:23456");
            delivered = true;
        }
    }
    assert!(cleaned, "{case}");
    for method in ["miner.order.order", "miner.order.delete_machine"] {
        assert_eq!(world.sent(method).len(), 1, "{case} {method}");
    }
    let requests = *net.requests.lock().unwrap();
    requests
}

#[tokio::test]
async fn a_machine_is_bought_and_deleted_once_without_any_one_answer_and_after_an_outage() {
    let requests = life(0..0, Fault::Refused).await;
    assert!(requests > 30, "{requests}");
    for at in 0..requests {
        for fault in [Fault::Refused, Fault::Broken, Fault::Lost] {
            life(at..at + 1, fault).await;
        }
        life(at..at + 100, Fault::Refused).await;
    }
}

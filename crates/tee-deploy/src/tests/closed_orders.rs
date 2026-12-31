//! A buyer closes a sandbox order while its attempt changes the pinned machine (technical section
//! 22.6, Security Protocol S6): the real console plugin against a local HTTPS console that keeps
//! the state of one account. As at the provider, a reinstall starts a server and a selection
//! leaves one that is off as it is.

use super::*;
use tokio::time::{sleep, Instant};

/// What the console answers once instead of its answer; `taken`: it did the work all the same.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    Limited,
    Refused,
    Denied,
    Gateway { taken: bool },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// The request with this number, counted from the first one.
    Request(usize),
    /// The n-th request of this method whose path ends so.
    Call(&'static str, &'static str, usize),
}

struct Account {
    running: bool,
    kernel: Option<u64>,
    seed: Option<String>,
    /// Until then the last change of the server is unfinished.
    locked_until: Instant,
    /// How long the change that closes the order keeps the server locked, at least 5 ms.
    closing_lock: Duration,
    images: BTreeMap<u64, (String, usize)>,
    uploads: u64,
    seen: Vec<String>,
    /// The order is closed when this request arrives.
    closes: Option<At>,
    closed: bool,
    fault: Option<(At, Fault)>,
    chain: Option<Arc<Chain>>,
}

impl Account {
    fn is(&self, at: At) -> bool {
        match at {
            At::Request(number) => self.seen.len() == number,
            At::Call(method, end, number) => {
                let is = |call: &&String| call.starts_with(method) && call.ends_with(end);
                self.seen.last().is_some_and(|call| is(&call))
                    && self.seen.iter().filter(is).count() == number
            }
        }
    }

    fn answer(&mut self, request: &Observed) -> Reply {
        let path = request.target.split('?').next().unwrap();
        self.seen.push(format!("{} {path}", request.method));
        if self.closes.is_some_and(|at| self.is(at)) {
            self.closed = true;
            let chain = self.chain.as_ref().unwrap();
            chain.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
            chain.event.notify_one();
        }
        let fault = self.fault.filter(|(at, _)| self.is(*at));
        match fault.map(|(_, fault)| fault) {
            None => self.carry_out(request, path),
            Some(Fault::Limited) => Reply {
                status: 429,
                headers: vec![("retry-after".into(), "1".into())],
                body: vec![],
            },
            Some(Fault::Denied) => Reply::json(403, json!({"message":"forbidden"})),
            Some(Fault::Refused) => Reply::json(422, json!({"message":"refused"})),
            Some(Fault::Gateway { taken }) => {
                if taken {
                    self.carry_out(request, path);
                }
                Reply::json(502, json!({"message":"bad gateway"}))
            }
        }
    }

    fn carry_out(&mut self, request: &Observed, path: &str) -> Reply {
        let parts: Vec<_> = path.split('/').skip(2).collect();
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let method = request.method.as_str();
        if method == "POST" && parts[0] == "servers" && self.locked() {
            return Reply::json(423, json!({"message":"locked"}));
        }
        match (method, parts.as_slice()) {
            ("GET", ["servers"]) => Reply::json(200, json!([self.server()])),
            ("GET", ["servers", "123"]) => {
                let shown = self.server();
                Reply::json(200, shown)
            }
            ("POST", ["servers", "123", change]) => {
                let lock = Duration::from_millis(5).max(if self.closed {
                    std::mem::take(&mut self.closing_lock)
                } else {
                    Duration::ZERO
                });
                self.locked_until = Instant::now() + lock;
                match *change {
                    "reinstall" => {
                        self.running = true;
                        self.seed = body["user_data"].as_str().map(str::to_owned);
                    }
                    // The guest that a running server boots switches it off again.
                    "measured-boot" => {
                        self.kernel = body["kernel_image_id"].as_u64();
                        self.running &= self.kernel.is_none();
                    }
                    "stop" => self.running = false,
                    change => panic!("unexpected change {change}"),
                }
                Reply::json(200, json!({"id":123}))
            }
            ("GET", ["measured-boot-images"]) => {
                let images = self.images.iter().map(|(id, (name, size))| {
                    json!({"id":id,"name":name,"size":size,"in_use":self.kernel == Some(*id)})
                });
                Reply::json(200, json!(images.collect::<Vec<_>>()))
            }
            ("POST", ["measured-boot-images"]) => {
                let text = String::from_utf8_lossy(&request.body);
                let name = text.split("filename=\"").nth(1).unwrap();
                let name = name.split('"').next().unwrap().to_owned();
                self.uploads += 1;
                let id = 455 + self.uploads;
                self.images.insert(id, (name, DAUGHTER_IMAGE.len()));
                Reply::json(201, json!({"id":id,"size":DAUGHTER_IMAGE.len()}))
            }
            ("DELETE", ["measured-boot-images", id]) => {
                let id = id.parse().unwrap();
                assert_ne!(self.kernel, Some(id), "a deleted image is not in use");
                let gone = self.images.remove(&id).is_none();
                Reply {
                    status: if gone { 404 } else { 204 },
                    headers: vec![],
                    body: vec![],
                }
            }
            _ => panic!("unexpected request {method} {path}"),
        }
    }

    fn server(&self) -> Value {
        let mut server = server(0, self.running, self.locked(), "active");
        let kernel = self.kernel.map(|id| json!({"id":id}));
        server["state"]["measured_boot"]["kernel_image"] = json!(kernel);
        server["server_image"] = json!({"id":17});
        server["startup_script"] = match &self.seed {
            None => json!({"exists":false}),
            Some(seed) => json!({"exists":true,"type":"cloud_init","bytes":seed.len(),
                "sha256":hex::encode(Sha256::digest(seed))}),
        };
        server
    }

    fn locked(&self) -> bool {
        Instant::now() < self.locked_until
    }

    fn clean(&self) -> bool {
        self.kernel.is_none() && self.images.is_empty()
    }
}

struct Closing {
    account: Arc<Mutex<Account>>,
    chain: Arc<Chain>,
    module: Arc<Deployment>,
    peer: Peer,
}

/// The module on the pinned machine of a console that closes the order at `closes`.
async fn closing(closes: Option<At>, fault: Option<(At, Fault)>) -> Closing {
    let chain = Arc::new(daughter_chain(facts()));
    let account = Arc::new(Mutex::new(Account {
        running: true,
        kernel: None,
        seed: None,
        locked_until: Instant::now(),
        closing_lock: Duration::ZERO,
        images: BTreeMap::new(),
        uploads: 0,
        seen: vec![],
        closes,
        closed: false,
        fault,
        chain: Some(chain.clone()),
    }));
    let state = account.clone();
    let peer = Peer::https(move |request| state.lock().unwrap().answer(request)).await;
    let module = module(&peer).await;
    Closing {
        account,
        chain,
        module,
        peer,
    }
}

async fn module(peer: &Peer) -> Arc<Deployment> {
    let mut module = daughter_module(Default::default(), target(1), Some(TENANT));
    let provider = Arc::get_mut(&mut module).unwrap();
    let provider = provider.providers.get_mut("dummy").unwrap();
    provider.profile.params = json!({"plan":{"server_id":123}});
    let origin = "https://api.vpsbg.eu".to_owned();
    provider.profile.origins = [("api".to_owned(), origin)].into();
    provider.plugin = Arc::new(tee_deploy_vpsbg::Vpsbg);
    provider.net = Origins::with_client(&provider.profile, [0; 32], peer.client.clone()).unwrap();
    let token = Zeroizing::new(TOKEN.as_bytes().to_vec());
    let activated = provider
        .plugin
        .activate(&provider.net, &provider.profile, token)
        .await;
    let session = Arc::new(activated.unwrap().0);
    *provider.session.write().unwrap() = Some(session.clone());
    *provider.tenant.write().unwrap() = Some((session, TENANT));
    on_network(module)
}

impl Closing {
    fn close_on_repeat(&self) -> tokio::task::JoinHandle<()> {
        let (chain, account) = (self.chain.clone(), self.account.clone());
        tokio::spawn(async move {
            while !chain
                .snapshot
                .lock()
                .unwrap()
                .results
                .iter()
                .any(|r| tee_seller::daughter_chain::given_up([(1, r.code.as_str())]))
            {
                sleep(Duration::from_secs(1)).await;
            }
            account.lock().unwrap().closed = true;
            chain.snapshot.lock().unwrap().daughters[0].delete = Some([0; 32]);
            chain.event.notify_one();
        })
    }

    /// Follows the chain for `limit`; the time until the signed disposal, counted from the close.
    async fn follow(&self, limit: Duration) -> Option<Duration> {
        prime_live(&self.module, &self.chain).await;
        let worker = tokio::spawn(
            self.module
                .clone()
                .run_orders(self.chain.clone(), chain_inputs()),
        );
        let (began, mut closed, mut answered) = (Instant::now(), None, 0);
        let mut done = None;
        while began.elapsed() < limit && done.is_none() {
            sleep(Duration::from_secs(5)).await;
            if closed.is_none() && self.account.lock().unwrap().closed {
                closed = Some(Instant::now());
            }
            let sent = self.chain.sent.lock().unwrap().clone();
            if sent.len() == answered {
                continue;
            }
            answered = sent.len();
            let (disposals, answers): (Vec<_>, Vec<_>) = sent
                .into_iter()
                .partition(|sent| sent.answer.starts_with(b"TDD1"));
            if let Some(disposal) = disposals.first() {
                let disposal = answer::decode_disposal(&disposal.answer).unwrap();
                let order = self.chain.snapshot.lock().unwrap().orders[0].order;
                assert_eq!((disposal.order, disposal.outcome), (order, 0));
                let account = self.account.lock().unwrap();
                assert!(account.clean(), "signed before the absence");
                assert!(!account.locked());
                done = Some(closed.unwrap().elapsed());
            }
            self.chain.snapshot.lock().unwrap().results = answers
                .iter()
                .map(|answer| DeployResult::from_answer(answer, OPERATOR).unwrap())
                .collect();
            self.chain.event.notify_one();
        }
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        done
    }

    fn calls(&self) -> Vec<String> {
        self.account.lock().unwrap().seen.clone()
    }
}

const SELECT: (&str, &str) = ("POST", "/measured-boot");
const UPLOAD: (&str, &str) = ("POST", "/measured-boot-images");
const REINSTALL: (&str, &str) = ("POST", "/reinstall");
/// From the close to the signed disposal while the console answers: `follow` looks every 5 s.
const PROMPT: Duration = Duration::from_secs(20);

fn call((method, end): (&'static str, &'static str), number: usize) -> At {
    At::Call(method, end, number)
}

/// The attempts of the live order 81: a lost or refused upload and guests that leave the server
/// off. The buyer closes the order after a repeated failure.
async fn order_81(upload: Fault) -> (Closing, Vec<DeployResult>) {
    let c = closing(None, Some((call(UPLOAD, 1), upload))).await;
    let closer = c.close_on_repeat();
    let done = c.follow(HOUR).await.expect("never disposed of");
    assert!(done < PROMPT, "{done:?}");
    closer.await.unwrap();
    let results = c.chain.snapshot.lock().unwrap().results.clone();
    (c, results)
}

/// The second identical start failure closes the order.
#[tokio::test(start_paused = true)]
async fn the_buyer_can_close_after_the_repeated_failure() {
    let (_, results) = order_81(Fault::Refused).await;
    let steps: Vec<_> = results.iter().map(|result| result.step).collect();
    assert_eq!(steps[0], Step::Upload);
    assert_eq!(steps.len(), 3);
    assert!(steps[1..].iter().all(|step| *step == Step::Start));
    let codes: Vec<_> = results.iter().map(|result| result.code.as_str()).collect();
    assert_eq!(codes[0], "provider_refused_422");
    assert_eq!(
        codes[1..],
        ["guest_switched_off", "repeat_guest_switched_off"]
    );
    // A lost upload is no failed attempt.
    let lost = order_81(Fault::Gateway { taken: false }).await.1;
    assert!(lost.iter().all(|result| result.step == Step::Start));
}

/// An upload without an answer holds neither the machine nor the disposal. Its image arrives
/// after the disposal, and the next upload deletes it, also after a restart.
#[tokio::test(start_paused = true)]
async fn a_late_image_of_an_ended_order_is_deleted_by_the_next_upload() {
    for restart in [false, true] {
        let lost = (call(UPLOAD, 1), Fault::Gateway { taken: false });
        let mut c = closing(Some(call(UPLOAD, 1)), Some(lost)).await;
        {
            // The plugin keeps a process-wide list of the images that are being uploaded, and
            // the tests beside this one upload for order 1.
            let mut view = c.chain.snapshot.lock().unwrap();
            view.orders[0].order = 7;
            view.daughters[0].order.order = 7;
            view.undisposed = [(7, false)].into();
        }
        let done = c.follow(HOUR).await.expect("never disposed of");
        assert!(done < PROMPT, "{done:?}");
        let requests = c.peer.requests.lock().unwrap().clone();
        let mut uploads = requests.iter().filter(|r| r.target.ends_with(UPLOAD.1));
        let upload = uploads.find(|r| r.method == UPLOAD.0).unwrap();
        let late = {
            let mut account = c.account.lock().unwrap();
            account.carry_out(upload, "/v1/measured-boot-images");
            *account.images.keys().next().unwrap()
        };
        {
            let mut view = c.chain.snapshot.lock().unwrap();
            view.daughters[0].deleted = true;
            view.daughter_orders = [2, 7].into();
            view.operator = Some(OPERATOR);
            view.challenge_s = Some(3600);
        }
        if restart {
            c.module = module(&c.peer).await;
            c.chain.prime_live.store(true, Ordering::Relaxed);
            prime_live(&c.module, &c.chain).await;
        }
        push_second(&c.chain, &target(2));
        let account = c.account.clone();
        let task = tokio::spawn(c.module.clone().run_orders(c.chain.clone(), chain_inputs()));
        let listed = || account.lock().unwrap().images.contains_key(&late);
        while listed() || account.lock().unwrap().uploads < 2 {
            sleep(Duration::from_millis(1)).await;
        }
        task.abort();
    }
}

/// The buyer closes the order in its third attempt at the upload, the reinstall or the selection.
#[tokio::test(start_paused = true)]
async fn an_order_closed_during_a_later_attempt_is_disposed_of() {
    for (what, third) in [
        (UPLOAD, 2),
        (REINSTALL, 2),
        // Each attempt after the first one also detaches the image of the one before.
        (SELECT, 3),
    ] {
        let c = closing(Some(call(what, third)), None).await;
        let done = c.follow(HOUR).await;
        assert_eq!(c.chain.snapshot.lock().unwrap().results.len(), 1);
        let done = done.unwrap_or_else(|| panic!("{what:?}: never disposed of"));
        assert!(done < PROMPT, "{what:?}: {done:?}");
    }
}

/// A refusal of any request of the first attempt ends the sandbox order.
#[tokio::test(start_paused = true)]
async fn d4_refuse_each_request_once() {
    let plain = closing(None, None).await;
    let close = plain.close_on_repeat();
    assert!(plain.follow(HOUR).await.is_some());
    close.await.unwrap();
    let calls = plain.calls();
    let first = calls.iter().position(|c| c.ends_with(SELECT.1)).unwrap() + 1;
    for k in 1..=first {
        let c = closing(None, Some((At::Request(k), Fault::Denied))).await;
        let close = c.close_on_repeat();
        assert!(c.follow(HOUR).await.is_some(), "request {k}");
        close.await.unwrap();
        let results = c.chain.snapshot.lock().unwrap().results.clone();
        assert_eq!(results.len(), 1, "request {k}");
        assert_eq!(results[0].code, "provider_rejected_403", "request {k}");
    }
}

/// The close may fall on any request of the attempt, and any one request of the attempt or of the
/// cleanup may get no answer or a refusal.
#[tokio::test(start_paused = true)]
async fn a_close_at_any_request_with_any_one_limited_is_disposed_of() {
    close_at_any_request(Fault::Limited).await;
}

#[tokio::test(start_paused = true)]
async fn a_close_at_any_request_with_any_one_refused_is_disposed_of() {
    close_at_any_request(Fault::Refused).await;
}

#[tokio::test(start_paused = true)]
async fn a_close_at_any_request_with_any_one_lost_is_disposed_of() {
    close_at_any_request(Fault::Gateway { taken: false }).await;
}

#[tokio::test(start_paused = true)]
async fn a_close_at_any_request_with_any_answer_lost_is_disposed_of() {
    close_at_any_request(Fault::Gateway { taken: true }).await;
}

async fn close_at_any_request(fault: Fault) {
    let plain = closing(Some(call(SELECT, 1)), None).await;
    assert!(plain.follow(HOUR).await.is_some());
    let all = plain.calls();
    let selection = all.iter().position(|c| c.ends_with(SELECT.1)).unwrap() + 1;
    for at in 1..=all.len() {
        let closes = At::Request(at.min(selection));
        let c = closing(Some(closes), Some((At::Request(at), fault))).await;
        let done = c.follow(HOUR).await;
        let name = format!("request {at} {}, {fault:?}", all[at - 1]);
        let done = done.unwrap_or_else(|| panic!("{name}: never disposed of"));
        assert!(done < PROMPT, "{name}: {done:?}");
    }
}

/// While the console keeps the server locked nothing is changed or signed; the cleanup goes on as
/// soon as the server is unlocked.
#[tokio::test(start_paused = true)]
async fn a_locked_server_is_left_alone_until_it_is_unlocked() {
    let lock = Duration::from_millis(200);
    // The reinstall and the detachment come first; the selection keeps its lock. `follow` checks that
    // nothing is signed before the server is unlocked and clean.
    let c = closing(Some(call(SELECT, 1)), None).await;
    c.account.lock().unwrap().closing_lock = lock;
    let done = c.follow(HOUR).await.expect("never disposed of");
    assert!(done < lock + PROMPT, "{done:?}");
}

/// The module restarts at any request of an attempt: a closed order leaves nothing and is
/// disposed of, an open one continues after curable failures.
#[tokio::test(start_paused = true)]
async fn a_restart_at_any_request_of_a_closed_order_holds_no_machine() {
    restart_at_any_request(true).await;
}

#[tokio::test(start_paused = true)]
async fn a_restart_at_any_request_of_an_open_order_costs_no_attempt() {
    restart_at_any_request(false).await;
}

async fn restart_at_any_request(close: bool) {
    let plain = closing(Some(call(SELECT, 1)), None).await;
    assert!(plain.follow(HOUR).await.is_some());
    let all = plain.calls();
    let selection = all.iter().position(|c| c.ends_with(SELECT.1)).unwrap() + 1;
    for at in 1..=selection {
        let mut c = closing(close.then_some(At::Request(at)), None).await;
        prime_live(&c.module, &c.chain).await;
        let first = tokio::spawn(c.module.clone().run_orders(c.chain.clone(), chain_inputs()));
        while c.calls().len() < at {
            sleep(Duration::from_millis(1)).await;
        }
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        c.module = module(&c.peer).await;
        c.chain.prime_live.store(false, Ordering::Relaxed);
        let closer = (!close).then(|| c.close_on_repeat());
        let done = c.follow(HOUR).await;
        let name = format!("{} at {at}, closed {close}", all[at - 1]);
        assert!(done.is_some(), "{name}");
        if let Some(closer) = closer {
            closer.await.unwrap();
            let results = c.chain.snapshot.lock().unwrap().results.clone();
            assert!(
                results.iter().filter(|r| r.code != "restarted").count() == 2,
                "{name}"
            );
        }
        assert!(c.account.lock().unwrap().clean(), "{name}");
    }
}

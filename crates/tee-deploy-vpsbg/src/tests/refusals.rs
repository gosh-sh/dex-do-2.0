//! No console request is expected to succeed: every request of a deployment and of a stop fails
//! once in turn, and all of them fail for a while; a local HTTPS console with the state of one
//! account.

use super::harness::*;
use crate::{Console, Inspections, Vpsbg};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tee_miner_provider_api::{
    ConsolePlugin, DeployFailure, DeployProgress, DeployStep, Machine, OrderLabel, Origins,
    PluginError, Session,
};

const LABEL: &str = "abababababababababababababababababababababababababababababababab";

struct Watching;

impl DeployProgress for Watching {
    fn record(&self, _: DeployStep, _: Option<&str>, _: Option<&str>) {}
}

/// What a failing request shows; `taken`: the console carried it out all the same.
#[derive(Clone, Copy, Debug)]
enum Fault {
    Gateway {
        taken: bool,
    },
    Broken {
        taken: bool,
    },
    /// The request stays open: for ever once it is carried out, else until its connection breaks.
    Open {
        taken: bool,
    },
    Cut,
    Limited,
    /// The answer of the API to a request that fails its validation.
    Invalid,
    Refused(u16),
}

const FAULTS: [Fault; 6] = [
    Fault::Gateway { taken: false },
    Fault::Gateway { taken: true },
    Fault::Broken { taken: false },
    Fault::Broken { taken: true },
    Fault::Cut,
    Fault::Limited,
];

#[derive(Default)]
struct Account {
    servers: Vec<Value>,
    images: Vec<Value>,
    bought: usize,
    selections: usize,
    /// How often the machine shows itself off after a selection.
    off: usize,
    /// How many looks a change takes to lock its server, and then to come into effect.
    slow: Option<(usize, usize)>,
    work: Option<(usize, usize, Captured)>,
    seen: usize,
    /// The first failing request, how many fail, and how.
    failing: Option<(usize, usize, Fault)>,
    /// The method and path of the first failing request.
    failed: Option<(String, String)>,
}

impl Account {
    fn with_server() -> Self {
        let mut account = Self::default();
        account.add_server("dedicated-test-target");
        account
    }

    fn add_server(&mut self, hostname: &str) -> Value {
        let mut server = changed(server(0), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
        server["id"] = json!(123 + self.servers.len());
        server["hostname"] = json!(hostname);
        server["state"]["measured_boot"]["kernel_image"] = Value::Null;
        self.servers.push(server.clone());
        server
    }

    fn answer(&mut self, request: &Captured) -> Reply {
        self.seen += 1;
        if self.seen > 1000 {
            // A deployment without an end fails here.
            return Reply::status(403, json!({}));
        }
        match self.failing {
            Some((first, count, fault)) if (first..first + count).contains(&self.seen) => {
                let path = request.target.split('?').next().unwrap().to_owned();
                self.failed
                    .get_or_insert_with(|| (request.method.clone(), path));
                match fault {
                    Fault::Gateway { taken } => {
                        if taken {
                            self.carry_out(request);
                        }
                        Reply::raw(502, b"<html>bad gateway</html>")
                    }
                    Fault::Broken { taken } => {
                        if taken {
                            self.carry_out(request);
                        }
                        Reply::Disconnect
                    }
                    // Nothing shows the answer of a read, so only its connection ends it.
                    Fault::Open { taken: true } if request.method != "GET" => {
                        self.carry_out(request);
                        Reply::Hang
                    }
                    Fault::Open { .. } => Reply::LateDisconnect,
                    Fault::Cut => match self.carry_out(request) {
                        Reply::Http { status, .. } => Reply::raw(status, b"{\"id\":"),
                        _ => unreachable!(),
                    },
                    Fault::Refused(status) => Reply::status(status, json!({})),
                    Fault::Invalid => Reply::status(
                        422,
                        json!({"message":"The selected plan is invalid.",
                            "errors":{"plan":["The selected plan is invalid."]}}),
                    ),
                    Fault::Limited => Reply::Http {
                        status: 429,
                        headers: vec![("Retry-After".into(), "0".into())],
                        body: vec![],
                    },
                }
            }
            _ => self.carry_out(request),
        }
    }

    /// As the console does it: a server takes one change at a time and is locked meanwhile.
    fn carry_out(&mut self, request: &Captured) -> Reply {
        let parts: Vec<_> = request.target.split('/').skip(2).collect();
        match (request.method.as_str(), parts.as_slice(), self.slow) {
            ("POST", ["servers", id, _], Some((idle, locked))) => {
                if self.work.is_some() {
                    return Reply::status(423, json!({}));
                }
                self.work = Some((idle, locked, request.clone()));
                Reply::json(json!({"id":id.parse::<u64>().unwrap()}))
            }
            ("GET", ["servers", _], _) => {
                let mut busy = false;
                match &mut self.work {
                    Some((idle @ 1.., _, _)) => *idle -= 1,
                    Some((_, locked @ 1.., _)) => {
                        *locked -= 1;
                        busy = true;
                    }
                    work => {
                        if let Some((_, _, change)) = work.take() {
                            self.apply(&change);
                        }
                    }
                }
                for server in &mut self.servers {
                    server["locked"] = json!(busy);
                }
                self.apply(request)
            }
            _ => self.apply(request),
        }
    }

    fn apply(&mut self, request: &Captured) -> Reply {
        let path = request.target.split('?').next().unwrap();
        let parts: Vec<_> = path.split('/').skip(2).collect();
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let place = |servers: &[Value], id: &str| {
            let id: u64 = id.parse().unwrap();
            servers
                .iter()
                .position(|server| server["id"] == id)
                .unwrap()
        };
        match (request.method.as_str(), parts.as_slice()) {
            ("GET", ["servers", "plans"]) => {
                Reply::json(json!({"data":[{"key":"vps-test","available":true}]}))
            }
            ("GET", ["servers"]) => Reply::json(json!(self.servers)),
            ("POST", ["servers"]) => {
                self.bought += 1;
                let server = self.add_server(body["name"].as_str().unwrap());
                Reply::status(202, json!({"data":[server]}))
            }
            ("GET", ["servers", id]) => {
                let mut server = self.servers[place(&self.servers, id)].clone();
                if self.selections > 0 && self.off > 0 {
                    self.off -= 1;
                    server["state"]["running"] = json!(false);
                }
                Reply::json(server)
            }
            ("POST", ["servers", id, change]) => {
                let at = place(&self.servers, id);
                let server = &mut self.servers[at];
                match *change {
                    "measured-boot" => {
                        self.selections += 1;
                        let image = match &body["kernel_image_id"] {
                            Value::Null => Value::Null,
                            image => json!({"id":image}),
                        };
                        server["state"]["measured_boot"]["kernel_image"] = image;
                    }
                    "reinstall" => {
                        server["state"]["running"] = json!(true);
                        if let Some(seed) = body["user_data"].as_str() {
                            server["startup_script"] = json!({
                                "exists":true,"type":"cloud_init","bytes":seed.len(),
                                "sha256":hex::encode(Sha256::digest(seed)),
                            });
                        }
                    }
                    "stop" => server["state"]["running"] = json!(false),
                    change => panic!("unexpected change {change}"),
                }
                Reply::json(json!({"id":server["id"]}))
            }
            ("GET", ["measured-boot-images"]) => {
                let mut images = self.images.clone();
                for image in &mut images {
                    image["in_use"] = json!(self.servers.iter().any(|server| {
                        server["state"]["measured_boot"]["kernel_image"]["id"] == image["id"]
                    }));
                }
                Reply::json(json!(images))
            }
            ("POST", ["measured-boot-images"]) => {
                let head = String::from_utf8_lossy(&request.body);
                let name = head.split("filename=\"").nth(1).unwrap();
                let name = name.split('"').next().unwrap();
                let image = json!({"id":456 + self.images.len(),"name":name,"size":UKI.len()});
                self.images.push(image.clone());
                Reply::status(201, image)
            }
            _ => panic!("unexpected request {} {}", request.method, request.target),
        }
    }
}

async fn console(account: Account) -> (Dummy, Arc<Mutex<Account>>) {
    let account = Arc::new(Mutex::new(account));
    let state = account.clone();
    let dummy = Dummy::serving(move |request| state.lock().unwrap().answer(request)).await;
    (dummy, account)
}

async fn deploy(
    (net, session): &(Origins, Session),
    plan: Value,
) -> Result<Machine, DeployFailure> {
    let label = OrderLabel {
        digest: LABEL,
        locator: [0x4d; 40],
        port: 23456,
    };
    let wait = Inspections::ZERO;
    Vpsbg
        .deploy_labeled(net, session, UKI, &plan, label, &Watching, wait)
        .await
}

/// Retry by receipt or discover an unanswered purchase by the order label.
async fn serve(
    existing: bool,
    slow: Option<(usize, usize)>,
    failing: Option<(usize, usize, Fault)>,
) -> Account {
    let mut account = match existing {
        true => Account::with_server(),
        false => Account::default(),
    };
    if existing {
        // A reused machine carries the label of its order.
        account.servers[0]["hostname"] = json!(crate::order_hostname(LABEL).unwrap());
    }
    account.failing = failing;
    account.slow = slow;
    let (dummy, account) = console(account).await;
    let mut plan = if existing {
        json!({"server_id":123})
    } else {
        json!({})
    };
    let case = format!("existing {existing}, {slow:?}, failing {failing:?}");
    let target = dummy.activate().await;
    let mut attempts = 0;
    let machine = loop {
        attempts += 1;
        assert!(attempts <= 2, "{case}: no delivery");
        match deploy(&target, plan.clone()).await {
            Ok(machine) => break machine,
            Err(failure) => {
                // Only a lost purchase or a refusal ends an attempt.
                let failed = account.lock().unwrap().failed.clone().unwrap();
                assert!(
                    failed == ("POST".into(), "/v1/servers".into())
                        || matches!(failing, Some((_, _, Fault::Refused(_)))),
                    "{case}: {failed:?} ended the attempt with {}",
                    failure.error
                );
                if let Some(id) = failure.machine_id {
                    plan = json!({"server_id":id.parse::<u64>().unwrap()});
                } else if failure.step == DeployStep::Order {
                    let (net, session) = &target;
                    let found = loop {
                        match Vpsbg.find(net, session, LABEL).await {
                            Err(error) if error.is_unanswered() => continue,
                            answer => break answer.unwrap(),
                        }
                    };
                    if let Some(id) = found.machine_ids.first() {
                        Vpsbg.check_reuse(net, session, id).await.unwrap();
                        plan = json!({"server_id":id.parse::<u64>().unwrap()});
                    }
                }
            }
        }
    };
    let account = std::mem::take(&mut *account.lock().unwrap());
    let used = &account.servers[0];
    assert_eq!(account.bought, usize::from(!existing), "{case}: bought");
    assert_eq!(machine.machine_id, used["id"].to_string(), "{case}");
    let image = used["state"]["measured_boot"]["kernel_image"]["id"].to_string();
    assert_eq!(machine.image_id, Some(image), "{case}");
    assert!(used["startup_script"].is_object(), "{case}");
    account
}

/// Serves an order of every kind for each fault at each of its requests, on a few threads.
fn serve_each(slow: Option<(usize, usize)>, failing: usize, faults: &[Fault]) {
    let run = |existing, failing| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(matches!(failing, Some((_, _, Fault::Open { .. }))))
            .build()
            .unwrap()
            .block_on(serve(existing, slow, failing))
            .seen
    };
    let mut cases = vec![];
    for existing in [false, true] {
        let requests = run(existing, None);
        assert!(requests >= 7);
        for request in 1..=requests {
            for fault in faults {
                cases.push((existing, (request, failing, *fault)));
            }
        }
    }
    let cases = Mutex::new(cases);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| loop {
                let Some((existing, failing)) = cases.lock().unwrap().pop() else {
                    return;
                };
                run(existing, Some(failing));
            });
        }
    });
}

#[test]
fn each_request_of_a_deployment_may_fail_once() {
    serve_each(None, 1, &FAULTS);
}

/// A change that stays open holds nothing: its effect settles it, else the end of its connection,
/// which also ends an open read. Nothing goes out twice while it is open.
#[test]
fn each_request_of_a_deployment_may_stay_open() {
    for slow in [None, Some((1, 2))] {
        serve_each(slow, 1, &[true, false].map(|taken| Fault::Open { taken }));
    }
}

/// The lock and the effect of a change come late, and any one request fails meanwhile.
#[test]
fn a_late_lock_and_a_late_effect_hold_no_deployment() {
    serve_each(Some((1, 0)), 1, &[Fault::Limited]);
    serve_each(Some((1, 3)), 1, &FAULTS);
}

/// A refusal of a busy server is asked again; any other one ends the attempt.
#[test]
fn each_request_of_a_deployment_may_be_refused_once() {
    for slow in [None, Some((1, 2))] {
        serve_each(slow, 1, &[423, 409, 403, 404].map(Fault::Refused));
    }
}

/// Market D4: an answer that no repetition changes ends the attempt as such, whichever request
/// gets it. An upload is refused as invalid also by a full account, which gets a place later.
#[tokio::test]
async fn each_request_may_get_an_answer_that_ends_the_order() {
    for existing in [false, true] {
        let mut request = 0;
        loop {
            request += 1;
            let mut reached = false;
            for fault in [400, 401, 402, 403, 404]
                .map(Fault::Refused)
                .into_iter()
                .chain([Fault::Invalid])
            {
                let mut account = match existing {
                    true => Account::with_server(),
                    false => Account::default(),
                };
                if existing {
                    account.servers[0]["hostname"] = json!(crate::order_hostname(LABEL).unwrap());
                }
                account.failing = Some((request, 1, fault));
                let (dummy, account) = console(account).await;
                let plan = match existing {
                    true => json!({"server_id":123}),
                    false => json!({}),
                };
                let deployed = deploy(&dummy.activate().await, plan).await;
                let Some((method, path)) = account.lock().unwrap().failed.clone() else {
                    continue;
                };
                reached = true;
                let case = format!("{method} {path}: {fault:?}");
                let error = deployed.err().expect(&case).error;
                match fault {
                    Fault::Refused(status) => {
                        assert!(
                            matches!(error, PluginError::Provider(s) if s == status),
                            "{case}"
                        )
                    }
                    _ if method == "POST" && path == "/v1/measured-boot-images" => {
                        assert!(matches!(error, PluginError::Provider(422)), "{case}")
                    }
                    _ => assert!(error.is_invalid(), "{case}"),
                }
            }
            if !reached {
                break;
            }
        }
        assert!(request > 7);
    }
}

#[test]
fn a_deployment_goes_on_after_a_long_outage() {
    serve_each(
        None,
        25,
        &[
            Fault::Gateway { taken: false },
            Fault::Broken { taken: false },
        ],
    );
}

#[tokio::test]
async fn each_request_of_a_stop_may_fail_once() {
    for (fault, slow) in FAULTS
        .into_iter()
        .flat_map(|f| [(f, None), (f, Some((1, 2)))])
    {
        for failing in 1..=3 {
            let mut account = Account::with_server();
            account.failing = Some((failing, 1, fault));
            account.slow = slow;
            let (dummy, account) = console(account).await;
            let (net, session) = dummy.activate().await;
            let mut console = Console::new(&net, &session).unwrap();
            console.observer = Some(&Watching);
            let stopped = console.stop(SERVER_ID, Inspections::ZERO).await;
            let stops = dummy.methods().iter().filter(|m| *m == "POST").count();
            stopped.unwrap();
            // A stop that never arrived is sent again.
            let missed = failing == 2
                && matches!(
                    fault,
                    Fault::Gateway { taken: false }
                        | Fault::Broken { taken: false }
                        | Fault::Limited
                );
            assert_eq!(stops, 1 + usize::from(missed), "{fault:?} at {failing}");
            let running = &account.lock().unwrap().servers[0]["state"]["running"];
            assert_eq!(running, &json!(false));
        }
    }
}

#[tokio::test]
async fn a_machine_that_switched_itself_off_ends_the_start_at_the_first_look() {
    for off in [1, 2] {
        let mut account = Account::with_server();
        account.servers[0]["hostname"] = json!(crate::order_hostname(LABEL).unwrap());
        account.off = off;
        let (dummy, account) = console(account).await;
        let deployed = deploy(&dummy.activate().await, json!({"server_id":123})).await;
        let failure = deployed.err().unwrap();
        assert_eq!(failure.step, DeployStep::Start);
        assert_eq!(failure.machine_id.as_deref(), Some(SERVER_ID));
        assert_eq!(failure.image_id.as_deref(), Some(IMAGE_ID));
        assert!(failure.error.is_switched_off());
        assert_eq!(account.lock().unwrap().selections, 1);
    }
}

#[tokio::test]
async fn a_reuse_check_without_an_answer_refuses_no_machine() {
    for fault in FAULTS {
        let mut account = Account::with_server();
        account.failing = Some((1, 1, fault));
        let (dummy, _) = console(account).await;
        let (net, session) = dummy.activate().await;
        let checked = Vpsbg.check_reuse(&net, &session, SERVER_ID).await;
        assert!(matches!(checked, Err(PluginError::Timeout)), "{fault:?}");
        Vpsbg.check_reuse(&net, &session, SERVER_ID).await.unwrap();
    }
    let dummy = Dummy::start(vec![Reply::status(404, json!({}))]).await;
    let (net, session) = dummy.activate().await;
    let checked = Vpsbg.check_reuse(&net, &session, SERVER_ID).await;
    assert!(matches!(checked, Err(PluginError::Provider(404))));
}

/// A pinned machine is stopped and its image detached, whichever request fails.
#[cfg(feature = "test-existing-machine")]
#[tokio::test]
async fn each_request_of_a_pinned_stop_may_fail_once() {
    for fault in FAULTS {
        for failing in 1..=5 {
            let mut account = Account::with_server();
            account.servers[0]["state"]["measured_boot"]["kernel_image"] = json!({"id":456});
            account.failing = Some((failing, 1, fault));
            let (dummy, account) = console(account).await;
            let net = dummy.origins();
            let mut profile = profile();
            profile.params = json!({"plan":{"server_id":123}});
            let token = zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec());
            let (session, _) = Vpsbg.activate(&net, &profile, token).await.unwrap();
            let mut console = Console::new(&net, &session).unwrap();
            console.observer = Some(&Watching);
            let stopped = console.stop(SERVER_ID, Inspections::ZERO).await;
            stopped.unwrap();
            let state = &account.lock().unwrap().servers[0]["state"];
            assert_eq!(state["running"], json!(false));
            assert!(state["measured_boot"]["kernel_image"].is_null());
        }
    }
}

/// The console leaves a machine that is off as it is when an image is selected.
#[tokio::test]
async fn the_next_attempt_starts_a_sandbox_that_switched_itself_off() {
    let mut account = Account::with_server();
    account.servers[0]["hostname"] = json!(crate::order_hostname(LABEL).unwrap());
    let (dummy, account) = console(account).await;
    let target = dummy.activate().await;
    let plan = json!({"server_id":123});
    assert!(deploy(&target, plan.clone()).await.unwrap().running);

    account.lock().unwrap().servers[0]["state"]["running"] = json!(false);
    let again = deploy(&target, plan).await;
    assert!(again.is_ok(), "{}", again.err().unwrap().error);
    let account = account.lock().unwrap();
    assert_eq!(account.servers[0]["state"]["running"], json!(true));
    assert_eq!(account.selections, 2);
}

#[tokio::test]
async fn an_unanswered_purchase_leaves_discovery_to_the_next_attempt() {
    for taken in [true, false] {
        let (dummy, account) = console(Account {
            failing: Some((3, 1, Fault::Gateway { taken })),
            ..Account::default()
        })
        .await;
        let target = dummy.activate().await;
        let failure = deploy(&target, json!({})).await.err().unwrap();
        assert_eq!(failure.step, DeployStep::Order);
        assert!(failure.error.is_unanswered());
        assert_eq!(account.lock().unwrap().seen, 3);
        let (net, session) = &target;
        let found = Vpsbg.find(net, session, LABEL).await.unwrap();
        let plan = if taken {
            assert_eq!(found.machine_ids, ["123"]);
            Vpsbg.check_reuse(net, session, "123").await.unwrap();
            json!({"server_id":123})
        } else {
            assert!(found.machine_ids.is_empty());
            json!({})
        };
        deploy(&target, plan).await.unwrap();
        assert_eq!(account.lock().unwrap().bought, 1);
    }
}

#[tokio::test]
async fn reuse_reads_provisioning_status_by_number() {
    for status in ["failed", "processing"] {
        let mut account = Account::with_server();
        account.servers[0]["status"] = json!(status);
        if status == "processing" {
            account.servers[0]["state"] = Value::Null;
        }
        let (dummy, _) = console(account).await;
        let (net, session) = dummy.activate().await;
        let result = Vpsbg.check_reuse(&net, &session, "123").await;
        assert_eq!(dummy.requests()[0].target, "/v1/servers/123");
        if status == "processing" {
            assert!(matches!(result, Err(PluginError::Timeout)));
        } else {
            assert!(matches!(result, Err(PluginError::Transport(_))));
        }
    }
}

#[tokio::test]
async fn the_worker_gets_the_pause_even_when_reuse_returns_timeout() {
    use std::time::Duration;
    let dummy = Dummy::start(vec![Reply::Http {
        status: 429,
        headers: vec![("Retry-After".into(), "7".into())],
        body: vec![],
    }])
    .await;
    let (net, session) = dummy.activate().await;
    crate::with_retry_after(async {
        let checked = Vpsbg.check_reuse(&net, &session, SERVER_ID).await;
        assert!(matches!(checked, Err(PluginError::Timeout)));
        let after = crate::take_retry_after();
        assert!(after > Duration::from_secs(6) && after <= Duration::from_secs(7));
        assert_eq!(crate::take_retry_after(), Duration::ZERO);
    })
    .await;
}

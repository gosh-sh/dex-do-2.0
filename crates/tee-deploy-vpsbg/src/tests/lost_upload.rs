//! Uploads that the console does not answer, and an account without a free image slot:
//! a local HTTPS console with the state of one account.

use super::harness::*;
use crate::{Inspections, Vpsbg};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tee_miner_provider_api::{
    ConsolePlugin, DeployFailure, DeployProgress, DeployStep, Machine, OrderLabel, Origins,
    PluginError, Session,
};

/// The images that this console double stores.
const SLOTS: usize = 5;

/// The ended orders, known only after so many questions for them.
struct Orders(Vec<String>, AtomicUsize);

impl DeployProgress for Orders {
    fn reclaimable_order_labels(&self) -> Option<Vec<String>> {
        let early = |left: usize| left.checked_sub(1);
        match self
            .1
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, early)
        {
            Ok(_) => Some(vec![]),
            Err(_) => Some(self.0.clone()),
        }
    }
    fn record(&self, _: DeployStep, _: Option<&str>, _: Option<&str>) {}
}

struct Account {
    /// Whether an upload to the full account gets no answer; otherwise status 422.
    full_hangs: bool,
    /// The answer to an upload that is listed only from the next listing on; 0 is no answer.
    late: Option<u16>,
    arriving: Vec<Value>,
    /// The listings that do not show a late upload yet.
    unseen: usize,
    images: Vec<Value>,
    next: u64,
    selected: BTreeMap<String, Value>,
    /// The launch data that the console shows of each server.
    seeds: BTreeMap<String, Value>,
}

fn image(id: u64, name: &str) -> Value {
    json!({"id":id,"name":name,"size":UKI.len()})
}

fn name(label: char) -> String {
    format!("o{}", label.to_string().repeat(19))
}

impl Account {
    /// Servers 123 and 124 run the images 1 and 2; image 13 is of nobody known.
    fn new(unused: &[(u64, char)]) -> Self {
        let mut images = vec![
            image(1, &name('1')),
            image(2, &name('c')),
            image(13, "foreign"),
        ];
        images.extend(unused.iter().map(|(id, label)| image(*id, &name(*label))));
        Self {
            full_hangs: true,
            late: None,
            arriving: vec![],
            unseen: 0,
            images,
            next: 101,
            selected: [("123".into(), json!(1)), ("124".into(), json!(2))].into(),
            seeds: BTreeMap::new(),
        }
    }

    fn answer(&mut self, request: &Captured) -> Reply {
        let path = request.target.split('?').next().unwrap();
        let parts: Vec<_> = path.split('/').skip(2).collect();
        match (request.method.as_str(), parts.as_slice()) {
            ("GET", ["servers", id]) => {
                let mut server = changed(server(0), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
                server["id"] = json!(id.parse::<u64>().unwrap());
                // A machine that is not pinned carries the label of its order.
                server["hostname"] = json!(crate::order_hostname(&"e".repeat(64)).unwrap());
                server["state"]["measured_boot"]["kernel_image"] = match &self.selected[*id] {
                    Value::Null => Value::Null,
                    image => json!({"id":image}),
                };
                if let Some(seed) = self.seeds.get(*id) {
                    server["startup_script"] = seed.clone();
                }
                Reply::json(server)
            }
            ("POST", ["servers", id, change]) => {
                let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
                if let Some(seed) = body["user_data"].as_str() {
                    let seed = json!({"exists":true,"type":"cloud_init","bytes":seed.len(),
                        "sha256":hex::encode(Sha256::digest(seed))});
                    self.seeds.insert((*id).to_owned(), seed);
                }
                if *change == "measured-boot" {
                    let selected = body["kernel_image_id"].clone();
                    self.selected.insert((*id).to_owned(), selected);
                }
                Reply::json(json!({"id":id.parse::<u64>().unwrap()}))
            }
            ("GET", ["measured-boot-images"]) => {
                if !self.arriving.is_empty() {
                    match self.unseen {
                        0 => self.images.append(&mut self.arriving),
                        _ => self.unseen -= 1,
                    }
                }
                let mut images = self.images.clone();
                for image in &mut images {
                    let used = self.selected.values().any(|id| *id == image["id"]);
                    image["in_use"] = json!(used);
                }
                Reply::json(json!(images))
            }
            ("DELETE", ["measured-boot-images", id]) => {
                let id = json!(id.parse::<u64>().unwrap());
                assert!(!self.selected.values().any(|used| *used == id));
                let before = self.images.len();
                self.images.retain(|image| image["id"] != id);
                Reply::raw(if self.images.len() < before { 204 } else { 404 }, b"")
            }
            ("POST", ["measured-boot-images"]) => {
                assert_image_multipart(request, None);
                if self.images.len() >= SLOTS {
                    return if self.full_hangs {
                        Reply::Hang
                    } else {
                        Reply::status(422, json!({}))
                    };
                }
                let head = String::from_utf8_lossy(&request.body);
                let name = head.split("filename=\"").nth(1).unwrap();
                let id = self.next;
                self.next += 1;
                let stored = image(id, name.split('"').next().unwrap());
                match self.late {
                    Some(status) => {
                        self.arriving.push(stored);
                        match status {
                            0 => Reply::Hang,
                            status => Reply::status(status, json!({})),
                        }
                    }
                    None => {
                        self.images.push(stored.clone());
                        Reply::status(201, stored)
                    }
                }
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

/// The default plan names `server` only in test builds; a release refuses such a profile.
async fn session(dummy: &Dummy, server: u64) -> (Origins, Session) {
    let net = dummy.origins();
    let mut profile = profile();
    if cfg!(feature = "test-existing-machine") {
        profile.params = json!({"plan":{"server_id":server}});
    }
    let token = zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec());
    let (session, _) = Vpsbg.activate(&net, &profile, token).await.unwrap();
    (net, session)
}

/// Deploys the order `label` while the orders `closed` are completed.
async fn deploy(
    target: &(Origins, Session),
    label: char,
    closed: &[char],
) -> Result<Machine, DeployFailure> {
    deploy_after(target, label, closed, 0).await
}

/// As `deploy`, with the orders `closed` known as such only after `early` questions.
async fn deploy_after(
    (net, session): &(Origins, Session),
    label: char,
    closed: &[char],
    early: usize,
) -> Result<Machine, DeployFailure> {
    let of = |label: &char| label.to_string().repeat(64);
    let label = OrderLabel {
        digest: &of(&label),
        locator: [0x4d; 40],
        port: 23456,
    };
    // Without a pinned server the module names the existing one, here always 123.
    let plan = if cfg!(feature = "test-existing-machine") {
        json!({})
    } else {
        json!({"server_id":123})
    };
    let orders = Orders(closed.iter().map(of).collect(), AtomicUsize::new(early));
    Vpsbg
        .deploy_labeled(net, session, UKI, &plan, label, &orders, Inspections::ZERO)
        .await
}

fn sent(dummy: &Dummy, method: &str) -> Vec<String> {
    let images = "/v1/measured-boot-images";
    dummy
        .requests()
        .into_iter()
        .filter(|request| request.method == method && request.target.starts_with(images))
        .map(|request| request.target[images.len()..].to_owned())
        .collect()
}

#[cfg(feature = "test-existing-machine")]
#[tokio::test]
async fn an_ended_order_gives_its_place_before_an_upload() {
    let (dummy, account) = console(Account::new(&[(11, 'a'), (12, 'd')])).await;
    let target = session(&dummy, 123).await;
    // The image of 'c' is in use, that of 'd' belongs to an open order.
    let machine = deploy(&target, 'e', &['a', 'c']).await.unwrap();
    assert_eq!(sent(&dummy, "DELETE"), ["/11"]);
    assert_eq!(sent(&dummy, "POST").len(), 1);
    let account = account.lock().unwrap();
    let stored: Vec<_> = account.images.iter().map(|image| &image["id"]).collect();
    assert_eq!(stored, [1, 2, 13, 12, 101]);
    assert_eq!(account.images[4]["name"], name('e'));
    assert_eq!(machine.image_id.as_deref(), Some("101"));
}

#[tokio::test]
async fn an_upload_that_arrives_after_its_limit_is_taken_and_not_sent_again() {
    // No answer at all, and the answer of a gateway that gave up.
    for status in [0, 504] {
        let mut full = Account::new(&[]);
        full.late = Some(status);
        // The same name with another size is not this upload.
        let mut other = image(500, &name('e'));
        other["size"] = json!(UKI.len() - 1);
        full.images.push(other);
        let (dummy, account) = console(full).await;
        let target = session(&dummy, 123).await;
        let machine = deploy(&target, 'e', &['c']).await.unwrap();
        assert_eq!(machine.image_id.as_deref(), Some("101"));
        assert_eq!(sent(&dummy, "POST").len(), 1);
        assert!(sent(&dummy, "DELETE").is_empty());
        assert_eq!(account.lock().unwrap().selected["123"], 101);
    }
}

#[tokio::test]
async fn a_refused_upload_to_a_full_account_ends_the_attempt_with_its_own_error() {
    let mut full = Account::new(&[(11, 'a'), (12, 'd')]);
    full.full_hangs = false;
    let (dummy, account) = console(full).await;
    let target = session(&dummy, 123).await;
    let failure = deploy(&target, 'e', &['c']).await.err().unwrap();
    assert!(matches!(failure.error, PluginError::Provider(422)));
    assert_eq!(failure.step, DeployStep::Upload);
    assert_eq!(failure.machine_id.as_deref(), Some("123"));
    assert_eq!(failure.image_id, None);
    assert_eq!(sent(&dummy, "POST").len(), 1);
    assert!(sent(&dummy, "DELETE").is_empty());
    assert_eq!(account.lock().unwrap().images.len(), SLOTS);
}

/// An upload that is neither answered nor shown is sent again, and takes the place that an
/// order leaves which ends meanwhile.
#[tokio::test]
async fn an_upload_that_never_arrived_is_sent_again() {
    let (dummy, account) = console(Account::new(&[(11, 'a'), (12, 'd')])).await;
    let target = session(&dummy, 123).await;
    let machine = deploy_after(&target, 'e', &['a'], 2).await.unwrap();
    assert_eq!(machine.image_id.as_deref(), Some("101"));
    assert_eq!(sent(&dummy, "DELETE"), ["/11"]);
    assert_eq!(sent(&dummy, "POST").len(), 3);
    assert_eq!(account.lock().unwrap().images.len(), SLOTS);
}

/// The console shows an upload only after it was sent again: one image is used, the other one
/// is deleted.
#[tokio::test]
async fn an_upload_that_arrived_twice_leaves_one_image() {
    let mut slow = Account::new(&[]);
    slow.late = Some(504);
    slow.unseen = 1;
    let (dummy, account) = console(slow).await;
    let target = session(&dummy, 123).await;
    let machine = deploy(&target, 'e', &[]).await.unwrap();
    assert_eq!(sent(&dummy, "POST").len(), 2);
    assert_eq!(machine.image_id.as_deref(), Some("102"));
    assert_eq!(sent(&dummy, "DELETE"), ["/101"]);
    let account = account.lock().unwrap();
    assert!(!account.images.iter().any(|image| image["id"] == 101));
}

#[cfg(feature = "test-existing-machine")]
#[tokio::test]
async fn two_providers_of_one_full_account_each_free_and_use_their_own_slot() {
    for full_hangs in [true, false] {
        // Labels of no other test: the uploads of one process protect their names.
        let mut full = Account::new(&[(11, '7'), (12, '8')]);
        full.full_hangs = full_hangs;
        let (dummy, account) = console(full).await;
        let first = session(&dummy, 123).await;
        let second = session(&dummy, 124).await;
        let closed = ['7', '8'];
        let (one, two) = tokio::join!(deploy(&first, 'e', &closed), deploy(&second, 'f', &closed));
        assert_eq!(one.unwrap().machine_id, "123");
        assert_eq!(two.unwrap().machine_id, "124");
        // Both providers may ask for the same deletion; the second finds nothing to delete.
        let deleted = std::collections::BTreeSet::from_iter(sent(&dummy, "DELETE"));
        assert_eq!(deleted, ["/11", "/12"].map(String::from).into());
        assert_eq!(sent(&dummy, "POST").len(), 2);
        assert_eq!(account.lock().unwrap().images.len(), SLOTS);
    }
}

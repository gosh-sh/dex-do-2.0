//! The measured guest's module bootstrap from the original native executions.

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_records::{
    crypto::sha256, sbc3, Artifacts, BootKey, DaughterManifest, HostingProfile, Launch,
    NetworkRelease, Placement, Profile, ProfileEntry, Record, ReferralPolicy, Route, Source, Terms,
    A64,
};
use sandbox_supervisor::{
    bootstrap::{initialize, snp_collateral, Inputs},
    chain::Events,
    image::{self, Host, Machine},
    release::Loaded,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};
use tee_miner_verifier::{Collateral, SnpCollateral};
use tee_seller::{
    avm_events::{Event, EventField},
    daughter_chain::{code_store, verifier},
    method_id,
    sandbox::{self, Closed as SandboxClosed, Purchase},
};

mod block_manager;
use tee_seller_client::Failure;

#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;
#[path = "bootstrap/native.rs"]
mod native;

const GOSH: [u8; 32] = [1; 32];
const VECTOR: sbc3::Vector = sbc3::Vector::fresh([2; sbc3::VECTOR_LEN]);
const OPERATOR: [u8; 32] = [3; 32];
const RELEASE: [u8; 32] = [4; 32];
const PROFILE: Profile = Profile {
    vcpu: 2,
    ram_mib: 1024,
    disk_mib: 64,
};
/// The smallest machine of that profile.
const MACHINE: Machine = Machine {
    vcpu: 2,
    memory_mib: 1024 + 64,
};
const LOADED: Loaded<'static> = Loaded {
    rootfs: b"rootfs",
    runsc: b"runsc",
    enforcement: b"enforcement",
};

fn selector(order: u64) -> [u8; 40] {
    let mut bytes = [0; 40];
    bytes[..32].copy_from_slice(&OPERATOR);
    bytes[32..].copy_from_slice(&order.to_be_bytes());
    bytes
}

#[derive(Default)]
struct History(BTreeMap<A64, Vec<Event>>, Lag);

/// A Block Manager behind the chain: the first reads of the account do not have its rows from the
/// given one on.
#[derive(Default)]
struct Lag {
    of: Option<(A64, usize)>,
    reads: AtomicUsize,
}

impl History {
    /// W3: the newest registration of a module of the operator, with the key `module`.
    fn register(&mut self, release: &NetworkRelease, module: &[u8; 32]) {
        let nitro = verifier(release, "nitro").unwrap();
        let wallet = sbc3::wallet(&GOSH, &VECTOR, &fx::module_id(module)).unwrap();
        let [verified, authority, active] =
            fx::module_registered(&nitro, &OPERATOR, &wallet, module, &[20; 32]);
        self.0.entry(nitro).or_default().push(verified);
        self.0
            .entry(wallet)
            .or_default()
            .extend([authority, active]);
    }
}

fn module_key() -> [u8; 32] {
    SigningKey::from_bytes(&[21; 32]).verifying_key().to_bytes()
}

#[async_trait]
impl Events for History {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> Result<(Vec<Event>, Option<String>), String> {
        let behind = self.1.of.filter(|(lagging, _)| lagging == account);
        let behind = behind.filter(|_| self.1.reads.fetch_add(1, Ordering::SeqCst) < 100);
        let rows = self
            .0
            .get(account)
            .into_iter()
            .flatten()
            .take(behind.map_or(usize::MAX, |(_, rows)| rows))
            .filter(|event| name.is_none_or(|name| event.event_name == name))
            .cloned()
            .collect();
        Ok(fx::after(rows, after))
    }

    async fn newest_block_time(&self) -> Result<u64, String> {
        Ok(1_100)
    }
}

fn opening(release: &NetworkRelease) -> DaughterManifest {
    DaughterManifest {
        network_release_sha256: release.sha256(),
        release_id: RELEASE,
        launch: Launch::Uki {
            image_sha256: [5; 32],
            measurements: b"{}".to_vec(),
            vlek_miner_release: None,
        },
        service_binding: release.service_binding(),
        source: Source {
            snapshot_hash: [6; 32],
            build_inputs_sha256: [7; 32],
        },
        build_evidence_sha256: [7; 32],
        profiles: vec![ProfileEntry {
            profile: PROFILE,
            artifacts: Artifacts {
                rootfs_sha256: sha256(LOADED.rootfs),
                runsc_sha256: sha256(LOADED.runsc),
                enforcement_sha256: sha256(LOADED.enforcement),
            },
        }],
        hosting_profiles: vec![HostingProfile {
            provider_id: "vpsbg".into(),
            route: Route::Module,
            platform: "snp".into(),
            launch: "uki".into(),
            adapter_release_id: [8; 32],
            artifact_release_ids: vec![RELEASE],
            api_manifest_sha256: [9; 32],
        }],
    }
}

struct Fixture {
    release: NetworkRelease,
    manifest: DaughterManifest,
    host: Host,
    history: History,
}

impl Fixture {
    fn new() -> Self {
        let release = NetworkRelease {
            network: GOSH,
            market_package_vector: VECTOR,
            service_package: [10; 32],
            order_package: [11; 32],

            order_selected_code_id: [12; 32],
            order_code_hash: [13; 32],
            order_descriptor_hash: [14; 32],
        };
        let manifest = opening(&release);
        let hosting = manifest.hosting_profiles[0].sha256();
        let seller = SigningKey::from_bytes(&[15; 32]);
        let seller_id = fx::module_id(&seller.verifying_key().to_bytes());
        let seller_wallet = release.seller_wallet(&seller_id).unwrap();
        let terms = Terms {
            customer_pubkey: SigningKey::from_bytes(&[16; 32]).verifying_key().to_bytes(),
            profile: PROFILE,
            seconds: 300,
            price_per_second: 10,
            access_key: SigningKey::from_bytes(&[17; 32]).verifying_key().to_bytes(),
            byop: false,
            seller_wallet,
            inference: None,
            referral_policy: ReferralPolicy { covered: false },
        };

        let first_wallet = sbc3::wallet(&GOSH, &VECTOR, &seller_id).unwrap();
        let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
        let mut history = History::default();
        history.0.insert(
            seller_wallet,
            vec![fx::authority(
                &seller_wallet,
                &seller.verifying_key().to_bytes(),
            )],
        );
        for at in [1u8, 2] {
            let ordering = seller_id;
            let ordering_wallet = sbc3::wallet(&GOSH, &VECTOR, &ordering).unwrap();
            let (lease, created) = fx::sandbox_order(&release, &terms, &[at; 32], at);
            let mut created = created.to_vec();
            created.extend(fx::funded(&release, &lease, &terms, &terms.customer_pubkey));
            let verified = sandbox::verify(&created, &release).unwrap();
            let authority = created.pop().unwrap();
            history.0.insert(verified.payer, vec![authority]);
            history.0.insert(lease, created);
            let purchase = Purchase {
                operator: OPERATOR,
                order: at.into(),
                provider: 6,
                provider_name: "vpsbg".into(),
                hosting_profile_sha256: hosting,
                tenant_sha256: [19; 32],
                release_id: RELEASE,
                module_release_id: [20; 32],
                module_generation: 3,
                price: 42,
            };
            let (order, call) = sandbox::daughter_order(
                &release, &verified, &purchase, &seller, &seller_id, 1, &ordering,
            )
            .unwrap();
            let paid = fx::event(
                &oc,
                "deploy.order",
                &[
                    fx::data("name", b"vpsbg"),
                    fx::num("order", order.order.order),
                    ("price".into(), "u128", order.order.price.to_string()),
                    fx::num("provider", 6),
                    fx::data("release_id", &RELEASE),
                    fx::data("wallet", &ordering_wallet),
                ],
                at,
            );
            let ordered = fx::daughter_ordered(
                &seller.verifying_key().to_bytes(),
                &oc,
                &ordering_wallet,
                order.order.order,
                &call.body,
                at,
            );
            let orders = history.0.entry(oc).or_default();
            orders.extend([paid, ordered]);
        }
        history.register(&release, &module_key());
        let k3 = code_store(&release).unwrap();
        let admitted = admission(&k3, &manifest, &release, None);
        history.0.insert(k3, vec![admitted]);
        let host = Host {
            placement: Placement::Module {
                module_operator: OPERATOR,
                order: 1,
                ordering_wallet: first_wallet,
                provider: 6,
                hosting_profile_sha256: hosting,
            },
            endpoint: sandbox_records::canon::Origin("8.8.8.8".parse().unwrap(), 23456),
            key: BootKey::MachineIdSha256(sha256(b"10001")),
            profile: PROFILE,
            parent_pubkey: None,
            collateral: vec![serde_json::to_vec(&snp_opening()).unwrap()],
        };
        Self {
            release,
            manifest,
            host,
            history,
        }
    }
}

/// K3 `add_daughter` of `manifest` with its openings.
fn admission(
    k3: &A64,
    manifest: &DaughterManifest,
    release: &NetworkRelease,
    vlek: Option<[u8; 32]>,
) -> Event {
    let mut admission = fx::daughter_admitted(k3, &RELEASE, &manifest.sha256(), "snp", vlek);
    let mut body = json!({
        "manifest": serde_json::from_slice::<Value>(&manifest.to_canonical()).unwrap(),
        "manifest_sha256": hex::encode(manifest.sha256()),
        "network_release": serde_json::from_slice::<Value>(&release.to_canonical()).unwrap(),
        "platform": "snp",
        "release_id": hex::encode(RELEASE),
    });
    if let Some(miner) = vlek {
        body["vlek_miner_release"] = json!(hex::encode(miner));
    }
    let body = serde_json::to_vec(&body).unwrap();
    fx::numbered(&mut admission, "tee.daughter_release.body", &body, &[]);
    admission
}

fn snp_opening() -> Collateral {
    Collateral::Snp(SnpCollateral {
        ark_der: vec![1],
        intermediate_der: vec![2],
        vek_der: vec![3],
        crls_der: vec![vec![4]],
    })
}

fn runtime(directory: &Path, locator: Option<[u8; 40]>) {
    if let Some(locator) = locator {
        fs::write(directory.join(image::R2_LOCATOR), locator).unwrap();
    }
    fs::write(directory.join(image::PUBLIC_IP), "8.8.8.8").unwrap();
    fs::write(directory.join(image::PORT), "23456").unwrap();
    fs::write(directory.join(image::MACHINE_ID), "10001").unwrap();
}

async fn start(
    f: &Fixture,
    locator: Option<[u8; 40]>,
    observed: &Machine,
    loaded: &Loaded<'_>,
) -> Result<Inputs, String> {
    let directory = tempfile::tempdir().unwrap();
    runtime(directory.path(), locator);
    let config = directory.path().join("etc");
    fs::create_dir(&config).unwrap();
    let result = initialize(
        &f.history,
        (&GOSH, &VECTOR),
        directory.path(),
        &config,
        observed,
        loaded,
        async || Ok(snp_opening()),
    )
    .await;
    if let Ok(inputs) = &result {
        let boot = fs::read(directory.path().join("boot-input.json")).unwrap();
        assert_eq!(Host::parse(&boot).unwrap(), inputs.host);
        assert_eq!(
            fs::read(config.join("network-release.json")).unwrap(),
            inputs.release.to_canonical()
        );
        assert_eq!(
            fs::read(config.join("daughter-manifest.json")).unwrap(),
            inputs.manifest.to_canonical()
        );
    }
    result
}

/// The machine does not start, but waits for what the Block Manager may show later.
async fn waiting(f: &Fixture) {
    let day = std::time::Duration::from_secs(86_400);
    let started = tokio::time::timeout(day, start(f, Some(selector(1)), &MACHINE, &LOADED));
    assert!(started.await.is_err(), "it still waits");
}

#[tokio::test]
async fn bootstrap_selects_the_real_order_and_opens_k3_before_delivery() {
    let f = Fixture::new();
    let opened = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .unwrap();
    assert_eq!(opened.release, f.release);
    assert_eq!(opened.manifest, f.manifest);
    assert_eq!(opened.host, f.host);
    assert_eq!(opened.artifacts, f.manifest.profiles[0].artifacts);
}

/// Interfaces §4: before the listener answers, the known keys are those of the customer, of the
/// ordering wallet and of the operator's newest registered module; without one there is no start.
#[tokio::test(start_paused = true)]
async fn the_known_keys_come_from_the_original_order_and_the_registered_module() {
    let key = |seed| {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    };
    let mut f = Fixture::new();
    f.history.register(&f.release, &key(22));
    let opened = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .unwrap();
    assert_eq!(opened.known, [key(17), key(15)]);
    assert_eq!(opened.module, Some((OPERATOR, key(22))));
    f.history.0.remove(&verifier(&f.release, "nitro").unwrap());
    waiting(&f).await;
}

/// M 3.1: a request that the network refuses for the moment, or whose connection breaks, says
/// nothing about the rental. Each read of the start is repeated, and the machine starts.
#[tokio::test]
async fn one_unanswered_request_at_any_read_of_the_start_does_not_end_the_machine() {
    use block_manager::{network, Refusal};
    let f = Fixture::new();
    let rows: Vec<_> = f.history.0.values().flatten().cloned().collect();
    let begin = async |refuse| {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        runtime(path, Some(selector(1)));
        let (events, state) = network(rows.clone(), 1_100, refuse).await;
        let started = initialize(
            &events,
            (&GOSH, &VECTOR),
            path,
            path,
            &MACHINE,
            &LOADED,
            async || Ok(snp_opening()),
        )
        .await
        .map(|inputs| inputs.host);
        let requests = state.lock().unwrap().requests;
        (started, requests)
    };
    let (started, requests) = begin(None).await;
    assert_eq!(started.as_ref(), Ok(&f.host));
    let refusals = [
        Refusal::Status(502),
        Refusal::Status(429),
        Refusal::BrokenConnection,
        // The chain link does not repeat this one itself: the read fails, as after 15 s of others.
        Refusal::Status(500),
    ];
    let cases = refusals
        .into_iter()
        .flat_map(|refusal| (0..requests).map(move |at| (at, refusal)));
    let begin = &begin;
    let runs = cases.map(|case| async move { (case, begin(Some(case)).await.0) });
    for (case, started) in futures_util::future::join_all(runs).await {
        assert_eq!(started.as_ref(), Ok(&f.host), "{case:?}");
    }
}

/// GOSH Sandbox S3: a request of the running daughter without an answer decides nothing: its next
/// reading has the rental, pending and then closed.
#[tokio::test]
async fn the_daughter_reads_its_rental_again_after_any_request_without_an_answer() {
    use block_manager::{network, Refusal};
    use sandbox_client::lifecycle::Lifecycle;
    let f = Fixture::new();
    let (lease, closed) = closed_rental(&f);
    let begin = async |refuse| {
        let rows = f.history.0.values().flatten().cloned().collect();
        let (events, state) = network(rows, 1_100, refuse).await;
        let id = f.manifest.release_id;
        let chain = sandbox_supervisor::chain::ProvedChain::new(f.release, id, events);
        let mut seen = Vec::new();
        for _ in 0..4 {
            match chain.lifecycle(&lease).await {
                None => {}
                Some((_, Lifecycle::Pending, _)) => {
                    seen.push("pending");
                    if seen.len() == 1 {
                        state.lock().unwrap().rows.push(closed.clone());
                    }
                }
                Some((_, Lifecycle::Closed { .. }, _)) => seen.push("closed"),
                Some(_) => seen.push("active"),
            }
        }
        seen.dedup();
        let requests = state.lock().unwrap().requests;
        (seen, requests)
    };
    let (seen, requests) = begin(None).await;
    assert_eq!(seen, ["pending", "closed"]);
    let begin = &begin;
    let refusals = [
        Refusal::Status(429),
        Refusal::Status(500),
        Refusal::Status(502),
        Refusal::BrokenConnection,
    ];
    let runs = refusals.into_iter().flat_map(|refusal| {
        (0..requests)
            .map(move |at| async move { ((at, refusal), begin(Some((at, refusal))).await.0) })
    });
    for (case, seen) in futures_util::future::join_all(runs).await {
        assert_eq!(seen, ["pending", "closed"], "{case:?}");
    }
}

/// The rental of order 1 and its close.
fn closed_rental(f: &Fixture) -> (A64, Event) {
    let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
    let lease = native::lease(&f.history.0[&oc][1]);
    let terms = f.history.0[&lease][1].fields.clone();
    let rent = terms.iter().find(|f| f.name == "rent").unwrap();
    let rent = rent.value.as_ref().unwrap().parse().unwrap();
    let bill = SandboxClosed {
        closed_at: 1_101,
        rent_refund: rent,
        refund: rent,
        ..Default::default()
    };
    let closed = fx::sandbox_closed(&lease, &bill, 0x7f);
    (lease, closed)
}

/// The end of the first request to AMD.
enum First {
    Fails(Failure),
    /// Its answer comes after the pauses of several reads of the rental.
    Slow,
    Silent,
}

/// P2: AMD that is busy, fails or breaks the connection is asked again, as long as the rental waits
/// for its delivery; a definite refusal ends the machine at once. The rental is read on while AMD
/// gives no answer.
#[tokio::test]
async fn an_unanswered_collateral_request_is_repeated_only_while_the_rental_is_pending() {
    let f = Fixture::new();
    let rows: Vec<_> = f.history.0.values().flatten().cloned().collect();
    let (_, closed) = closed_rental(&f);
    // The chain has the row `late` from the first request on.
    let begin = async |first: First, late: Option<Event>| {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        runtime(path, Some(selector(1)));
        let (events, state) = block_manager::network(rows.clone(), 1_100, None).await;
        let asked = AtomicUsize::new(0);
        let started = initialize(
            &events,
            (&GOSH, &VECTOR),
            path,
            path,
            &MACHINE,
            &LOADED,
            async || {
                if asked.fetch_add(1, Ordering::SeqCst) > 0 {
                    if matches!(first, First::Slow) {
                        std::future::pending::<()>().await;
                    }
                    return Ok(snp_opening());
                }
                state.lock().unwrap().rows.extend(late.clone());
                match &first {
                    First::Fails(failure) => return Err(failure.clone()),
                    First::Slow => tokio::time::sleep(std::time::Duration::from_secs(4)).await,
                    First::Silent => std::future::pending().await,
                }
                Ok(snp_opening())
            },
        )
        .await
        .map(|inputs| inputs.host);
        (started, asked.into_inner())
    };
    let busy = || First::Fails(Failure::Transient("AMD answered 429".into()));
    assert_eq!(begin(busy(), None).await, (Ok(f.host.clone()), 2));
    // A late first answer still counts even when the later requests stay open.
    let (slow, asked) = begin(First::Slow, None).await;
    assert_eq!(slow, Ok(f.host.clone()));
    assert!(asked > 1);
    assert_eq!(begin(First::Silent, None).await, (Ok(f.host.clone()), 2));
    let refused = First::Fails(Failure::Final("AMD answered 404".into()));
    assert_eq!(
        begin(refused, None).await,
        (Err("AMD answered 404".into()), 1)
    );
    let ended = "the original Sandbox order is no longer pending";
    for first in [busy(), First::Silent] {
        let started = begin(first, Some(closed.clone())).await;
        assert_eq!(started, (Err(ended.into()), 1));
    }
}

#[tokio::test]
async fn two_native_orders_use_the_same_measured_artifact_without_a_host_order() {
    let f = Fixture::new();
    let first = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .unwrap();
    let second = start(&f, Some(selector(2)), &MACHINE, &LOADED)
        .await
        .unwrap();
    assert_eq!(first.manifest, second.manifest);
    assert_eq!(first.artifacts, second.artifacts);
    assert_eq!(first.host, f.host);
    let Placement::Module {
        order,
        ordering_wallet,
        ..
    } = second.host.placement
    else {
        panic!("module placement");
    };
    assert_eq!(order, 2);
    assert_ne!(
        second.host.placement, first.host.placement,
        "the second native order determines its own placement"
    );
    assert_eq!(
        ordering_wallet,
        sbc3::wallet(
            &GOSH,
            &VECTOR,
            &fx::module_id(&SigningKey::from_bytes(&[15; 32]).verifying_key().to_bytes())
        )
        .unwrap()
    );
    assert_eq!(second.host.profile, PROFILE);
}

#[tokio::test]
async fn bootstrap_refuses_two_indistinguishable_orders_without_a_selector() {
    let f = Fixture::new();
    let error = start(&f, None, &MACHINE, &LOADED).await.err().unwrap();
    assert_eq!(error, "missing original R2 locator or direct VLEK inputs");
}

/// Security Protocol S2: a direct daughter starts only while its designated miner release admits
/// the cloud of its placement and is not retired.
#[tokio::test]
async fn a_direct_daughter_needs_its_cloud_in_the_admission_of_the_designated_miner_release() {
    const MINER: [u8; 32] = [0x72; 32];
    const CLOUD: &str = "cloud-a";
    let mut f = Fixture::new();
    let Launch::Uki {
        vlek_miner_release, ..
    } = &mut f.manifest.launch
    else {
        unreachable!()
    };
    *vlek_miner_release = Some(MINER);
    f.manifest.hosting_profiles[0].route = Route::DirectVlek {
        csp_id: CLOUD.into(),
        vlek_miner_release: MINER,
    };
    f.host.placement = Placement::Vlek {
        csp_id: CLOUD.into(),
        allocation_id: b"machine-1".to_vec(),
        hosting_profile_sha256: f.manifest.hosting_profiles[0].sha256(),
    };
    f.host.key = BootKey::AssignmentPubkey([0x44; 32]);
    f.host.parent_pubkey = Some([0x45; 32]);
    let k3 = code_store(&f.release).unwrap();
    let daughter = admission(&k3, &f.manifest, &f.release, Some(MINER));
    let named = |clouds: &[&str]| fx::miner_release(&k3, &MINER, clouds);
    let refused = Some("the designated miner release is not admitted on this cloud".to_owned());
    for (admissions, retire_at, error) in [
        (vec![named(&[CLOUD])], None, None),
        (
            vec![named(&["cloud-b"]), named(&["cloud-b", CLOUD])],
            None,
            None,
        ),
        (vec![named(&[CLOUD])], Some(1_101), None),
        (vec![], None, refused.clone()),
        (
            vec![named(&[CLOUD]), named(&["cloud-b"])],
            None,
            refused.clone(),
        ),
        (vec![named(&[CLOUD])], Some(1_100), refused.clone()),
    ] {
        let mut rows = vec![daughter.clone()];
        rows.extend(admissions);
        rows.extend(retire_at.map(|at| fx::miner_retiring(&k3, &MINER, at)));
        f.history.0.insert(k3, rows);
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("etc");
        fs::create_dir(&config).unwrap();
        let input = directory.path().join("boot-input.json");
        fs::write(input, f.host.to_canonical()).unwrap();
        let manifest = config.join("daughter-manifest.json");
        fs::write(manifest, f.manifest.to_canonical()).unwrap();
        let started = initialize(
            &f.history,
            (&GOSH, &VECTOR),
            directory.path(),
            &config,
            &MACHINE,
            &LOADED,
            async || unreachable!("the direct route has its collateral"),
        )
        .await;
        // Interfaces §4: on this route the parent is the seller'''s wallet of the boot input.
        if let Ok(inputs) = &started {
            assert_eq!(inputs.known, [[0x45; 32]]);
            // Interfaces §2: the port is the one that the parent chose.
            assert_eq!(inputs.host.endpoint, f.host.endpoint);
            assert_eq!(inputs.host.endpoint.1, 23456);
        }
        assert_eq!(started.err(), error);
    }
}

#[tokio::test]
async fn bootstrap_refuses_a_mismatched_k3_opening() {
    let mut f = Fixture::new();
    let k3 = code_store(&f.release).unwrap();
    let admitted = &mut f.history.0.get_mut(&k3).unwrap()[0];
    const BODY: &str = "tee.daughter_release.body";
    let mut body: Value = serde_json::from_slice(&admitted.joined(BODY).unwrap()).unwrap();
    body["network_release"]["order_code_hash"] = json!(hex::encode([0; 32]));
    admitted.parts.clear();
    fx::numbered(admitted, BODY, &serde_json::to_vec(&body).unwrap(), &[]);
    let error = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "invalid K3 release openings");
}

/// M 3.1: a Block Manager that is behind the chain does not show the paid order, the release or the
/// rental yet. The machine asks again until it does, and starts.
#[tokio::test(start_paused = true)]
async fn a_fact_that_is_not_visible_yet_is_waited_for() {
    let mut f = Fixture::new();
    let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
    let accounts: Vec<A64> = f.history.0.keys().copied().collect();
    let mut waited = 0;
    for account in accounts {
        // The order contract shows the two events of order 1 before those of order 2.
        let rows = if account == oc { 0..=2 } else { 0..=0 };
        for rows in rows {
            for order in [1, 2] {
                f.history.1 = Lag {
                    of: Some((account, rows)),
                    ..Lag::default()
                };
                let started = start(&f, Some(selector(order)), &MACHINE, &LOADED).await;
                assert_eq!(started.map(|_| ()), Ok(()), "{rows} rows, order {order}");
                waited += usize::from(f.history.1.reads.load(Ordering::SeqCst) > 100);
            }
        }
    }
    // Every case of the order contract but one, both of the code contract, each rental's own, and both
    // of the verifier and of the wallet of the registered module.
    assert_eq!(waited, 5 + 2 + 2 + 2 + 2 + 2);
}

/// X14: the locator is only discovery data: without the paid order that it names nothing starts.
#[tokio::test(start_paused = true)]
async fn a_selector_that_names_no_event_starts_nothing() {
    let f = Fixture::new();
    let mut foreign = selector(1);
    foreign[0] ^= 1;
    for locator in [selector(3), foreign] {
        let day = std::time::Duration::from_secs(86_400);
        let started = tokio::time::timeout(day, start(&f, Some(locator), &MACHINE, &LOADED));
        assert!(started.await.is_err(), "it still waits");
    }
}

/// A report that the host does not give now says nothing about the rental.
#[tokio::test]
async fn a_report_that_the_host_does_not_give_now_is_asked_for_again() {
    struct Busy;
    #[async_trait]
    impl tee_miner::Attestor for Busy {
        async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
            Err("snp attestation unavailable".into())
        }
    }
    let vendor = tee_seller_client::ChipVendor::new().unwrap();
    let failure = snp_collateral(&Busy, &vendor).await.err();
    let busy = Failure::Transient("snp attestation unavailable".into());
    assert_eq!(failure, Some(busy));
}

#[tokio::test]
async fn bootstrap_refuses_two_matching_r2_events() {
    let mut f = Fixture::new();
    let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
    let orders = f.history.0.get_mut(&oc).unwrap();
    orders.push(orders[1].clone());
    let error = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "multiple original R2 events match the selector");
}

#[tokio::test]
async fn bootstrap_refuses_a_different_authenticated_order_init() {
    let mut f = Fixture::new();
    let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
    let orders = &f.history.0[&oc];
    let address = |index: usize| native::lease(&orders[index]);
    let forged = f.history.0[&address(3)].clone();
    let mut rows = f.history.0[&address(1)].clone();
    // Keep the principal payment on the selected lease and swap only the deployment.
    rows[0] = forged[0].clone();
    f.history.0.insert(address(1), rows);
    let error = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "invalid original Sandbox order");
}

#[tokio::test]
async fn bootstrap_checks_loaded_files_against_the_r2_profile_from_k3() {
    let f = Fixture::new();
    let swapped = Loaded {
        runsc: b"different runsc",
        ..LOADED
    };
    let error = start(&f, Some(selector(1)), &MACHINE, &swapped)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "an artifact differs from the manifest");
}

#[tokio::test]
async fn refuses_a_malformed_locator() {
    let f = Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join(image::R2_LOCATOR), b"truncated").unwrap();
    let err = initialize(
        &f.history,
        (&GOSH, &VECTOR),
        directory.path(),
        directory.path(),
        &MACHINE,
        &LOADED,
        async || panic!("invalid selector never requests collateral"),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err, "invalid original R2 locator length");
}

#[tokio::test]
async fn the_actual_guest_resources_must_cover_the_native_terms() {
    let f = Fixture::new();
    // One vCPU too few, then the RAM and the workspace quota each fit but not together.
    for (meminfo, vcpu, has) in [
        ("MemAvailable: 2097152 kB", 1, "1 vCPU and 2048 MiB"),
        ("MemAvailable: 1113088 kB", 2, "2 vCPU and 1087 MiB"),
    ] {
        let observed = image::observed(meminfo, vcpu).unwrap();
        assert_eq!(
            start(&f, Some(selector(1)), &observed, &LOADED)
                .await
                .err()
                .unwrap(),
            format!(
                "the measured SNP guest cannot run the selected profile: it has {has} of free \
                 memory, the profile takes 2 vCPU, 1024 MiB of RAM and 64 MiB of workspace"
            )
        );
    }
}

#[tokio::test]
async fn bootstrap_needs_the_actual_allocation_openings_and_typed_collateral() {
    let f = Fixture::new();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    runtime(path, Some(selector(1)));
    fs::write(path.join(image::MACHINE_ID), "bad-console-id").unwrap();
    let input = |directory| {
        initialize(
            &f.history,
            (&GOSH, &VECTOR),
            directory,
            directory,
            &MACHINE,
            &LOADED,
            async || Ok(Collateral::Nitro(tee_miner_verifier::NitroCollateral {})),
        )
    };
    assert_eq!(
        input(path).await.err().unwrap(),
        "invalid VPSBG console server number opening"
    );
    fs::write(path.join(image::MACHINE_ID), "10001").unwrap();
    fs::write(path.join(image::PUBLIC_IP), "invalid").unwrap();
    assert_eq!(
        input(path).await.err().unwrap(),
        "invalid NoCloud public endpoint observation"
    );
    fs::write(path.join(image::PUBLIC_IP), "8.8.8.8").unwrap();
    fs::write(path.join(image::PORT), "65536").unwrap();
    assert_eq!(
        input(path).await.err().unwrap(),
        "invalid NoCloud port observation"
    );
    fs::write(path.join(image::PORT), "23456").unwrap();
    assert_eq!(
        input(path).await.err().unwrap(),
        "the SNP boot requires a typed SNP collateral opening"
    );
}

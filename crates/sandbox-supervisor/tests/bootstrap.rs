//! The measured guest's module bootstrap from the original native executions.

use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use sandbox_records::{
    crypto::{blake3, sha256},
    sbc3, Artifacts, BootKey, DaughterManifest, HostingProfile, Launch, NetworkRelease, OrderInit,
    Placement, Profile, ProfileEntry, Record, ReferralPolicy, Route, Source, Terms, A64,
};
use sandbox_supervisor::{
    bootstrap::{initialize, Inputs},
    chain::Events,
    image::{self, Host, Machine},
    release::Loaded,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};
use tee_miner_verifier::{Collateral, SnpCollateral};
use tee_seller::{
    daughter_chain::code_store,
    method_id,
    sandbox::{self, Purchase},
};

#[path = "../../../tests/sandbox/daughter_chain_events.rs"]
mod fx;

const GOSH: [u8; 32] = [1; 32];
const VECTOR: sbc3::Vector = [2; sbc3::VECTOR_LEN];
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
struct History(BTreeMap<A64, Vec<fx::Proved>>);

#[async_trait]
impl Events for History {
    async fn events(&self, account: &A64, name: Option<&str>) -> Result<Vec<fx::Proved>, String> {
        Ok(self
            .0
            .get(account)
            .into_iter()
            .flatten()
            .filter(|(event, _)| name.is_none_or(|name| event.event_name == name))
            .cloned()
            .collect())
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

fn buyer_order(
    release: &NetworkRelease,
    terms: &Terms,
    nonce: [u8; 32],
    at: u8,
) -> (A64, fx::Proved) {
    let init = OrderInit {
        network: GOSH,
        market_package_vector: VECTOR,
        terms: terms.clone(),
    }
    .to_canonical();
    let hash = blake3(&init);
    let salt = sbc3::order_salt(&nonce);
    let owner = terms.customer_pubkey;
    let address = sbc3::order_address(&release.order_package, &owner, &nonce, &hash);
    let mut body = b"ACDP\0\0\0\0".to_vec();
    for field in [
        release.order_selected_code_id,
        release.order_package,
        release.order_code_hash,
        release.order_descriptor_hash,
        owner,
        hash,
        [0; 32],
        [0; 32],
    ] {
        body.extend_from_slice(&field);
    }
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(salt.len() as u16).to_le_bytes());
    body.extend_from_slice(&(init.len() as u32).to_le_bytes());
    body.extend_from_slice(&[0; 16]);
    body.extend_from_slice(&salt);
    body.extend_from_slice(&init);
    let mut created = fx::event(
        &address,
        sandbox::ORDER_CREATED,
        &[
            ("rent".into(), "u128", terms.rent().unwrap().to_string()),
            fx::data("terms_sha256", &terms.sha256()),
        ],
        at,
    );
    created.topics.push(hex::encode(release.order_package));
    let mut deploy = fx::internal(&address, &address, "", body);
    deploy.source = None;
    deploy.signer = Some(owner);
    deploy.method_id = 0;
    deploy.deploy = true;
    (address, (created, deploy))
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
            sponsor: [0; 64],
            order_selected_code_id: [12; 32],
            order_code_hash: [13; 32],
            order_descriptor_hash: [14; 32],
        };
        let manifest = opening(&release);
        let hosting = manifest.hosting_profiles[0].sha256();
        let seller = SigningKey::from_bytes(&[15; 32]);
        let seller_wallet = release
            .seller_wallet(&seller.verifying_key().to_bytes())
            .unwrap();
        let terms = Terms {
            customer_pubkey: SigningKey::from_bytes(&[16; 32]).verifying_key().to_bytes(),
            profile: PROFILE,
            minutes: 5,
            price_per_minute: 10,
            access_key: SigningKey::from_bytes(&[17; 32]).verifying_key().to_bytes(),
            byop: false,
            seller_wallet,
            inference: None,
            referral_policy: ReferralPolicy { covered: false },
        };
        let ordering_key = |order| {
            SigningKey::from_bytes(&[0x20 + order; 32])
                .verifying_key()
                .to_bytes()
        };
        let first_wallet = sbc3::wallet(&GOSH, &VECTOR, &ordering_key(1)).unwrap();
        let oc = sbc3::operator_order(&GOSH, &VECTOR, &OPERATOR).unwrap();
        let mut history = History::default();
        for at in [1u8, 2] {
            let ordering = ordering_key(at);
            let ordering_wallet = sbc3::wallet(&GOSH, &VECTOR, &ordering).unwrap();
            let (lease, (event, deploy)) = buyer_order(&release, &terms, [at; 32], at);
            let verified = sandbox::verify(&event, &deploy, &release).unwrap();
            history.0.insert(lease, vec![(event, deploy)]);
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
            let (order, call) =
                sandbox::daughter_order(&release, &verified, &purchase, &seller, &ordering)
                    .unwrap();
            let paid = fx::event(
                &oc,
                "deploy.order",
                &[
                    fx::data("name", b"vpsbg"),
                    fx::num("order", order.order),
                    ("price".into(), "u128", order.price.to_string()),
                    fx::num("provider", 6),
                    fx::data("release_id", &RELEASE),
                    fx::data("wallet", &ordering_wallet),
                ],
                at,
            );
            let ordered = fx::event(
                &oc,
                "deploy.daughter.ordered",
                &[
                    fx::num("module_generation", 3),
                    fx::data("module_release_id", &order.module_release_id),
                    fx::num("order", order.order),
                    fx::num("provider", 6),
                    fx::data("release_id", &RELEASE),
                    fx::data("service", &order.service),
                    fx::data("wallet", &ordering_wallet),
                ],
                at,
            );
            let inbound = fx::internal(
                &ordering_wallet,
                &oc,
                "miner.order.order",
                fx::abi(&call.body),
            );
            history
                .0
                .entry(oc)
                .or_default()
                .extend([(paid, inbound.clone()), (ordered, inbound)]);
        }
        let k3 = code_store(&release).unwrap();
        let mut admission = fx::daughter_admitted(&k3, &RELEASE, &manifest.sha256(), "snp", None);
        let body = json!({
            "release_id": hex::encode(RELEASE),
            "platform": "snp",
            "manifest_sha256": hex::encode(manifest.sha256()),
            "manifest": serde_json::from_slice::<Value>(&manifest.to_canonical()).unwrap(),
            "network_release": serde_json::from_slice::<Value>(&release.to_canonical()).unwrap(),
        });
        admission.1 = fx::internal(
            &[GOSH, GOSH].concat().try_into().unwrap(),
            &k3,
            "code_store.add_daughter",
            fx::abi(&body),
        );
        history.0.insert(k3, vec![admission]);
        let host = Host {
            placement: Placement::Module {
                module_operator: OPERATOR,
                order: 1,
                ordering_wallet: first_wallet,
                provider: 6,
                hosting_profile_sha256: hosting,
            },
            endpoint: sandbox_records::canon::Origin("8.8.8.8".parse().unwrap()),
            key: BootKey::MachineIdSha256(sha256(b"10001")),
            profile: PROFILE,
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
            &SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes()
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

#[tokio::test]
async fn bootstrap_refuses_a_mismatched_k3_opening() {
    let mut f = Fixture::new();
    let k3 = code_store(&f.release).unwrap();
    let inbound = &mut f.history.0.get_mut(&k3).unwrap()[0].1;
    let mut body: Value = serde_json::from_slice(&inbound.body[4..]).unwrap();
    body["network_release"]["order_code_hash"] = json!(hex::encode([0; 32]));
    inbound.body = fx::abi(&body);
    let error = start(&f, Some(selector(1)), &MACHINE, &LOADED)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "invalid K3 release openings");
}

#[tokio::test]
async fn bootstrap_refuses_a_selector_that_names_no_event() {
    let f = Fixture::new();
    let error = start(&f, Some(selector(3)), &MACHINE, &LOADED)
        .await
        .err()
        .unwrap();
    assert_eq!(error, "no original R2 matches the locator");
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
    let address = |index: usize| {
        let body = &orders[index].1.body;
        let value: Value = serde_json::from_slice(&body[4..]).unwrap();
        tee_seller::daughter_chain::bytes::<64>(value["lease"].as_str().unwrap()).unwrap()
    };
    let swapped = f.history.0[&address(3)].clone();
    f.history.0.insert(address(1), swapped);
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
async fn refuses_a_foreign_operator_and_a_malformed_locator() {
    let f = Fixture::new();
    let mut wrong = selector(1);
    wrong[0] ^= 1;
    assert_eq!(
        start(&f, Some(wrong), &MACHINE, &LOADED)
            .await
            .err()
            .unwrap(),
        "no original R2 matches the locator"
    );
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
    for (meminfo, vcpu) in [
        ("MemAvailable: 2097152 kB", 1),
        ("MemAvailable: 1113088 kB", 2),
    ] {
        let observed = image::observed(meminfo, vcpu).unwrap();
        assert_eq!(
            start(&f, Some(selector(1)), &observed, &LOADED)
                .await
                .err()
                .unwrap(),
            "the measured SNP guest cannot run the selected profile"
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
    assert_eq!(
        input(path).await.err().unwrap(),
        "the SNP boot requires a typed SNP collateral opening"
    );
}

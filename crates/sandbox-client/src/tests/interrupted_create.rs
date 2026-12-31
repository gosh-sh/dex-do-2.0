//! GOSH Sandbox §2: the network link of the customer pays no order twice.

use super::*;
use crate::sandbox::Network;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tee_seller::{
    k1,
    network::{BookArtifacts, NetworkChain},
};
use zeroize::Zeroizing;

#[path = "../../tests/block_manager/mod.rs"]
#[allow(dead_code)]
mod block_manager;
use block_manager::{settings, state, state_with_data};

/// `event` and its parts as the rows from `at` on of a Block Manager.
fn rows(at: usize, event: &Event) -> Vec<Value> {
    let each = std::iter::once(event).chain(&event.parts).enumerate();
    each.map(|(part, event)| {
        let mut row = json!(event);
        row["chain_order"] = json!(format!("{:010}", at + part));
        row
    })
    .collect()
}

struct Nowhere;
#[async_trait::async_trait]
impl Connector for Nowhere {
    async fn open(&self, _: &Origin, _: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        Err(Error::Invalid)
    }
}

/// §2: "never a second rental principal": the customer stops `create` after its payment, while one
/// server gives an error for the order's address and the other one answers late, and calls it again:
/// the late answer from before the payment pays nothing, wherever the first call was stopped.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_create_that_is_called_again_pays_once() {
    // The stand-in for the AVM SDK writes the name of each command beside its key file.
    let dir = tempfile::tempdir().unwrap();
    let sdk = dir.path().join("sdk");
    let script = "#!/bin/sh\nfor key; do :; done\necho \"$1\" >>\"${key%/*}/calls\"\n\
                  echo '{\"outcome\":{\"status\":\"consumed\"}}'\n";
    std::fs::write(&sdk, script).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&sdk, mode).unwrap();
    let mut rounds = tokio::task::JoinSet::new();
    for round in 0..16 {
        rounds.spawn(payments_of_an_interrupted_create(sdk.clone(), round));
    }
    while let Some(payments) = rounds.join_next().await {
        assert_eq!(payments.unwrap(), 1);
    }
}

/// The address and the state of the customer's Wallet, which has executed nothing.
fn customer(release: &NetworkRelease) -> (A64, Vec<u8>) {
    use tee_market_api::{
        wallet_account::{multisig_wallet, MultisigAuthority, WalletAccount},
        Address, Encode,
    };
    let wallet_state = tee_market_api::WalletState {
        shared: tee_market_api::k1::shared_from_init(
            &release.network,
            release.market_package_vector.as_ref(),
        )
        .unwrap(),
        key: tee_market_api::wallet_account::multisig_identity(
            tee_market_api::Address([0x99; 64]),
            &[7; 32],
            false,
        ),
        nonce: 0,
        registration: None,
        machine: None,
        proven_hw: None,
        module: None,
        boosts_at: 0,
        boosts_portions: [0; 3],
        boosts_epoch: 0,
        boosts_offers: 0,
        boosts_deals: 0,
        boosts_counts_due: false,
        boosts_purchase_receipts: 0,
        pending_deployment: None,
        paid_deployment: None,
        migrate_boosts: false,
    };

    let owner = Address([0x99; 64]);
    let address = multisig_wallet(&wallet_state.shared, owner, &[7; 32], false).0;
    let operational_key = public(WALLET);
    let data = WalletAccount::MultisigWallet(
        Box::new(wallet_state),
        MultisigAuthority {
            owner,
            deployment_nonce: [7; 32],
            operational_key,
            registration_current: false,
            key_generation: 1,
            module_current: false,
        },
    )
    .to_bytes();
    (address, data)
}

/// The key of the order and the file with the key of the Wallet.
fn keys(dir: &std::path::Path) -> (Zeroizing<Vec<u8>>, PathBuf) {
    let signer = dir.join("signer");
    std::fs::write(&signer, hex::encode([WALLET; 32])).unwrap();
    let order = Zeroizing::new(hex::encode([CUSTOMER; 32]).into_bytes());
    (order, signer)
}

/// The approval before the payment needs the order's code, here in `dir`, and the daughter release
/// that names it: the release, its manifest, the files of the code and the rows of the approval.
fn approved(dir: &std::path::Path) -> (NetworkRelease, Vec<u8>, BookArtifacts, Vec<Value>) {
    let file = |name: &str| {
        let path = dir.join(name);
        std::fs::write(&path, name).unwrap();
        path
    };
    let artifacts = BookArtifacts {
        wasm: file("order.wasm"),
        acab: file("order.acab"),
        descriptor: file("order.descriptor"),
    };
    let (code, descriptor) = crate::sandbox::order_code(&artifacts).unwrap();
    let order = tee_market_api::k1::selected_code(&[0x97; 32], &code, &descriptor);
    let release = NetworkRelease {
        order_package: order.package_id,
        order_selected_code_id: order.selected_code_id,
        order_code_hash: code,
        order_descriptor_hash: descriptor,
        ..release()
    };
    let mut manifest = sandbox_records::DaughterManifest::from_canonical(&manifest()).unwrap();
    manifest.network_release_sha256 = release.sha256();
    manifest.service_binding = release.service_binding();
    let manifest = manifest.to_canonical();
    let opening = sha256(&manifest);
    let approval = [
        fx::daughter_admitted(&k3(), &RELEASE_ID, &opening, "snp", Some(MINER)),
        fx::miner_release(&k3(), &MINER, &[synthetic::CSP_ID]),
        initial_selection(),
    ];
    let approval = approval.iter().enumerate();
    let approval: Vec<_> = approval
        .flat_map(|(at, e)| rows(100 * (at + 1), e))
        .collect();
    (release, manifest, artifacts, approval)
}

/// The program of the customer in `dir`, whose two Block Managers give the state of the platform's
/// verifier if it is `known`, and these answers for every account but the Wallet and that one.
async fn customer_client(
    sdk: PathBuf,
    dir: &std::path::Path,
    known: bool,
    [first, second]: [&block_manager::Account; 2],
) -> Client<Network> {
    let (release, manifest, artifacts, approval) = approved(dir);
    let there = || Arc::new(AtomicBool::new(true));
    let (address, data) = customer(&release);
    let packages = release.market_package_vector.as_ref().try_into().unwrap();
    let packages = k1::PackageIds::fresh(packages);
    assert_eq!(address, customer_wallet());
    let verifier = k1::verifier(&packages, &release.network, "snp").unwrap();
    let mut accounts = vec![(address, [7; 32], data)];
    if known {
        accounts.push((verifier, pinned_wasm().1, Vec::new()));
    }
    let managers = [
        block_manager::with_accounts(
            accounts.clone(),
            approval.clone(),
            json!([]),
            there(),
            first.clone(),
        )
        .await,
        block_manager::with_accounts(accounts, approval, json!([]), there(), second.clone()).await,
    ];
    let mut settings = settings(managers, sdk, dir.into());
    settings.gosh = release.network;
    settings.packages = packages;
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    let (order_key, signer) = keys(dir);
    Client {
        chain: Network::new(chain, signer, customer_wallet(), order_key, artifacts),
        release,
        connector: Arc::new(Nowhere),
        trust: BTreeMap::from([("snp".to_owned(), trust())]),
        nitro_verifier_wasms: Vec::new(),
        manifests: vec![manifest],
        proved: Default::default(),
    }
}

async fn payments_of_an_interrupted_create(sdk: PathBuf, round: u8) -> usize {
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    let payments = || {
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
        calls.lines().filter(|call| *call == "network-call").count()
    };

    let absent = json!({"code": "account_not_found"});
    let first = Arc::new(Mutex::new((Duration::ZERO, 404, absent.clone())));
    let second = Arc::new(Mutex::new((Duration::from_secs(1), 404, absent)));
    let client = customer_client(sdk, dir.path(), true, [&first, &second]).await;
    let (request, access) = (request(), key(ACCESS));
    let order = prepare(&client.release, &request).unwrap();
    let stop = async {
        while payments() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        *first.lock().unwrap() = (Duration::ZERO, 500, json!({"code": "internal"}));
        tokio::time::sleep(Duration::from_millis(200 + 5 * u64::from(round))).await;
    };
    tokio::select! {
        ended = client.create(&request, &access) => panic!("{:?}", ended.err()),
        () = stop => {}
    }
    // The answer to the last read comes, and then the payment is there.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let (status, body) = state(order.address, order.principal, false);
    for server in [&first, &second] {
        *server.lock().unwrap() = (Duration::ZERO, status, body.clone());
    }
    let again = client.create(&request, &access);
    let _ = tokio::time::timeout(Duration::from_secs(1), again).await;
    payments()
}

/// M K4, 3.1: a failed read of the state of the platform's verifier decides nothing: `create` ends
/// with an error that the customer repeats, before any payment.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_of_the_verifier_state_refuses_no_release() {
    let sdk = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    // The order is not there; each later read, that of the verifier, is refused.
    let absent = json!({"code": "account_not_found", "then": [429, {"code": "busy"}]});
    let answer = || Arc::new(Mutex::new((Duration::ZERO, 404, absent.clone())));
    let (first, second) = (answer(), answer());
    let sdk = takes_all(sdk.path());
    let client = customer_client(sdk, dir.path(), false, [&first, &second]).await;
    let created = client.create(&request(), &key(ACCESS)).await.map(drop);
    assert!(matches!(created, Err(Error::Transport(_))), "{created:?}");
}

/// The stand-in for the AVM SDK in `dir`: it takes each message.
fn takes_all(dir: &std::path::Path) -> PathBuf {
    let sdk = dir.join("sdk");
    let taken = json!({"outcome":{"status":"consumed"}});
    std::fs::write(&sdk, format!("#!/bin/sh\necho '{taken}'\n")).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&sdk, mode).unwrap();
    sdk
}

/// A new program of the customer in `dir`, for an order with the events `there`: the node takes
/// each message of the Wallet, which executes none of them, and all of them are past their end.
async fn nothing_runs(sdk: PathBuf, dir: &std::path::Path, there: &[Event]) -> Client<Network> {
    let release = release();
    let (address, data) = customer(&release);
    let (status, mut wallet) = state_with_data(address, u128::MAX / 2, true, &data);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let later = now.unwrap() + Duration::from_secs(tee_seller::expire_at(0) + 60);
    wallet["state_timestamp"] = json!(later.as_millis() as u64);
    let account = Arc::new(Mutex::new((Duration::ZERO, status, wallet)));
    let there = there.iter().enumerate();
    let there: Vec<_> = there.flat_map(|(at, e)| rows(100 * (at + 1), e)).collect();
    let up = || Arc::new(AtomicBool::new(true));
    let managers = [
        block_manager::block_manager(there.clone(), json!([]), up(), account.clone()).await,
        block_manager::block_manager(there, json!([]), up(), account).await,
    ];
    let mut settings = settings(managers, sdk, dir.into());
    settings.gosh = release.network;
    settings.packages = tee_seller::k1::PackageIds::fresh(
        release.market_package_vector.as_ref().try_into().unwrap(),
    );
    let (order_key, signer) = keys(dir);
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    let artifacts = block_manager::artifacts();
    Client {
        chain: Network::new(chain, signer, address, order_key, artifacts),
        release,
        connector: Arc::new(Nowhere),
        trust: BTreeMap::from([("snp".to_owned(), trust())]),
        nitro_verifier_wasms: Vec::new(),
        manifests: Vec::new(),
        proved: Default::default(),
    }
}

/// P19: a close that a node took and the Wallet never executed is over at its end, also for a new
/// program: the customer closes again instead of paying for the rental that goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_close_that_never_ran_is_known_after_its_end() {
    let sdk = tempfile::tempdir().unwrap();
    let sdk = (takes_all(sdk.path()), sdk);
    let order = prepared();
    for events in [2, 3] {
        let dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let client = nothing_runs(sdk.0.clone(), dir.path(), &created(&order)[..events]).await;
        let closed = tokio::time::timeout(Duration::from_secs(20), client.kill(&order)).await;
        let closed = closed.expect("the close waits without an end");
        assert!(matches!(closed, Err(Error::Transport(_))), "{closed:?}");
    }
}

/// A node that takes each message, but whose answer leaves its outcome open: only the chain shows it.
/// `run` gets the destination, the signer and the body of the message.
fn node(run: impl Fn([u8; 64], [u8; 32], &[u8]) + Send + 'static) -> String {
    use base64::Engine as _;
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let mut stream = BufReader::new(stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
                let line = line.trim().to_ascii_lowercase();
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            if let Ok(rows) = serde_json::from_slice::<Value>(&body) {
                let engine = base64::engine::general_purpose::STANDARD;
                let message = engine.decode(rows[0]["body"].as_str().unwrap()).unwrap();
                run(
                    message[48..112].try_into().unwrap(),
                    message[112..144].try_into().unwrap(),
                    &message[192..message.len() - 64],
                );
            }
            let error = json!({"code":"INTERNAL","message":"no outcome"});
            let open = json!({"result":null,"error":error}).to_string();
            let stream = stream.get_mut();
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", open.len());
            let _ = stream.write_all((head + &open).as_bytes());
        }
    });
    url
}

/// §2: the order's own key signs its deployment and the Wallet only pays, with a key of its own:
/// from the first run to the close, and for an order whose money an earlier run left at its address
/// without a deployment, which pays no second principal.
#[tokio::test(flavor = "multi_thread")]
async fn an_order_with_its_own_key_is_paid_by_a_wallet_with_another() {
    assert_ne!(public(CUSTOMER), public(WALLET));
    for left in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (release, manifest, artifacts, approval) = approved(dir.path());
        let (request, access) = (request(), key(ACCESS));
        let order = prepare(&release, &request).unwrap();
        let (wallet, data) = customer(&release);
        let mut events = created(&order);
        for field in &mut events[0].fields {
            match field.name.as_str() {
                "package" => field.value = Some(hex::encode(release.order_package)),
                "selected_code" => {
                    field.value = Some(hex::encode(release.order_selected_code_id));
                }
                _ => {}
            }
        }
        let closed = fx::sandbox_closed(&order.address, &world().bill(false), 0x45);
        let table = Arc::new(Mutex::new(approval));
        let of_order = {
            let (status, body) = match left {
                false => (404, json!({"code": "account_not_found"})),
                true => state(order.address, order.reserve(), false),
            };
            Arc::new(Mutex::new((Duration::ZERO, status, body)))
        };
        let sent = Arc::new(Mutex::new(Vec::new()));
        let url = {
            let (table, of_order, sent) = (table.clone(), of_order.clone(), sent.clone());
            let (address, reserve) = (order.address, order.reserve());
            node(move |to, signer, body| {
                let calls = |method: &str| {
                    let id = tee_seller::method_id(method).to_le_bytes();
                    to == wallet && body[8..].windows(id.len()).any(|bytes| bytes == id)
                };
                let (name, code, new) = if to == address {
                    ("deploy", true, &events[..2])
                } else if calls("sandbox.fund") {
                    ("rent", true, &events[2..3])
                } else if calls("sandbox.close") {
                    ("close", true, std::slice::from_ref(&closed))
                } else {
                    ("principal", false, &[][..])
                };
                sent.lock().unwrap().push((name, signer));
                let mut table = table.lock().unwrap();
                for event in new {
                    let at = 100 * (table.len() + 10);
                    table.extend(rows(at, event));
                }
                let (status, body) = state(address, reserve, code);
                *of_order.lock().unwrap() = (Duration::ZERO, status, body);
            })
        };
        let client = async || {
            let up = || Arc::new(AtomicBool::new(true));
            let packages = release.market_package_vector.as_ref().try_into().unwrap();
            let packages = k1::PackageIds::fresh(packages);
            let verifier = k1::verifier(&packages, &release.network, "snp").unwrap();
            let accounts = || {
                vec![
                    (wallet, [7; 32], data.clone()),
                    (verifier, pinned_wasm().1, Vec::new()),
                ]
            };
            let double = || {
                let (table, account) = (table.clone(), of_order.clone());
                block_manager::growing(accounts(), table, json!([]), up(), account)
            };
            let managers = [double().await, double().await];
            let mut settings = settings(managers, "missing".into(), dir.path().into());
            settings.nodes = vec![url.clone()];
            settings.gosh = release.network;
            settings.packages = packages;
            let chain = NetworkChain::client(settings, &[], &[]).unwrap();
            let (order_key, signer) = keys(dir.path());
            Client {
                chain: Network::new(chain, signer, wallet, order_key, artifacts.clone()),
                release,
                connector: Arc::new(Nowhere),
                trust: BTreeMap::from([("snp".to_owned(), trust())]),
                nitro_verifier_wasms: Vec::new(),
                manifests: vec![manifest.clone()],
                proved: Default::default(),
            }
        };
        let names = || {
            let sent = sent.lock().unwrap();
            sent.iter().map(|(name, _)| *name).collect::<Vec<_>>()
        };
        // The customer stops the program while the order waits for its delivery.
        let first = client().await;
        let paid = async {
            while names().last() != Some(&"rent") {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            ended = first.create(&request, &access) => panic!("{:?}, sent {:?}", ended.err(), names()),
            () = paid => {}
            () = tokio::time::sleep(Duration::from_secs(20)) => panic!("sent {:?}", names()),
        }
        let closed = client().await.kill(&order).await.unwrap();
        assert_eq!(closed, world().bill(false));

        let own = ("deploy", public(CUSTOMER));
        let by_wallet = |name| (name, public(WALLET));
        let mut wanted = vec![
            by_wallet("principal"),
            own,
            by_wallet("rent"),
            by_wallet("close"),
        ];
        if left {
            wanted.remove(0);
        }
        assert_eq!(*sent.lock().unwrap(), wanted);
    }
}

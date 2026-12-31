//! What a client that declines, fails or runs inference sends: nothing private before every
//! check holds, and nothing more of the customer's main wallet.

use super::*;

/// Changes one fact that `create` checks before the Access signature.
type Adverse = fn(&mut Doubles);

/// Interfaces §4.3 and GOSH Sandbox §5: the Access signature and every private operation wait for
/// all checks of the delivery, the release, the policy, the daughter's manifest and the
/// connection key. A client that lacks the manifest declines without any effect on the order: with
/// the manifest it connects to the same one.
#[tokio::test]
async fn nothing_private_leaves_before_every_check_holds() {
    let cases: [(&str, Adverse); 5] = [
        ("paid end", |d| {
            d.1.state.lock().unwrap().block_time = Some(ENDS_AT);
        }),
        ("retired release", |d| {
            let retired = fx::daughter_retiring(&k3(), &RELEASE_ID, 1);
            d.1.state.lock().unwrap().k3_more = vec![retired];
        }),
        ("unopenable policy", |d| {
            let selected = fx::code_selected(&snp_verifier(), &[0x6d; 32], &[0x6e; 32]);
            d.1.state.lock().unwrap().verifier_more = vec![selected];
        }),
        ("connection key", |d| {
            *d.3.spki.lock().unwrap() = [0x55; 32];
        }),
        ("manifest", |d| d.0.manifests.clear()),
    ];
    let private = |seen: &Mutex<Seen>| {
        let seen = seen.lock().unwrap();
        let sent = seen.requests.iter();
        sent.filter(|r| r.3.starts_with(b"{\"access\":") || !r.1.starts_with("/v1/sandbox/"))
            .count()
    };
    for (name, adverse) in cases {
        let mut doubles = client(Submission::Accepted, envd_answers());
        adverse(&mut doubles);
        let (client, chain, seen, _) = &mut doubles;
        assert!(
            client.create(&request(), &key(ACCESS)).await.is_err(),
            "{name}"
        );
        assert_eq!(private(seen), 0, "{name}");
        // An order is not even paid under a retired release, a foreign verifier code or no
        // admitted manifest.
        let effects = match name {
            "retired release" | "unopenable policy" | "manifest" => (0, 0, 0),
            _ => (1, 1, 0),
        };
        let s = chain.state.lock().unwrap();
        assert_eq!((s.funds.len(), s.deploys, s.closes), effects, "{name}");
    }

    // The order is paid, and the client then lacks the manifest.
    let (mut customer, chain, seen, _) = client(Submission::Accepted, envd_answers());
    customer.create(&request(), &key(ACCESS)).await.unwrap();
    let sent = private(&seen);
    let manifests = std::mem::take(&mut customer.manifests);
    let declined = customer.connect(&prepared(), &key(ACCESS)).await;
    assert!(declined.is_err());
    assert_eq!(private(&seen), sent);
    customer.manifests = manifests;
    let mut sandbox = customer.connect(&prepared(), &key(ACCESS)).await.unwrap();
    sandbox.read(None, "a").await.unwrap();
    assert_eq!(private(&seen), sent + 2);
    let s = chain.state.lock().unwrap();
    assert_eq!((s.funds.len(), s.deploys, s.closes), (1, 1, 0));
}

/// The delivery of an order with native inference: its Session names the buyer key of `seed`,
/// its policy and the capsule, its evidence the wallet's Init `init`.
pub(super) fn inference_world(
    seed: &[u8; 32],
    capsule: &[u8; sbc3::CAPSULE_LEN],
    init: Checkpoint,
) -> World {
    let mut w = world();
    w.order = prepare(&release(), &inference_request()).unwrap();
    let e = &mut w.evidence;
    e.assignment.lease = w.order.address;
    e.assignment.terms_sha256 = w.order.terms_sha256;
    let h = e.assignment.sha256();
    e.parent_signature = key(PARENT).sign(&h).to_bytes();
    e.assignment_signature = key(DIRECT).sign(&h).to_bytes();
    let m = &mut w.delivery.manifest;
    m.lease = w.order.address;
    m.endpoint = sealed(&m.lease, origin());
    m.terms_sha256 = w.order.terms_sha256;
    m.assignment_sha256 = h;
    m.inference = Some(SessionInference {
        buyer_wallet: sandbox_records::BuyerWalletIdentity::Stable {
            wallet_id: tee_seller::daughter_chain::session_wallet_id(
                &w.order.payer,
                &w.order.address,
            ),
            operational_key: SigningKey::from_bytes(seed).verifying_key().to_bytes(),
            generation: 1,
        },
        recovery_capsule_sha256: sha256(capsule),
        inference_policy_sha256: w.order.init.order.terms.inference_policy_sha256().unwrap(),
    });
    e.session = opening(m, sbc3::STAGE_SESSION, w.delivery.attestation_challenge);
    e.buyer_wallet_init = Some(init);
    w.delivery.evidence_sha256 = e.sha256();
    w.sign();
    w
}

/// Only the explicit owner call pays into the separate wallet. Commands and reconnects never top it up.
#[tokio::test]
async fn only_the_explicit_owner_call_funds_inference_once_across_restarts() {
    use crate::capsule;
    let seed = [0x33; 32];
    let prepared = prepare(&release(), &inference_request()).unwrap();
    let buyer = tee_seller::daughter_chain::session_wallet_id(&prepared.payer, &prepared.address);
    let r = release();
    let wallet = sbc3::wallet(&r.network, &r.market_package_vector, &buyer).unwrap();
    assert_ne!(wallet, customer_wallet());
    let init = wallet_init(&wallet, &buyer, 0xb1);
    let at = Checkpoint {
        block_id: [0xb1; 32],
        transaction_id: [0xc1; 32],
        event_index: 4,
    };
    let order = prepare(&r, &inference_request()).unwrap();
    let sealed = capsule::seal(&recovery_key(), &r.network, &order.address, &seed).unwrap();
    let w = inference_world(&seed, &sealed, at);
    let (mut client, chain, seen, _) = client_of(w, Submission::Accepted, envd_answers());
    let dir = tempfile::tempdir().unwrap();
    client.proved = crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
    let mut installed = install(
        &order,
        &wallet,
        &SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    );
    installed.seq = init.seq + 2;
    installed.tx_hash = "e3".repeat(32);
    let mut empty = install(&order, &wallet, &[0; 32]);
    empty.seq = init.seq + 1;
    empty.kind = "EXTERNAL".into();
    empty.tx_hash = init.tx_hash.clone();
    empty.block_id = init.block_id.clone();
    empty
        .fields
        .iter_mut()
        .find(|f| f.name == "generation")
        .unwrap()
        .value = Some("0".into());
    let identity = sandbox_records::BuyerWalletIdentity::Stable {
        wallet_id: buyer,
        operational_key: SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
        generation: 1,
    };
    let mut history = vec![init, empty];
    let authorized = |rows: &[Event]| {
        tee_seller::daughter_chain::buyer_authorized(
            &r,
            &order.payer,
            &order.address,
            identity,
            rows,
        )
    };
    assert!(!authorized(&history));
    chain.state.lock().unwrap().module_more = vec![(wallet, history.clone())];
    seen.lock().unwrap().capsule = Some(sealed);

    let mut first = client
        .create(&inference_request(), &key(ACCESS))
        .await
        .unwrap();
    assert_eq!(first.recovery_capsule, Some(sealed));
    let restart = || crate::sandbox::ProvedEvents::with_funding_dir(dir.path().into());
    client.proved = restart();
    assert_eq!(
        client.fund_inference(&first, &RECOVERY_SECRET, 42).await,
        Err(Error::Unresolved)
    );
    client.proved = restart();
    assert_eq!(
        client.fund_inference(&first, &RECOVERY_SECRET, 42).await,
        Err(Error::Unresolved)
    );
    let mut zero = installed.clone();
    zero.fields
        .iter_mut()
        .find(|f| f.name == "generation")
        .unwrap()
        .value = Some("0".into());
    assert!(!authorized(&[history[0].clone(), zero]));
    let mut late = installed.clone();
    late.fields
        .iter_mut()
        .find(|f| f.name == "generation")
        .unwrap()
        .value = Some("2".into());
    assert!(!authorized(&[history.clone(), vec![late]].concat()));
    history.push(installed.clone());
    assert!(authorized(&history));
    let mut rotated = install(&order, &wallet, &public(3));
    rotated.seq = installed.seq + 1;
    rotated
        .fields
        .iter_mut()
        .find(|f| f.name == "generation")
        .unwrap()
        .value = Some("2".into());
    let mut wrong_owner = installed.clone();
    wrong_owner
        .fields
        .iter_mut()
        .find(|f| f.name == "owner")
        .unwrap()
        .value = Some(format!("{}:{}", "01".repeat(32), "02".repeat(32)));
    assert!(!authorized(&[history[0].clone(), wrong_owner]));
    history.push(rotated);
    assert!(!authorized(&history));
    chain.state.lock().unwrap().module_more[0].1 = history.clone();
    client.proved = restart();
    assert!(matches!(
        client.fund_inference(&first, &RECOVERY_SECRET, 42).await,
        Err(Error::State(_))
    ));
    let mut restored = installed.clone();
    restored.seq = installed.seq + 2;
    restored
        .fields
        .iter_mut()
        .find(|f| f.name == "generation")
        .unwrap()
        .value = Some("3".into());
    history.push(restored);
    assert!(authorized(&history));
    chain.state.lock().unwrap().module_more[0].1 = history;
    client.proved = restart();
    let mut second = client.connect(&order, &key(ACCESS)).await.unwrap();
    client
        .fund_inference(&second, &RECOVERY_SECRET, 42)
        .await
        .unwrap();
    {
        let state = chain.state.lock().unwrap();
        assert_eq!(state.installs.len(), 1);
        let call = &state.installs[0];
        assert_eq!((call.to, call.value), (wallet, 42));
        assert_eq!(
            call.method_id(),
            tee_market_api::wallet_account::SET_OPERATIONAL_KEY
        );
        assert_eq!(
            call.body["bytes"],
            hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes())
        );
    }
    for sandbox in [&mut first, &mut second] {
        let mut ignore = |_: &[u8]| {};
        let mut errors = |_: &[u8]| {};
        let output = &mut Output {
            stdout: &mut ignore,
            stderr: &mut errors,
        };
        let command = "curl --unix-socket /run/inference/c0.sock http://c0/v1/chat/completions";
        sandbox
            .run(None, command, &BTreeMap::new(), None, output)
            .await
            .unwrap();
    }
    client.get_info(&order).await.unwrap();
    assert!(matches!(
        client.recover_inference(&first, &RECOVERY_SECRET).await,
        Err(Error::State(_))
    ));
    client.kill(&order).await.unwrap();
    client.proved = restart();
    let recovered = client
        .recover_inference(&second, &RECOVERY_SECRET)
        .await
        .unwrap();
    assert_eq!(recovered.wallet, wallet);
    assert_eq!(recovered.buyer_wallet_id, buyer);
    assert!(client.recover_inference(&second, &[3; 32]).await.is_err());
    let s = chain.state.lock().unwrap();
    assert_eq!(s.funds, vec![(order.address, order.reserve())]);
    assert_eq!((s.deploys, s.closes), (1, 1));
}

/// Test canon SEC-09 "partial write on failure": an export whose read from the sandbox breaks off
/// reaches no storage.
#[tokio::test]
async fn a_failed_read_uploads_nothing() {
    use crate::export::{export, Storage, Upload};
    let storage = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let account = Storage {
        endpoint: format!("http://{}", storage.local_addr().unwrap()),
        region: "us-east-1".into(),
        bucket: "bucket".into(),
        access_key_id: "id".into(),
        secret_access_key: zeroize::Zeroizing::new("secret".into()),
        session_token: None,
    };
    let mut envd = envd_answers();
    envd.insert("/files".into(), None);
    let (client, _, _, _) = client(Submission::Accepted, envd);
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    for upload in [Upload::Single, Upload::Multipart { part_size: 4 }] {
        let http = reqwest::Client::builder();
        let sent = export(&mut sandbox, None, "a", None, http, &account, "o", upload);
        assert_eq!(sent.await, Err(Error::Transport("cut".into())));
    }
    storage.set_nonblocking(true).unwrap();
    let reached = storage.accept().map(|_| ()).map_err(|e| e.kind());
    assert_eq!(reached, Err(std::io::ErrorKind::WouldBlock));
}

/// Test canon SSSC-02 "cross-role/schema": the proved K3 facts are no selections of the verifier
/// and the reverse; the order's proved creation is no delivery.
#[test]
fn an_event_of_one_role_is_none_of_another() {
    let authorized = |code_store: &[Event], selections: &[Event]| {
        session::DaughterAppraiser::authorized(
            &trust(),
            &release(),
            &manifest(),
            code_store,
            selections,
            synthetic::NOW,
        )
        .is_some()
    };
    let (k3, selected) = (k3_facts(), vec![initial_selection()]);
    assert!(authorized(&k3, &selected));
    assert!(!authorized(&selected, &k3));
    assert!(!authorized(&k3, &k3));
    assert!(!authorized(&selected, &selected));

    let w = world();
    let (made, delivered) = (created(&w.order), w.delivered());
    let read = |second| {
        let events = [made.clone(), vec![second]].concat();
        observe(&release(), &w.order, &events)
    };
    assert!(read(delivered.clone()).is_ok());
    let mut renamed = made[1].clone();
    renamed.event_name = delivered.event_name.clone();
    assert!(read(renamed.clone()).is_err());
    // The fields of a delivery without its parts, and with those of the creation.
    renamed.fields = delivered.fields;
    assert!(read(renamed).is_err());
}

/// GOSH Sandbox §4 and Acceptance I8 "test root": under a selected policy that admits another
/// root, evidence of the synthetic test root gets no Access.
#[tokio::test]
async fn evidence_of_the_test_root_is_refused_under_another_root() {
    let (mut client, chain, seen, _) = client(Submission::Accepted, envd_answers());
    let mut policy = synthetic::trust();
    policy.snp.platforms[0].ark_sha256[0] ^= 1;
    let (wasm, code_hash) = policy_wasm(policy, 0, false);
    client.trust.get_mut("snp").unwrap().verifier_wasm = wasm;
    let selected = fx::code_selected(&snp_verifier(), &[0x6d; 32], &code_hash);
    chain.state.lock().unwrap().verifier_more = vec![selected];
    let refused = client.create(&request(), &key(ACCESS)).await.err();
    assert!(
        matches!(refused, Some(Error::Unverified(what)) if what != "daughter release"),
        "{refused:?}"
    );
    let seen = seen.lock().unwrap();
    assert!(!seen
        .requests
        .iter()
        .any(|r| r.3.starts_with(b"{\"access\":")));
}

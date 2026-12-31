//! Real Nitro V12 stand acceptance: the Nitro verifier and the order contract are the real ones, the wallets
//! and the console are test doubles. The market's Wallet contract does not run here. The double stands at the
//! canonical address of the module's Wallet, emits its key event and writes its registration in front of an answer.
//! The real Wallet does all of this in `contracts/test_market_stand.py` and `tests/e2e/market_run.py`.

use super::*;
use std::process::Stdio;

fn address_json(address: &str) -> Value {
    let (dapp, account) = address.split_once(':').unwrap();
    json!({"dapp_id":dapp,"account_id":account})
}

pub(super) fn unbound_for_release(
    state: Arc<Mutex<State>>,
    module_release_id: [u8; 32],
    attestor: Arc<dyn Attestor>,
    now_seconds: u64,
) -> Arc<Deployment> {
    let target = Arc::new(SyntheticSnp::new());
    let release = Sha256::digest(IMAGE).into();
    Deployment::new_for_test(DeploymentInputs {
        profiles_json:serde_json::to_vec(&json!({"v":1,"profiles":{"dummy":{"plugin":"dummy","origins":{"api":"https://dummy.invalid"},"params":{"plan":{"name":"packaged-default"}}}}})).unwrap(),
        releases:vec![Release {release_id:release,image:IMAGE.to_vec()}],daughters:vec![],
        policy:target.policy(release),collateral:vec![target.collateral()],module_release_id,verifier_executables:vec![],
    },vec![Box::new(DummyConsole(state.clone()))],attestor,Arc::new(Target(target,state)),Origins::new,
    TestOptions {origins_client:reqwest::Client::builder().no_proxy().build().unwrap(),nonces:vec![[0x55;32];64],now_seconds, poll_interval:Duration::from_secs(10)}).unwrap()
}

fn module_for_release(
    state: Arc<Mutex<State>>,
    module_release_id: [u8; 32],
    operator: &str,
) -> Arc<Deployment> {
    let attestor = Arc::new(FixtureAttestor::default());
    let deployment = unbound_for_release(state, module_release_id, attestor, NOW);
    let operator = chain_owner(operator);
    let binding = binding_request_to(&owner(), &deployment.status(), NETWORK, operator);
    deployment
        .core
        .bind_owner(serde_json::from_value(binding).unwrap())
        .unwrap();
    *deployment.providers["dummy"].session.write().unwrap() = Some(Arc::new(Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(Zeroizing::new(TOKEN.as_bytes().to_vec())),
    }));
    deployment
}

fn event_fields(stand: &Stand, emitter: &str, name: &str) -> Vec<Value> {
    stand.ok("events", &[])["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|encoded| {
            let bytes = hex::decode(encoded.as_str().unwrap()).unwrap();
            let segments = [bytes.as_slice()];
            let reader = capnp::message::Reader::new(
                capnp::message::SegmentArray::new(&segments),
                capnp::message::ReaderOptions::new(),
            );
            let event = reader
                .get_root::<crate::event_log_capnp::avm_event::Reader<'_>>()
                .unwrap();
            if event.get_event_name().unwrap().to_str().unwrap() != name
                || [
                    event.get_src_dapp().unwrap(),
                    event.get_src_account().unwrap(),
                ]
                .concat()
                    != chain_address(emitter)
            {
                return None;
            }
            assert_eq!(
                event
                    .get_topics()
                    .unwrap()
                    .iter()
                    .map(|topic| topic.unwrap().to_vec())
                    .collect::<Vec<_>>(),
                vec![chain_address(emitter).to_vec()],
                "verifier event topic is its canonical address"
            );
            let mut fields = serde_json::Map::new();
            for field in event.get_fields().unwrap().iter() {
                let value = match field.get_value().unwrap().which().unwrap() {
                    crate::event_log_capnp::event_value::U64Value(value) => json!(value),
                    crate::event_log_capnp::event_value::DataValue(value) => {
                        json!(hex::encode(value.unwrap()))
                    }
                    // The price of `deploy.order`.
                    crate::event_log_capnp::event_value::U128Value(_) => continue,
                    _ => panic!("unexpected verifier event field"),
                };
                assert!(
                    fields
                        .insert(field.get_name().unwrap().to_str().unwrap().into(), value)
                        .is_none(),
                    "duplicate event field"
                );
            }
            Some(Value::Object(fields))
        })
        .collect()
}

pub(super) fn fixture(config: &Value, input: &Value) -> Value {
    let argv = config["nitro_fixture"]
        .as_array()
        .expect("signed test Nitro fixture command");
    let mut child = Command::new(argv[0].as_str().unwrap())
        .args(argv[1..].iter().map(|arg| arg.as_str().unwrap()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(input).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "signed fixture generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

// The package is explicitly a wallet relay double. Its K1 address uses the wallet id
// `id` of `owner` as raw salt, so V12 performs its real sender check, and its key event
// names the installed `key`.
fn deploy_module_wallet(
    stand: &Stand,
    config: &Value,
    init: &Value,
    (owner, nonce, key): (&str, [u8; 32], [u8; 32]),
    gosh: &str,
) -> (String, [u8; 32]) {
    let id = tee_market_api::wallet_account::multisig_identity(
        tee_market_api::Address(chain_address(owner)),
        &nonce,
        false,
    );
    let artifacts = PathBuf::from(config["module_wallet_artifacts"].as_str().unwrap());
    let mut args = if let Some((package, selection)) = stand.selections.borrow().get(&artifacts) {
        vec![
            "--package-id".into(),
            package.clone(),
            "--selected-code-id".into(),
            selection.clone(),
        ]
    } else {
        vec![
            "--wasm".into(),
            artifacts.join("contract.wasm").display().to_string(),
            "--acab".into(),
            artifacts.join("contract.acab").display().to_string(),
            "--descriptor".into(),
            artifacts.join("contract.descriptor").display().to_string(),
        ]
    };
    args.extend([
        "--check-memory".into(),
        "--salt-hex".into(),
        hex::encode(id),
        "--owner-id".into(),
        gosh.split_once(':').unwrap().1.into(),
        "--init-json".into(),
        init.to_string(),
    ]);
    args.extend(stand.timestamps());
    let (ok, needed) = stand.command("deploy", &args);
    assert!(!ok);
    assert_eq!(needed["error"], "funding_required");
    let address = needed["address"].as_str().unwrap().to_owned();
    stand.fund(&address, DEPLOY_FUNDING);
    stand.ok("deploy", &args);
    let installed = json!({"name":"tee.wallet.operational_key","deployment_nonce":hex::encode(nonce),
        "generation":GENERATION,"operational_key":hex::encode(key),"owner":owner,"wallet_id":hex::encode(id)});
    let (accepted, value) = stand.call_as(&address, "stand.event", &installed, "developer", "");
    assert!(accepted, "the key event: {value}");
    (address, id)
}

/// V12: the module's `verify` input of the fixture `generated`, signed by `sign` for the Wallet `id`.
fn module_verify(
    inputs: &ChainInputs,
    generated: &Value,
    id: &[u8; 32],
    sign: impl Fn(&[u8; 32]) -> String,
) -> Value {
    let mut verify = generated["verify"].clone();
    let binding: [u8; 32] = hex::decode(generated["binding_digest"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    verify["binding"]["miner_sig"] = json!(sign(&binding));
    let nonce = hex::decode(verify["evidence"]["nonce"].as_str().unwrap()).unwrap();
    let digest = Sha256::digest([nonce.as_slice(), &binding].concat()).into();
    let digest = v2_digest(
        inputs,
        tee_market_api::module_identity::REGISTRATION,
        id,
        &digest,
    );
    verify["module_wallet"] =
        json!({"wallet_id":hex::encode(id),"generation":GENERATION,"signature":sign(&digest)});
    verify
}

/// The code store's owner key is the multisig's account id, which signs nothing (K1); the multisig relays
/// to it, and the code store relays on.
fn relay_through(
    stand: &Stand,
    gosh: &str,
    inner: &str,
    destination: &str,
    method: &str,
    body: &Value,
) {
    // The inner relay attaches the method's fixed tariff, which the outer relay brings it.
    let mut body = body.clone();
    body.sort_all_objects();
    let inner_body = relay_args(destination, method, &serde_json::to_vec(&body).unwrap(), 0);
    let shells = inner_body["shells"].as_u64().unwrap();
    stand.relay(gosh, inner, "stand.relay", &inner_body, shells);
}

/// V12, G6: what an answer brings: the call fee and the route of the result to the ordering wallet.
const ANSWER_VALUE: u64 =
    (tee_market_api::CALL_FEE + tee_market_api::VERIFIER_DEPLOY_RESULT_ROUTE) as u64;

struct ModuleWalletChain {
    stand: std::sync::Mutex<Stand>,
    chain: LocalStandChain,
    module_wallet: String,
    verifier: String,
    sent: std::sync::Mutex<Vec<Value>>,
}

// This adapter only relays the module's signed answer behind 112 bytes that the wallet double writes over with
// its registration (W4). It performs no core verification, V12 checks or verifier event emission.
#[async_trait::async_trait]
impl DeploymentChain for ModuleWalletChain {
    // The double emits no `tee.module.active_v2`: the scenario has registered the module before.
    async fn snapshot(&self) -> Result<ChainSnapshot, String> {
        let mut view = self.chain.snapshot().await?;
        view.registration_active = view.module_authority.is_some();
        Ok(view)
    }
    async fn next_event(&self) -> Result<(), String> {
        self.chain.next_event().await
    }
    // The wallet double is no K1 wallet: its key is the one of the test.
    async fn wallet_key(&self, _: &[u8; 64], _: u64) -> Result<Option<[u8; 32]>, String> {
        Ok(Some(ordering_key().verifying_key().to_bytes()))
    }
    async fn send(
        &self,
        target: [u8; 64],
        envelope: DeployAnswer,
    ) -> Result<Option<u64>, crate::orders::SendFailure> {
        assert_eq!(target, chain_address(&self.verifier));
        let stand = self.stand.lock().unwrap();
        stand.fund(&self.module_wallet, ANSWER_VALUE);
        stand.relay_body(
            &self.module_wallet,
            &self.verifier,
            "tee.deploy_answer_v2",
            &envelope.body(),
            ANSWER_VALUE,
        );
        let fields = serde_json::from_str(&envelope.fields()).unwrap();
        self.sent.lock().unwrap().push(fields);
        Ok(None)
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "requires pinned SDK and synthetic test-policy Nitro artifacts; run tests/stand/run.py"]
async fn real_nitro_v12_paid_order_module_answer_reaches_ordering_wallet() {
    let config: Value = serde_json::from_slice(&std::fs::read("stand-e2e.json").unwrap()).unwrap();
    let policy_bytes = std::fs::read(
        config["test_policy_artifact"]
            .as_str()
            .expect("fixed synthetic test-policy artifact"),
    )
    .unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&policy_bytes)),
        config["test_policy_sha256"],
        "test policy build artifact identity"
    );
    let test_policy: Value = serde_json::from_slice(&policy_bytes).unwrap();
    assert_eq!(test_policy["provider"], json!({"level":"a"}));
    assert_eq!(test_policy["releases"], json!([]));
    let stand = Stand::configured();
    stand.ok("init", &[]);
    let gosh = stand.deploy(&stand.receiver_artifacts, "gosh-double", &json!("0x"), None);
    stand.fund_verifier_calls(&gosh, 1);
    let ordering_wallet = stand.deploy(
        &stand.receiver_artifacts,
        "ordering-wallet-double",
        &json!("0x"),
        None,
    );
    let package_ids = stand.package_ids();
    let init = json!(format!("0x{}", hex::encode(package_ids)));
    // K1: the GOSH double is the GOSH multisig, the first contract of the GOSH DApp; it deploys the
    // shared contracts by internal messages into that DApp. Wallets have their own DApps.
    let code_store = stand.deploy_internal(
        &gosh,
        &stand.receiver_artifacts,
        "code_store",
        &init,
        gosh.split_once(':').unwrap().1,
    );
    assert_ne!(code_store, gosh);
    let nitro = stand.deploy_internal(
        &gosh,
        &PathBuf::from(
            config["nitro_artifacts"]
                .as_str()
                .expect("real Nitro contract artifacts"),
        ),
        "tee.verifier.nitro",
        &init,
        gosh.split_once(':').unwrap().1,
    );
    stand.relay(&gosh, &nitro, "tee.challenge", &json!({}), 0);
    assert!(
        !event_fields(&stand, &nitro, "tee.challenge").is_empty(),
        "real verifier challenge"
    );
    let order = stand.deploy_internal(
        &gosh,
        &stand.order_artifacts,
        "miner.order",
        &init,
        gosh.split_once(':').unwrap().1,
    );
    let console = state(vec![
        Attempt::Fail(DeployStep::Upload, Some("123"), None),
        Attempt::Success,
    ]);
    let initial = fixture(&config, &json!({"nonce":hex::encode([0;32])}));
    assert_eq!(
        initial["policy"], test_policy,
        "fixture uses the same immutable synthetic policy as the contract build"
    );
    let module_release_id = hex::decode(initial["admit"]["release_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let deployment = module_for_release(console.clone(), module_release_id, &gosh);
    let key = deployment.core.signing_pubkey();
    let inputs = ChainInputs {
        nitro_verifier: chain_address(&nitro),
        code_store: chain_address(&code_store),
        package_ids: PackageIds::fresh(package_ids),
    };
    let (module_wallet, id) =
        deploy_module_wallet(&stand, &config, &init, (&gosh, [0; 32], key), &gosh);
    assert_eq!(id, inputs.module_id());
    assert_eq!(chain_address(&module_wallet), inputs.wallet_of(&id));
    assert_ne!(module_wallet, ordering_wallet);
    let request = json!({"nonce":hex::encode([0;32]),"module_pubkey":hex::encode(key),
        "owner_contract":address_json(&gosh),"block_time":stand.time.get()});
    let admitted = fixture(&config, &request);
    assert_eq!(admitted["policy"], test_policy);
    relay_through(
        &stand,
        &gosh,
        &code_store,
        &nitro,
        "tee.admit",
        &admitted["admit"],
    );
    assert!(
        stand.receipts(&module_wallet).is_empty(),
        "admission cannot inject module registration"
    );
    // V12: the module's Wallet submits its registration.
    stand.fund_verifier_calls(&module_wallet, 2);
    stand.relay(&module_wallet, &nitro, "tee.challenge", &json!({}), 0);
    let challenge = event_fields(&stand, &nitro, "tee.challenge")
        .pop()
        .expect("real verifier challenge");
    assert_eq!(
        challenge["caller"],
        hex::encode(chain_address(&module_wallet))
    );
    assert_eq!(
        hex::decode(challenge["nonce"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );
    let generated = fixture(
        &config,
        &json!({"nonce":challenge["nonce"],"module_pubkey":hex::encode(key),
        "owner_contract":address_json(&gosh),"block_time":stand.time.get()+1}),
    );
    assert_eq!(generated["policy"], test_policy);
    let sign = |digest: &[u8; 32]| deployment.core.sign_digest(digest);
    let verify = module_verify(&inputs, &generated, &id, sign);
    stand.relay(&module_wallet, &nitro, "tee.verify", &verify, 0);
    assert!(
        stand.receipts(&gosh).is_empty(),
        "V6 sends a module's verified to no bound owner"
    );
    let registration = stand.receipts(&module_wallet);
    assert_eq!(
        registration.len(),
        1,
        "V6 sends a module's verified to its Wallet"
    );
    assert_eq!(registration[0]["submitter"], address_json(&module_wallet));
    assert_eq!(
        registration[0]["module_wallet"],
        json!({"wallet_id":hex::encode(id),"generation":GENERATION})
    );
    assert_eq!(
        registration[0]["binding"], verify["binding"],
        "V6 preserves the authenticated owner binding"
    );
    assert_eq!(registration[0]["evidence"], "module");
    assert_eq!(registration[0]["nitro_epoch"], 0);
    assert_eq!(registration[0]["tee"]["miner_pubkey"], hex::encode(key));
    assert_eq!(
        registration[0]["tee"]["release_id"],
        hex::encode(module_release_id)
    );
    assert_eq!(
        registration[0]["expires_at"].as_u64().unwrap(),
        (u64::from(stand.time.get()) + 86400).min(
            registration[0]["tee"]["collateral_expires_at"]
                .as_u64()
                .unwrap()
        )
    );
    assert_eq!(registration[0]["_method"], "tee.verified");
    assert_eq!(registration[0]["_sender"], nitro);
    assert!(
        stand.receipts(&ordering_wallet).is_empty(),
        "module registration does not deliver a receipt to the ordering wallet"
    );
    let registered_state = stand.raw_state(&nitro);

    assert_eq!(
        inputs.order_contract(&chain_owner(&gosh)[1]),
        chain_address(&order),
        "the module computes the order contract's address from its owner binding"
    );
    let local = LocalStandChain::new(
        stand.binary.clone(),
        stand.state.clone(),
        stand.profile.clone(),
        inputs.clone(),
        true,
    )
    .unwrap()
    .with_wallet(chain_address(&module_wallet), "user");
    let delivery_stand = Stand::configured();
    delivery_stand.time.set(stand.time.get());
    let chain = ModuleWalletChain {
        stand: std::sync::Mutex::new(delivery_stand),
        chain: local,
        module_wallet,
        verifier: nitro.clone(),
        sent: std::sync::Mutex::new(vec![]),
    };
    deployment.process_chain(&chain, &inputs).await.unwrap();
    stand.relay(
        &gosh,
        &order,
        "miner.order.set_hosting",
        &json!({"hosting":[{"number":7,"name":"dummy","price":100}]}),
        0,
    );
    relay_through(
        &stand,
        &gosh,
        &code_store,
        &order,
        "miner.order.admit",
        &json!({"release_id":hex::encode(Sha256::digest(IMAGE))}),
    );
    stand.fund(&ordering_wallet, 1_000_000);
    stand.relay(
        &ordering_wallet,
        &order,
        "miner.order.order",
        &json!({"provider":7,"release_id":hex::encode(Sha256::digest(IMAGE))}),
        100,
    );
    chain.stand.lock().unwrap().time.set(stand.time.get());
    assert_eq!(chain.chain.snapshot().await.unwrap().orders.len(), 1);
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!(stand.receipts(&ordering_wallet).len(), 1);
    assert!(event_fields(&stand, &nitro, "deploy.success").is_empty());
    let valid = chain.sent.lock().unwrap()[0].clone();
    let mut malformed = valid.clone();
    malformed["answer"] = json!("00");
    let mut negatives = vec![(&chain.module_wallet, malformed)];
    let answer_digest = |bytes: &[u8]| {
        let digest = Sha256::digest(bytes).into();
        v2_digest(
            &inputs,
            tee_market_api::module_identity::ANSWER,
            &id,
            &digest,
        )
    };
    // V12: the former signature, over the answer alone.
    let mut former = valid.clone();
    let bytes = hex::decode(valid["answer"].as_str().unwrap()).unwrap();
    former["answer_sig"] = json!(sign(&Sha256::digest(&bytes).into()));
    negatives.push((&chain.module_wallet, former));
    let mut bad_signature = valid.clone();
    bad_signature["answer_sig"] = json!("00".repeat(64));
    negatives.push((&chain.module_wallet, bad_signature));
    let original =
        answer::decode(&hex::decode(valid["answer"].as_str().unwrap()).unwrap()).unwrap();
    for field in ["module_release_id", "module_pubkey"] {
        let mut mismatched = original.clone();
        if field == "module_release_id" {
            mismatched.module_release_id[0] ^= 1;
        } else {
            mismatched.module_pubkey[0] ^= 1;
        }
        let bytes = answer::encode(&mismatched).unwrap();
        let mut body = valid.clone();
        body["answer"] = json!(hex::encode(&bytes));
        body["answer_sig"] = json!(sign(&answer_digest(&bytes)));
        negatives.push((&chain.module_wallet, body));
    }
    // V12: the answer of another module, from the wallet of this one.
    let other = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
    let mut foreign = original.clone();
    foreign.module_pubkey = other.verifying_key().to_bytes();
    let bytes = answer::encode(&foreign).unwrap();
    let signature = ed25519_dalek::Signer::sign(&other, &answer_digest(&bytes));
    let mut body = valid.clone();
    body["answer"] = json!(hex::encode(&bytes));
    body["answer_sig"] = json!(hex::encode(signature.to_bytes()));
    negatives.push((&chain.module_wallet, body));
    let mut negatives: Vec<_> = negatives
        .into_iter()
        .map(|(source, body)| (source, "tee.deploy_answer_v2", body))
        .collect();
    // V12: the former method admits no answer, not even the valid one.
    negatives.push((&chain.module_wallet, "tee.deploy_answer", valid));
    for (source, method, body) in negatives {
        stand.fund(source, ANSWER_VALUE);
        let before = stand.ok("events", &[]);
        let before_receipts = stand.receipts(&ordering_wallet);
        chain
            .stand
            .lock()
            .unwrap()
            .relay(source, &nitro, method, &body, ANSWER_VALUE);
        assert_eq!(
            stand.ok("events", &[]),
            before,
            "refused answer emits no verifier result"
        );
        assert_eq!(
            stand.receipts(&ordering_wallet),
            before_receipts,
            "refused answer never reaches wallet"
        );
        assert_eq!(
            stand.raw_state(&nitro),
            registered_state,
            "refused answer leaves module registration unchanged"
        );
    }
    tokio::time::advance(RETRY).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    // D4: the first finalized failure delays this order by one second.
    assert_eq!(stand.receipts(&ordering_wallet).len(), 1);
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    let receipts = stand.receipts(&ordering_wallet);
    assert_eq!(
        receipts.len(),
        2,
        "both complete checked answers reach the ordering wallet"
    );
    let mut payloads = Vec::new();
    for (index, receipt) in receipts.iter().enumerate() {
        let sent_answers = chain.sent.lock().unwrap();
        let sent = &sent_answers[index];
        assert_eq!(
            receipt["_method"],
            if index == 0 {
                "deploy.order.failure"
            } else {
                "deploy.order.success"
            }
        );
        assert_eq!(receipt["_sender"], nitro);
        let mut expected = sent.clone();
        let signed =
            answer::decode(&hex::decode(sent["answer"].as_str().unwrap()).unwrap()).unwrap();
        expected["order"] = json!(signed.order);
        expected["module_pubkey"] = json!(hex::encode(signed.module_pubkey));
        expected["module_wallet"] = json!({"wallet_id":hex::encode(id),"generation":GENERATION});
        // V12: the operator of the registration stamp that the module's wallet wrote.
        expected["operator"] = json!(gosh.split_once(':').unwrap().1);
        expected["_sender"] = json!(nitro);
        expected["_method"] = json!(if index == 0 {
            "deploy.order.failure"
        } else {
            "deploy.order.success"
        });
        if index == 1 {
            let bytes = hex::decode(sent["answer"].as_str().unwrap()).unwrap();
            let AnswerBody::Success { certificate, .. } = answer::decode(&bytes).unwrap().body
            else {
                panic!("expected successful retry")
            };
            expected["hw_identity"] = json!(certificate.preimage[232..296]);
            expected["nitro_epoch"] = json!(0);
        }
        assert_eq!(
            receipt, &expected,
            "call #33 has exactly its canonical fields and receiver metadata"
        );
        for field in ["answer", "answer_sig"] {
            assert_eq!(receipt[field], sent[field], "V12 preserves full {field}");
        }
        let decoded = checked_receipt(receipt, &inputs, chain_address(&ordering_wallet), 1);
        assert_eq!(decoded.attempt, index as u32 + 1);
        assert_eq!(decoded.module_release_id, module_release_id);
        let (kind, step, code, machine_id, image_id) = match &decoded.body {
            AnswerBody::Success {
                machine_id,
                image_id,
                ..
            } => (0, 4, [0; 32], machine_id, image_id),
            AnswerBody::Failure {
                code,
                step,
                machine_id,
                image_id,
            } => {
                let mut padded = [0; 32];
                padded[..code.len()].copy_from_slice(code.as_bytes());
                (1, *step as u64, padded, machine_id, image_id)
            }
        };
        // Proposed M V10: the first 4 bytes of SHA-256(kind || 0x00 || id) per failure.
        let failed_ids: Vec<u8> = decoded
            .delete_failures
            .iter()
            .flat_map(|entry| {
                let kind = match entry.resource {
                    Resource::Machine => "machine",
                    Resource::Image => "image",
                };
                Sha256::digest(format!("{kind}\0{}", entry.resource_id))[..4].to_vec()
            })
            .collect();
        payloads.push(426 + failed_ids.len());
        assert_eq!(
            event_fields(&stand, &nitro, "deploy.result")[index],
            json!({
                "order":1,"wallet":hex::encode(chain_address(&ordering_wallet)),
                "operator":gosh.split_once(':').unwrap().1,"attempt":index+1,"kind":kind,"step":step,
                "code":hex::encode(code),"machine_id_sha256":hex::encode(Sha256::digest(machine_id.as_bytes())),
                "image_id_sha256":hex::encode(Sha256::digest(image_id.as_bytes())),
                "answer_sha256":hex::encode(Sha256::digest(hex::decode(sent["answer"].as_str().unwrap()).unwrap())),
                "failed_ids":hex::encode(failed_ids)
            }),
            "V10 summary derives every field from the exact checked answer"
        );
    }
    let snapshot = chain.chain.snapshot().await.unwrap();
    assert_eq!(snapshot.results.len(), 2);
    assert_eq!(snapshot.results[0].kind, 1);
    assert_eq!(snapshot.results[1].kind, 0);
    assert_eq!(stand.result_payloads(&nitro), payloads);
    let success_fields = event_fields(&stand, &nitro, "deploy.success");
    assert_eq!(success_fields.len(), 1);
    let success_size = 64
        + "deploy.success".len()
        + success_fields[0]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| {
                name.len()
                    + if name == "order" {
                        8
                    } else {
                        hex::decode(value.as_str().unwrap()).unwrap().len()
                    }
            })
            .sum::<usize>();
    assert_eq!(success_size, 274, "the canonical payload of deploy.success");
    let answer =
        answer::decode(&hex::decode(receipts[1]["answer"].as_str().unwrap()).unwrap()).unwrap();
    let AnswerBody::Success { address, .. } = answer.body else {
        panic!("expected successful retry")
    };
    assert_eq!(
        success_fields[0],
        json!({"order":1,"wallet":hex::encode(chain_address(&ordering_wallet)),
        "operator":gosh.split_once(':').unwrap().1,"address":hex::encode(address)})
    );
    let verifier_state = stand.raw_state(&nitro);
    tokio::time::advance(RETRY).await;
    deployment.process_chain(&chain, &inputs).await.unwrap();
    assert_eq!(
        stand.receipts(&ordering_wallet).len(),
        2,
        "success terminates the paid order"
    );
    assert_eq!(
        stand.raw_state(&nitro),
        verifier_state,
        "V12 stores no answers"
    );
    assert_eq!(console.lock().unwrap().plans.len(), 2);

    // M D2: a recheck's certificate goes on chain once, as a success answer with order 0 for the
    // wallet of the order that delivered the machine; V12 sends it there.
    let machine = Machine {
        machine_id: "123".into(),
        address: MACHINE_ADDRESS.into(),
        running: true,
        image_id: Some("456".into()),
        launch_sha256: None,
    };
    let at = given(&console);
    let certified = deployment
        .certify(
            "dummy",
            &crate::tests::support::unused_session(),
            machine,
            at.port(),
            None,
        )
        .await;
    let certified = certified.map_err(|error| error.code).unwrap();
    let (number, wallet) = deployment.delivered_to("dummy", "123").unwrap();
    assert_eq!((number, wallet), (1, chain_address(&ordering_wallet)));
    let queued = deployment.queue_recheck(wallet, &certified, at, "123".into(), "456".into());
    queued.map_err(|error| error.code).unwrap();
    for _ in 0..2 {
        deployment.send_rechecks(&chain, &inputs).await;
    }
    let sent = chain.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 3);
    let (wallet, operator) = (hex::encode(wallet), gosh.split_once(':').unwrap().1);
    assert_eq!(
        event_fields(&stand, &nitro, "deploy.result")[2],
        json!({
            "order":0,"wallet":wallet,"operator":operator,"attempt":1,"kind":0,"step":4,
            "code":"00".repeat(32),"machine_id_sha256":hex::encode(Sha256::digest(b"123")),
            "image_id_sha256":hex::encode(Sha256::digest(b"456")),
            "answer_sha256":hex::encode(Sha256::digest(hex::decode(sent[2]["answer"].as_str().unwrap()).unwrap())),
            "failed_ids":""
        })
    );
    let answer = answer::decode(&hex::decode(sent[2]["answer"].as_str().unwrap()).unwrap());
    let AnswerBody::Success { address, .. } = answer.unwrap().body else {
        panic!("a success answer")
    };
    let successes = event_fields(&stand, &nitro, "deploy.success");
    assert_eq!(
        successes[1],
        json!({"order":0,"wallet":wallet,"operator":operator,"address":hex::encode(address)})
    );
    // The ordering wallet's key opens both events, and nothing on the chain shows the address.
    for success in successes {
        let sealed = hex::decode(success["address"].as_str().unwrap()).unwrap();
        assert_eq!(opened(&chain_address(&ordering_wallet), &sealed), Some(at));
    }
    let receipts = stand.receipts(&ordering_wallet);
    let events = stand.ok("events", &[]);
    for shown in [&events, &json!(receipts), &json!(sent)] {
        addresses::assert_hidden(shown.to_string().as_bytes(), at);
    }
    assert_eq!(receipts.len(), 3);
    assert_eq!(receipts[2]["_method"], "deploy.order.success");
    assert_eq!(receipts[2]["_sender"], nitro);
    assert_eq!(receipts[2]["order"], 0);
    assert_eq!(receipts[2]["answer"], sent[2]["answer"]);
    assert_eq!(
        stand.raw_state(&nitro),
        registered_state,
        "V12 stores no answers"
    );
}

fn tdx_fixture(config: &Value, input: &Value) -> Value {
    let mut argv = config["nitro_fixture"].clone();
    let script = argv[1]
        .as_str()
        .unwrap()
        .replace("nitro_fixture.py", "tdx_fixture.py");
    argv[1] = json!(script);
    fixture(&json!({ "nitro_fixture": argv }), input)
}

// K1, W4, V6, V12 without the module's program: an operator whose wallet is in its own DApp manages its order
// contract in the GOSH DApp and registers a module (#7 to the module's wallet); the module's answer about an
// order of that contract reaches the ordering wallet (#33). Every message between DApps carries the
// reserve its sender sets and pays (G6). When TDX is enabled, the ordering wallet's machine also
// registers with `verify` (#5, #7).
#[test]
#[ignore = "requires pinned SDK artifacts; run tests/stand/run.py"]
fn an_operators_module_answers_its_order() {
    let config: Value = serde_json::from_slice(&std::fs::read("stand-e2e.json").unwrap()).unwrap();
    let stand = Stand::configured();
    stand.ok("init", &[]);
    // K1: the GOSH multisig, the operator's wallet and the ordering wallet are each the first contract of
    // their own DApp.
    let [gosh, operator, wallet] = ["gosh-double", "operator-double", "wallet-double"]
        .map(|salt| stand.deploy(&stand.receiver_artifacts, salt, &json!("0x"), None));
    let account = |address: &str| address.split_once(':').unwrap().1.to_owned();
    let nitro_artifacts = PathBuf::from(config["nitro_artifacts"].as_str().unwrap());
    let init = json!(format!("0x{}", hex::encode(stand.package_ids())));
    let owner_id = account(&gosh);
    let code_store = stand.deploy_internal(
        &gosh,
        &stand.receiver_artifacts,
        "code_store",
        &init,
        &owner_id,
    );
    let nitro = stand.deploy_internal(
        &gosh,
        &nitro_artifacts,
        "tee.verifier.nitro",
        &init,
        &owner_id,
    );
    let tdx = configured_artifacts(&config, "tdx").map(|artifacts| {
        stand.deploy_internal(
            &gosh,
            std::path::Path::new(artifacts),
            "tee.verifier.tdx",
            &init,
            &owner_id,
        )
    });
    let order = stand.deploy_internal(
        &gosh,
        &stand.order_artifacts,
        "miner.order",
        &init,
        &account(&operator),
    );
    for contract in [&operator, &wallet, &nitro] {
        // K2: the start balances pay the messages to another DApp (G6).
        stand.fund(contract, 1_000_000);
    }

    // The operator registers its module, with the fixture's module key, in the Wallet of which it is the owner.
    let module_key = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
    let module_pubkey = module_key.verifying_key().to_bytes();
    let inputs = ChainInputs {
        nitro_verifier: chain_address(&nitro),
        code_store: chain_address(&code_store),
        package_ids: PackageIds::fresh(stand.package_ids()),
    };
    let (module_wallet, id) = deploy_module_wallet(
        &stand,
        &config,
        &init,
        (&operator, [0; 32], module_pubkey),
        &gosh,
    );
    let sign = |digest: &[u8; 32]| {
        hex::encode(ed25519_dalek::Signer::sign(&module_key, digest).to_bytes())
    };
    let admitted = fixture(
        &config,
        &json!({"nonce":hex::encode([0; 32]),
        "owner_contract":address_json(&operator),"block_time":stand.time.get()}),
    );
    relay_through(
        &stand,
        &gosh,
        &code_store,
        &nitro,
        "tee.admit",
        &admitted["admit"],
    );
    // Its messages reach the GOSH DApp from its own one (G6).
    stand.fund(&module_wallet, DEPLOY_FUNDING);
    stand.relay(&module_wallet, &nitro, "tee.challenge", &json!({}), 0);
    let challenge = event_fields(&stand, &nitro, "tee.challenge").pop().unwrap();
    assert_eq!(
        challenge["caller"],
        hex::encode(chain_address(&module_wallet))
    );
    let generated = fixture(
        &config,
        &json!({"nonce":challenge["nonce"],
        "owner_contract":address_json(&operator),"block_time":stand.time.get()+1}),
    );
    let verify = module_verify(&inputs, &generated, &id, sign);
    stand.relay(&module_wallet, &nitro, "tee.verify", &verify, 0);
    assert!(stand.receipts(&operator).is_empty());
    let registration = stand.receipts(&module_wallet);
    assert_eq!(registration.len(), 1, "the module is registered");
    assert_eq!(registration[0]["_sender"], nitro);
    assert_eq!(registration[0]["evidence"], "module");
    assert_eq!(registration[0]["submitter"], address_json(&module_wallet));

    // An order of the operator's contract.
    let release = match &tdx {
        Some(_) => tdx_fixture(
            &config,
            &json!({"nonce":hex::encode([0; 32]),
            "owner_contract":address_json(&wallet),"block_time":stand.time.get()}),
        ),
        None => admitted.clone(),
    };
    let release_id = &release["admit"]["release_id"];
    stand.relay(
        &operator,
        &order,
        "miner.order.set_hosting",
        &json!({"hosting":[{"number":7,"name":"vpsbg","price":100}]}),
        0,
    );
    stand.relay(
        &operator,
        &order,
        "miner.order.admit",
        &json!({"release_id":release_id}),
        0,
    );
    stand.relay(
        &wallet,
        &order,
        "miner.order.order",
        &json!({"provider":7,"release_id":release_id}),
        100,
    );
    let ordered = event_fields(&stand, &order, "deploy.order");
    assert_eq!(ordered.len(), 1);
    assert_eq!(ordered[0]["order"], 1);
    assert_eq!(ordered[0]["wallet"], hex::encode(chain_address(&wallet)));

    let (tdx_verification, verified) = if let Some(tdx) = &tdx {
        // The machine's TDX evidence, bound to the wallet, and the module's answer about it.
        relay_through(
            &stand,
            &gosh,
            &code_store,
            tdx,
            "tee.admit",
            &release["admit"],
        );
        // V2: the code store dates the retirement of the release (#40).
        let retire_at = stand.time.get() + 1_000;
        relay_through(
            &stand,
            &gosh,
            &code_store,
            tdx,
            "tee.retire",
            &json!({"release_id":release["admit"]["release_id"],"retire_at":retire_at}),
        );
        stand.relay(&wallet, tdx, "tee.challenge", &json!({}), 0);
        let challenge = event_fields(&stand, tdx, "tee.challenge").pop().unwrap();
        assert_eq!(challenge["caller"], hex::encode(chain_address(&wallet)));
        let nonce = hex::decode(challenge["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sample = tdx_fixture(
            &config,
            &json!({"nonce":challenge["nonce"],
            "owner_contract":address_json(&wallet),"block_time":stand.time.get()+2}),
        );
        let verified = tee_miner_verifier::verify_attestation(
            &serde_json::from_value(sample["verify"]["evidence"].clone()).unwrap(),
            &serde_json::from_value(sample["verify"]["collateral"].clone()).unwrap(),
            // The fixture's policy carries the admitted release, as the contract's admitted set does.
            &serde_json::from_value(sample["policy"].clone()).unwrap(),
            &tee_miner_verifier::VerificationContext {
                now_seconds: u64::from(stand.time.get() + 2),
                expected_nonce: nonce,
            },
        )
        .unwrap();
        (Some((tdx, sample["verify"].clone(), retire_at)), verified)
    } else {
        (
            None,
            serde_json::from_value(registration[0]["tee"].clone()).unwrap(),
        )
    };
    let module_release_id = hex::decode(admitted["admit"]["release_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let hw_identity = crate::certificate::hardware_identity_hash(&verified.hw_identity);
    let fields = crate::certificate::DeployCertFields {
        module_pubkey,
        module_release_id,
        provider: "vpsbg".into(),
        machine_id: "p1-1".into(),
        hw_identity,
        deployed_at: u64::from(stand.time.get()),
    };
    let bytes = answer::encode(&answer::Answer {
        module_pubkey,
        module_release_id,
        wallet: chain_address(&wallet),
        order: 1,
        attempt: 1,
        delete_failures: vec![],
        body: AnswerBody::Success {
            certificate: crate::certificate::sign(&fields, &module_key).unwrap(),
            machine_id: "p1-1".into(),
            address: "8.8.8.8".into(),
            image_id: "i1".into(),
        },
    })
    .unwrap();
    let digest = Sha256::digest(&bytes).into();
    let signature = sign(&v2_digest(
        &inputs,
        tee_market_api::module_identity::ANSWER,
        &id,
        &digest,
    ));
    let answered = json!({"answer":hex::encode(&bytes),"answer_sig":signature});
    stand.relay(
        &module_wallet,
        &nitro,
        "tee.deploy_answer_v2",
        &answered,
        ANSWER_VALUE,
    );
    let mut call = json!({"order":1,"module_pubkey":hex::encode(module_pubkey),
        "answer":hex::encode(&bytes),"answer_sig":signature});
    for (event, name) in [(&nitro, "deploy.result"), (&nitro, "deploy.success")] {
        let fields = event_fields(&stand, event, name);
        assert_eq!(fields.len(), 1, "{name}");
        assert_eq!(
            fields[0]["operator"],
            account(&operator),
            "{name} names the operator of the module"
        );
    }
    call["operator"] = json!(account(&operator));
    call["module_wallet"] = json!({"wallet_id":hex::encode(id),"generation":GENERATION});
    call["_method"] = json!("deploy.order.success");
    call["_sender"] = json!(nitro);
    call["hw_identity"] = json!(hex::encode(hw_identity));
    call["nitro_epoch"] = json!(0);
    assert_eq!(stand.receipts(&wallet), [call]);

    let Some((tdx, verify, retire_at)) = tdx_verification else {
        return;
    };
    // The machine registers without a certificate in the call: the wallet has its hardware.
    // The cold `verify` body, as a JSON object (the hex form exceeds the CLI's argument limit).
    let request = json!({"destination":tdx,"method":"tee.verify","body":verify,"shells":0,
        "fuel":stand.cross_dapp_fuel()});
    let (accepted, value) = stand.call_as(&wallet, "stand.relay", &request, "user", "");
    assert!(accepted, "the wallet sends verify: {value}");
    let result = event_fields(&stand, tdx, "tee.verify.result")
        .pop()
        .unwrap_or_else(|| panic!("TDX verify ran: {value}"));
    assert_eq!(result["code"], 0, "TDX verify succeeds: {result}");
    let receipts = stand.receipts(&wallet);
    let receipt = receipts.last().unwrap();
    assert_eq!(receipt["_method"], "tee.verified");
    assert_eq!(receipt["_sender"], *tdx, "V6: the TDX contract sends it");
    assert_eq!(receipt["evidence"], "none");
    assert_eq!(receipt["submitter"], address_json(&wallet));
    assert_eq!(receipt["nitro_epoch"], 0);
    // V6: the registration expires at most at `retire_at`.
    assert_eq!(receipt["expires_at"], retire_at);
    let received: tee_miner_verifier::VerifiedTee =
        serde_json::from_value(receipt["tee"].clone()).unwrap();
    assert_eq!(
        crate::certificate::hardware_identity_hash(&received.hw_identity),
        hw_identity,
        "the hardware of the answer"
    );

    // V2: from `retire_at` on the same machine's renewal is rejected.
    stand.time.set(retire_at);
    stand.relay(&wallet, tdx, "tee.challenge", &json!({}), 0);
    let challenge = event_fields(&stand, tdx, "tee.challenge").pop().unwrap();
    let sample = tdx_fixture(
        &config,
        &json!({"nonce":challenge["nonce"],
        "owner_contract":address_json(&wallet),"block_time":stand.time.get()+1}),
    );
    let request = json!({"destination":tdx,"method":"tee.verify","body":sample["verify"],"shells":0,
        "fuel":stand.cross_dapp_fuel()});
    let (accepted, value) = stand.call_as(&wallet, "stand.relay", &request, "user", "");
    assert!(accepted, "the wallet sends verify: {value}");
    let result = event_fields(&stand, tdx, "tee.verify.result")
        .pop()
        .unwrap_or_else(|| panic!("TDX verify ran: {value}"));
    assert_eq!(result["code"], 1211, "a retired release is rejected");
    assert_eq!(stand.receipts(&wallet).len(), receipts.len());
}

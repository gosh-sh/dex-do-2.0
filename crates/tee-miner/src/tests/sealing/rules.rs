//! Single rules of technical sections 6, 6.1 and 9.4 over the sealed state.
use super::*;

/// T §6.1, Start: a slot whose `tcb` is lower than the machine's in any one component is not
/// restored.
#[tokio::test]
async fn t6_1_a_slot_of_a_lower_tcb_component_is_not_restored() {
    for component in 0..8 {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let old = {
            let stand = sealed_stand(&disk, &chip).await;
            assert_eq!(stand.put("seller", b"old").await.0, 200);
            stand.sign()
        };
        let sealed = disk.bytes();
        chip.set(|report| {
            report.committed_tcb[component] += 1;
            report.launch_tcb = report.committed_tcb;
        });
        let stand = Stand::start(&disk, &chip).await;
        assert!(!stand.restored(), "component {component}");
        stand.admitted(5).await;
        assert_ne!(stand.sign(), old, "component {component}");
        assert_eq!(stand.state().await.0, 404);
        assert!(disk.bytes() == sealed, "component {component}");
    }
}

/// T §6.1, sealing key: there is no trial key request; the first one belongs to the first seal.
#[tokio::test]
async fn t6_1_a_start_on_an_empty_disk_makes_no_trial_key_request() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(chip.requests.load(Ordering::SeqCst), 0);
    stand.admitted(5).await;
    assert_eq!(disk.seqs(), [Some(1), None]);
    assert_eq!(chip.requests.load(Ordering::SeqCst), 1);
}

/// T §6.1, what the host can do: an older slot brings back its older `last_seq`, so the operator's
/// next secret is accepted again.
#[tokio::test]
async fn t6_1_an_older_slot_brings_back_its_older_last_seq() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    assert_eq!(stand.secret(&owner, "beta/blob", 1, b"one").await.0, 200);
    let older = disk.bytes();
    assert_eq!(stand.secret(&owner, "beta/blob", 2, b"two").await.0, 200);
    drop(stand);
    disk.restore(&older);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.status().await["last_seq"], 1);
    assert_eq!(stand.secret(&owner, "beta/blob", 2, b"again").await.0, 200);
    assert_eq!(stand.status().await["last_seq"], 2);
}

const FIRST: &str = "https://first.provider.test/v1";
const SECOND: &str = "https://second.provider.test/v1";
const HOSTS: [&str; 2] = ["first.provider.test", "second.provider.test"];

/// What the two providers received, and the gate that each answer passes.
struct Providers {
    client: reqwest::Client,
    seen: [super::super::endpoint_grant::Seen; 2],
    gate: Arc<Semaphore>,
}

/// Two HTTPS providers whose model list needs a permit of the gate; `broken` answers 500.
async fn providers(broken: bool) -> Providers {
    let gate = Arc::new(Semaphore::new(0));
    let seen: [super::super::endpoint_grant::Seen; 2] = Default::default();
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .http1_only()
        .tls_info(true)
        .tls_built_in_root_certs(false);
    for (host, seen) in HOSTS.into_iter().zip(&seen) {
        let (seen, gate) = (seen.clone(), gate.clone());
        let (address, root) = https(host, move |mut tls| {
            let (seen, gate) = (seen.clone(), gate.clone());
            async move {
                gate.acquire().await.unwrap().forget();
                if broken {
                    let _ = tls.read(&mut [0; 4096]).await;
                    let answer =
                        b"HTTP/1.1 500 x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = tls.write_all(answer).await;
                    let _ = tls.shutdown().await;
                    return;
                }
                super::super::endpoint_grant::serve_provider(
                    tls,
                    seen,
                    Arc::default(),
                    Arc::default(),
                )
                .await
            }
        })
        .await;
        let root = reqwest::Certificate::from_der(root.as_ref()).unwrap();
        client = client.add_root_certificate(root).resolve(host, address);
    }
    Providers {
        client: client.build().unwrap(),
        seen,
        gate,
    }
}

async fn start(disk: &Disk, chip: &Arc<TestChip>, providers: &Providers) -> Stand {
    let adapter = || Box::new(tee_miner_provider_openai::OpenAiCompatible) as _;
    Stand::over(disk, chip, providers.client.clone(), adapter).await
}

fn grant(url: &str, key: Option<&str>) -> Vec<u8> {
    json_body(json!({"base_url":url,"api_key":key}))
}

/// The granted endpoints in the status.
async fn endpoints(stand: &Stand) -> Vec<String> {
    let status = stand.status().await;
    let profiles = status["profiles"].as_object().unwrap();
    let urls = profiles.keys().filter(|id| id.starts_with("https://"));
    urls.cloned().collect()
}

/// T §§6, 6.1, 9.4: a restart restores exactly the granted endpoints. Each is not ready and has no
/// model until its provider answered, and each provider gets its own key only. The keys and the
/// miner's private keys are in no byte of the disk, and no answer carries a key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t6_1_a_restart_restores_each_grant_with_its_own_key() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let providers = providers(false).await;
    let stand = start(&disk, &chip, &providers).await;
    stand.admitted(5).await;
    assert_eq!(stand.bind(&owner).await.0, 200);
    let keys = ["canary-key-of-the-first", "canary-key-of-the-second"];
    providers.gate.add_permits(2);
    for (seq, (url, key)) in (1u64..).zip([FIRST, SECOND].into_iter().zip(keys)) {
        let answer = stand.secret(&owner, url, seq, &grant(url, Some(key))).await;
        assert_eq!(answer.0, 200);
        let answer: Value = serde_json::from_slice(&answer.1).unwrap();
        let exact = json!({"seq":seq,"key_origin":"operator","key_id":null});
        assert_eq!(answer, exact);
    }
    let blob = b"canary-tool-data";
    assert_eq!(stand.secret(&owner, "beta/blob", 3, blob).await.0, 200);
    let [sign, kem, ..] = crate::seal::miner_secrets(&stand.miner());
    let bytes = disk.bytes();
    let secrets: [&[u8]; 5] = [
        keys[0].as_bytes(),
        keys[1].as_bytes(),
        blob,
        &sign[..],
        &kem[..],
    ];
    for (index, secret) in secrets.into_iter().enumerate() {
        let hex = hex::encode(secret).into_bytes();
        let base64 = BASE64
            .encode(secret)
            .trim_end_matches('=')
            .as_bytes()
            .to_vec();
        for form in [secret.to_vec(), hex, base64] {
            let found = bytes.windows(form.len()).any(|part| part == form);
            assert!(!found, "secret {index} is on the disk");
        }
    }
    let saved = stand.status().await;
    assert!(saved["owner_binding"].is_object());
    let shown = stand.status().await.to_string();
    assert!(!shown.contains("canary"), "{shown}");
    drop(stand);

    for seen in &providers.seen {
        seen.lock().unwrap().clear();
    }
    let stand = start(&disk, &chip, &providers).await;
    let first = stand.status().await;
    assert_eq!(first["owner_binding"], saved["owner_binding"]);
    assert_eq!(first["key_manifest"], saved["key_manifest"]);
    assert_eq!(endpoints(&stand).await, [FIRST, SECOND]);
    for url in [FIRST, SECOND] {
        let entry = stand.status().await["profiles"][url].clone();
        assert_eq!(
            (&entry["ready"], &entry["models"]),
            (&json!(false), &json!([]))
        );
    }
    let request=format!(
        "/v1/infer?profile=https%3A%2F%2Ffirst.provider.test%2Fv1&model=provider%2Fmodel&context={}&stream=true",
        "61".repeat(32)
    );
    let body = json_body(json!({"messages":[]}));
    refused(
        stand.call("seller", Method::POST, &request, body).await,
        503,
        "not_ready",
    );
    for seen in &providers.seen {
        assert!(seen.lock().unwrap().is_empty());
    }
    providers.gate.add_permits(2);
    // Section 6.1: nothing is activated before the first chain view of this start.
    stand.admitted(5).await;
    for url in [FIRST, SECOND] {
        stand.ready_after_view(url).await;
        let entry = stand.status().await["profiles"][url].clone();
        assert_eq!(entry["ready"], true, "{url}");
        assert_eq!(
            entry["models"],
            json!(["provider/model", "provider/other", "provider/text"])
        );
        assert_eq!(
            entry["context_lengths"],
            json!({"provider/model":8192,"provider/other":null,"provider/text":null})
        );
    }
    assert_eq!(endpoints(&stand).await, [FIRST, SECOND]);
    for (seen, key) in providers.seen.iter().zip(keys) {
        let list = "GET /v1/models HTTP/1.1".to_owned();
        assert_eq!(*seen.lock().unwrap(), [(list, format!("Bearer {key}"))]);
    }
    let answer = stand.secret(&owner, FIRST, 4, &grant(FIRST, None)).await;
    assert_eq!(answer, (200, json_body(json!({"seq":4}))));
}

/// T §§6, 9.4: a grant whose models the provider does not give is refused and leaves neither a
/// profile nor a credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t9_4_a_grant_without_a_model_list_keeps_nothing() {
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let refusing = providers(true).await;
    for (case, providers) in [("500", &refusing), ("ok", &providers(false).await)] {
        let (disk, chip) = (Disk::new(), TestChip::new(1));
        let stand = start(&disk, &chip, providers).await;
        stand.admitted(5).await;
        assert_eq!(stand.bind(&owner).await.0, 200);
        providers.gate.add_permits(1);
        let answer = stand
            .secret(&owner, FIRST, 1, &grant(FIRST, Some("key")))
            .await;
        let kept = stand.miner().identity.read().unwrap().credentials.len();
        if case == "ok" {
            assert_eq!((answer.0, kept), (200, 1));
            continue;
        }
        refused(answer, 502, "provider_error");
        assert_eq!(kept, 0);
        assert!(endpoints(&stand).await.is_empty());
        assert_eq!(stand.status().await["last_seq"], 0);
    }
}

/// T §§6.1, 15: a miner whose sealed state does not open has neither `wallet` nor `config`; a new
/// owner binding accepts both again from sequence 1.
#[tokio::test]
async fn t15_without_a_restored_state_wallet_and_config_are_supplied_again() {
    let disk = Disk::new();
    let owner = SigningKey::from_bytes(&[0x17; 32]);
    let wallet =
        json_body(json!({"address":"0:".to_owned() + &"51".repeat(32),"seed":"52".repeat(32)}));
    let config =
        json_body(json!({"address":"seller.example:8701","cache_key":"41".repeat(32),"models":{}}));
    for secret in [1, 2] {
        let stand = Stand::start(&disk, &TestChip::new(secret)).await;
        assert!(!stand.restored());
        stand.admitted(5).await;
        assert_eq!(stand.status().await["tool_data"]["seller"], json!({}));
        for name in ["wallet", "config"] {
            refused(read_data(&stand, name).await, 404, "not_found");
        }
        assert_eq!(stand.bind(&owner).await.0, 200);
        for (seq, name, value) in [(1, "wallet", &wallet), (2, "config", &config)] {
            let target = format!("seller/{name}");
            assert_eq!(stand.secret(&owner, &target, seq, value).await.0, 200);
            assert_eq!(read_data(&stand, name).await, (200, value.clone()));
        }
    }
}

/// SEC-10: the keys of one instance, its sealing key among them, are all different.
#[tokio::test]
async fn sec10_every_key_of_an_instance_is_another_one() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    let platform = platform(&chip.report().unwrap()).unwrap();
    let sealing = chip.key(&platform).unwrap().unwrap().to_vec();
    let secrets = crate::seal::miner_secrets(&stand.miner());
    let mut keys = std::collections::BTreeSet::from([sealing]);
    for secret in &secrets {
        assert_eq!(secret.len(), 32);
        assert!(keys.insert(secret.to_vec()));
    }
    assert_eq!(keys.len(), 4);
}

async fn read_data(stand: &Stand, name: &str) -> Answer {
    let path = format!("/v1/tool/data/{name}");
    stand.call("seller", Method::GET, &path, vec![]).await
}

/// T §6.1, Start: where only the older of two slots may be used, it is restored, and the next change
/// goes into the other slot with the next `seq`.
#[tokio::test]
async fn t6_1_the_older_slot_is_restored_when_the_newer_has_a_lower_tcb() {
    let (disk, chip) = (Disk::new(), TestChip::new(1));
    let stand = sealed_stand(&disk, &chip).await;
    assert_eq!(stand.put("seller", b"lower tcb").await.0, 200);
    drop(stand);
    let lower = disk.bytes();
    assert_eq!(disk.seqs(), [Some(1), Some(2)]);
    disk.restore(&vec![0; lower.len()]);
    chip.set(PLATFORMS[0]);
    let stand = sealed_stand(&disk, &chip).await;
    let sign = stand.sign();
    drop(stand);
    let mut mixed = disk.bytes();
    mixed[SLOT..].copy_from_slice(&lower[SLOT..]);
    disk.restore(&mixed);
    assert_eq!(disk.seqs(), [Some(1), Some(2)]);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.sign(), sign);
    assert_eq!(stand.state().await.0, 404);
    stand.admitted(5).await;
    assert_eq!(stand.put("seller", b"next").await.0, 200);
    assert_eq!(disk.seqs(), [Some(1), Some(2)]);
    let after = disk.bytes();
    assert!(after[..SLOT] == mixed[..SLOT] && after[SLOT..] != mixed[SLOT..]);
    drop(stand);
    let stand = Stand::start(&disk, &chip).await;
    assert_eq!(stand.state().await, (200, b"next".to_vec()));
}

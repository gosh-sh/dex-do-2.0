//! Miner-side measured-UKI wire and source-selection contract. No device is used.

use super::*;
use crate::runtime::{snp_attestation, start, use_sev_guest, DstackAttestor, SnpAttestor};
use std::{process::Command, time::Instant};

const CASES: &str =
    include_str!("../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/cases.json");

fn fixture(challenge: &str) -> (Vec<u8>, [u8; 64], Value) {
    let (report, data) = match challenge {
        "5a" => (
            include_str!("../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/uki2-bound-5a.hex"),
            include_str!("../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/report_data_bound_5a.txt"),
        ),
        "5b" => (
            include_str!("../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/uki2-bound-5b.hex"),
            include_str!("../../../../tests/tee-verifier/fixtures/vpsbg-turin-2026-10-31/report_data_bound_5b.txt"),
        ),
        _ => panic!("unknown test challenge"),
    };
    let cases: Value = serde_json::from_str(CASES).unwrap();
    let case = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == format!("positive_{challenge}"))
        .unwrap();
    (
        hex::decode(report.trim()).unwrap(),
        hex::decode(data.trim()).unwrap().try_into().unwrap(),
        case["evidence"].clone(),
    )
}

#[test]
fn snp_container_matches_frozen_5a() {
    let (report, data, evidence) = fixture("5a");
    assert_eq!(
        hex::encode(snp_attestation(&report, &[], &data).unwrap()),
        evidence["attestation"].as_str().unwrap()
    );
}

#[test]
fn snp_container_matches_frozen_5b() {
    let (report, data, evidence) = fixture("5b");
    assert_eq!(
        hex::encode(snp_attestation(&report, &[], &data).unwrap()),
        evidence["attestation"].as_str().unwrap()
    );
}

/// The GUIDs of an ARK and of a VLEK in a host's certificate table (the GHCB specification).
const ARK_GUID: [u8; 16] = [
    0xc0, 0xb4, 0x06, 0xa4, 0xa8, 0x03, 0x49, 0x52, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0, 0xae,
];
const VLEK_GUID: [u8; 16] = [
    0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1,
];

/// The zeroed page that starts with a host's certificate table of `entries` (section 7.1).
fn host_page(entries: &[([u8; 16], &[u8])]) -> Vec<u8> {
    let (mut page, mut certificates) = (Vec::new(), Vec::new());
    for (guid, certificate) in entries {
        let offset = 24 * (entries.len() + 1) + certificates.len();
        page.extend_from_slice(guid);
        page.extend_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
        page.extend_from_slice(&u32::try_from(certificate.len()).unwrap().to_le_bytes());
        certificates.extend_from_slice(certificate);
    }
    page.extend_from_slice(&[0; 24]);
    page.extend_from_slice(&certificates);
    page.resize(4096, 0);
    page
}

async fn attest_with_host(report: Vec<u8>, buffer: Vec<u8>, data: [u8; 64]) -> Vec<u8> {
    let attestor =
        SnpAttestor::with_host_certificates(move |_| Ok((report.clone(), buffer.clone())));
    attestor.attest(data).await.unwrap()
}

/// Section 7.1: of a report signed with a VLEK, the VLEK certificate in the host's certificate
/// table is the one entry of `cert_chain`, which the verifier core reads. A VCEK report keeps the
/// frozen container whatever the host returns, and a VLEK report without a VLEK in a table that
/// fits its buffer has an empty `cert_chain`.
#[tokio::test]
async fn t7_1_the_snp_evidence_of_a_vlek_report_carries_the_hosts_vlek_in_cert_chain() {
    use tee_miner_verifier::{prepare_collateral, EvidenceEnvelope};
    const ARK: &[u8] =
        include_bytes!("../../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-ark.der");
    const VLEK: &[u8] =
        include_bytes!("../../../../tests/tee-verifier/fixtures/synthetic-vlek/synthetic-vlek.der");
    let (report, data, evidence) = fixture("5a");
    let frozen = hex::decode(evidence["attestation"].as_str().unwrap()).unwrap();
    // `SIGNING_KEY`, bits 4:2 of `KEY_INFO`: 0 (a VCEK) in the fixture, 1 (a VLEK) in its copy.
    assert_eq!((report[0x48] >> 2) & 7, 0);
    let mut vlek_report = report.clone();
    vlek_report[0x48] |= 1 << 2;
    let page = host_page(&[(ARK_GUID, ARK), (VLEK_GUID, VLEK)]);
    let attestation = attest_with_host(vlek_report.clone(), page.clone(), data).await;
    let document: Value = rmp_serde::from_slice(&attestation).unwrap();
    assert_eq!(document["platform"]["data"]["cert_chain"], json!([VLEK]));
    assert_eq!(document["platform"]["data"]["report"], json!(vlek_report));
    let envelope = EvidenceEnvelope {
        v: 1,
        nonce: [0x5a; 32],
        key_manifest: vec![],
        attestation,
    };
    let (collateral, policy) = (
        super::synthetic_snp::collateral(),
        super::synthetic_snp::policy([0; 32]),
    );
    prepare_collateral(&envelope, &collateral, &policy, super::synthetic_snp::NOW).unwrap();
    assert_eq!(attest_with_host(report, page.clone(), data).await, frozen);
    // No VLEK entry, a VLEK that ends past the page, a VLEK after the zero GUID, and a page without
    // a zero GUID.
    let mut overflow = page.clone();
    overflow[40..44].copy_from_slice(&(u32::MAX - 7).to_le_bytes());
    overflow[44..48].copy_from_slice(&16u32.to_le_bytes());
    let mut beyond = page;
    beyond[44..48].copy_from_slice(&4096u32.to_le_bytes());
    let mut after_end = vec![0; 4096];
    after_end[24..40].copy_from_slice(&VLEK_GUID);
    after_end[40..44].copy_from_slice(&48u32.to_le_bytes());
    after_end[44..48].copy_from_slice(&16u32.to_le_bytes());
    let empty = snp_attestation(&vlek_report, &[], &data).unwrap();
    for buffer in [
        vec![],
        vec![0; 4096],
        host_page(&[(ARK_GUID, ARK)]),
        overflow,
        beyond,
        after_end,
        vec![0x11; 4096],
    ] {
        assert_eq!(
            attest_with_host(vlek_report.clone(), buffer, data).await,
            empty
        );
    }
}

#[test]
fn source_selection_requires_exactly_one_present_path() {
    let directory = super::socket_directory();
    let socket = directory.path().join("dstack.sock");
    let device = directory.path().join("sev-guest");
    let neither = use_sev_guest(&socket, &device).unwrap_err();
    assert!(neither.contains("neither"));
    assert!(neither.contains("/var/run/dstack.sock"));
    assert!(neither.contains("/dev/sev-guest"));

    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert!(!use_sev_guest(&socket, &device).unwrap());
    // Presence check only; this file is never opened as an attestation device.
    std::fs::write(&device, []).unwrap();
    let both = use_sev_guest(&socket, &device).unwrap_err();
    assert!(both.contains("both"));
    assert!(both.contains("/var/run/dstack.sock"));
    assert!(both.contains("/dev/sev-guest"));
    drop(listener);
    std::fs::remove_file(&socket).unwrap();
    assert!(use_sev_guest(&socket, &device).unwrap());
}

/// Technical section 7.1: "The miner calls
/// `DstackClientV1::new(Some("/var/run/dstack.sock")).attest(report_data, false)`.
/// The explicit path excludes overriding the address by the variable
/// `DSTACK_SIMULATOR_ENDPOINT`, which the SDK would otherwise read"; section
/// 16, item 3: "Environment variables are not read." A fake dstack socket that
/// the variable names gets no connection from the miner's attestation, while an
/// SDK client given no path connects to it, so the variable is in effect. Only a
/// child process of this test has the variable, so no other test sees it. The
/// socket is named relative to the child's working directory, which keeps its
/// path within the unix socket limit under any `TMPDIR`.
#[tokio::test]
async fn dstack_attestation_ignores_dstack_simulator_endpoint() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const CHILD: &str = "TEE_MINER_TEST_DSTACK_ENDPOINT_CHILD";
    const ENDPOINT: &str = "fake-dstack.sock";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::sev_guest::dstack_attestation_ignores_dstack_simulator_endpoint",
                "--nocapture",
            ])
            .current_dir(directory.path())
            .env(CHILD, "1")
            .env("DSTACK_SIMULATOR_ENDPOINT", ENDPOINT)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let fake = std::os::unix::net::UnixListener::bind(ENDPOINT).unwrap();
    let seen = Arc::new(AtomicBool::new(false));
    let marked = seen.clone();
    // A thread of its own answers whatever the attestation's I/O does.
    std::thread::spawn(move || {
        for stream in fake.incoming() {
            marked.store(true, Ordering::SeqCst);
            drop(stream);
        }
    });
    // The 30 s bounds are this test's own, not the miner's: a socket at the explicit path that
    // never answers would otherwise hang the test.
    let _ = tokio::time::timeout(
        Duration::from_secs(30),
        DstackAttestor::default().attest([0x5a; 64]),
    )
    .await;
    assert!(
        !seen.load(Ordering::SeqCst),
        "the attestation went to DSTACK_SIMULATOR_ENDPOINT"
    );
    let control = dstack_sdk::DstackClientV1::new(None);
    let _ = tokio::time::timeout(
        Duration::from_secs(30),
        control.attest(vec![0x5a; 64], false),
    )
    .await;
    assert!(
        seen.load(Ordering::SeqCst),
        "a client given no path did not reach DSTACK_SIMULATOR_ENDPOINT"
    );
}

fn miner(attestor: Arc<dyn Attestor>) -> Arc<Miner> {
    let mut miner = Miner::new(
        br#"{"v":1,"profiles":{}}"#,
        vec!["alpha".into(), "beta".into()],
        vec![],
        attestor,
    )
    .unwrap();
    let inner = Arc::get_mut(&mut miner).unwrap();
    inner.keys = crate::crypto::Keys::from_test_bytes([0x11; 32], [0x22; 32]);
    *inner.admitted.get_mut().unwrap() = Some(crate::AdmittedInput {
        releases: vec![],
        critical_at: 0,
        transfer_critical_at: 0,
        chain_time: 0,
        valid_until: Some(0),
        policy_selection: hex::encode([0; 32]),
        installed: std::time::Instant::now(),
        withdrawn: false,
        seq: 0,
    });
    let identity = inner.identity.get_mut().unwrap();
    identity.operator = Some(SigningKey::from_bytes(&[0x66; 32]).verifying_key());
    identity
        .tool_keys
        .get_mut("alpha")
        .unwrap()
        .insert("wallet_ed25519".into(), hex::encode([0x77; 32]));
    miner
}

async fn post_attest(miner: Arc<Miner>, nonce: &str) -> (u16, Value) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, miner.operator_router())
            .await
            .unwrap();
    });
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{address}/v1/attest"))
        .json(&json!({"nonce":nonce}))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.json().await.unwrap();
    task.abort();
    (status, body)
}

#[tokio::test]
async fn legacy_v1_snp_source_envelope_matches_both_frozen_uki_cases() {
    let attestor = SnpAttestor::new_for_test(|data| {
        for challenge in ["5a", "5b"] {
            let (report, expected, _) = fixture(challenge);
            if data == expected {
                return Ok(report);
            }
        }
        Err("unexpected test REPORT_DATA".into())
    });
    let miner = miner(Arc::new(attestor));
    for challenge in ["5a", "5b"] {
        let (_, _, expected) = fixture(challenge);
        let current = miner.manifest_snapshot().0;
        let manifest = json!({"kem":current["kem"],"operator":current["operator"],"sign":current["sign"],"tools":current["tools"],"v":1});
        let bytes = serde_json::to_vec(&manifest).unwrap();
        assert_eq!(
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes),
            expected["key_manifest"]
        );
        let response = axum::response::IntoResponse::into_response(
            crate::core::attest_bytes(
                &miner.keys,
                &miner.attestation_lock,
                miner.attestor.as_ref(),
                decode32(expected["nonce"].as_str().unwrap()),
                (&bytes, sha2::Sha256::digest(&bytes).into()),
            )
            .await
            .map(axum::Json),
        );
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let evidence: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, 200);
        // These genuine historical reports bind the exact v1 manifest.
        // Replay the frozen bytes through the attestor without issuing a new v1 identity.
        assert_eq!(evidence, expected);
    }
}

#[tokio::test]
async fn snp_report_data_is_passed_through_without_hashing_or_padding() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let seen = captured.clone();
    let attestor = SnpAttestor::new_for_test(move |data| {
        seen.lock().unwrap().push(data);
        Ok(fixture("5a").0)
    });
    let data = std::array::from_fn(|index| index as u8);
    attestor.attest(data).await.unwrap();
    attestor.attest([0xff; 64]).await.unwrap();
    assert_eq!(*captured.lock().unwrap(), vec![data, [0xff; 64]]);
}

/// The one error body without `metadata`: an unavailable source has no
/// additional data, and `message` describes the failure instead of
/// repeating the code (owner's decision of 2026-11-08).
fn assert_unavailable(status: u16, body: &Value) {
    assert_eq!(status, 503);
    error_body(body, "attestation_unavailable");
    assert!(body["error"].get("metadata").is_none(), "{body}");
    assert_eq!(
        *body,
        json!({"error":{
            "code":"attestation_unavailable",
            "message":"the attestation source did not answer"
        }})
    );
}

#[tokio::test]
async fn snp_open_or_ioctl_failure_uses_the_existing_503_envelope() {
    for error in ["test device open failure", "test ioctl failure"] {
        let miner = miner(Arc::new(SnpAttestor::new_for_test(move |_| {
            Err(error.to_owned())
        })));
        let (status, body) = post_attest(miner, &hex::encode([0x5a; 32])).await;
        assert_unavailable(status, &body);
    }
}

#[tokio::test]
async fn a_caller_that_leaves_keeps_the_snp_source_serialized_until_the_ioctl_returns() {
    let (release, waiting) = std::sync::mpsc::channel();
    let waiting = Mutex::new(waiting);
    let calls = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(Notify::new());
    let called = calls.clone();
    let started = entered.clone();
    let attestor = SnpAttestor::new_for_test(move |_| {
        let call = called.fetch_add(1, Ordering::SeqCst);
        started.notify_one();
        if call == 0 {
            waiting
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| "test ioctl release timed out".to_owned())?;
        }
        Ok(fixture("5a").0)
    });
    let miner = miner(Arc::new(attestor));
    let first_miner = miner.clone();
    let first =
        tokio::spawn(async move { post_attest(first_miner, &hex::encode([0x5a; 32])).await });
    tokio::time::timeout(Duration::from_secs(1), entered.notified())
        .await
        .unwrap();
    // The first caller leaves while the source works; the second waits.
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let second = tokio::spawn(async move { post_attest(miner, &hex::encode([0x5a; 32])).await });
    let overlapped = tokio::time::timeout(Duration::from_millis(50), entered.notified())
        .await
        .is_ok();
    release.send(()).unwrap();
    let (status, _) = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !overlapped,
        "an ioctl whose caller left must still hold source serialization"
    );
    assert_eq!(status, 200);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn sigterm_exits_successfully_while_snp_call_is_held() {
    const READY: &str = "TEE_MINER_TEST_SNP_SIGTERM_READY";
    if let Some(ready) = std::env::var_os(READY) {
        let result = start(async {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            let entered = Arc::new(Notify::new());
            let started = entered.clone();
            let attestor = SnpAttestor::new_for_test(move |_| {
                started.notify_one();
                // This callback never returns or releases the SNP source guard.
                loop {
                    std::thread::park();
                }
            });
            let request = tokio::spawn(async move { attestor.attest([0x5a; 64]).await });
            entered.notified().await;
            std::fs::write(ready, []).unwrap();
            sigterm.recv().await.unwrap();
            request.abort();
            Ok(())
        });
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }

    let directory = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let ready = directory.path().join("snp-held");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::sev_guest::sigterm_exits_successfully_while_snp_call_is_held",
            "--nocapture",
        ])
        .env(READY, &ready)
        .spawn()
        .unwrap();
    let startup_deadline = Instant::now() + Duration::from_secs(10);
    while !ready.exists() {
        assert!(
            child.try_wait().unwrap().is_none(),
            "shutdown child exited before entering the SNP callback"
        );
        if Instant::now() >= startup_deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("shutdown child did not enter the SNP callback within 10 s");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let shutdown_started = Instant::now();
    let signal = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    if !signal.success() {
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("could not send SIGTERM to shutdown child");
    }
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if shutdown_started.elapsed() >= Duration::from_secs(2) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("SIGTERM did not exit while the SNP callback was held within 2 s");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(0));
    assert!(shutdown_started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn vcek_evidence_has_only_the_report_chain_configuration_and_uki_data() {
    let (report, data, _) = fixture("5a");
    let bytes = attest_with_host(report.clone(), vec![], data).await;
    let document: Value = rmp_serde::from_slice(&bytes).unwrap();
    assert_eq!(
        document,
        json!({
            "version":1,
            "platform":{"kind":"sev-snp","data":{"report":report,"cert_chain":[],"mr_config":"{}"}},
            "stack":{"kind":"uki","data":{"report_data":data.to_vec()}}
        })
    );
}

#[tokio::test]
async fn a_late_attestation_still_delivers_the_provider_answer() {
    for delay in [29, 31] {
        let called = Arc::new(AtomicUsize::new(0));
        let calls = called.clone();
        let attestor = DstackAttestor::new_for_test(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                Ok(vec![0x42, 0x71])
            })
        });
        let miner = miner(Arc::new(attestor));
        let nonce = hex::encode([0x83; 32]);
        let start = tokio::time::Instant::now();
        let (status, body) = post_attest(miner, &nonce).await;
        let elapsed = start.elapsed().as_secs();
        assert_eq!(called.load(Ordering::SeqCst), 1);
        assert_eq!(elapsed, delay);
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["attestation"], "4271");
    }
}

/// Rule 75b8a38c. Keep the signed Milan report intact and flip only the
/// final bit of the accompanying leaf signature. The guest transports both
/// versions even though the retained CRL cannot qualify this old leaf.
#[tokio::test]
async fn milan_vlek_signature_damage_survives_the_guest_reader() {
    const REPORT: &[u8] =
        include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/milan_vlek_report.bin");
    const LEAF: &[u8] =
        include_bytes!("../../../../tests/tee-verifier/fixtures/trustee/milan_vlek.der");
    let data = REPORT[0x50..0x90].try_into().unwrap();
    let mut damaged = LEAF.to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    for leaf in [LEAF, damaged.as_slice()] {
        let page = host_page(&[(VLEK_GUID, leaf)]);
        let wire = attest_with_host(REPORT.to_vec(), page, data).await;
        let document: Value = rmp_serde::from_slice(&wire).unwrap();
        let platform = &document["platform"]["data"];
        assert_eq!(platform["report"], json!(REPORT));
        assert_eq!(
            platform["cert_chain"],
            json!([leaf]),
            "75b8a38c: preserve the host VLEK"
        );
        assert_eq!(document["stack"]["data"]["report_data"], json!(&data[..]));
    }
}

//! The hosting rows of the module's status (Extensions X3) and the repetition of a refused
//! disposal (Security Protocol S6).
use super::*;

const SECOND_IMAGE: &[u8] = b"MZ\0test-only second synthetic daughter UKI";

/// "`daughters`: array of {release_id, hosting_profile_sha256, tenant_sha256}, sorted unique by
/// release/profile; only actual activated session, measured bundle and matching installed
/// profile": two releases with four profiles each, packaged in the opposite order and with one
/// of them twice, beside the profiles of another provider, of another platform and of the route
/// without a module.
#[tokio::test]
async fn the_status_lists_each_hosting_row_once_in_the_order_of_release_and_profile() {
    let miner = Sha256::digest(IMAGE).into();
    let row = |manifest: u8| HostingProfile {
        api_manifest_sha256: [manifest; 32],
        ..hosting_profile("dummy", Route::Module)
    };
    let mut releases: Vec<(&[u8], [u8; 32])> = [DAUGHTER_IMAGE, SECOND_IMAGE]
        .map(|image| (image, Sha256::digest(image).into()))
        .into();
    releases.sort_by_key(|(_, release_id)| std::cmp::Reverse(*release_id));
    let mut policy = synthetic::trust();
    policy.snp.uki = SyntheticSnp::new().policy(miner).snp.uki;
    let module = Deployment::new_for_test(
        DeploymentInputs {
            profiles_json: serde_json::to_vec(&json!({"v":1,"profiles":{"dummy":{"plugin":"dummy",
                "origins":{"api":"https://dummy.invalid"},"params":{"plan":{}}}}}))
            .unwrap(),
            releases: vec![Release {
                release_id: miner,
                image: IMAGE.to_vec(),
            }],
            daughters: releases
                .iter()
                .map(|(image, release_id)| DaughterRelease {
                    release_id: *release_id,
                    platform: verifier::Platform::Snp,
                    measurements: synthetic::measurements(*release_id),
                    image: image.to_vec(),
                    hosting_profiles: vec![
                        row(4),
                        row(3),
                        hosting_profile("other", Route::Module),
                        hosting_profile("dummy", direct_route()),
                        HostingProfile {
                            platform: "tdx".into(),
                            ..row(5)
                        },
                        row(2),
                        row(1),
                        row(3),
                    ],
                })
                .collect(),
            policy,
            collateral: vec![serde_json::from_slice(&synthetic::collateral()).unwrap()],
            module_release_id: MODULE_RELEASE,
            verifier_executables: vec![],
        },
        vec![Box::new(DummyConsole(Default::default()))],
        Arc::new(FixtureAttestor::default()),
        target(1),
        Origins::new,
        TestOptions {
            origins_client: reqwest::Client::new(),
            nonces: vec![],
            now_seconds: synthetic::NOW,
            poll_interval: Duration::from_secs(10),
        },
    )
    .unwrap();
    install(&module, TOKEN.as_bytes(), Some(TENANT));
    let mut expected: Vec<_> = releases
        .iter()
        .flat_map(|(_, release_id)| (1..=4).map(move |n| (*release_id, row(n).sha256())))
        .collect();
    expected.sort();
    let expected: Vec<_> = expected
        .iter()
        .map(|(release_id, profile)| {
            json!({"release_id":hex::encode(release_id),
                "hosting_profile_sha256":hex::encode(profile),
                "tenant_sha256":hex::encode(TENANT)})
        })
        .collect();
    assert_eq!(
        module.status()["providers"]["dummy"]["daughters"],
        json!(expected)
    );
}

/// "After proved first-hop wallet-to-Nitro refusal, recheck current authority and submit through
/// the ordinary path" (S6): without the module's registration a refused TDD1 is not sent again,
/// and with it the same bytes are.
#[tokio::test(start_paused = true)]
async fn a_refused_disposal_waits_for_the_registration_of_the_module() {
    let (_, _, m, c) = delivered().await;
    {
        let mut view = c.snapshot.lock().unwrap();
        let facts = &mut view.daughters[0];
        facts.delete = facts.recorded;
    }
    step(&m, &c).await;
    let mut expected = c.sent.lock().unwrap().clone();
    let disposal = expected.last().unwrap().clone();
    assert!(disposal.answer.starts_with(b"TDD1"));
    {
        let mut view = c.snapshot.lock().unwrap();
        view.answer_refusals = vec![(expected.len() as u64, NOT_ACTIVE)];
        view.registration_active = false;
    }
    step(&m, &c).await;
    assert_eq!(*c.sent.lock().unwrap(), expected);
    c.snapshot.lock().unwrap().registration_active = true;
    step(&m, &c).await;
    expected.push(disposal);
    assert_eq!(*c.sent.lock().unwrap(), expected);
}

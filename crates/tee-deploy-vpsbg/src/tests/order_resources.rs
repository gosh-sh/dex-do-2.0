//! Order-resource capability checks against a local HTTPS console.

use super::harness::*;
use crate::Vpsbg;
use serde_json::json;
use std::sync::Mutex;
use tee_miner_provider_api::{ConsolePlugin, DeployProgress, DeployStep, PluginError};

type ProgressRecord = (DeployStep, Option<String>, Option<String>);

#[tokio::test]
async fn recorded_twenty_character_live_image_matches_only_its_order_prefix() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/recorded-twenty-character-image-name.json"
    ))
    .unwrap();
    let label = fixture["label"].as_str().unwrap();
    let name = fixture["requested_name"].as_str().unwrap();
    assert_eq!(name, format!("o{}", &label[..19]));
    assert_eq!(fixture["images"][0]["name"], name);
    // The retained `receipt` is the own list snapshot, not a raw upload receipt.
    assert_eq!(fixture["receipt"], fixture["images"][0]);
    let other_label = format!(
        "{}{}{}",
        &label[..13],
        if &label[13..14] == "0" { "1" } else { "0" },
        &label[14..]
    );
    assert_eq!(&other_label[..13], &label[..13]);
    assert_ne!(&other_label[..19], &label[..19]);
    for (query, expected) in [(label, vec!["587"]), (other_label.as_str(), vec![])] {
        let dummy = Dummy::start(vec![
            Reply::json(json!([])),
            Reply::json(fixture["images"].clone()),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let found = Vpsbg.find(&net, &session, query).await.unwrap();
        assert_eq!(found.image_ids, expected);
        assert!(found.machine_ids.is_empty());
        assert_eq!(dummy.methods(), ["GET", "GET"]);
    }
}

#[tokio::test]
async fn recorded_legacy_name_stays_exact_and_does_not_match_the_new_image_form() {
    // Preserve the historical record byte for byte; it predates the new image form.
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/recorded-truncated-image-name.json")).unwrap();
    let requested = fixture["requested_name"].as_str().unwrap();
    let returned = fixture["receipt"]["name"].as_str().unwrap();
    let label = fixture["label"].as_str().unwrap();
    assert_eq!(returned, &requested[..20]);
    assert!(!returned.contains(label));
    assert_eq!(fixture["receipt"], fixture["images"][0]);
    let colliding_label = format!("{}{}", &label[..14], "0".repeat(50));
    assert_ne!(label, colliding_label);
    assert_eq!(
        &format!("order-{colliding_label}-10001.efi")[..20],
        returned
    );
    for full_label in [label, &colliding_label] {
        let dummy = Dummy::start(vec![
            Reply::json(json!({"data":[],"links":{"next":null}})),
            Reply::json(fixture["images"].clone()),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let found = Vpsbg.find(&net, &session, full_label).await.unwrap();
        assert!(found.image_ids.is_empty());
        assert!(found.machine_ids.is_empty());
        assert_eq!(dummy.methods(), ["GET", "GET"]);
    }
}

/// The order with the resource label `digest`, and the launch data of its machine.
fn order(digest: &str) -> tee_miner_provider_api::OrderLabel<'_> {
    tee_miner_provider_api::OrderLabel {
        digest,
        locator: [0x4d; 40],
        port: 23456,
    }
}

/// The console's record of `server` with the launch data `envelope`.
fn with_launch_data(mut server: serde_json::Value, envelope: &str) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    server["startup_script"] = json!({
        "exists":true,"type":"cloud_init","bytes":envelope.len(),
        "sha256":hex::encode(Sha256::digest(envelope.as_bytes())),
    });
    server
}

#[derive(Default)]
struct CapturedProgress(Mutex<Vec<ProgressRecord>>);

impl DeployProgress for CapturedProgress {
    fn reclaimable_order_labels(&self) -> Option<Vec<String>> {
        Some(vec!["0123456789abcdef".repeat(4), "e".repeat(64)])
    }

    fn record(&self, step: DeployStep, machine_id: Option<&str>, image_id: Option<&str>) {
        self.0.lock().unwrap().push((
            step,
            machine_id.map(str::to_owned),
            image_id.map(str::to_owned),
        ));
    }
}

#[tokio::test]
async fn order_deployment_fails_closed_without_an_authoritative_label_protocol() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    for label in ["", "a", &"A".repeat(64)] {
        let progress = CapturedProgress::default();
        let failure = Vpsbg
            .deploy(&net, &session, UKI, &plan(), order(label), &progress)
            .await
            .err()
            .expect("unsupported order labels must refuse deployment");
        assert_eq!(failure.step, DeployStep::Request);
        assert!(failure.machine_id.is_none());
        assert!(failure.image_id.is_none());
        failed::<()>(Err(failure.error));
        assert_eq!(
            *progress.0.lock().unwrap(),
            [(DeployStep::Request, None, None)]
        );
    }
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn find_matches_exact_image_name_and_full_machine_label_without_substrings() {
    let label = "0".repeat(64);
    let hostname = format!("a{}", "0".repeat(49));
    let filename = format!("o{}", &label[..19]);
    let dummy=Dummy::start(vec![
        Reply::json(json!({"data":[{"id":123,"hostname":hostname,"status":"active"},{"id":124,"hostname":format!("{hostname}x"),"status":"active"},{"id":125,"hostname":hostname,"status":"terminated","delete_pending":false}],"links":{"next":null}})),
        Reply::json(json!([{"id":456,"name":filename,"size":31,"in_use":false},{"id":457,"name":format!("{filename}.bak"),"size":31,"in_use":false}]))
    ]).await;
    let (net, session) = dummy.activate().await;
    let found = Vpsbg.find(&net, &session, &label).await.unwrap();
    assert_eq!(found.machine_ids, ["123"]);
    assert_eq!(found.image_ids, ["456"]);
    assert_eq!(dummy.methods(), ["GET", "GET"]);
}

#[tokio::test]
async fn documented_sanitized_resource_list_fixtures_are_discoverable() {
    // Public API list schemas, with synthetic names and IDs only.
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/resource-lists.json")).unwrap();
    let dummy = Dummy::start(vec![
        Reply::json(fixture["servers"].clone()),
        Reply::json(fixture["images"].clone()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let found = Vpsbg.find(&net, &session, &"0".repeat(64)).await.unwrap();
    assert_eq!(found.machine_ids, ["123"]);
    assert_eq!(found.image_ids, ["456"]);
}

#[tokio::test]
async fn recorded_sanitized_resource_list_shapes_are_discoverable() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/recorded-resource-lists.json")).unwrap();
    let dummy = Dummy::start(vec![
        Reply::json(fixture["servers"].clone()),
        Reply::json(fixture["images"].clone()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let found = Vpsbg.find(&net, &session, &"0".repeat(64)).await.unwrap();
    assert_eq!(found.machine_ids, ["10001"]);
    assert_eq!(found.image_ids, ["467"]);
}

#[tokio::test]
async fn image_discovery_does_not_infer_or_inspect_an_associated_machine() {
    let label = "0".repeat(64);
    let dummy = Dummy::start(vec![
        Reply::json(json!({"data":[{"id":123,"hostname":"existing-host","status":"active"}],"links":{"next":null}})),
        Reply::json(json!([{"id":456,"name":format!("o{}", &label[..19]),"in_use":false}])),
    ]).await;
    let (net, session) = dummy.activate().await;
    let found = Vpsbg.find(&net, &session, &label).await.unwrap();
    assert!(found.machine_ids.is_empty());
    assert_eq!(found.image_ids, ["456"]);
    assert_eq!(dummy.methods(), ["GET", "GET"]);
}

#[tokio::test]
async fn image_name_requires_exact_twenty_characters_and_canonical_label() {
    let label = "0".repeat(64);
    let name = format!("o{}", &label[..19]);
    for other in [
        format!("{name}.efi"),
        format!("{name}x"),
        name[..19].to_owned(),
        format!("x{name}"),
        format!("order-{label}-123.efi"),
        "o1111111111111111111".to_owned(),
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(json!([])),
            Reply::json(json!([{"id":456,"name":other}])),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let found = Vpsbg.find(&net, &session, &label).await.unwrap();
        assert!(found.machine_ids.is_empty());
        assert!(found.image_ids.is_empty());
        assert_eq!(dummy.methods(), ["GET", "GET"]);
    }
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    for invalid in ["", "a", &"A".repeat(64), &"g".repeat(64)] {
        failed(Vpsbg.find(&net, &session, invalid).await);
    }
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn recorded_truncation_semantics_preserve_the_new_name_for_the_original_order() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/recorded-truncated-image-name.json")).unwrap();
    let label = fixture["label"].as_str().unwrap();
    let requested = fixture["requested_name"].as_str().unwrap();
    let returned = fixture["receipt"]["name"].as_str().unwrap();
    assert_eq!(returned, &requested[..20]);
    // Derived offline projection, not a new live record: apply the observed first-20
    // transformation to the authorized new filename, retaining the recorded shape.
    let filename = format!("o{}", &label[..19]);
    let mut records = fixture["images"].clone();
    records[0]["name"] = json!(&filename[..returned.len()]);
    let other_label = format!(
        "{}{}{}",
        &label[..13],
        if &label[13..14] == "0" { "1" } else { "0" },
        &label[14..]
    );
    assert_eq!(&other_label[..13], &label[..13]);
    for (query, expected) in [(label, vec!["583"]), (other_label.as_str(), vec![])] {
        let dummy = Dummy::start(vec![Reply::json(json!([])), Reply::json(records.clone())]).await;
        let (net, session) = dummy.activate().await;
        let found = Vpsbg.find(&net, &session, query).await.unwrap();
        assert_eq!(found.image_ids, expected);
        assert!(found.machine_ids.is_empty());
        assert_eq!(dummy.methods(), ["GET", "GET"]);
    }
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn existing_server_default_plan_never_lists_plans_or_orders() {
    let dummy = Dummy::start(vec![Reply::status(404, json!({}))]).await;
    let net = dummy.origins();
    let mut profile = profile();
    profile.params = json!({"plan":{"server_id":123}});
    let (session, tenant) = Vpsbg
        .activate(
            &net,
            &profile,
            zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec()),
        )
        .await
        .unwrap();
    assert_eq!(tenant, Some(tenant_sha256()));
    let failure = Vpsbg
        .deploy(
            &net,
            &session,
            UKI,
            &json!({}),
            order(&"0".repeat(64)),
            &CapturedProgress::default(),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Request);
    assert_eq!(dummy.methods(), ["GET"]);
    assert_eq!(dummy.requests()[0].target, "/v1/servers/123");
}

#[test]
#[cfg(not(feature = "test-existing-machine"))]
fn production_default_plan_cannot_pin_a_machine_that_retry_must_replace() {
    let mut profile = profile();
    profile.params = json!({"plan":{"server_id":123}});
    assert!(Vpsbg.check_profile(&profile).is_err());
}

/// Even a cancellation raised at the POST boundary must preserve the order receipt.
/// A disconnected POST and a receipt awaiting activation both lack a terminal inspection.
#[tokio::test]
async fn cancelled_create_distinguishes_a_missing_reply_from_a_processing_receipt() {
    struct Cancel {
        changing: std::sync::atomic::AtomicBool,
        progress: CapturedProgress,
    }
    impl DeployProgress for Cancel {
        fn changing(&self) {
            self.changing
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        fn record(&self, step: DeployStep, machine: Option<&str>, image: Option<&str>) {
            self.progress.record(step, machine, image);
        }
        fn finish_requested(&self) -> bool {
            self.changing.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn finished(&self) {
            panic!("a processing or lost reply cannot settle the create");
        }
    }
    for receipt in [false, true] {
        let reply = if receipt {
            Reply::status(202, json!({"data":[{"id":123,"status":"processing"}]}))
        } else {
            Reply::Disconnect
        };
        let dummy = Dummy::start(vec![
            Reply::json(json!({"data":[{"key":"vps-test","available":true}]})),
            Reply::json(json!([])),
            reply,
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let trace = Cancel {
            changing: false.into(),
            progress: CapturedProgress::default(),
        };
        let label = "f".repeat(64);
        let failure = Vpsbg
            .deploy(&net, &session, UKI, &plan(), order(&label), &trace)
            .await
            .err()
            .unwrap();
        assert_eq!(failure.step, DeployStep::Order);
        assert_eq!(failure.machine_id.as_deref(), receipt.then_some("123"));
        assert_eq!(dummy.methods(), ["GET", "GET", "POST"]);
        assert_eq!(dummy.requests()[2].target, "/v1/servers");
        let mut expected = vec![
            (DeployStep::Request, None, None),
            (DeployStep::Order, None, None),
        ];
        if receipt {
            expected.push((DeployStep::Order, Some(SERVER_ID.to_owned()), None));
        }
        assert!(trace.finish_requested());
        assert_eq!(*trace.progress.0.lock().unwrap(), expected);
    }
}

/// A purchased server must keep both IDs when R7 arrives at the selection receipt.
#[tokio::test]
async fn purchased_selection_cancellation_keeps_the_receipts_and_the_unfinished_change() {
    // Create, upload, reinstall and measured boot each change something.
    #[derive(Default)]
    struct Selection {
        progress: CapturedProgress,
        pending: Mutex<bool>,
        changes: Mutex<usize>,
    }
    impl DeployProgress for Selection {
        fn record(&self, step: DeployStep, machine: Option<&str>, image: Option<&str>) {
            self.progress.record(step, machine, image);
        }
        fn changing(&self) {
            *self.pending.lock().unwrap() = true;
            *self.changes.lock().unwrap() += 1;
        }
        fn finished(&self) {
            *self.pending.lock().unwrap() = false;
        }
        fn finish_requested(&self) -> bool {
            *self.pending.lock().unwrap() && *self.changes.lock().unwrap() == 4
        }
    }
    let label = "f".repeat(64);
    let mut machine = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    machine["hostname"] = json!(crate::order_hostname(&label).unwrap());
    machine["server_image"] = json!({"id":122});
    let launch = tee_miner_provider_api::daughter_locator::envelope(&[0x4d; 40], 123, 23456);
    let seeded = with_launch_data(machine.clone(), &launch);
    let dummy = Dummy::start(vec![
        Reply::json(json!({"data":[{"key":"vps-test","available":true}]})),
        Reply::json(json!([])),
        Reply::status(202, json!({"data":[{"id":123,"status":"processing"}]})),
        Reply::json(machine.clone()),
        Reply::json(json!({"id":456,"size":UKI.len(),"in_use":false})),
        Reply::json(machine),
        Reply::json(json!({"id":123})),
        Reply::json(seeded.clone()),
        Reply::json(seeded),
        Reply::json(json!({"id":123})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let trace = Selection::default();
    let failure = Vpsbg
        .deploy_labeled(
            &net,
            &session,
            UKI,
            &plan(),
            order(&label),
            &trace,
            std::time::Duration::ZERO,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Start);
    assert_eq!(failure.machine_id.as_deref(), Some(SERVER_ID));
    assert_eq!(failure.image_id.as_deref(), Some(IMAGE_ID));
    assert!(trace.finish_requested());
    assert_eq!(
        dummy.methods(),
        ["GET", "GET", "POST", "GET", "POST", "GET", "POST", "GET", "GET", "POST"]
    );
    assert_eq!(dummy.requests()[9].target, "/v1/servers/123/measured-boot");
}

#[tokio::test]
async fn ordering_plan_persists_the_complete_label_in_create_name() {
    let label = "f".repeat(64);
    let dummy = Dummy::start(vec![
        Reply::json(json!({"data":[{"key":"vps-test","available":true}]})),
        Reply::json(json!([])),
        Reply::status(422, json!({"message":"not ordered"})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let progress = CapturedProgress::default();
    let failure = Vpsbg
        .deploy(&net, &session, UKI, &plan(), order(&label), &progress)
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Order);
    let requests = dummy.requests();
    assert_eq!(dummy.methods(), ["GET", "GET", "POST"]);
    assert_eq!(requests[2].target, "/v1/servers");
    let body: serde_json::Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(body["name"], crate::order_hostname(&label).unwrap());
    assert_eq!(body["amd_sev_level"], 3);
}

#[test]
fn hostname_encodes_every_bit_of_zero_and_maximum_label() {
    let zero = crate::order_hostname(&"0".repeat(64)).unwrap();
    assert_eq!(zero, format!("a{}", "0".repeat(49)));
    let max = crate::order_hostname(&"f".repeat(64)).unwrap();
    for (label, encoded) in [
        ("0".repeat(64), zero),
        ("f".repeat(64), max),
        (
            format!("{}1", "0".repeat(63)),
            crate::order_hostname(&format!("{}1", "0".repeat(63))).unwrap(),
        ),
    ] {
        assert_eq!(encoded.len(), 50);
        assert!((b'a'..=b'g').contains(&encoded.as_bytes()[0]));
        let mut decoded = [0u8; 32];
        decoded[31] = encoded.as_bytes()[0] - b'a';
        for byte in encoded.bytes().skip(1) {
            let mut carry = if byte.is_ascii_digit() {
                byte - b'0'
            } else {
                byte - b'a' + 10
            } as u16;
            for part in decoded.iter_mut().rev() {
                let next = u16::from(*part) * 36 + carry;
                *part = next as u8;
                carry = next >> 8;
            }
            assert_eq!(carry, 0);
        }
        assert_eq!(hex::encode(decoded), label);
    }
    assert_ne!(
        crate::order_hostname(&"a".repeat(64)).unwrap(),
        crate::order_hostname(&"b".repeat(64)).unwrap()
    );
}

#[tokio::test]
async fn a_labeled_order_reinstalls_before_upload_and_preserves_hostname_and_progress() {
    let label = "0".repeat(64);
    let mut public = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    public["hostname"] = json!(crate::order_hostname(&label).unwrap());
    public["server_image"] = json!({"id":122});
    let envelope = tee_miner_provider_api::daughter_locator::envelope(&[0x4d; 40], 123, 23456);
    let seeded = with_launch_data(public.clone(), &envelope);
    let running = changed(
        seeded.clone(),
        "/state/measured_boot/kernel_image/id",
        json!(456),
    );
    let dummy = Dummy::start(vec![
        Reply::json(public.clone()),
        Reply::json(public),
        Reply::json(json!({"id":123})),
        Reply::json(seeded.clone()),
        Reply::json(json!([])),
        Reply::json(
            json!({"id":456,"name":format!("o{}", &label[..19]),"size":UKI.len(),"in_use":false}),
        ),
        Reply::json(seeded),
        Reply::json(running.clone()),
        Reply::json(running),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let progress = CapturedProgress::default();
    let machine = Vpsbg
        .deploy_labeled(
            &net,
            &session,
            UKI,
            &json!({"server_id":123}),
            order(&label),
            &progress,
            crate::Inspections::ZERO,
        )
        .await
        .unwrap();
    assert_eq!(machine.machine_id, SERVER_ID);
    assert_eq!(machine.image_id.as_deref(), Some(IMAGE_ID));
    let requests = dummy.requests();
    assert_eq!(
        dummy.methods(),
        ["GET", "GET", "POST", "GET", "GET", "POST", "GET", "POST", "GET"]
    );
    assert_image_multipart(&requests[5], Some(&format!("o{}", &label[..19])));
    assert_eq!(
        super::create::create_metadata(&requests[2].body),
        json!({"image_id":122,"user_data":envelope})
    );
    assert!(progress.0.lock().unwrap().contains(&(
        DeployStep::Upload,
        Some(SERVER_ID.into()),
        None
    )));
    assert!(progress.0.lock().unwrap().contains(&(
        DeployStep::Start,
        Some(SERVER_ID.into()),
        Some(IMAGE_ID.into())
    )));
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn pinned_default_machine_deletion_is_refused_before_any_request() {
    let dummy = Dummy::start(vec![]).await;
    let net = dummy.origins();
    let mut profile = profile();
    profile.params = json!({"plan":{"server_id":10001}});
    let (session, tenant) = Vpsbg
        .activate(
            &net,
            &profile,
            zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec()),
        )
        .await
        .unwrap();
    assert_eq!(tenant, Some(tenant_sha256()));
    for id in ["10001", "010001"] {
        assert!(Vpsbg.delete_machine(&net, &session, id).await.is_err());
        assert_eq!(dummy.connection_count(), 0);
    }
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn pinned_default_plan_does_not_prevent_another_machine_deletion() {
    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::raw(204, b""),
        Reply::status(404, json!({"message":"Not Found"})),
    ])
    .await;
    let net = dummy.origins();
    let mut profile = profile();
    profile.params = json!({"plan":{"server_id":10001}});
    let (session, tenant) = Vpsbg
        .activate(
            &net,
            &profile,
            zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec()),
        )
        .await
        .unwrap();
    assert_eq!(tenant, Some(tenant_sha256()));
    Vpsbg
        .delete_machine(&net, &session, SERVER_ID)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
}

#[tokio::test]
async fn deletion_confirms_exact_image_absent_after_documented_delete() {
    let dummy = Dummy::start(vec![
        Reply::json(json!([{"id":456,"name":"own.efi","size":31,"in_use":false}])),
        Reply::raw(204, b""),
        Reply::json(json!([])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Vpsbg.delete_image(&net, &session, IMAGE_ID).await.unwrap();
    assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
    assert_eq!(dummy.requests()[1].target, "/v1/measured-boot-images/456");
}

#[tokio::test]
async fn deletion_of_missing_resources_requires_authenticated_inspection_only() {
    let dummy = Dummy::start(vec![
        Reply::json(json!([])),
        Reply::status(404, json!({"message":"Not Found"})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Vpsbg.delete_image(&net, &session, IMAGE_ID).await.unwrap();
    Vpsbg
        .delete_machine(&net, &session, SERVER_ID)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET", "GET"]);
}

#[tokio::test]
async fn server_deletion_uses_exact_hostname_confirmation_and_requires_absence() {
    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::raw(204, b""),
        Reply::status(404, json!({"message":"Not Found"})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Vpsbg
        .delete_machine(&net, &session, SERVER_ID)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
    let target = reqwest::Url::parse(&format!(
        "https://api.vpsbg.eu{}",
        dummy.requests()[1].target
    ))
    .unwrap();
    assert_eq!(target.path(), "/v1/servers/123");
    let query: std::collections::BTreeMap<_, _> = target.query_pairs().collect();
    assert_eq!(
        query.get("hostname").map(|x| x.as_ref()),
        Some("dedicated-test-target")
    );
    assert!(query.get("reason").is_some_and(|reason| !reason.is_empty()));
    assert_eq!(query.len(), 2);
}

#[tokio::test]
async fn deletion_acknowledgement_without_absence_is_not_success() {
    let dummy = Dummy::start(vec![
        Reply::json(json!([{"id":456,"in_use":false}])),
        Reply::raw(204, b""),
        Reply::json(json!([{"id":456,"in_use":false}])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    failed(Vpsbg.delete_image(&net, &session, IMAGE_ID).await);
    assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::raw(204, b""),
        Reply::json(server(111)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    failed(Vpsbg.delete_machine(&net, &session, SERVER_ID).await);
    assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
}

/// Security Protocol S6: a definitive refusal is the answer to the deletion itself, never that of
/// a read before or after it.
#[tokio::test]
async fn only_the_answer_to_a_deletion_refuses_it() {
    let image = || Reply::json(json!([{"id":456,"in_use":false}]));
    let machine = || Reply::json(server(111));
    let refused = || Reply::raw(403, b"");
    let done = || Reply::raw(204, b"");
    for (replies, definitive) in [
        (vec![refused()], false),
        (vec![image(), refused()], true),
        (vec![image(), done(), refused()], false),
    ] {
        let dummy = Dummy::start(replies).await;
        let (net, session) = dummy.activate().await;
        let result = Vpsbg.delete_image(&net, &session, IMAGE_ID).await;
        let provider = matches!(result, Err(PluginError::Provider(403)));
        assert!(result.is_err());
        assert_eq!(provider, definitive, "{:?}", dummy.methods());
    }
    for (replies, definitive) in [
        (vec![refused()], false),
        (vec![machine(), refused()], true),
        (vec![machine(), done(), refused()], false),
    ] {
        let dummy = Dummy::start(replies).await;
        let (net, session) = dummy.activate().await;
        let result = Vpsbg.delete_machine(&net, &session, SERVER_ID).await;
        let provider = matches!(result, Err(PluginError::Provider(403)));
        assert!(result.is_err());
        assert_eq!(provider, definitive, "{:?}", dummy.methods());
    }
}

#[tokio::test]
async fn image_in_use_is_refused_without_deletion() {
    let dummy = Dummy::start(vec![Reply::json(json!([{"id":456,"in_use":true}]))]).await;
    let (net, session) = dummy.activate().await;
    failed(Vpsbg.delete_image(&net, &session, IMAGE_ID).await);
    assert_eq!(dummy.methods(), ["GET"]);
}

#[tokio::test]
async fn reuse_preflight_is_read_only_and_requires_an_eligible_unlocked_snp_machine() {
    let public = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    let dummy = Dummy::start(vec![Reply::json(public.clone())]).await;
    let (net, session) = dummy.activate().await;
    Vpsbg.check_reuse(&net, &session, SERVER_ID).await.unwrap();
    assert_eq!(dummy.methods(), ["GET"]);
    let mut installing = public.clone();
    // The seed may keep reporting installation for hours after the lock clears.
    installing["state"]["cloud_init_installing"] = json!(true);
    let dummy = Dummy::start(vec![
        Reply::json(installing.clone()),
        Reply::json(installing),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Vpsbg.check_reuse(&net, &session, SERVER_ID).await.unwrap();
    Vpsbg.check_reuse(&net, &session, SERVER_ID).await.unwrap();
    assert_eq!(dummy.methods(), ["GET", "GET"]);
    for record in [
        changed(public.clone(), "/locked", json!(true)),
        changed(public.clone(), "/state/amd_sev_level", json!(2)),
        changed(public.clone(), "/id", json!(124)),
        server(111),
    ] {
        let dummy = Dummy::start(vec![Reply::json(record)]).await;
        let (net, session) = dummy.activate().await;
        failed(Vpsbg.check_reuse(&net, &session, SERVER_ID).await);
        assert_eq!(dummy.methods(), ["GET"]);
    }
}

#[tokio::test]
async fn fixture_deployment_helper_validates_before_console_traffic() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    let failure = Vpsbg
        .deploy_for_test(&net, &session, b"", &plan())
        .await
        .err()
        .expect("empty fixture image must be rejected");
    assert_eq!(failure.step, DeployStep::Request);
    assert!(failure.machine_id.is_none());
    assert!(failure.image_id.is_none());
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn deletion_confirmation_accepts_only_exact_completed_termination() {
    let mut terminal = server(111);
    terminal["status"] = json!("terminated");
    terminal["delete_pending"] = json!(false);
    // A retry after confirmed termination must not replay the delete mutation.
    let dummy = Dummy::start(vec![Reply::json(terminal.clone())]).await;
    let (net, session) = dummy.activate().await;
    Vpsbg
        .delete_machine(&net, &session, SERVER_ID)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET"]);
    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::raw(204, b""),
        Reply::json(terminal.clone()),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Vpsbg
        .delete_machine(&net, &session, SERVER_ID)
        .await
        .unwrap();
    assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
    let mut missing = terminal.clone();
    missing.as_object_mut().unwrap().remove("delete_pending");
    for record in [
        changed(terminal.clone(), "/delete_pending", json!(true)),
        changed(terminal.clone(), "/delete_pending", json!(null)),
        changed(terminal.clone(), "/delete_pending", json!(0)),
        changed(terminal.clone(), "/status", json!("active")),
        changed(terminal.clone(), "/id", json!(124)),
        missing,
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(server(111)),
            Reply::raw(204, b""),
            Reply::json(record),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(Vpsbg.delete_machine(&net, &session, SERVER_ID).await);
        assert_eq!(dummy.methods(), ["GET", "DELETE", "GET"]);
    }
}

#[tokio::test]
async fn find_keeps_unconfirmed_termination_due_for_cleanup() {
    let hostname = format!("a{}", "0".repeat(49));
    let dummy = Dummy::start(vec![
        Reply::json(json!([
            {"id":1,"hostname":hostname,"status":"terminated","delete_pending":false},
            {"id":2,"hostname":hostname,"status":"terminated","delete_pending":true},
            {"id":3,"hostname":hostname,"status":"terminated"},
            {"id":4,"hostname":hostname,"status":"terminated","delete_pending":null},
            {"id":5,"hostname":hostname,"status":"active","delete_pending":false}
        ])),
        Reply::json(json!([])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let found = Vpsbg.find(&net, &session, &"0".repeat(64)).await.unwrap();
    assert_eq!(found.machine_ids, ["2", "3", "4", "5"]);
    assert_eq!(dummy.methods(), ["GET", "GET"]);
}

#[tokio::test]
async fn daughter_orders_attach_the_r2_locator_with_its_server_and_upload_the_same_image() {
    // The console after the reinstall: locked, then off, then up while the bootstrap system
    // still installs itself, which the UKI does not wait for.
    use tee_miner_provider_api::OrderLabel;

    let mut uploaded = Vec::new();
    let mut passwords = std::collections::BTreeSet::new();
    for (order, server_id) in [(1u64, 123u64), (2, 124)] {
        let label = hex::encode([order as u8; 32]);
        let hostname = crate::order_hostname(&label).unwrap();
        let mut allocated = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
        allocated["id"] = json!(server_id);
        allocated["hostname"] = json!(hostname);
        allocated["server_image"] = json!({"id":122});
        let mut locator = [0xa3; 40];
        locator[32..].copy_from_slice(&order.to_be_bytes());
        let envelope = format!(
            "#cloud-config\n# gosh-sandbox-r2-locator-v3\n# {}{order:016x}{server_id:016x}5ba0\n{{}}",
            "a3".repeat(32),
        );
        let mut seeded = with_launch_data(allocated.clone(), &envelope);
        seeded["state"]["cloud_init_installing"] = json!(true);
        let locked = changed(seeded.clone(), "/locked", json!(true));
        let off = changed(seeded.clone(), "/state/running", json!(false));
        let measured = changed(
            seeded.clone(),
            "/state/measured_boot/kernel_image/id",
            json!(456),
        );
        let dummy = Dummy::start(vec![
            Reply::json(allocated.clone()),
            Reply::json(allocated),
            Reply::json(json!({"id":server_id})),
            Reply::json(locked),
            Reply::json(off),
            Reply::json(seeded.clone()),
            Reply::json(json!([])),
            Reply::json(json!({"id":456,"size":UKI.len()})),
            Reply::json(seeded),
            Reply::json(measured.clone()),
            Reply::json(measured),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let progress = CapturedProgress::default();
        let machine = Vpsbg
            .deploy_labeled(
                &net,
                &session,
                UKI,
                &json!({"server_id":server_id}),
                OrderLabel {
                    digest: &label,
                    locator,
                    port: 23456,
                },
                &progress,
                crate::Inspections::ZERO,
            )
            .await
            .unwrap();
        assert_eq!(machine.machine_id, server_id.to_string());
        assert_eq!(machine.image_id.as_deref(), Some("456"));

        let requests = dummy.requests();
        assert_eq!(requests[7].target, "/v1/measured-boot-images");
        let body = &requests[7].body;
        let start = body
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap()
            + 4;
        uploaded.push(body[start..start + UKI.len()].to_vec());

        assert_eq!(
            requests[2].target,
            format!("/v1/servers/{server_id}/reinstall")
        );
        let seed: serde_json::Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(seed["image_id"], 122);
        assert_eq!(
            super::create::create_metadata(&requests[2].body),
            json!({"image_id":122,"user_data":envelope})
        );
        let password = seed["password"].as_str().unwrap().to_owned();
        for (index, request) in requests.iter().enumerate() {
            let body = String::from_utf8_lossy(&request.body);
            let times = body.matches(&password).count() + request.target.matches(&password).count();
            assert!(times == usize::from(index == 2), "request {index}");
        }
        // Provider catalog, X14 route: each reinstall has a fresh password; no assertion prints it.
        assert!(
            passwords.insert(password),
            "bootstrap credential was reused"
        );
        assert_eq!(
            requests[9].target,
            format!("/v1/servers/{server_id}/measured-boot")
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[9].body).unwrap(),
            json!({"kernel_image_id":456})
        );
    }
    assert_eq!(uploaded, [UKI.to_vec(), UKI.to_vec()]);
}

/// Providers, VPSBG: the recheck of a server reads the digest of its launch data from the
/// console; a server without them has none, and a record without the digest is an error.
#[tokio::test]
async fn an_inspected_server_names_the_digest_of_its_launch_data() {
    use sha2::{Digest, Sha256};
    let public = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    let seeded = with_launch_data(public.clone(), "launch data");
    let unread = changed(seeded.clone(), "/startup_script/sha256", json!("00"));
    let digest: [u8; 32] = Sha256::digest("launch data").into();
    for (record, expected) in [
        (public, Some(None)),
        (seeded, Some(Some(digest))),
        (unread, None),
    ] {
        let dummy = Dummy::start(vec![Reply::json(record)]).await;
        let (net, session) = dummy.activate().await;
        let machine = Vpsbg.inspect(&net, &session, SERVER_ID).await;
        assert_eq!(machine.ok().map(|machine| machine.launch_sha256), expected);
    }
}

/// Test builds: a session whose default plan pins server 123.
#[cfg(feature = "test-existing-machine")]
async fn pinned(dummy: &Dummy) -> (tee_miner_provider_api::Origins, crate::Session) {
    let net = dummy.origins();
    let mut profile = profile();
    profile.params = json!({"plan":{"server_id":123}});
    let token = zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec());
    let (session, _) = Vpsbg.activate(&net, &profile, token).await.unwrap();
    (net, session)
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn another_provider_cannot_sweep_an_upload_before_attachment() {
    let envelope = tee_miner_provider_api::daughter_locator::envelope(&[0x4d; 40], 123, 23456);
    let mut earlier = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    earlier["server_image"] = json!({"id":122});
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(earlier.clone(), image, json!(null));
    let seeded = with_launch_data(detached.clone(), &envelope);
    let dummy = Dummy::start(vec![
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(earlier),
        Reply::json(json!({"id":123})),
        Reply::json(detached),
        Reply::json(json!({"id":123})),
        Reply::json(seeded.clone()),
        Reply::json(json!([])),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(seeded),
        Reply::json(json!([{"id":456,"name":"oeeeeeeeeeeeeeeeeeee","in_use":false}])),
        Reply::raw(204, b""),
        Reply::json(json!([])),
    ])
    .await;
    let (net, session) = pinned(&dummy).await;
    let mut profile = profile();
    profile.id = "vpsbg-own".into();
    profile.params = json!({"plan":{"server_id":124}});
    let (second, _) = Vpsbg
        .activate(
            &net,
            &profile,
            zeroize::Zeroizing::new(TOKEN.as_bytes().to_vec()),
        )
        .await
        .unwrap();
    let digest = "e".repeat(64);
    let label = order(&digest);
    let plan = json!({});
    let progress = CapturedProgress::default();
    let first = Vpsbg.deploy_labeled(
        &net,
        &session,
        UKI,
        &plan,
        label,
        &progress,
        crate::Inspections::ZERO,
    );
    tokio::pin!(first);
    // Pause on the inspection after the upload, before selection.
    tokio::select! {
        _ = &mut first => panic!("early deployment"),
        () = dummy.wait_for_requests(10) => {}
    }
    assert!(dummy
        .requests()
        .iter()
        .any(|r| r.method == "POST" && r.target.ends_with("-images")));
    let mut other = crate::Console::new(&net, &second).unwrap();
    other.observer = Some(&progress);
    other
        .delete_ended_images(crate::Inspections::ZERO)
        .await
        .unwrap();
    assert!(!dummy.requests().iter().any(|r| r.method == "DELETE"));
    assert_eq!(dummy.requests().last().unwrap().method, "GET");
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn a_full_account_reclaims_only_an_unused_closed_image() {
    let envelope = tee_miner_provider_api::daughter_locator::envelope(&[0x4d; 40], 123, 23456);
    let mut earlier = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    earlier["server_image"] = json!({"id":122});
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(earlier.clone(), image, json!(null));
    let seeded = with_launch_data(detached.clone(), &envelope);
    let measured = changed(seeded.clone(), image, json!({"id":456}));
    let dummy = Dummy::start(vec![
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(earlier),
        Reply::json(json!({"id":123})),
        Reply::json(detached),
        Reply::json(json!({"id":123})),
        Reply::json(seeded.clone()),
        Reply::json(json!([])),
        Reply::status(422, json!({})),
        Reply::json(json!([
            {"id":11,"name":"o0123456789abcdef012","in_use":false},
            {"id":12,"name":"o1123456789abcdef012","in_use":true},
            {"id":13,"name":"foreign","in_use":false},
            {"id":14,"name":"o0123456789abcdef01z","in_use":false},
            {"id":15,"name":"o2123456789abcdef012","in_use":false}
        ])),
        Reply::raw(204, b""),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(seeded),
        Reply::json(json!({"id":123})),
        Reply::json(measured),
    ])
    .await;
    let (net, session) = pinned(&dummy).await;
    let digest = "9".repeat(64);
    let label = order(&digest);
    let machine = Vpsbg
        .deploy_labeled(
            &net,
            &session,
            UKI,
            &json!({}),
            label,
            &CapturedProgress::default(),
            crate::Inspections::ZERO,
        )
        .await
        .unwrap();
    assert_eq!(machine.image_id.as_deref(), Some(IMAGE_ID));
    let requests = dummy.requests();
    let deletes: Vec<_> = requests
        .iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.target.as_str())
        .collect();
    assert_eq!(deletes, ["/v1/measured-boot-images/11"]);
    let posts: Vec<_> = requests
        .iter()
        .filter(|r| r.method == "POST")
        .map(|r| r.target.as_str())
        .collect();
    assert_eq!(
        posts,
        [
            "/v1/servers/123/measured-boot",
            "/v1/servers/123/reinstall",
            "/v1/measured-boot-images",
            "/v1/measured-boot-images",
            "/v1/servers/123/measured-boot",
        ]
    );
    let body: serde_json::Value = serde_json::from_slice(&requests[5].body).unwrap();
    assert_eq!(body["image_id"], 122);
    assert_eq!(body["user_data"], envelope);
}

/// Test builds: a sandbox order on the pinned server, which has its own hostname and still runs
/// the image of the order before, replaces that image and the seed; it orders and deletes no
/// server. Another server of the account still needs the order label.
#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn a_daughter_order_replaces_the_sandbox_of_the_pinned_server() {
    let label = "b".repeat(64);
    let envelope = tee_miner_provider_api::daughter_locator::envelope(&[0x4d; 40], 123, 23456);
    let mut earlier = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    earlier["server_image"] = json!({"id":122});
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(earlier.clone(), image, json!(null));
    let seeded = with_launch_data(detached.clone(), &envelope);
    let measured = changed(seeded.clone(), image, json!({"id":456}));
    let dummy = Dummy::start(vec![
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(json!({"id":123})),
        Reply::json(detached),
        Reply::json(json!({"id":123})),
        Reply::json(seeded.clone()),
        Reply::json(json!([])),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(seeded),
        Reply::json(json!({"id":123})),
        Reply::json(measured),
    ])
    .await;
    let (net, session) = pinned(&dummy).await;
    let deploy = |plan| {
        let (net, session, label) = (&net, &session, &label);
        async move {
            let progress = CapturedProgress::default();
            let wait = crate::Inspections::ZERO;
            Vpsbg
                .deploy_labeled(net, session, UKI, &plan, order(label), &progress, wait)
                .await
        }
    };
    let machine = deploy(json!({})).await.unwrap();
    assert_eq!(machine.machine_id, "123");
    assert_eq!(machine.image_id.as_deref(), Some("456"));
    let mutations: Vec<_> = dummy
        .requests()
        .into_iter()
        .filter(|request| request.method != "GET")
        .map(|request| (request.method, request.target, request.body))
        .collect();
    let targets: Vec<_> = mutations
        .iter()
        .map(|(method, target, _)| (method.as_str(), target.as_str()))
        .collect();
    assert_eq!(
        targets,
        [
            ("POST", "/v1/servers/123/measured-boot"),
            ("POST", "/v1/servers/123/reinstall"),
            ("POST", "/v1/measured-boot-images"),
            ("POST", "/v1/servers/123/measured-boot"),
        ]
    );
    let body =
        |index: usize| serde_json::from_slice::<serde_json::Value>(&mutations[index].2).unwrap();
    assert_eq!(body(0), json!({"kernel_image_id":null}));
    assert_eq!(body(1)["user_data"], envelope);
    assert_eq!(body(3), json!({"kernel_image_id":456}));

    let other = changed(earlier, "/id", json!(124));
    let dummy = Dummy::start(vec![Reply::json(other)]).await;
    let (net, session) = pinned(&dummy).await;
    let progress = CapturedProgress::default();
    let failure = Vpsbg
        .deploy(
            &net,
            &session,
            UKI,
            &json!({"server_id":124}),
            order(&label),
            &progress,
        )
        .await
        .err()
        .unwrap();
    assert!(failure.error.to_string().contains("another order label"));
    assert_eq!(dummy.methods(), ["GET"]);
}

/// Test builds: the stop of the pinned server also detaches its boot image, also when the server
/// is already stopped or still locked; the stop of another server does not.
#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn the_stop_of_the_pinned_server_detaches_its_boot_image() {
    let running = server(456);
    let stopped = changed(running.clone(), "/state/running", json!(false));
    let locked = changed(stopped.clone(), "/locked", json!(true));
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(stopped.clone(), image, json!(null));
    let acknowledged = json!({"id":123});
    // The accepted detachment shows its effect only at the third look.
    let after_stop = [
        &locked,
        &stopped,
        &acknowledged,
        &stopped,
        &stopped,
        &detached,
    ];
    for already_stopped in [false, true] {
        let mut replies = match already_stopped {
            false => vec![&running, &acknowledged, &stopped],
            true => vec![&stopped],
        };
        replies.extend(after_stop);
        let replies = replies.into_iter().cloned().map(Reply::json).collect();
        let dummy = Dummy::start(replies).await;
        let (net, session) = pinned(&dummy).await;
        let mut console = crate::Console::new(&net, &session).unwrap();
        let progress = CapturedProgress::default();
        console.observer = Some(&progress);
        console
            .stop(SERVER_ID, crate::Inspections::ZERO)
            .await
            .unwrap();
        assert_eq!(dummy.remaining_count(), 0);
        let mutations: Vec<_> = dummy
            .requests()
            .into_iter()
            .filter(|request| request.method != "GET")
            .map(|request| (request.target, request.body))
            .collect();
        let detach = (
            "/v1/servers/123/measured-boot".to_owned(),
            br#"{"kernel_image_id":null}"#.to_vec(),
        );
        assert_eq!(mutations.last(), Some(&detach));
        assert_eq!(mutations.len(), if already_stopped { 1 } else { 2 });
    }
    let other = changed(stopped, "/id", json!(124));
    let dummy = Dummy::start(vec![Reply::json(other)]).await;
    let (net, session) = pinned(&dummy).await;
    let console = crate::Console::new(&net, &session).unwrap();
    console.stop("124", crate::Inspections::ZERO).await.unwrap();
    assert_eq!(dummy.methods(), ["GET"]);
}

#[tokio::test]
async fn an_accepted_change_that_leaves_nothing_to_see_fails_the_attempt() {
    let label = "b".repeat(64);
    let mut allocated = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    allocated["hostname"] = json!(crate::order_hostname(&label).unwrap());
    allocated["server_image"] = json!({"id":122});
    let mut wrong_seed = allocated.clone();
    wrong_seed["startup_script"] = json!({
        "exists":true,"type":"cloud_init","bytes":145,"sha256":"0".repeat(64),
    });
    let mut replies = vec![
        Reply::json(allocated.clone()),
        Reply::json(allocated),
        Reply::json(json!({"id":123})),
    ];
    replies.extend((0..300).map(|_| Reply::json(wrong_seed.clone())));
    let dummy = Dummy::start(replies).await;
    let (net, session) = dummy.activate().await;
    let progress = CapturedProgress::default();
    let plan = json!({"server_id":123});
    let run = Vpsbg.deploy_labeled(
        &net,
        &session,
        UKI,
        &plan,
        order(&label),
        &progress,
        crate::Inspections::ZERO,
    );
    let failure = tokio::time::timeout(std::time::Duration::from_secs(20), run)
        .await
        .expect("the change is waited for without end")
        .err()
        .unwrap();
    assert!(failure.error.to_string().contains("without its effect"));
    let sent = dummy.requests();
    let reinstalled = sent.iter().filter(|r| r.target.ends_with("/reinstall"));
    assert_eq!(reinstalled.count(), 1);
}

#[tokio::test]
async fn a_daughter_seed_with_a_different_stored_digest_never_selects_the_uki() {
    let label = "b".repeat(64);
    let mut allocated = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    allocated["hostname"] = json!(crate::order_hostname(&label).unwrap());
    allocated["server_image"] = json!({"id":122});
    let mut wrong_seed = allocated.clone();
    wrong_seed["startup_script"] = json!({
        "exists":true,"type":"cloud_init","bytes":145,"sha256":"0".repeat(64),
    });
    let dummy = Dummy::start(vec![
        Reply::json(allocated.clone()),
        Reply::json(allocated),
        Reply::json(json!({"id":123})),
        // The lock came and went, but the wrong seed stayed.
        Reply::json(changed(wrong_seed.clone(), "/locked", json!(true))),
        Reply::json(wrong_seed.clone()),
        Reply::json(wrong_seed),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let failure = Vpsbg
        .deploy_labeled(
            &net,
            &session,
            UKI,
            &json!({"server_id":123}),
            order(&label),
            &CapturedProgress::default(),
            crate::Inspections::ZERO,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Upload);
    assert_eq!(failure.machine_id.as_deref(), Some("123"));
    assert!(failure.image_id.is_none());
    assert!(failure.error.to_string().contains("without its effect"));
    let sent = dummy.requests();
    let to = |end: &str| sent.iter().filter(|r| r.target.ends_with(end)).count();
    assert_eq!(to("/reinstall"), 1);
    assert_eq!(to("/measured-boot"), 0);
}

/// T §22.2: the UKI is selected only when the console reports the seed of this order's locator.
#[tokio::test]
async fn a_seed_of_another_locator_and_no_seed_never_select_the_uki() {
    let label = "b".repeat(64);
    let mut allocated = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    allocated["hostname"] = json!(crate::order_hostname(&label).unwrap());
    allocated["server_image"] = json!({"id":122});
    let mut locator = [0x4d; 40];
    locator[39] ^= 1;
    let other = tee_miner_provider_api::daughter_locator::envelope(&locator, 123, 23456);
    for reported in [
        with_launch_data(allocated.clone(), &other),
        allocated.clone(),
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(allocated.clone()),
            Reply::json(allocated.clone()),
            Reply::json(json!({"id":123})),
            Reply::json(reported.clone()),
            Reply::json(reported),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        let failure = Vpsbg
            .deploy_labeled(
                &net,
                &session,
                UKI,
                &json!({"server_id":123}),
                order(&label),
                &CapturedProgress::default(),
                std::time::Duration::ZERO,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(failure.step, DeployStep::Upload);
        assert!(failure.error.to_string().contains("without its effect"));
        assert_eq!(dummy.methods(), ["GET", "GET", "POST", "GET", "GET"]);
    }
}

/// T §22.2: `find` reads every page of the machines and of the images.
#[tokio::test]
async fn find_collects_the_labelled_resources_of_every_page() {
    let label = "0".repeat(64);
    let hostname = format!("a{}", "0".repeat(49));
    let filename = format!("o{}", &label[..19]);
    let machine = |id: u64, name: &str| json!({"id":id,"hostname":name,"status":"active"});
    let image = |id: u64, name: &str| json!({"id":id,"name":name,"size":31,"in_use":false});
    let page = |collection: &str, records: serde_json::Value, last: bool| {
        let next = (!last).then(|| format!("/v1/{collection}?per_page=50&page=2"));
        Reply::json(json!({"data":records,"links":{"next":next}}))
    };
    let images = "measured-boot-images";
    let dummy = Dummy::start(vec![
        page(
            "servers",
            json!([machine(1, &hostname), machine(2, "other")]),
            false,
        ),
        page("servers", json!([machine(3, &hostname)]), true),
        page(
            images,
            json!([image(4, &filename), image(5, "other")]),
            false,
        ),
        page(images, json!([image(6, &filename)]), true),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let found = Vpsbg.find(&net, &session, &label).await.unwrap();
    assert_eq!(found.machine_ids, ["1", "3"]);
    assert_eq!(found.image_ids, ["4", "6"]);
    assert_eq!(dummy.methods(), ["GET"; 4]);
}

/// T §22.2: the first of the 50 characters is the quotient by 36^49, a letter from `a` to `g`.
#[test]
fn the_label_36_to_the_49_has_the_hostname_b_and_zeros() {
    let mut digest = [0u8; 32];
    digest[31] = 1;
    for _ in 0..49 {
        let mut carry = 0u16;
        for byte in digest.iter_mut().rev() {
            let next = u16::from(*byte) * 36 + carry;
            *byte = next as u8;
            carry = next >> 8;
        }
        assert_eq!(carry, 0);
    }
    assert_eq!(
        crate::order_hostname(&hex::encode(digest)).unwrap(),
        format!("b{}", "0".repeat(49))
    );
    assert!(crate::order_hostname(&"f".repeat(64))
        .unwrap()
        .starts_with('g'));
    for label in ["0".repeat(64), hex::encode(digest), "f".repeat(64)] {
        let name = crate::order_image_name(&label);
        assert_eq!(name, format!("o{}", &label[..19]));
        assert_eq!(name.len(), 20);
    }
}

#[tokio::test]
async fn reuse_requires_the_original_server_after_a_long_install() {
    let mut machine = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    machine["state"]["cloud_init_installing"] = json!(true);
    let mut transcript = vec![Reply::status(502, json!({}))];
    // Two minutes at the five-second cadence, then two looks three hours apart.
    transcript
        .extend((0..24).map(|_| Reply::json(changed(machine.clone(), "/locked", json!(true)))));
    transcript.push(Reply::json(changed(machine.clone(), "/id", json!(124))));
    transcript.push(Reply::json(machine.clone()));
    transcript.push(Reply::json(machine));
    let dummy = Dummy::start(transcript).await;
    let (net, session) = dummy.activate().await;
    let mut admitted = Vec::new();
    for second in (0..=130).step_by(5).chain([10930]) {
        if Vpsbg.check_reuse(&net, &session, SERVER_ID).await.is_ok() {
            admitted.push(second);
        }
    }
    assert_eq!(
        admitted,
        [130, 10930],
        "reuse only unlocked 123 despite the stale installation flag"
    );
    assert_eq!(dummy.methods(), vec!["GET"; 28]);
}

#[tokio::test]
async fn a_full_account_never_sacrifices_an_attached_image() {
    // Two idle images, then the three held by servers. The sixth upload is refused.
    let inventory = json!([
        {"id":451,"in_use":false}, {"id":452,"in_use":false},
        {"id":453,"in_use":true}, {"id":454,"in_use":true}, {"id":456,"in_use":true}
    ]);
    let upload = |images: &serde_json::Value| {
        if images.as_array().unwrap().len() >= 5 {
            Reply::status(422, json!({"limit":5}))
        } else {
            Reply::status(201, json!({"id":457,"size":UKI.len()}))
        }
    };
    let mut smaller = inventory.clone();
    smaller.as_array_mut().unwrap().remove(0);
    let dummy = Dummy::start(vec![
        upload(&inventory),
        Reply::json(inventory),
        upload(&smaller),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let console = crate::Console::new(&net, &session).unwrap();
    let refused = console
        .upload_bytes(UKI, BASENAME, &digest())
        .await
        .is_err();
    let protected = Vpsbg.delete_image(&net, &session, IMAGE_ID).await.is_err();
    // The operator frees one unrelated idle slot before the next upload.
    let next = console.upload_bytes(UKI, BASENAME, &digest()).await;
    assert_eq!(
        (refused, protected, dummy.methods()),
        (
            true,
            true,
            ["POST", "GET", "POST"].map(String::from).to_vec()
        ),
        "quota refusal and attachment authorize no deletion"
    );
    assert_eq!(next.unwrap()["id"], 457, "one freed slot admits one image");
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn lost_detach_reply_requires_fresh_evidence() {
    let stopped = changed(server(456), "/state/running", json!(false));
    let detached = changed(
        stopped.clone(),
        "/state/measured_boot/kernel_image",
        json!(null),
    );
    let dummy = Dummy::start(vec![
        Reply::json(stopped.clone()),
        Reply::json(stopped),
        Reply::Disconnect,
        Reply::json(detached.clone()),
        Reply::json(detached),
    ])
    .await;
    let (net, session) = pinned(&dummy).await;
    let console = crate::Console::new(&net, &session).unwrap();
    let attempt = || console.stop(SERVER_ID, std::time::Duration::ZERO);
    let uncertain = attempt().await.is_err();
    let confirmed = attempt().await.is_ok();
    assert_eq!(
        (uncertain, confirmed, dummy.methods()),
        (
            true,
            true,
            ["GET", "GET", "POST", "GET", "GET"]
                .map(String::from)
                .to_vec()
        ),
        "only a fresh detached inspection can settle a lost mutation"
    );
}

#[tokio::test]
async fn an_accepted_delete_requires_a_complete_fresh_listing() {
    let free = json!([{"id":456,"in_use":false}]);
    let dummy = Dummy::start(vec![
        Reply::json(free),
        Reply::raw(204, b""),
        Reply::status(502, json!({})),
        Reply::json(json!([])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let first = Vpsbg.delete_image(&net, &session, IMAGE_ID).await;
    let second = Vpsbg.delete_image(&net, &session, IMAGE_ID).await;
    assert_eq!(
        (first.is_err(), second.is_ok(), dummy.methods()),
        (true,true,["GET","DELETE","GET","GET"].map(String::from).to_vec()),
        "a failed absence read gives no deletion proof and a later empty listing needs no second delete"
    );
}

#[tokio::test]
async fn an_attached_image_is_left_alone_until_a_fresh_detached_read() {
    let dummy = Dummy::start(vec![
        Reply::json(json!([{"id":456,"in_use":true}])),
        Reply::json(json!([{"id":456,"in_use":false}])),
        Reply::raw(204, b""),
        Reply::json(json!([])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let result = Vpsbg.delete_image(&net, &session, IMAGE_ID).await;
    assert!(result.is_err());
    assert_eq!(dummy.methods(), ["GET"]);
    Vpsbg.delete_image(&net, &session, IMAGE_ID).await.unwrap();
    assert_eq!(dummy.methods(), ["GET", "GET", "DELETE", "GET"]);
}

#[tokio::test]
async fn the_same_console_session_handles_absence_and_a_lingering_delete() {
    let dummy = Dummy::start(vec![
        Reply::status(404, json!({"message":"Not Found"})),
        Reply::json(server(111)),
        Reply::raw(204, b""),
        Reply::json(server(111)),
        Reply::json(json!([])),
        Reply::json(json!([{"id":456,"in_use":false}])),
        Reply::raw(204, b""),
        Reply::json(json!([{"id":456,"in_use":false}])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    Vpsbg
        .delete_machine(&net, &session, SERVER_ID)
        .await
        .unwrap();
    let machine = Vpsbg.delete_machine(&net, &session, SERVER_ID).await;
    assert!(machine.is_err());
    Vpsbg.delete_image(&net, &session, IMAGE_ID).await.unwrap();
    let image = Vpsbg.delete_image(&net, &session, IMAGE_ID).await;
    assert!(image.is_err());
    assert_eq!(
        dummy.methods(),
        ["GET", "GET", "DELETE", "GET", "GET", "GET", "DELETE", "GET"]
    );
    for request in &dummy.requests()[..4] {
        assert_eq!(request.target.split('?').next(), Some("/v1/servers/123"));
    }
    assert_eq!(dummy.requests()[6].target, "/v1/measured-boot-images/456");
}

#[tokio::test]
async fn repeated_image_id_needs_a_unique_fresh_listing_before_deletion() {
    let image = json!({"id":456,"in_use":false});
    let dummy = Dummy::start(vec![
        Reply::json(json!([image.clone(), image.clone()])),
        Reply::json(json!([image])),
        Reply::raw(204, b""),
        Reply::json(json!([])),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let uncertain = Vpsbg.delete_image(&net, &session, IMAGE_ID).await;
    assert_eq!(dummy.methods(), ["GET"]);
    assert!(uncertain.is_err());
    Vpsbg.delete_image(&net, &session, IMAGE_ID).await.unwrap();
    assert_eq!(dummy.methods(), ["GET", "GET", "DELETE", "GET"]);
}

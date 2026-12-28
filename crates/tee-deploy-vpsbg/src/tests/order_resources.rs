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
            .deploy(&net, &session, UKI, &plan(), label.into(), &progress)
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
    let dummy = Dummy::start(vec![]).await;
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
            "0".repeat(64).as_str().into(),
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

#[tokio::test]
async fn ordering_plan_persists_the_complete_label_in_create_name() {
    let label = "f".repeat(64);
    let dummy = Dummy::start(vec![
        Reply::json(json!({"data":[{"key":"vps-test","available":true}]})),
        Reply::status(503, json!({"message":"not ordered"})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let progress = CapturedProgress::default();
    let failure = Vpsbg
        .deploy(
            &net,
            &session,
            UKI,
            &plan(),
            label.as_str().into(),
            &progress,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Order);
    let requests = dummy.requests();
    assert_eq!(dummy.methods(), ["GET", "POST"]);
    assert_eq!(requests[1].target, "/v1/servers");
    let body: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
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
async fn release_deployment_preserves_existing_hostname_and_labels_image_and_reports_progress() {
    let label = "0".repeat(64);
    let public = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    let running = changed(
        public.clone(),
        "/state/measured_boot/kernel_image/id",
        json!(456),
    );
    let dummy = Dummy::start(vec![
        Reply::json(public.clone()),
        Reply::json(public.clone()),
        Reply::json(json!({"id":123})),
        Reply::json(public.clone()),
        Reply::json(
            json!({"id":456,"name":format!("o{}", &label[..19]),"size":UKI.len(),"in_use":false}),
        ),
        Reply::json(public),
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
            label.as_str().into(),
            &progress,
            crate::Inspections::NOW,
        )
        .await
        .unwrap();
    assert_eq!(machine.machine_id, SERVER_ID);
    assert_eq!(machine.image_id.as_deref(), Some(IMAGE_ID));
    let requests = dummy.requests();
    assert_eq!(
        dummy.methods(),
        ["GET", "GET", "POST", "GET", "POST", "GET", "POST", "GET"]
    );
    assert_image_multipart(&requests[4], Some(&format!("o{}", &label[..19])));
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
    use sha2::{Digest, Sha256};
    use tee_miner_provider_api::OrderLabel;

    let mut uploaded = Vec::new();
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
            "#cloud-config\n# gosh-sandbox-r2-locator-v2\n# {}{order:016x}{server_id:016x}\n{{}}",
            "a3".repeat(32),
        );
        let mut seeded = allocated.clone();
        seeded["startup_script"] = json!({
            "exists":true,"type":"cloud_init","bytes":envelope.len(),
            "sha256":hex::encode(Sha256::digest(envelope.as_bytes())),
        });
        let measured = changed(
            seeded.clone(),
            "/state/measured_boot/kernel_image/id",
            json!(456),
        );
        let dummy = Dummy::start(vec![
            Reply::json(allocated.clone()),
            Reply::json(json!({"id":456,"size":UKI.len()})),
            Reply::json(allocated),
            Reply::json(json!({"id":server_id})),
            Reply::json(seeded.clone()),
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
                    daughter_locator: Some(locator),
                },
                &progress,
                crate::Inspections::NOW,
            )
            .await
            .unwrap();
        assert_eq!(machine.machine_id, server_id.to_string());
        assert_eq!(machine.image_id.as_deref(), Some("456"));

        let requests = dummy.requests();
        assert_eq!(requests[1].target, "/v1/measured-boot-images");
        let body = &requests[1].body;
        let start = body
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap()
            + 4;
        uploaded.push(body[start..start + UKI.len()].to_vec());

        assert_eq!(
            requests[3].target,
            format!("/v1/servers/{server_id}/reinstall")
        );
        let seed: serde_json::Value = serde_json::from_slice(&requests[3].body).unwrap();
        assert_eq!(seed["image_id"], 122);
        assert!(seed["password"].as_str().is_some_and(|p| p.len() == 32));
        assert_eq!(seed["user_data"], envelope);
        assert_eq!(seed.as_object().unwrap().len(), 3);
        assert_eq!(
            requests[6].target,
            format!("/v1/servers/{server_id}/measured-boot")
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&requests[6].body).unwrap(),
            json!({"kernel_image_id":456})
        );
    }
    assert_eq!(uploaded, [UKI.to_vec(), UKI.to_vec()]);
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
    use tee_miner_provider_api::OrderLabel;
    let earlier = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(earlier.clone(), image, json!(null));
    let mut clean = detached.clone();
    clean["state"]["cloud_init_installing"] = json!(true);

    let dummy = Dummy::start(vec![
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(earlier),
        Reply::json(json!({"id":123})),
        Reply::json(detached),
        Reply::json(json!({"id":123})),
        Reply::json(clean.clone()),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(clean),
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
    let label = OrderLabel {
        digest: &"e".repeat(64),
        daughter_locator: None,
    };
    let plan = json!({});
    let progress = CapturedProgress::default();
    let first = Vpsbg.deploy_labeled(
        &net,
        &session,
        UKI,
        &plan,
        label,
        &progress,
        crate::Inspections::NOW,
    );
    tokio::pin!(first);
    // Pause on the inspection after the upload, before selection.
    tokio::select! {
        _ = &mut first => panic!("early deployment"),
        () = dummy.wait_for_requests(9) => {}
    }
    assert!(dummy
        .requests()
        .iter()
        .any(|r| r.method == "POST" && r.target.ends_with("-images")));
    let mut other = crate::Console::new(&net, &second).unwrap();
    other.observer = Some(&progress);
    other.reclaim_order_images().await.unwrap();
    assert!(!dummy.requests().iter().any(|r| r.method == "DELETE"));
    assert_eq!(dummy.requests().last().unwrap().method, "GET");
}

#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn a_full_account_reclaims_only_an_unused_closed_image() {
    use tee_miner_provider_api::OrderLabel;
    let earlier = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(earlier.clone(), image, json!(null));
    let mut clean = detached.clone();
    clean["state"]["cloud_init_installing"] = json!(true);
    let measured = changed(clean.clone(), image, json!({"id":456}));
    let dummy = Dummy::start(vec![
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(earlier),
        Reply::json(json!({"id":123})),
        Reply::json(detached),
        Reply::json(json!({"id":123})),
        Reply::json(clean.clone()),
        Reply::status(422, json!({})),
        Reply::json(json!([
            {"id":11,"name":"o0123456789abcdef012","in_use":false},
            {"id":12,"name":"o1123456789abcdef012","in_use":true},
            {"id":13,"name":"foreign","in_use":false},
            {"id":14,"name":"o0123456789abcdef01z","in_use":false},
            {"id":15,"name":"o2123456789abcdef012","in_use":false}
        ])),
        Reply::raw(204, b""),
        Reply::json(json!([])),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(clean),
        Reply::json(json!({"id":123})),
        Reply::json(measured),
    ])
    .await;
    let (net, session) = pinned(&dummy).await;
    let label = OrderLabel {
        digest: &"e".repeat(64),
        daughter_locator: None,
    };
    let machine = Vpsbg
        .deploy_labeled(
            &net,
            &session,
            UKI,
            &json!({}),
            label,
            &CapturedProgress::default(),
            crate::Inspections::NOW,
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
    assert!(body.get("user_data").is_none());
}

/// Test builds: a sandbox order on the pinned server, which has its own hostname and still runs
/// the image of the order before, replaces that image and the seed; it orders and deletes no
/// server. Another server of the account still needs the order label.
#[tokio::test]
#[cfg(feature = "test-existing-machine")]
async fn a_daughter_order_replaces_the_sandbox_of_the_pinned_server() {
    use sha2::{Digest, Sha256};
    use tee_miner_provider_api::OrderLabel;
    let label = "b".repeat(64);
    let envelope = tee_miner_provider_api::daughter_locator::envelope(&[0x4d; 40], 123);
    let mut earlier = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    earlier["server_image"] = json!({"id":122});
    let image = "/state/measured_boot/kernel_image";
    let detached = changed(earlier.clone(), image, json!(null));
    let mut seeded = detached.clone();
    seeded["startup_script"] = json!({
        "exists":true,"type":"cloud_init","bytes":envelope.len(),
        "sha256":hex::encode(Sha256::digest(envelope.as_bytes())),
    });
    let measured = changed(seeded.clone(), image, json!({"id":456}));
    let dummy = Dummy::start(vec![
        Reply::json(earlier.clone()),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(earlier.clone()),
        Reply::json(earlier.clone()),
        Reply::json(json!({"id":123})),
        Reply::json(detached),
        Reply::json(json!({"id":123})),
        Reply::json(seeded.clone()),
        Reply::json(seeded),
        Reply::json(json!({"id":123})),
        Reply::json(measured),
    ])
    .await;
    let (net, session) = pinned(&dummy).await;
    let deploy = |plan| {
        let (net, session, label) = (&net, &session, &label);
        async move {
            let label = OrderLabel {
                digest: label,
                daughter_locator: Some([0x4d; 40]),
            };
            let progress = CapturedProgress::default();
            let wait = crate::Inspections::NOW;
            Vpsbg
                .deploy_labeled(net, session, UKI, &plan, label, &progress, wait)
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
            ("POST", "/v1/measured-boot-images"),
            ("POST", "/v1/servers/123/measured-boot"),
            ("POST", "/v1/servers/123/reinstall"),
            ("POST", "/v1/servers/123/measured-boot"),
        ]
    );
    let body =
        |index: usize| serde_json::from_slice::<serde_json::Value>(&mutations[index].2).unwrap();
    assert_eq!(body(1), json!({"kernel_image_id":null}));
    assert_eq!(body(2)["user_data"], envelope);
    assert_eq!(body(3), json!({"kernel_image_id":456}));

    let other = changed(earlier, "/id", json!(124));
    let dummy = Dummy::start(vec![Reply::json(other)]).await;
    let (net, session) = pinned(&dummy).await;
    let label = OrderLabel {
        digest: &label,
        daughter_locator: Some([0x4d; 40]),
    };
    let progress = CapturedProgress::default();
    let failure = Vpsbg
        .deploy(
            &net,
            &session,
            UKI,
            &json!({"server_id":124}),
            label,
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
    let after_stop = [&locked, &stopped, &acknowledged, &stopped, &detached];
    for already_stopped in [false, true] {
        let mut replies = match already_stopped {
            false => vec![&running, &acknowledged, &stopped],
            true => vec![&stopped],
        };
        replies.extend(after_stop);
        let replies = replies.into_iter().cloned().map(Reply::json).collect();
        let dummy = Dummy::start(replies).await;
        let (net, session) = pinned(&dummy).await;
        let console = crate::Console::new(&net, &session).unwrap();
        console
            .stop(SERVER_ID, crate::Inspections::NOW)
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
    console.stop("124", crate::Inspections::NOW).await.unwrap();
    assert_eq!(dummy.methods(), ["GET"]);
}

#[tokio::test]
async fn a_daughter_seed_with_a_different_stored_digest_never_selects_the_uki() {
    use tee_miner_provider_api::OrderLabel;
    let label = "b".repeat(64);
    let mut allocated = changed(server(111), "/ip_addresses/0/ip_address", json!("8.8.8.8"));
    allocated["hostname"] = json!(crate::order_hostname(&label).unwrap());
    allocated["server_image"] = json!({"id":122});
    let mut wrong_seed = allocated.clone();
    wrong_seed["startup_script"] = json!({
        "exists":true,"type":"cloud_init","bytes":141,"sha256":"0".repeat(64),
    });
    let dummy = Dummy::start(vec![
        Reply::json(allocated.clone()),
        Reply::json(json!({"id":456,"size":UKI.len()})),
        Reply::json(allocated),
        Reply::json(json!({"id":123})),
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
            OrderLabel {
                digest: &label,
                daughter_locator: Some([0x4d; 40]),
            },
            &CapturedProgress::default(),
            crate::Inspections::NOW,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(failure.step, DeployStep::Start);
    assert_eq!(failure.machine_id.as_deref(), Some("123"));
    assert_eq!(failure.image_id.as_deref(), Some("456"));
    assert!(failure.error.to_string().contains("exact daughter R2 seed"));
    assert!(!dummy
        .requests()
        .iter()
        .any(|r| r.target.ends_with("/measured-boot")));
}

use super::harness::*;
use crate::{validate_upload, Console, Vpsbg};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_provider_api::{ConsolePlugin, KeyOrigin, Session};
use zeroize::Zeroizing;

// Reference case 1.
#[tokio::test]
async fn servers_follow_same_origin_pagination_and_collect_all_records() {
    let first = server(111);
    let second = changed(
        changed(server(111), "/id", json!(124)),
        "/ip_addresses/0/ip_address",
        json!("192.0.2.32"),
    );
    let dummy = Dummy::start(vec![
        Reply::json(json!({"data":[first],"links":{"next":"/v1/servers?per_page=50&page=2"}})),
        Reply::json(json!({"data":[second],"links":{"next":null}})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .servers()
            .await
            .unwrap(),
        vec![first, second]
    );
    let requests = dummy.requests();
    assert_eq!(requests.len(), 2);
    for request in requests {
        let url = reqwest::Url::parse(&format!("https://api.vpsbg.eu{}", request.target)).unwrap();
        assert_eq!(url.path(), "/v1/servers");
        assert_eq!(
            url.query_pairs()
                .filter(|(name, _)| name == "per_page")
                .map(|(_, value)| value.into_owned())
                .collect::<Vec<_>>(),
            ["50"]
        );
    }
}

// Reference case 2.
#[tokio::test]
async fn images_accept_final_bare_array() {
    let image = json!({"id":456,"name":"release.efi","size":10,"in_use":false});
    let dummy = Dummy::start(vec![Reply::json(json!([image]))]).await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .images()
            .await
            .unwrap(),
        vec![image]
    );
    assert_eq!(
        dummy.requests()[0].target,
        "/v1/measured-boot-images?per_page=50"
    );
}

// Reference case 3.
#[tokio::test]
async fn pagination_accepts_relative_query_within_same_collection() {
    let dummy = Dummy::start(vec![
        Reply::json(json!({"data":[],"links":{"next":"?page=2&per_page=50"}})),
        Reply::json(json!({"data":[],"links":{"next":null}})),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    assert!(Console::new(&net, &session)
        .unwrap()
        .images()
        .await
        .unwrap()
        .is_empty());
    let requests = dummy.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].target,
        "/v1/measured-boot-images?page=2&per_page=50"
    );
}

// Reference case 4: every original forbidden next-link form is retained.
#[tokio::test]
async fn unsafe_pagination_is_rejected_before_any_second_request() {
    for link in [
        "https://attacker.invalid/v1/servers?page=2&per_page=50",
        "http://api.vpsbg.eu/v1/servers?page=2&per_page=50",
        "https://api.vpsbg.eu:444/v1/servers?page=2&per_page=50",
        "https://api.vpsbg.eu.evil.invalid/v1/servers?page=2&per_page=50",
        "https://someone@api.vpsbg.eu/v1/servers?page=2&per_page=50",
        "https://api.vpsbg.eu/v1/measured-boot-images?page=2&per_page=50",
        "https://api.vpsbg.eu/v2/servers?page=2&per_page=50",
        "https://api.vpsbg.eu/v1/servers?page=2&per_page=51",
        "https://api.vpsbg.eu/v1/servers?page=2&per_page=50#fragment",
        "//attacker.invalid/v1/servers?page=2&per_page=50",
    ] {
        let dummy = Dummy::start(vec![Reply::json(json!({"data":[],"links":{"next":link}}))]).await;
        let (net, session) = dummy.activate().await;
        failed(Console::new(&net, &session).unwrap().servers().await);
        assert_eq!(dummy.request_count(), 1, "unsafe next link was sent");
        assert_eq!(dummy.connection_count(), 1);
    }
}

// Reference case 5.
#[tokio::test]
async fn repeated_page_fails_before_replaying_request() {
    let dummy = Dummy::start(vec![Reply::json(
        json!({"data":[],"links":{"next":"?per_page=50"}}),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    failed(Console::new(&net, &session).unwrap().servers().await);
    assert_eq!(dummy.request_count(), 1);
}

// Reference case 6.
#[tokio::test]
async fn a_listing_is_read_to_the_end_that_the_console_names() {
    let mut replies: Vec<_> = (1..=150)
        .map(|page| {
            Reply::json(json!({"data":[],"links":{"next":format!("?per_page=50&page={}",page+1)}}))
        })
        .collect();
    replies.push(Reply::json(
        json!({"data":[{"id":7}],"links":{"next":null}}),
    ));
    let dummy = Dummy::start(replies).await;
    let (net, session) = dummy.activate().await;
    let servers = Console::new(&net, &session).unwrap().servers().await;
    assert_eq!(servers.unwrap(), [json!({"id":7})]);
    assert_eq!(dummy.request_count(), 151);
}

// Reference case 7.
#[tokio::test]
async fn invalid_collection_envelope_is_an_error() {
    for value in [
        json!({}),
        json!({"data":{}}),
        json!({"data":null}),
        json!({"unexpected":[]}),
    ] {
        let dummy = Dummy::start(vec![Reply::json(value)]).await;
        let (net, session) = dummy.activate().await;
        failed(Console::new(&net, &session).unwrap().images().await);
        assert_eq!(dummy.request_count(), 1);
    }
}

// Reference case 8.
#[tokio::test]
async fn inspect_uses_exact_requested_server() {
    let current = server(111);
    let dummy = Dummy::start(vec![Reply::json(current.clone())]).await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .inspect(SERVER_ID)
            .await
            .unwrap(),
        current
    );
    assert_eq!(dummy.methods(), ["GET"]);
    assert_eq!(dummy.requests()[0].target, "/v1/servers/123");
}

// Reference case 9.
#[tokio::test]
async fn inspect_rejects_a_mismatched_response_id() {
    let dummy = Dummy::start(vec![Reply::json(changed(server(111), "/id", json!(124)))]).await;
    let (net, session) = dummy.activate().await;
    failed(
        Console::new(&net, &session)
            .unwrap()
            .inspect(SERVER_ID)
            .await,
    );
    assert_eq!(dummy.request_count(), 1);
}

// Reference case 10: API equivalent of the CLI-only default token path.
// Encrypted provider_credential delivery is independently covered by module tests.
#[tokio::test]
async fn credential_from_secret_needs_no_token_argument_or_file() {
    let dummy = Dummy::start(vec![Reply::json(json!([]))]).await;
    let (net, session) = dummy.activate().await;
    assert_eq!(session.key_origin, KeyOrigin::Operator);
    assert!(Console::new(&net, &session)
        .unwrap()
        .images()
        .await
        .unwrap()
        .is_empty());
    assert_eq!(dummy.methods(), ["GET"]);
}

// Reference case 11. A session with unrelated state is the absent-session case.
#[tokio::test]
async fn invalid_or_missing_tokens_fail_without_api_requests() {
    let dummy = Dummy::start(vec![]).await;
    let net = dummy.origins();
    for credential in [
        Vec::new(),
        b" \n".to_vec(),
        format!("{TOKEN}\nInjected: header").into_bytes(),
        format!("{TOKEN}\rhidden").into_bytes(),
        format!("{TOKEN}\0").into_bytes(),
    ] {
        failed(
            Vpsbg
                .activate(&net, &profile(), Zeroizing::new(credential))
                .await,
        );
        assert_eq!(dummy.connection_count(), 0);
    }
    let missing = Session {
        key_origin: KeyOrigin::Operator,
        key_id: None,
        state: Box::new(()),
    };
    failed(Console::new(&net, &missing));
    assert_eq!(dummy.request_count(), 0);
}

// Reference case 12.
#[tokio::test]
async fn http_error_body_cannot_disclose_token() {
    let dummy = Dummy::start(vec![Reply::status(
        401,
        json!({"error":format!("Bearer {TOKEN}")}),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    failed(Console::new(&net, &session).unwrap().servers().await);
    assert_eq!(dummy.request_count(), 1);
}

// Reference case 13: the local peer puts credential text into an invalid wire head.
#[tokio::test]
async fn transport_error_cannot_disclose_token() {
    let dummy = Dummy::start(vec![Reply::InvalidHttp(
        format!("transport echoed Bearer {TOKEN}\r\n\r\n").into_bytes(),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    failed(Console::new(&net, &session).unwrap().servers().await);
    assert_eq!(dummy.request_count(), 1);
    assert_eq!(dummy.connection_count(), 1);
}

// Reference case 14; nested keys and values must both be sanitized.
#[tokio::test]
async fn success_response_cannot_echo_token_into_output() {
    let mut nested = serde_json::Map::new();
    nested.insert(
        format!("key-{TOKEN}"),
        json!([{"value":format!("Bearer {TOKEN}")} ]),
    );
    let dummy = Dummy::start(vec![Reply::json(
        json!({"data":[{"id":123,"hostname":TOKEN,"nested":nested}]}),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    let output = Console::new(&net, &session)
        .unwrap()
        .servers()
        .await
        .unwrap();
    no_token(&json!(output));
    assert_eq!(dummy.request_count(), 1);
}

// Reference case 15: no trusted test root, no HTTP request, one TLS attempt.
#[tokio::test]
async fn certificate_verification_failure_is_not_retried() {
    let dummy = Dummy::start(vec![Reply::json(json!([]))]).await;
    let (_, session) = dummy.activate().await;
    let net = dummy.origins_with_trust(false);
    failed(Console::new(&net, &session).unwrap().images().await);
    assert_eq!(dummy.request_count(), 0);
    assert_eq!(dummy.connection_count(), 1);
}

// Reference case 16. Both foreign and same-origin redirect destinations resolve
// to the local listener, so an accidental follow is observable without egress.
#[tokio::test]
async fn get_redirects_are_rejected_without_forwarding_credentials() {
    for location in [
        "https://attacker.invalid/steal",
        "/v1/servers?per_page=50&page=2",
    ] {
        let dummy = Dummy::start(vec![Reply::redirect(302, location)]).await;
        let (net, session) = dummy.activate().await;
        failed(Console::new(&net, &session).unwrap().servers().await);
        assert_eq!(dummy.request_count(), 1);
        assert_eq!(dummy.connection_count(), 1);
    }
}

// Reference case 17.
#[tokio::test]
async fn malformed_json_is_a_failure() {
    let dummy = Dummy::start(vec![Reply::raw(200, b"not-json")]).await;
    let (net, session) = dummy.activate().await;
    failed(Console::new(&net, &session).unwrap().servers().await);
    assert_eq!(dummy.request_count(), 1);
}

// Reference case 18.
#[tokio::test]
async fn upload_contains_exact_uki_bytes_digest_and_id() {
    let dummy = Dummy::start(vec![Reply::json(
        json!({"id":456,"name":BASENAME,"size":UKI.len(),"in_use":false}),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    let receipt = Console::new(&net, &session)
        .unwrap()
        .upload_bytes(UKI, BASENAME, &digest())
        .await
        .unwrap();
    assert_eq!(
        receipt,
        json!({"id":456,"size":UKI.len(),"sha256":digest()})
    );
    let requests = dummy.requests();
    assert_eq!(requests.len(), 1);
    assert_multipart(&requests[0]);
}

// Reference case 19.
#[tokio::test]
async fn wrong_upload_hash_fails_before_any_api_call() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    failed(
        Console::new(&net, &session)
            .unwrap()
            .upload_bytes(UKI, BASENAME, &"0".repeat(64))
            .await,
    );
    assert_eq!(dummy.connection_count(), 0);
}

// Reference case 20, adapted to immutable byte artifacts: there is no runtime
// file path. HTTP module tests reject path/image fields. The unchanged Python
// helper retains the missing/directory file cases for its operator-only CLI.
#[tokio::test]
async fn invalid_upload_inputs_fail_before_any_api_call() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    let console = Console::new(&net, &session).unwrap();
    failed(
        console
            .upload_bytes(b"", BASENAME, &hex::encode(sha2::Sha256::digest(b"")))
            .await,
    );
    for basename in [
        "",
        "unsafe\r\nname.efi",
        "unsafe\\name.efi",
        "unsafe\"name.efi",
        "unsafe\0name.efi",
        "unsafe\u{007f}name.efi",
        "unsafe\u{00e9}name.efi",
    ] {
        failed(console.upload_bytes(UKI, basename, &digest()).await);
    }
    failed(console.upload_bytes(UKI, BASENAME, "bad-digest").await);
    failed(validate_upload(0, BASENAME, &digest()));
    assert!(validate_upload(1024 * 1024 * 1024 + 1, BASENAME, &digest()).is_ok());
    assert_eq!(dummy.connection_count(), 0);
}

// Reference case 21.
#[tokio::test]
async fn upload_rejects_wrong_size_receipt() {
    let dummy = Dummy::start(vec![Reply::json(
        json!({"id":456,"size":UKI.len()+1,"in_use":false}),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    failed(
        Console::new(&net, &session)
            .unwrap()
            .upload_bytes(UKI, BASENAME, &digest())
            .await,
    );
    assert_eq!(dummy.request_count(), 1);
}

// Reference case 22.
#[tokio::test]
async fn failed_upload_is_never_replayed() {
    for reply in mutation_failures("/v1/measured-boot-images") {
        let dummy = Dummy::start(vec![reply]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .upload_bytes(UKI, BASENAME, &digest())
                .await,
        );
        assert_eq!(dummy.methods(), ["POST"]);
        assert_eq!(dummy.connection_count(), 1);
    }
}

// Reference case 23.
#[tokio::test]
async fn select_waits_for_api_state_and_does_not_claim_attestation() {
    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::json(changed(server(111), "/locked", json!(true))),
        Reply::json(changed(server(456), "/locked", json!(true))),
        Reply::json(server(456)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    let result = select(&Console::new(&net, &session).unwrap())
        .await
        .unwrap();
    assert_eq!(
        result,
        json!({"server_id":123,"image_id":456,"status":"api-state-confirmed","attestation_verified":false})
    );
    assert_eq!(dummy.methods(), ["GET", "POST", "GET", "GET"]);
    let post = &dummy.requests()[1];
    assert_eq!(post.target, "/v1/servers/123/measured-boot");
    assert_eq!(
        serde_json::from_slice::<Value>(&post.body).unwrap(),
        json!({"kernel_image_id":456})
    );
}

// Reference case 24.
#[tokio::test]
async fn select_denies_wrong_target_locked_server_or_non_snp_before_mutation() {
    for current in [
        changed(server(111), "/id", json!(124)),
        changed(
            server(111),
            "/ip_addresses/0/ip_address",
            json!("192.0.2.99"),
        ),
        changed(server(111), "/locked", json!(true)),
        changed(server(111), "/state/amd_sev_level", json!(2)),
        changed(server(111), "/state/amd_sev_level", Value::Null),
    ] {
        let dummy = Dummy::start(vec![Reply::json(current)]).await;
        let (net, session) = dummy.activate().await;
        failed(select(&Console::new(&net, &session).unwrap()).await);
        assert_eq!(dummy.methods(), ["GET"]);
    }
}

// Reference case 25: technical section 22, the selection is inspected until it
// is up, with no bound of its own, an unanswered inspection is repeated, and
// the selection is never reissued.
#[tokio::test]
async fn select_polling_waits_until_the_selection_is_up_without_reissuing_mutation() {
    let dummy = Dummy::start(vec![
        Reply::json(server(111)),
        Reply::json(changed(server(456), "/locked", json!(true))),
        Reply::json(changed(
            changed(server(456), "/state/running", json!(false)),
            "/locked",
            json!(true),
        )),
        Reply::Disconnect,
        Reply::json(changed(server(111), "/locked", json!(true))),
        // Unlocked and running, but still booted from the old image.
        Reply::json(server(111)),
        Reply::json(server(456)),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    select(&Console::new(&net, &session).unwrap())
        .await
        .unwrap();
    assert_eq!(
        dummy.methods(),
        ["GET", "POST", "GET", "GET", "GET", "GET", "GET"]
    );
    assert_eq!(dummy.remaining_count(), 0);
}

// Reference case 26.
#[tokio::test]
async fn select_rechecks_target_identity_and_snp_during_polling() {
    for current in [
        changed(server(456), "/id", json!(124)),
        changed(
            server(456),
            "/ip_addresses/0/ip_address",
            json!("192.0.2.99"),
        ),
        changed(server(456), "/state/amd_sev_level", json!(2)),
    ] {
        let dummy = Dummy::start(vec![
            Reply::json(server(111)),
            Reply::json(changed(server(111), "/locked", json!(true))),
            Reply::json(current),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(select(&Console::new(&net, &session).unwrap()).await);
        assert_eq!(dummy.methods(), ["GET", "POST", "GET"]);
    }
}

// Reference case 27.
#[tokio::test]
async fn select_failure_or_redirect_is_never_replayed() {
    for reply in mutation_failures("https://attacker.invalid/restart") {
        let dummy = Dummy::start(vec![Reply::json(server(111)), reply]).await;
        let (net, session) = dummy.activate().await;
        failed(select(&Console::new(&net, &session).unwrap()).await);
        assert_eq!(dummy.methods(), ["GET", "POST"]);
        assert_eq!(dummy.connection_count(), 2);
    }
}

// Reference case 29.
#[tokio::test]
async fn delete_only_exact_detached_image() {
    let dummy = Dummy::start(vec![
        Reply::json(
            json!({"data":[{"id":999,"in_use":true}],"links":{"next":"?per_page=50&page=2"}}),
        ),
        Reply::json(json!({"data":[{"id":456,"in_use":false}],"links":{"next":null}})),
        Reply::raw(204, b""),
    ])
    .await;
    let (net, session) = dummy.activate().await;
    assert_eq!(
        Console::new(&net, &session)
            .unwrap()
            .delete_image(IMAGE_ID)
            .await
            .unwrap(),
        json!({"id":456,"deleted":true})
    );
    assert_eq!(dummy.methods(), ["GET", "GET", "DELETE"]);
    assert_eq!(
        dummy.requests().last().unwrap().target,
        "/v1/measured-boot-images/456"
    );
}

// Reference case 30.
#[tokio::test]
async fn delete_rejects_attached_missing_ambiguous_or_malformed_image() {
    for images in [
        json!([{"id":456,"in_use":true}]),
        json!([]),
        json!([{"id":456}]),
        json!([{"id":456,"in_use":0}]),
        json!([{"id":456,"in_use":null}]),
        json!([{"id":456,"in_use":false},{"id":456,"in_use":false}]),
    ] {
        let dummy = Dummy::start(vec![Reply::json(images)]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .delete_image(IMAGE_ID)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET"]);
    }
}

// Reference case 31: the apparently successful 200 is deliberately not a 204.
#[tokio::test]
async fn delete_failure_or_redirect_is_never_replayed() {
    for reply in [
        Reply::status(503, json!({})),
        Reply::Disconnect,
        Reply::json(json!({})),
        Reply::redirect(307, "/v1/measured-boot-images/456"),
    ] {
        let dummy =
            Dummy::start(vec![Reply::json(json!([{"id":456,"in_use":false}])), reply]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .delete_image(IMAGE_ID)
                .await,
        );
        assert_eq!(dummy.methods(), ["GET", "DELETE"]);
    }
}

// Reference case 32.
#[tokio::test]
async fn identifiers_cannot_inject_paths_or_select_zero() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    let console = Console::new(&net, &session).unwrap();
    for id in ["../1", "0", "-1"] {
        failed(console.inspect(id).await);
    }
    for id in ["1/extra", "0"] {
        failed(console.delete_image(id).await);
    }
    failed(
        console
            .select("0", IMAGE_ID, IP, crate::Inspections::ZERO)
            .await,
    );
    failed(
        console
            .select(SERVER_ID, "0", IP, crate::Inspections::ZERO)
            .await,
    );
    assert_eq!(dummy.connection_count(), 0);
}

// Reference case 33: API equivalent of --help. Uninitialized /v1/status and its
// providers/not-ready fields are independently covered by module acceptance.
#[tokio::test]
async fn metadata_needs_no_credentials_and_no_network() {
    let dummy = Dummy::start(vec![]).await;
    let plugin: Box<dyn ConsolePlugin> = Box::new(Vpsbg);
    assert_eq!(plugin.name(), "vpsbg");
    assert!(plugin.check_profile(&profile()).is_ok());
    assert_eq!(dummy.connection_count(), 0);
}

// Reference case 34: regression for the documented Created upload response.
#[tokio::test]
async fn created_upload_preserves_exact_bytes_digest_and_image_id_without_retry() {
    let dummy = Dummy::start(vec![Reply::status(
        201,
        json!({"id":456,"name":BASENAME,"size":UKI.len(),"in_use":false}),
    )])
    .await;
    let (net, session) = dummy.activate().await;
    let receipt = Console::new(&net, &session)
        .unwrap()
        .upload_bytes(UKI, BASENAME, &digest())
        .await
        .unwrap();
    assert_eq!(
        receipt,
        json!({"id":456,"size":UKI.len(),"sha256":digest()})
    );
    let requests = dummy.requests();
    assert_eq!(requests.len(), 1);
    assert_multipart(&requests[0]);
}

// Reference case 35.
#[tokio::test]
async fn inspect_still_rejects_unexpected_created_status() {
    let dummy = Dummy::start(vec![Reply::status(201, server(111))]).await;
    let (net, session) = dummy.activate().await;
    failed(
        Console::new(&net, &session)
            .unwrap()
            .inspect(SERVER_ID)
            .await,
    );
    assert_eq!(dummy.request_count(), 1);
}

#[tokio::test]
async fn strict_json_rejects_duplicate_fields_and_nonfinite_numbers() {
    for raw in [
        br#"{"data":[{"id":123,"id":124}]}"#.as_slice(),
        br#"{"data":[{"state":{"amd_sev_level":3,"amd_sev_level":2}}]}"#.as_slice(),
        br#"{"data":[{"id":123,"state":{"amd_sev_level":NaN}}]}"#.as_slice(),
        br#"{"data":[{"id":123,"value":Infinity}]}"#.as_slice(),
    ] {
        let dummy = Dummy::start(vec![Reply::raw(200, raw)]).await;
        let (net, session) = dummy.activate().await;
        failed(Console::new(&net, &session).unwrap().servers().await);
        assert_eq!(dummy.request_count(), 1);
    }
}

#[tokio::test]
async fn pagination_rejects_duplicate_page_size_and_normalizes_cycles() {
    for link in [
        "?per_page=50&per_page=50&page=2",
        "?per_page=0&page=2",
        "?per_page=-1&page=2",
        "?per_page=NaN&page=2",
        "?per_page=&page=2",
        "https://API.VPSBG.EU:443/v1/servers?per_page=50",
        "https://api.vpsbg.eu/v1/servers?per_page=50#",
        "?page=2&per_page=50\n",
    ] {
        let dummy = Dummy::start(vec![Reply::json(json!({"data":[],"links":{"next":link}}))]).await;
        let (net, session) = dummy.activate().await;
        failed(Console::new(&net, &session).unwrap().servers().await);
        assert_eq!(dummy.request_count(), 1);
    }
}

#[tokio::test]
async fn pagination_adds_missing_page_size_and_retains_valid_numeric_spelling() {
    for link in ["?page=2", "?page=2&per_page=050"] {
        let dummy = Dummy::start(vec![
            Reply::json(json!({"data":[],"links":{"next":link}})),
            Reply::json(json!({"data":[],"links":{"next":null}})),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        assert!(Console::new(&net, &session)
            .unwrap()
            .servers()
            .await
            .unwrap()
            .is_empty());
        let requests = dummy.requests();
        assert_eq!(requests.len(), 2);
        let url =
            reqwest::Url::parse(&format!("https://api.vpsbg.eu{}", requests[1].target)).unwrap();
        let sizes: Vec<_> = url
            .query_pairs()
            .filter(|(name, _)| name == "per_page")
            .map(|(_, value)| value.into_owned())
            .collect();
        assert_eq!(sizes.len(), 1);
        assert_eq!(sizes[0].parse::<u64>().unwrap(), 50);
    }
}

#[tokio::test]
async fn malformed_collection_records_and_link_envelopes_fail_closed() {
    for value in [
        json!([1]),
        json!([null]),
        json!({"data":[true]}),
        json!({"data":[],"links":null}),
        json!({"data":[],"links":[]}),
        json!({"data":[],"links":{"next":1}}),
        json!({"data":[],"links":{"next":""}}),
    ] {
        let dummy = Dummy::start(vec![Reply::json(value)]).await;
        let (net, session) = dummy.activate().await;
        failed(Console::new(&net, &session).unwrap().images().await);
        assert_eq!(dummy.request_count(), 1);
    }
}

#[tokio::test]
async fn upload_receipt_requires_positive_integer_id_and_exact_integer_size() {
    for value in [
        json!({"id":0,"size":UKI.len()}),
        json!({"id":true,"size":UKI.len()}),
        json!({"id":"456","size":UKI.len()}),
        json!({"id":456,"size":UKI.len().to_string()}),
        json!({"id":456,"size":true}),
        json!({"size":UKI.len()}),
    ] {
        let dummy = Dummy::start(vec![Reply::json(value)]).await;
        let (net, session) = dummy.activate().await;
        failed(
            Console::new(&net, &session)
                .unwrap()
                .upload_bytes(UKI, BASENAME, &digest())
                .await,
        );
        assert_eq!(dummy.methods(), ["POST"]);
    }
}

#[tokio::test]
async fn selection_rejects_malformed_identity_ip_snp_and_lock_types() {
    for value in [
        changed(server(111), "/id", json!(true)),
        changed(server(111), "/id", json!("123")),
        changed(server(111), "/ip_addresses", json!([1])),
        changed(
            server(111),
            "/ip_addresses/0/ip_address",
            json!("not-an-ip"),
        ),
        changed(server(111), "/state/amd_sev_level", json!("3")),
        changed(server(111), "/state/amd_sev_level", json!(3.0)),
        changed(server(111), "/locked", json!(0)),
        changed(server(111), "/locked", Value::Null),
    ] {
        let dummy = Dummy::start(vec![Reply::json(value)]).await;
        let (net, session) = dummy.activate().await;
        failed(select(&Console::new(&net, &session).unwrap()).await);
        assert_eq!(dummy.methods(), ["GET"]);
    }
}

#[tokio::test]
async fn selection_validates_expected_ip_before_egress() {
    let dummy = Dummy::start(vec![]).await;
    let (net, session) = dummy.activate().await;
    for ip in ["", "not-an-ip", "192.0.2.31/24", "192.0.2.31:8700"] {
        failed(
            Console::new(&net, &session)
                .unwrap()
                .select(SERVER_ID, IMAGE_ID, ip, crate::Inspections::ZERO)
                .await,
        );
    }
    assert_eq!(dummy.connection_count(), 0);
}

#[tokio::test]
async fn selection_acknowledgment_requires_exact_server_id_before_polling() {
    for id in [json!(124), json!(true), json!("123"), json!(123.0)] {
        let dummy = Dummy::start(vec![
            Reply::json(server(111)),
            Reply::json(changed(server(111), "/id", id)),
        ])
        .await;
        let (net, session) = dummy.activate().await;
        failed(select(&Console::new(&net, &session).unwrap()).await);
        assert_eq!(dummy.methods(), ["GET", "POST"]);
    }
}

#[test]
fn production_profile_requires_a_valid_default_plan() {
    for params in [json!({}), json!({"plan":null}), json!({"plan":{}})] {
        let mut invalid = profile();
        invalid.params = params;
        assert!(
            Vpsbg.check_profile(&invalid).is_err(),
            "profile without a valid default deployment plan accepted"
        );
    }
    assert!(Vpsbg.check_profile(&profile()).is_ok());
}

#[test]
fn production_profile_pins_exact_console_origin_without_models() {
    assert!(Vpsbg.check_profile(&profile()).is_ok());
    for origin in [
        "https://attacker.invalid",
        "http://api.vpsbg.eu",
        "https://api.vpsbg.eu:444",
        "https://api.vpsbg.eu:443",
        "https://someone@api.vpsbg.eu",
        "https://*.vpsbg.eu",
        "https://api.vpsbg.eu/",
        "https://api.vpsbg.eu.evil.invalid",
    ] {
        let mut invalid = profile();
        invalid.origins.insert("api".to_owned(), origin.to_owned());
        assert!(
            Vpsbg.check_profile(&invalid).is_err(),
            "unapproved console origin accepted"
        );
    }
    let mut extra = profile();
    extra
        .origins
        .insert("foreign".to_owned(), "https://attacker.invalid".to_owned());
    assert!(Vpsbg.check_profile(&extra).is_err());
}

/// The credential comes from the operator in an owner-signed sealed secret, not from a stranger,
/// so its length has no cap; only bytes an HTTP header cannot carry are refused.
#[tokio::test]
async fn activation_accepts_a_credential_over_16_kib() {
    let dummy = Dummy::start(vec![]).await;
    let net = dummy.origins();
    assert!(Vpsbg
        .activate(&net, &profile(), Zeroizing::new(vec![b'x'; 16 * 1024 + 1]))
        .await
        .is_ok());
    assert!(Vpsbg
        .activate(&net, &profile(), Zeroizing::new(b"token\r\nx".to_vec()))
        .await
        .is_err());
    assert_eq!(dummy.connection_count(), 0);
}

/// Canon change C5.11, Security Protocol S8.3: activation returns the SHA-256 of the account id
/// that the authenticated API answers, never of an operator's label or of the token; without the
/// id there is no session and so no commitment.
#[tokio::test]
async fn activation_returns_the_commitment_of_the_authenticated_account() {
    let dummy = Dummy::start(vec![]).await;
    let net = dummy.origins();
    let profile = profile();
    let activate = || Vpsbg.activate(&net, &profile, Zeroizing::new(TOKEN.as_bytes().to_vec()));
    assert_eq!(activate().await.unwrap().1, Some(tenant_sha256()));
    {
        let requests = dummy.account_requests.lock().unwrap();
        let targets: Vec<_> = requests.iter().map(|r| r.target.as_str()).collect();
        let listings = [
            "/v1/servers?per_page=50",
            "/v1/measured-boot-images?per_page=50",
        ];
        assert_eq!(targets, ["/v1/user", listings[0], listings[1]]);
        for request in requests.iter() {
            assert_eq!(request.method, "GET");
            assert!(request.body.is_empty());
            assert_eq!(request.headers["authorization"], format!("Bearer {TOKEN}"));
        }
    }
    // C5.11 "authority to see all daughter order resources": the account alone is no commitment.
    // Each of the two listings alone is needed.
    for status in [401, 403, 503] {
        for answers in [[status, 200], [200, status]] {
            *dummy.account_listing.lock().unwrap() = answers;
            failed(activate().await);
        }
    }
    *dummy.account_listing.lock().unwrap() = [200; 2];
    // Another account is another tenant.
    *dummy.account.lock().unwrap() = (200, json!({"id":4712}));
    assert_eq!(
        activate().await.unwrap().1,
        Some(Sha256::digest(b"4712").into())
    );
    for (status, body) in [
        (401, json!({"message":"Unauthenticated."})),
        (503, json!({"id":4711})),
        (200, json!({"name":"synthetic"})),
        (200, json!({"id":0})),
        (200, json!({"id":"4711"})),
        (200, json!([{"id":4711}])),
    ] {
        *dummy.account.lock().unwrap() = (status, body);
        failed(activate().await);
    }
    assert_eq!(dummy.request_count(), 0);
}

/// GOSH Sandbox Extensions X14: the adapter bytes are the files that `API.md` names, in its order.
#[test]
fn the_adapter_is_the_files_that_the_api_manifest_names() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest = include_str!("../../API.md");
    let command = manifest.split_once("\ncat ").unwrap().1;
    let files = command.split_once(" > ").unwrap().0;
    let bytes: Vec<u8> = files
        .split_whitespace()
        .filter(|word| *word != "\\")
        .flat_map(|file| std::fs::read(root.join(file)).unwrap())
        .collect();
    assert_eq!(Vpsbg.adapter(), bytes);
}

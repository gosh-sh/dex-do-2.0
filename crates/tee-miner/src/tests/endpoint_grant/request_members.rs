//! What a request may not choose at a granted endpoint: its key and address (market P11), and a
//! probe while the provider's pool is used up (technical section 10.9).

use super::*;

/// M P11, T §11.6: the key and the address of a request are those of the owner's grant. Members
/// `api_key`, `base_url` and `authorization` of the request body choose neither: the provider gets
/// the request at the granted path with the owner's key alone, or no request at all.
#[tokio::test]
async fn a_key_or_address_in_the_request_body_chooses_nothing() {
    let stand = Stand::start().await;
    stand.granted().await;
    let before = stand.seen.lock().unwrap().len();
    for (n, member) in [
        json!({"api_key":"a-foreign-key"}),
        json!({"base_url":"https://api.provider.test/v9"}),
        json!({"authorization":"Bearer a-foreign-key"}),
        json!({"extra_headers":{"authorization":"Bearer a-foreign-key"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body =
            json!({"messages":[{"role":"user","content":"OK"}],"max_tokens":16,"stream":true});
        for (name, value) in member.as_object().unwrap() {
            body[name] = value.clone();
        }
        let answer = stand
            .seller
            .post(format!(
                "http://miner/v1/infer?profile={}&model={}&context={}&stream=true",
                encoded(URL),
                encoded(MODEL),
                hex::encode([0x30 + n as u8; 32])
            ))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(!String::from_utf8_lossy(&answer.bytes().await.unwrap()).contains("a-foreign-key"));
    }
    let seen = stand.seen.lock().unwrap()[before..].to_vec();
    assert!(!seen.is_empty());
    for (line, authorization) in seen {
        assert_eq!(line, "POST /v1/chat/completions HTTP/1.1");
        assert_eq!(authorization, "Bearer synthetic-user-key");
    }
}

/// T §10.9: a pool without a free slot starts no probe: while the one slot of the host serves a
/// request of its first endpoint, the claim of its second one is done without a pass, and the
/// provider gets no second request. With the slot free again the next claim runs and passes.
#[tokio::test]
async fn a_claim_gets_no_probe_while_the_pool_of_its_host_is_used_up() {
    const SIBLING: &str = "https://api.provider.test/v2";
    let stand = Stand::start().await;
    let config = json!({"address":"seller.example:8701","cache_key":"41".repeat(32),
        "models":{MODEL:{URL:{"prices":[1,1,1],"deals":1},SIBLING:{"prices":[1,1,1],"deals":1}}}});
    let config = config.to_string();
    let stored = stand.secret("tool_data", "seller/config", config.as_bytes());
    assert_eq!(stored.await, 200);
    stand.apply_config().await;
    for url in [URL, SIBLING] {
        assert_eq!(stand.grant(url, url, Some("synthetic-user-key")).await, 200);
    }
    let first = finish_probe_claim(&stand.seller, URL, MODEL, 1, 1, 1).await;
    assert_eq!(first["ok"], true);
    let profile = stand.miner.profile(URL).unwrap();
    let max = |status: &Value, url: &str| status["profiles"][url]["slots"]["max"].as_u64();
    let spare = profile.slots.available_permits() - 1;
    let held = profile.slots.clone().try_acquire_many_owned(spare as u32);
    let held = held.unwrap();
    stand.open.store(true, Ordering::SeqCst);
    let mut open = stand.infer().await;
    assert_eq!(open.status(), 200);
    assert!(open.chunk().await.unwrap().is_some());
    let status = stand.status().await;
    assert_eq!(max(&status, URL), max(&status, SIBLING));
    let chats = stand.chat_requests().len();
    let refused = send_probe_claim(&stand.seller, SIBLING, MODEL, 2, 1, 1).await;
    assert_eq!(
        (&refused["done"], &refused["ok"]),
        (&json!(true), &json!(false))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(stand.chat_requests().len(), chats);
    stand.open.store(false, Ordering::SeqCst);
    drop(held);
    let served = finish_probe_claim(&stand.seller, SIBLING, MODEL, 3, 1, 1).await;
    assert_eq!(served["ok"], true);
    assert_eq!(stand.chat_requests().len(), chats + 1);
}

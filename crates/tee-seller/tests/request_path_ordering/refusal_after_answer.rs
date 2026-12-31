use super::*;

/// M P12: a refusal is sent after the answer, never inside it, although its receipt is readable
/// before the answer ends.
#[tokio::test(flavor = "multi_thread")]
async fn p12_a_refusal_is_sent_after_the_answer() {
    let h = Harness::start(200).await;
    *h.miner.receipt.lock().unwrap() = receipt(1, certificate(STREAM, 1, 3));
    let settled = || {
        let calls = h.node.calls.lock().unwrap();
        let settled = calls.iter().map(|c| {
            if is_refusal_list(c) {
                "refusal_list".to_owned()
            } else {
                c.method.clone()
            }
        });
        settled
            .filter(|m| matches!(m.as_str(), "invoice" | "refusal_list" | "refusal"))
            .collect::<Vec<_>>()
    };
    let mut body = h.request(1).await.bytes_stream();
    body.next().await.unwrap().unwrap();
    h.reads(2).await;
    assert!(settled().is_empty(), "inside the answer");
    *h.miner.sender.lock().unwrap() = None;
    while body.next().await.is_some() {}
    tokio::time::timeout(Duration::from_secs(10), async {
        while settled().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the refusal is sent");
    assert_eq!(settled(), ["refusal_list"]);
}

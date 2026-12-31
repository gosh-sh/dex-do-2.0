//! Technical section 10.6, step 8: where the keep-alive comment of the core may stand.

use super::*;

/// The comment stands only between two events of the provider. While the provider's last event is
/// incomplete, wherever it was cut, the comment that falls due is skipped, so that the seller's bytes
/// are the provider's; behind a complete event it is written. A beginning that could still become the
/// end marker has not gone to the seller yet (step 11), so a comment before it is between two events too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keep_alive_never_stands_inside_an_incomplete_event_of_the_provider() {
    let stand = router_stand(8).await;
    let Step::Bytes(first) = content("hello") else {
        unreachable!()
    };
    let end = first.len();
    let mut scripts = vec![];
    for (name, before, after) in [
        ("held", first[..1].to_vec(), first[1..].to_vec()),
        ("begun", first[..7].to_vec(), first[7..].to_vec()),
        (
            "middle",
            first[..end / 2].to_vec(),
            first[end / 2..].to_vec(),
        ),
        ("line", first[..end - 2].to_vec(), first[end - 2..].to_vec()),
        (
            "newline",
            first[..end - 1].to_vec(),
            first[end - 1..].to_vec(),
        ),
        ("complete", PROVIDER_COMMENT.to_vec(), first.clone()),
    ] {
        let script = vec![
            Step::Head(200, SSE),
            Step::Bytes(before),
            // Longer than the period of the comment, shorter than the stall threshold.
            Step::Sleep(Duration::from_secs(12)),
            Step::Bytes(after),
            usage("provider/m1", 2, 2, None),
            done(),
        ];
        stand.providers[0].script(name, script.clone());
        scripts.push((name, script));
    }
    let runs = scripts.iter().enumerate().map(|(index, (name, script))| {
        let stand = &stand;
        async move {
            let response = stand.stream([0x70 + index as u8; 32], name).await;
            let id = request_id(&response);
            let delivered = bounded(response.bytes()).await.unwrap();
            let comments = core_comments(&delivered);
            match *name {
                "complete" => assert_eq!(comments, 1),
                "held" => assert!(comments <= 1, "{comments}"),
                _ => assert_eq!(comments, 0, "{name}"),
            }
            assert_eq!(without_core_comments(&delivered), wire(script), "{name}");
            if comments == 0 {
                assert_eq!(delivered.as_ref(), wire(script), "{name}");
            }
            let receipt = stand.receipt(0, &id).await;
            assert_eq!(receipt["certified"], true, "{name}: {receipt}");
        }
    });
    futures_util::future::join_all(runs).await;
}

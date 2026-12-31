//! A second connection of one order and a body cut in transit.

use super::*;

/// Interfaces §4.3: a reconnect gets its own token and pays and deploys nothing again.
#[tokio::test]
async fn a_reconnect_gets_a_new_token_without_another_payment() {
    let (client, chain, seen, opens) = client(Submission::Accepted, envd_answers());
    let mut first = client.create(&request(), &key(ACCESS)).await.unwrap();
    first.read(None, "a").await.unwrap();
    let mut second = client.connect(&first.order, &key(ACCESS)).await.unwrap();
    second.read(None, "a").await.unwrap();
    let s = chain.state.lock().unwrap();
    assert_eq!(s.funds, vec![(prepared().address, prepared().reserve())]);
    assert_eq!((s.deploys, s.closes), (1, 0));
    assert_eq!(opens.origins.lock().unwrap().len(), 2);
    let requests = &seen.lock().unwrap().requests;
    let tokens: Vec<_> = requests
        .iter()
        .filter(|r| r.1.starts_with("/files"))
        .map(|r| r.2.iter().find(|h| h.0 == "X-Access-Token").unwrap())
        .map(|h| h.1.clone())
        .collect();
    assert_eq!(tokens, ["7a".repeat(32), "7b".repeat(32)]);
}

/// Extensions X12.1: evidence cut in transit gives no verified evidence, so no Access is signed;
/// the retry on a new connection names a new live challenge.
#[tokio::test]
async fn a_cut_evidence_body_is_no_evidence_and_the_retry_takes_a_new_challenge() {
    let (client, _, seen, _) = client(Submission::Accepted, envd_answers());
    seen.lock().unwrap().cut_evidence = true;
    let order = prepared();
    assert_eq!(
        client.create(&request(), &key(ACCESS)).await.err(),
        Some(Error::Transport("cut".into()))
    );
    let accesses = || {
        let seen = seen.lock().unwrap();
        let signed = |r: &&Sent| r.3.starts_with(b"{\"access\":");
        seen.requests.iter().filter(signed).count()
    };
    assert_eq!(accesses(), 0);
    assert!(client.connect(&order, &key(ACCESS)).await.is_ok());
    assert_eq!(accesses(), 1);
    let seen = seen.lock().unwrap();
    let challenges: Vec<_> = seen
        .requests
        .iter()
        .filter(|r| r.1 == "/v1/sandbox/attest")
        .map(|r| serde_json::from_slice::<serde_json::Value>(&r.3).unwrap()["challenge"].clone())
        .collect();
    assert_eq!(challenges.len(), 2);
    assert_ne!(challenges[0], challenges[1]);
}

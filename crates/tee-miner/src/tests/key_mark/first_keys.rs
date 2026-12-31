//! Technical section 6, start step 4: the operator port before the first keys.

use super::*;

/// The runtime's own server loop on the bound operator port. A connection that arrives before the keys
/// waits unanswered; plain HTTP gets no HTTP answer, also from the server that opens with the keys.
#[tokio::test]
async fn t6_the_operator_port_answers_nothing_before_the_first_keys() {
    let stand = Stand::start().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (_failure, failed) = tokio::sync::mpsc::unbounded_channel();
    let (stop, _) = tokio::sync::watch::channel(false);
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(std::future::pending());
    let runtime = tokio::spawn(crate::runtime::serve_until(
        std::future::pending::<()>(),
        stand.key_mark.clone(),
        failed,
        listener,
        stop,
        servers,
    ));
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = b"GET /v1/status HTTP/1.1\r\nhost: miner\r\nconnection: close\r\n\r\n";
    stream.write_all(request).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_millis(500), stream.read_u8()).await;
    assert!(answer.is_err(), "no byte and no end before the keys");
    assert_eq!(stand.admitted(&stand.seller, body(5)).await.0, 200);
    let mut answer = vec![];
    let _ = stream.read_to_end(&mut answer).await;
    assert!(!answer.starts_with(b"HTTP"), "{answer:?}");
    let (spki, session) = operator_session(address).await.unwrap();
    assert_eq!(spki, stand.tls());
    let answer = session_get(session, "/v1/status").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(!runtime.is_finished());
    runtime.abort();
}

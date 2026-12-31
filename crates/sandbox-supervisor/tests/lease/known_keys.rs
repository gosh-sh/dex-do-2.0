//! Interfaces §4: the key that a client proves in its handshake opens a connection and gives
//! nothing else.

use super::*;

fn json() -> [(&'static str, String); 1] {
    [("content-type", "application/json".to_owned())]
}

/// Whether the client that proves `known` gets a connection and an answer on it.
async fn served(address: SocketAddr, known: &SigningKey) -> bool {
    let tls = Tls::new().unwrap();
    let Ok(mut client) = tls.open_at(address, boot().endpoint.0, known).await else {
        return false;
    };
    let (method, body) = (http::Method::POST, boot_request([0x32; 32]));
    let answer = call(&mut client, method, "/v1/sandbox/attest", &json(), body).await;
    matches!(answer, Ok((200, _)))
}

/// "on vlek it learns Terms.access_key with the accepted Assignment": until then the customer's
/// key is an unknown one, also after an assignment that was refused. The parent's is always known.
#[tokio::test]
async fn on_vlek_the_customers_key_is_known_from_the_accepted_assignment_on() {
    let s = setup();
    let address = listen(&s, &tls_key().0).await;
    let customer = key(2);
    assert_eq!(terms().access_key, customer.verifying_key().to_bytes());
    assert!(served(address, &parent()).await);
    assert!(!served(address, &customer).await);
    let a = exchange::challenged(&s, 90).await;
    let refused = submit(&a, &key(5), &key(6));
    let (status, _) = post(&s.router, 90, "/v1/sandbox/assign", refused).await;
    assert_eq!(status, 401);
    assert!(!served(address, &customer).await);
    let accepted = submit(&a, &key(5), &key(4));
    let (status, _) = post(&s.router, 90, "/v1/sandbox/assign", accepted).await;
    assert_eq!(status, 200);
    assert!(served(address, &customer).await);
    assert!(!served(address, &key(6)).await);
    assert!(served(address, &parent()).await);
}

/// "The key of a connection is no authority; every challenge, signature and check of this section
/// stays": the parent's key and the customer's own key open no Access without a fresh challenge,
/// replace no signature over it and no token, and the customer's signature counts on either.
#[tokio::test]
async fn a_known_key_replaces_no_challenge_no_signature_and_no_token() {
    let mut s = setup();
    let assigned = assign(&s).await;
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let socket = tempfile::tempdir().unwrap().path().join("envd.sock");
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = sandbox_supervisor::gateway::Gateway::new(socket, files, s.lease.clone());
    s.router = s.router.clone().fallback_service(gateway.router());
    let address = listen(&s, &tls_key().0).await;
    // The connections above were given to the router by number: none below has one of these.
    for _ in 0..8 {
        assert!(served(address, &parent()).await);
    }
    let tls = Tls::new().unwrap();
    let scope = Scope::from_canonical(&scope_body(&d.delivery)).unwrap();
    // The customer signs with the wrong key once, the parent with the key of its connection.
    for (known, wrong, first) in [(parent(), parent(), 0x41), (key(2), key(5), 0x51)] {
        let at = boot().endpoint.0;
        let mut client = tls.open_at(address, at, &known).await.unwrap();
        let mut ask = async |method, path: &str, headers: &[(&'static str, String)], body| {
            let answer = call(&mut client, method, path, headers, body).await;
            answer.unwrap()
        };
        let session = "/v1/sandbox/session";
        let (status, body) = ask(
            http::Method::POST,
            session,
            &json(),
            scope_body(&d.delivery),
        )
        .await;
        assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
        for (challenge, signer, expected) in [(first, &wrong, 401), (first + 1, &key(2), 200)] {
            let live = session_request([challenge; 32], &LEASE, "live");
            let (status, _) = ask(http::Method::POST, "/v1/sandbox/attest", &json(), live).await;
            assert_eq!(status, 200);
            let (status, body) = ask(
                http::Method::POST,
                session,
                &json(),
                scope_body(&d.delivery),
            )
            .await;
            assert_eq!(status, 200);
            let v: Value = serde_json::from_slice(&body).unwrap();
            let access = serde_json::to_vec(&v["access"]).unwrap();
            let access = Access::from_canonical(&access).unwrap();
            let signed = access_submit(&scope, &access, signer);
            let (status, body) = ask(http::Method::POST, session, &json(), signed).await;
            assert_eq!(status, expected);
            if expected == 401 {
                assert_eq!(code(&body), "bad_signature");
                let file = "/files?path=a.txt";
                let (status, body) = ask(http::Method::GET, file, &[], Vec::new()).await;
                assert_eq!((status, code(&body).as_str()), (503, "not_ready"));
            }
        }
    }
}

//! Technical section 16, item 3 and section 11.4: the production provider client reads no
//! environment variable. With `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` naming a local listener
//! and `SSL_CERT_FILE` and `SSL_CERT_DIR` naming the root of a local TLS server, a request through
//! `Origins::new` uses neither: the listener gets no connection, and no TLS handshake with the
//! server completes. `Origins::new` connects only to public addresses, so the server also stands
//! behind the relay of `Origins::through`, whose connections reach it and have the same client.
//! A client with reqwest's default proxy settings does connect to the listener, so the variables
//! are in effect in this process.
//!
//! This binary holds only this test: it sets process environment variables, which would disturb
//! any other test running in the same process.

use http::Method;
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use tee_miner_provider_api::{Origins, PluginError, Profile, Request};

#[test]
fn production_client_ignores_proxy_and_root_certificate_variables() {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let directory = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("provider-environment");
    std::fs::create_dir_all(&directory).unwrap();
    let root = directory.join("root.pem");
    std::fs::write(&root, identity.cert.pem()).unwrap();
    let proxy = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let server = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let relay = directory.join("relay");
    let _ = std::fs::remove_file(&relay);
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    // Set before this test starts the runtime and its threads.
    for name in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
        std::env::set_var(name, &proxy_url);
    }
    std::env::set_var("NO_PROXY", "");
    std::env::set_var("SSL_CERT_FILE", &root);
    std::env::set_var("SSL_CERT_DIR", &directory);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        proxy.set_nonblocking(true).unwrap();
        server.set_nonblocking(true).unwrap();
        let proxy = tokio::net::TcpListener::from_std(proxy).unwrap();
        let server = tokio::net::TcpListener::from_std(server).unwrap();
        let port = server.local_addr().unwrap().port();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let handshakes = Arc::new(AtomicUsize::new(0));
        let counted = handshakes.clone();
        let relayed = Arc::new(AtomicUsize::new(0));
        let arrived = relayed.clone();
        let (listener, relay_acceptor) = (
            tokio::net::UnixListener::bind(&relay).unwrap(),
            acceptor.clone(),
        );
        let relay_counted = handshakes.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                arrived.fetch_add(1, Ordering::SeqCst);
                if relay_acceptor.accept(socket).await.is_ok() {
                    relay_counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        tokio::spawn(async move {
            while let Ok((socket, _)) = server.accept().await {
                if acceptor.accept(socket).await.is_ok() {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        let proxied = Arc::new(AtomicUsize::new(0));
        let counted = proxied.clone();
        tokio::spawn(async move {
            while proxy.accept().await.is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let profile = Profile {
            id: "test".to_owned(),
            origins: BTreeMap::from([("api".to_owned(), format!("https://localhost:{port}"))]),
            params: serde_json::json!({}),
            region: None,
            data_policy: None,
            request_overrides: None,
        };
        let request = || Request {
            origin: "api".to_owned(),
            subdomain: None,
            method: Method::GET,
            path: "/".to_owned(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let direct = Origins::new(&profile, [7; 32]).unwrap();
        let through = Origins::through(&profile, [7; 32], &relay).unwrap();
        for origins in [direct, through] {
            let result = origins.send(request()).await;
            assert!(matches!(result, Err(PluginError::Transport(_))));
        }
        assert_eq!(relayed.load(Ordering::SeqCst), 1, "the relay is not in use");
        assert_eq!(
            proxied.load(Ordering::SeqCst),
            0,
            "a proxy variable was read"
        );
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            0,
            "a root variable was read"
        );
        let _ = reqwest::Client::new()
            .get(format!("https://localhost:{port}/"))
            .send()
            .await;
        assert_ne!(
            proxied.load(Ordering::SeqCst),
            0,
            "the variables are not in effect"
        );
    });
}

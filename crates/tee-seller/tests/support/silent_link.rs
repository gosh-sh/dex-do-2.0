//! 3.1: the seller's own chain link to a Block Manager whose first read never gets an answer, while
//! its health check says that it is there and every later read is answered at once.
use super::support::PARAMETERS;
use axum::{body::Body, http::Response};
use hyper::{body::Incoming, service::service_fn, Request};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tee_seller::network::{BookArtifacts, NetworkChain, Settings};

pub async fn silent_link() -> NetworkChain {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let block_manager = format!("https://{}", listener.local_addr().unwrap());
    let silent = Arc::new(AtomicBool::new(true));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, silent) = (acceptor.clone(), silent.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: Request<Incoming>| {
                    let silent = silent.clone();
                    async move {
                        let health = request.uri().path() == "/v2/readiness";
                        if !health && silent.swap(false, Ordering::SeqCst) {
                            std::future::pending::<()>().await;
                        }
                        Ok::<_, std::convert::Infallible>(if health {
                            Response::new(Body::from("ready = true"))
                        } else {
                            Response::builder()
                                .status(404)
                                .body(Body::from(r#"{"code":"account_not_found"}"#))
                                .unwrap()
                        })
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    let settings = Settings {
        block_managers: vec![block_manager],
        roots: vec![ca.der().to_vec()],
        block_production_ms: 330,
        nodes: vec!["http://node.invalid:8600".into()],
        sdk: "/release/sdk".into(),
        wasmtime_profile: "/release/wasmtime-profile".into(),
        network_id: None,
        wallet_acab: "/release/wallet.acab".into(),
        key_dir: "/dev/shm".into(),
        gosh: [1; 32],
        packages: tee_seller::k1::PackageIds::fresh([2; 352]),
        book: BookArtifacts {
            wasm: "/release/book.wasm".into(),
            acab: "/release/book.acab".into(),
            descriptor: "/release/book.descriptor".into(),
        },
        verifiers: vec![],
    };
    NetworkChain::new(settings, &[], &[PARAMETERS]).unwrap()
}

/// One read whose first request has no answer.
pub async fn silent_read(link: Option<NetworkChain>) {
    if let Some(link) = link {
        assert_eq!(link.account_data(&PARAMETERS).await, Ok(None));
    }
}

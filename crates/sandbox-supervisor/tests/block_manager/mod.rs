//! A Block Manager on TLS for the chain reads of the daughter: it serves the given events with
//! their parts, counts the requests and can leave one of them without an answer.
#![allow(
    dead_code,
    reason = "shared by the bootstrap and lease tests, each using a part"
)]

use axum::body::{to_bytes, Body};
use hyper::{body::Incoming, service::service_fn, Request, Response};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tee_seller::{
    avm_events::Event,
    k1,
    network::{BookArtifacts, NetworkChain, Settings},
};

/// How a request gets no definite answer.
#[derive(Clone, Copy, Debug)]
pub enum Refusal {
    Status(u16),
    BrokenConnection,
}

#[derive(Default)]
pub struct BlockManager {
    pub rows: Vec<Event>,
    pub newest: u64,
    /// The request, counted from 0, that gets no definite answer.
    pub refuse: Option<(usize, Refusal)>,
    pub requests: usize,
    /// The requests for the newest block and for events.
    pub newest_reads: usize,
    pub event_reads: usize,
}

fn row(at: usize, event: &Event) -> Value {
    let fields: Vec<Value> = event
        .fields
        .iter()
        .map(|f| json!({"name": f.name, "type": f.kind, "value": f.value}))
        .collect();
    json!({"chain_order": format!("{:06}", at + 1), "block_id": event.block_id,
        "src_dapp_id": event.src_dapp_id, "src_account": event.src_account,
        "tx_hash": event.tx_hash, "lt": event.lt, "time": event.time, "seq": event.seq,
        "kind": event.kind, "event_class": event.event_class, "event_name": event.event_name,
        "topics": event.topics, "fields": fields})
}

fn answer(state: &mut BlockManager, request: &Value) -> Value {
    let query = request["query"].as_str().unwrap();
    let vars = &request["variables"];
    let of = |field: &str, value: &str| vars[field].is_null() || vars[field] == *value;
    if query.contains("blocks(last: 1)") {
        state.newest_reads += 1;
        let node = json!({"gen_utime": state.newest});
        return json!({"data": {"blockchain": {"blocks": {"edges": [{"node": node}]}}}});
    }
    state.event_reads += 1;
    let after = vars["after"].as_str().unwrap_or_default();
    let edges: Vec<Value> = state
        .rows
        .iter()
        .flat_map(|event| std::iter::once(event).chain(&event.parts))
        .enumerate()
        .filter(|(_, event)| {
            of("dapp", &event.src_dapp_id)
                && of("account", &event.src_account)
                && of("name", &event.event_name)
        })
        .map(|(at, event)| json!({"node": row(at, event)}))
        .filter(|edge| edge["node"]["chain_order"].as_str().unwrap() > after)
        .collect();
    let end = edges.last().map(|edge| edge["node"]["chain_order"].clone());
    json!({"data": {"blockchain": {"avm_events": {"edges": edges,
        "pageInfo": {"endCursor": end, "hasNextPage": false}}}}})
}

async fn serve(state: Arc<Mutex<BlockManager>>) -> (String, Vec<u8>) {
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
    let origin = format!("https://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, state) = (acceptor.clone(), state.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |request: Request<Incoming>| {
                    let state = state.clone();
                    async move {
                        // The health check that a program asks while it awaits an answer.
                        if request.uri().path() == "/v2/readiness" {
                            return Ok(Response::new(Body::from("ready = true")));
                        }
                        let body = to_bytes(Body::new(request.into_body()), 1 << 20);
                        let request = serde_json::from_slice(&body.await.unwrap()).unwrap();
                        let mut state = state.lock().unwrap();
                        let at = state.requests;
                        state.requests += 1;
                        match state.refuse.filter(|(refused, _)| *refused == at) {
                            Some((_, Refusal::Status(status))) => Ok(Response::builder()
                                .status(status)
                                .body(Body::empty())
                                .unwrap()),
                            Some((_, Refusal::BrokenConnection)) => {
                                Err(std::io::Error::other("the connection broke"))
                            }
                            None => Ok(Response::new(Body::from(
                                answer(&mut state, &request).to_string(),
                            ))),
                        }
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (origin, ca.der().to_vec())
}

/// The chain link of a network whose Block Manager serves `rows`, and that Block Manager.
pub async fn network(
    rows: Vec<Event>,
    newest: u64,
    refuse: Option<(usize, Refusal)>,
) -> (NetworkChain, Arc<Mutex<BlockManager>>) {
    let state = Arc::new(Mutex::new(BlockManager {
        rows,
        newest,
        refuse,
        ..BlockManager::default()
    }));
    let (block_manager, root) = serve(state.clone()).await;
    let settings = Settings {
        block_managers: vec![block_manager],
        roots: vec![root],
        // A read is asked again after this time (3.1): so long that a test which counts the reads of
        // a Block Manager without a refusal counts each once also on a busy machine.
        block_production_ms: if refuse.is_some() { 330 } else { 10_000 },
        nodes: vec!["http://node.invalid:8600".into()],
        sdk: "/release/avm-local-stand".into(),
        wasmtime_profile: "/release/wasmtime-profile".into(),
        network_id: None,
        wallet_acab: "/release/wallet.acab".into(),
        key_dir: "/dev/shm".into(),
        gosh: [1; 32],
        packages: k1::PackageIds::fresh([2; 352]),
        book: BookArtifacts {
            wasm: "/release/book.wasm".into(),
            acab: "/release/book.acab".into(),
            descriptor: "/release/book.descriptor".into(),
        },
        verifiers: Vec::new(),
    };
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    (chain, state)
}

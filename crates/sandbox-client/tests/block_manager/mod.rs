//! A Block Manager double over TLS, for the network links of the sandbox customer and the buyer.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tee_seller::{
    k1,
    network::{BookArtifacts, Settings},
};

pub fn row(order: &str, name: &str) -> Value {
    let id = hex::encode([7; 32]);
    json!({"chain_order": order, "block_id": "b1", "src_dapp_id": id, "src_account": id,
        "tx_hash": format!("{order:0>64}"), "lt": "1", "time": 10, "seq": 0, "kind": "EXTERNAL",
        "event_class": "1", "event_name": name, "topics": [id], "fields": []})
}

/// The answer to each read of an account's state: after this time, this status and body. A body with
/// `then` is given once: the next read gets that status and body.
pub type Account = Arc<Mutex<(Duration, u16, Value)>>;

/// `answer` after `count` reads that the Block Manager answers with its own error.
pub fn refused_first(count: usize, (status, body): (u16, Value)) -> (u16, Value) {
    (0..count).fold((status, body), |(status, body), _| {
        (500, json!({"code": "internal", "then": [status, body]}))
    })
}

/// The answer for the account `address` that holds `shell`, with code or not.
pub fn state(address: [u8; 64], shell: u128, code: bool) -> (u16, Value) {
    state_with_data(address, shell, code, &[])
}

pub fn state_with_data(address: [u8; 64], shell: u128, code: bool, data: &[u8]) -> (u16, Value) {
    state_of(address, shell, code.then_some(&[7; 32]), data)
}

/// `state_with_data` for an account with the code of this hash.
fn state_of(address: [u8; 64], shell: u128, code: Option<&[u8; 32]>, data: &[u8]) -> (u16, Value) {
    use base64::Engine as _;
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(address);
    boc.extend([0; 4]); // storage used.
    boc.extend(u32::from(code.is_some()).to_le_bytes()); // the last storage payment.
    boc.extend([0; 9]); // no debt, owner nonce.
    boc.extend(1u64.to_le_bytes());
    boc.extend(tee_market_api::SHELL_CURRENCY_ID.to_le_bytes());
    boc.extend(shell.to_le_bytes());
    if let Some(code) = code {
        let hash = [&[1][..], code].concat();
        boc.extend(&hash);
        boc.extend(1u32.to_le_bytes());
        boc.extend(&hash);
    } else {
        boc.extend([0; 6]);
    }
    boc.push(1);
    boc.extend(tee_market_api::blake3::hash(data));
    boc.push(1);
    boc.extend((data.len() as u64).to_le_bytes());
    boc.extend(data);
    let boc = base64::engine::general_purpose::STANDARD.encode(boc);
    (200, json!({"boc": boc, "state_timestamp": 20_000}))
}

/// The network link's settings for these Block Managers and this SDK.
pub fn settings(managers: [(String, Vec<u8>); 2], sdk: PathBuf, key_dir: PathBuf) -> Settings {
    let [(first, first_root), (second, second_root)] = managers;
    Settings {
        block_managers: vec![first, second],
        roots: vec![first_root, second_root],
        block_production_ms: 20,
        nodes: vec!["http://node.invalid:8600".into()],
        sdk,
        wasmtime_profile: "wasmtime-profile".into(),
        network_id: None,
        wallet_acab: "wallet.acab".into(),
        key_dir,
        gosh: [1; 32],
        packages: k1::PackageIds::fresh([2; 352]),
        book: artifacts(),
        verifiers: Vec::new(),
    }
}

pub fn artifacts() -> BookArtifacts {
    BookArtifacts {
        wasm: "contract.wasm".into(),
        acab: "contract.acab".into(),
        descriptor: "contract.descriptor".into(),
    }
}

/// A Block Manager with `rows` that names `gaps` and gives a newer block at each read, and answers nothing of use while `there` is false.
pub async fn block_manager(
    rows: Vec<Value>,
    gaps: Value,
    there: Arc<AtomicBool>,
    account: Account,
) -> (String, Vec<u8>) {
    with_wallet(None, rows, gaps, there, account).await
}

pub async fn with_wallet(
    wallet: Option<([u8; 64], Vec<u8>)>,
    rows: Vec<Value>,
    gaps: Value,
    there: Arc<AtomicBool>,
    account: Account,
) -> (String, Vec<u8>) {
    let accounts = wallet.map(|(address, data)| (address, [7; 32], data));
    with_accounts(accounts.into_iter().collect(), rows, gaps, there, account).await
}

/// `with_wallet` for these accounts, each with its code hash and its data.
pub async fn with_accounts(
    accounts: Vec<([u8; 64], [u8; 32], Vec<u8>)>,
    rows: Vec<Value>,
    gaps: Value,
    there: Arc<AtomicBool>,
    account: Account,
) -> (String, Vec<u8>) {
    growing(accounts, Arc::new(Mutex::new(rows)), gaps, there, account).await
}

/// `with_accounts` whose rows can grow while it answers.
pub async fn growing(
    accounts: Vec<([u8; 64], [u8; 32], Vec<u8>)>,
    rows: Arc<Mutex<Vec<Value>>>,
    gaps: Value,
    there: Arc<AtomicBool>,
    account: Account,
) -> (String, Vec<u8>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let leaf = leaf.signed_by(&key, &ca, &ca_key).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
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
    let height = Arc::new(AtomicU64::new(1));
    let answer = move |request: &Value| {
        let query = request["query"].as_str().unwrap();
        let part = if query.contains("blocks(last: 1)") {
            json!({"blocks": {"edges": [{"node": {"chain_order": "0000000990", "height": height.fetch_add(1, SeqCst),
                "seq_no": 1, "gen_utime": 20}}]}})
        } else if query.contains("block(hash") {
            json!({"block": {"block_id": "b1"}})
        } else if !query.contains("gaps") {
            // The first event of an account, which has none here.
            json!({"avm_events": {"edges": []}})
        } else {
            let vars = &request["variables"];
            let after = vars["after"].as_str().unwrap_or_default();
            let of = |row: &Value, name, field| vars[name].is_null() || vars[name] == row[field];
            let rows = rows.lock().unwrap();
            let rows = rows.iter().filter(|row| {
                row["chain_order"].as_str() > Some(after)
                    && of(row, "dapp", "src_dapp_id")
                    && of(row, "account", "src_account")
                    && of(row, "name", "event_name")
            });
            let edges: Vec<_> = rows.map(|row| json!({"node": row})).collect();
            let end = edges.last().map(|edge| edge["node"]["chain_order"].clone());
            let gaps = gaps.as_array().unwrap().iter();
            let gaps = gaps.filter(|gap| gap["before_chain_order"].as_str() > Some(after));
            json!({"avm_events": {"edges": edges, "gaps": gaps.collect::<Vec<_>>(),
                "pageInfo": {"endCursor": end, "hasNextPage": false}}})
        };
        json!({"data": {"blockchain": part}}).to_string()
    };
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, there, answer) = (acceptor.clone(), there.clone(), answer.clone());
            let account = account.clone();
            let accounts = accounts.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(|request: http::Request<hyper::body::Incoming>| async {
                    let ready = request.uri().path() == "/v2/readiness";
                    let state = request.uri().path() == "/v2/account";
                    let payer = accounts.iter().find(|(at, _, _)| {
                        request
                            .uri()
                            .query()
                            .unwrap_or_default()
                            .contains(&format!("account_id={}", hex::encode(&at[32..])))
                    });
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let (status, text) = match there.load(SeqCst) {
                        false => (502, String::new()),
                        true if ready => (200, "ready = true".into()),
                        true if state => {
                            let (delay, status, body) = if let Some((at, code, data)) = payer {
                                let (status, body) = state_of(*at, u128::MAX, Some(code), data);
                                (Duration::ZERO, status, body)
                            } else {
                                let mut account = account.lock().unwrap();
                                let answer = account.clone();
                                if let Some(then) = answer.2.get("then") {
                                    let status = then[0].as_u64().unwrap() as u16;
                                    *account = (answer.0, status, then[1].clone());
                                }
                                answer
                            };
                            tokio::time::sleep(delay).await;
                            (status, body.to_string())
                        }
                        true => (200, answer(&serde_json::from_slice(&body).unwrap())),
                    };
                    let response = http::Response::builder().status(status);
                    response.body(Full::new(Bytes::from(text)))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    (origin, ca.der().to_vec())
}

//! The sends of `NetworkChain::client`, the chain link of a buyer or seller client on its user's
//! computer: they are signed in its own process, so they need no SDK command and no key file. This
//! file uses nothing of one operating system.

#[path = "../../sandbox-client/tests/block_manager/mod.rs"]
#[allow(dead_code)]
mod block_manager;
#[path = "support/client_node.rs"]
mod client_node;
#[path = "../../tee-buyer/tests/support/active.rs"]
mod fixture;

use avm_message_codec::{
    external_signed_payload_hash, message_hash, parse_message_view, MessageView,
};
use base64::Engine;
use client_node::{node, refused, Answer};
use ed25519_dalek::{Signer, SigningKey, Verifier};
use serde_json::{json, Value};
use tee_seller::{
    network::{create_key, read_key, BookArtifacts, NetworkChain},
    Chain, SendError, WalletCall,
};

const SEED: [u8; 32] = [7; 32];

async fn client(url: String) -> NetworkChain {
    client_of(vec![url]).await
}

async fn client_of(nodes: Vec<String>) -> NetworkChain {
    let mut config = client_node::settings(nodes);
    let (address, state) = fixture::active(&config, SEED);
    let account = std::sync::Arc::new(std::sync::Mutex::new((
        std::time::Duration::ZERO,
        200,
        state,
    )));
    let (url, root) =
        block_manager::block_manager(vec![], json!([]), std::sync::Arc::new(true.into()), account)
            .await;
    config.block_managers = vec![url];
    config.roots = vec![root];
    NetworkChain::client(config, &[], &[])
        .unwrap()
        .with_wallet(address)
}

/// The wallet's call `close` with this nonce.
async fn close(chain: &NetworkChain, nonce: u64) -> SendError {
    let seed = hex::encode(SEED);
    let sent = chain.wallet_send(seed.as_bytes(), nonce, close_call());
    sent.await.unwrap_err()
}

fn close_call() -> WalletCall {
    WalletCall {
        to: [0x66; 64],
        method: "close".into(),
        body: json!({}),
        value: 0,
    }
}

/// G6: the check of a report and of a signature needs more FUEL than an ordinary call.
#[tokio::test]
async fn a_verification_and_a_bill_carry_the_fuel_reserve_of_their_methods() {
    for (method, body, fuel) in [
        ("verify", json!({}), tee_market_api::VERIFIER_FUEL),
        (
            "bill",
            json!({"last":true,"sig":"00".repeat(64)}),
            tee_market_api::SIGNATURE_FUEL,
        ),
        ("close", json!({}), tee_market_api::FUEL),
    ] {
        let (url, served) = node(vec![refused("MESSAGE_REJECTED")]);
        let call = WalletCall {
            to: [0x66; 64],
            method: method.into(),
            body,
            value: 0,
        };
        let expected = call.send_body(fuel).unwrap();
        let seed = hex::encode(SEED);
        let sent = client(url)
            .await
            .wallet_send(seed.as_bytes(), 1_700_000_000_000, call)
            .await;
        assert!(sent.is_err());
        let request = served.join().unwrap().remove(0).1;
        assert_eq!(posted(&request).1, expected, "{method}");
    }
}

fn state(hash: &str, status: &str) -> Value {
    json!({"result":{"message_hash":hash,"status":status},"error":null})
}

fn status(hash: &str, status: &str) -> Answer {
    Answer::Json(200, state(hash, status))
}

/// The external message that a request carries to the node, after the check of its signature: its
/// deploy flag, method, FUEL reserve, nonce, times and destination in their canonical places, its
/// body and its hash.
fn posted(request: &str) -> (Vec<u8>, Vec<u8>, String) {
    let request: Value = serde_json::from_str(request).unwrap();
    let body = request[0]["body"].as_str().unwrap();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap();
    let mut config = avm_config::network_execution_config([0; 32]);
    config.system.network_id = [0x22; 32];
    let message = parse_message_view(&bytes, &config).unwrap();
    let hash = hex::encode(message_hash(&message));
    let MessageView::External(view) = message else {
        panic!("an external message")
    };
    let digest = external_signed_payload_hash(&view, &config);
    let key = SigningKey::from_bytes(&SEED).verifying_key();
    let signature = bytes.last_chunk::<64>().unwrap();
    key.verify(&digest, &signature.into()).unwrap();
    assert_eq!(bytes[112..144], key.to_bytes());
    (bytes[..112].to_vec(), view.body().to_vec(), hash)
}

/// The hash of the external message of `request`, signed anew with these FUEL reserves.
fn hash_with_fuel(request: &str, message: u128, call: u128) -> String {
    let request: Value = serde_json::from_str(request).unwrap();
    let body = request[0]["body"].as_str().unwrap();
    let engine = base64::engine::general_purpose::STANDARD;
    let mut bytes = engine.decode(body).unwrap();
    bytes[16..32].copy_from_slice(&message.to_le_bytes());
    // The arguments: their length, the destination, the method and no money.
    bytes[192 + 80..192 + 96].copy_from_slice(&call.to_le_bytes());
    let mut config = avm_config::network_execution_config([0; 32]);
    config.system.network_id = [0x22; 32];
    let MessageView::External(view) = parse_message_view(&bytes, &config).unwrap() else {
        panic!("an external message")
    };
    let digest = external_signed_payload_hash(&view, &config);
    let signature = SigningKey::from_bytes(&SEED).sign(&digest).to_bytes();
    let at = bytes.len() - 64;
    bytes[at..].copy_from_slice(&signature);
    hex::encode(message_hash(&parse_message_view(&bytes, &config).unwrap()))
}

/// The message with this nonce: its request at a node that refuses it, and its hash.
async fn message(nonce: u64) -> (String, String) {
    let (url, served) = node(vec![refused("MESSAGE_REJECTED")]);
    close(&client(url).await, nonce).await;
    let (head, request) = served.join().unwrap().remove(0);
    assert_eq!(head, "POST /v2/avm/messages");
    let hash = posted(&request).2;
    (request, hash)
}

fn now_ms() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.unwrap().as_millis() as u64
}

/// A new key file holds a new key, replaces no file and is readable by its owner alone.
#[test]
fn a_new_key_file_is_its_owners_alone() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("wallet.key");
    let seed = create_key(&path).unwrap();
    assert_eq!(*read_key(&path).unwrap(), *seed);
    assert!(create_key(&path).is_err());
    assert_eq!(*read_key(&path).unwrap(), *seed);
    let other = create_key(&directory.path().join("other.key")).unwrap();
    assert_ne!(*other, *seed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // One access rule, the user's, and none of the directory's.
    #[cfg(windows)]
    {
        let icacls = std::process::Command::new("icacls").arg(&path).output();
        let rules = String::from_utf8_lossy(&icacls.unwrap().stdout).into_owned();
        let user = std::env::var("USERNAME").unwrap();
        assert!(rules.contains(&format!("\\{user}:(F)")), "{rules}");
        assert_eq!(rules.matches(":(").count(), 1, "{rules}");
    }
}

/// W1, P13, P19: the wallet's `send` with its nonce, its creation second and the SDK's lifetime of
/// 300 s, and the node's text of a refusal.
#[tokio::test]
async fn a_client_signs_its_send_itself() {
    let nonce = 1_700_000_000_123;
    let (url, served) = node(vec![refused("MESSAGE_REJECTED")]);
    let chain = client(url).await;
    let error = close(&chain, nonce).await;
    assert_eq!(error, SendError::Refused("the node's text".into()));
    assert_eq!(chain.send_error().as_deref(), Some("the node's text"));
    let request = served.join().unwrap().remove(0).1;
    let (head, body, _) = posted(&request);
    // The signed envelope addresses the account-owned Wallet.
    assert_eq!(
        hash_with_fuel(&request, 2, 10_000),
        "ecc1a7248e34f7093fb3c559aef11da487eebec2f11ab17157fb83518a311bf7"
    );
    // The length of the arguments, then the arguments.
    assert_eq!(
        body,
        close_call()
            .send_body(tee_market_api::message_fuel(
                tee_market_api::method::STREAM_CLOSE,
                &[]
            ))
            .unwrap()
    );
    assert_eq!(head[..4], [1, 1, 0, 0]);
    let method = tee_seller::method_id("wallet.send");
    assert_eq!(head[8..16], method.to_le_bytes());
    assert_eq!(
        head[16..32],
        tee_market_api::wallet_send_fuel(&body[4..]).to_le_bytes()
    );
    assert_eq!(head[32..40], nonce.to_le_bytes());
    assert_eq!(head[40..44], 1_700_000_000u32.to_le_bytes());
    assert_eq!(head[44..48], 1_700_000_300u32.to_le_bytes());
    assert_eq!(head[48..], chain.configured_wallet().unwrap());
}

/// P19: only the node's own code that it did not consume the message is a refusal, also after the
/// node queued it. After a lost answer, an HTTP error or a consumed message the outcome stays open.
/// One nonce is one message: every send of it carries the same bytes.
#[tokio::test]
async fn p19_only_the_nodes_own_code_refuses_a_send() {
    let nonce = now_ms();
    let (request, hash) = message(nonce).await;
    let queued = || status(&hash, "queued");
    let consumed = || status(&hash, "consumed");
    let not_found = || Answer::Json(404, json!({"result":null,"error":null}));
    let rejected = || refused("MESSAGE_REJECTED");
    let refusal = |_: &str| SendError::Refused("the node's text".into());
    let open = |url: &str| SendError::Unknown {
        message_hash: Some(hash.clone()),
        node: Some(url.into()),
    };
    type Expected<'a> = &'a dyn Fn(&str) -> SendError;
    let mut cases: Vec<(Vec<Answer>, Expected)> = vec![
        (vec![refused("INTERNAL")], &open),
        (vec![queued(), consumed()], &open),
        (vec![queued(), queued(), consumed()], &open),
        (vec![queued(), rejected()], &refusal),
        // The node still verifies the message that it queued.
        (vec![queued(), not_found(), rejected()], &refusal),
        (vec![queued(), not_found(), queued(), consumed()], &open),
    ];
    for code in [
        "MESSAGE_REJECTED",
        "MESSAGE_EXPIRED",
        "WRONG_PRODUCER",
        "NOT_BLOCK_PRODUCER",
        "THREAD_MISMATCH",
        "INVALID_MESSAGE",
        "QUEUE_OVERFLOW",
    ] {
        cases.push((vec![refused(code)], &refusal));
    }
    for (case, (answers, expected)) in cases.into_iter().enumerate() {
        let requests = answers.len();
        let (url, served) = node(answers);
        let chain = client(url.clone()).await;
        let error = close(&chain, nonce).await;
        assert_eq!(error, expected(&url), "case {case}");
        let reason = matches!(error, SendError::Refused(_)).then_some("the node's text");
        assert_eq!(chain.send_error().as_deref(), reason, "case {case}");
        let served = served.join().unwrap();
        assert_eq!(served.len(), requests);
        assert_eq!(served[0].1, request, "case {case}");
        for (head, _) in &served[1..] {
            assert_eq!(*head, format!("GET /v2/avm/messages/{hash}"));
        }
    }
}

/// P19: without an answer that names the message, it goes out again until it expires, and its
/// outcome stays open.
#[tokio::test]
async fn p19_a_send_without_an_answer_ends_when_its_message_expires() {
    let queued = |hash: &str| status(hash, "queued");
    for case in 0..4 {
        let nonce = now_ms() - 297_000;
        let (expected, hash) = message(nonce).await;
        let (url, served) = node(match case {
            0 => vec![Answer::Json(502, json!({}))],
            1 => vec![Answer::Lost],
            2 => vec![queued(&"ab".repeat(32))],
            _ => vec![queued(&hash), Answer::Lost],
        });
        assert_eq!(close(&client(url).await, nonce).await, SendError::unknown());
        assert_eq!(served.join().unwrap()[0].1, expected);
        assert!(now_ms() >= (nonce / 1000 + 300) * 1000);
    }
}

/// D3, P19: when the answer of a node is lost, the same message goes to the next node, whose refusal
/// then decides nothing: the first one may hold it.
#[tokio::test]
async fn p19_a_send_after_a_lost_answer_is_the_same_message() {
    let nonce = now_ms();
    let expected = message(nonce).await.0;
    let (first, at_first) = node(vec![Answer::Lost]);
    let (second, at_second) = node(vec![refused("MESSAGE_REJECTED")]);
    let chain = client_of(vec![first, second]).await;
    assert_eq!(close(&chain, nonce).await, SendError::unknown());
    for posts in [at_first, at_second] {
        assert_eq!(posts.join().unwrap()[0].1, expected);
    }
}

/// P19: one status read at the node that queued a message refuses it only on the node's code.
#[tokio::test]
async fn a_client_reads_the_status_of_its_message_itself() {
    let hash = "ab".repeat(32);
    let error = json!({"code":"MESSAGE_REJECTED","message":"unknown message"});
    let unknown_message = json!({"result":null,"error":error});
    for (answer, expected) in [
        (refused("MESSAGE_EXPIRED"), Some("the node's text")),
        (status(&hash, "queued"), None),
        (Answer::Json(404, unknown_message), None),
        (Answer::Lost, None),
    ] {
        let (url, served) = node(vec![answer]);
        let read = client(url.clone()).await.message_status(&url, &hash).await;
        assert_eq!(read.as_deref(), expected);
        let requests = served.join().unwrap();
        assert_eq!(requests[0].0, format!("GET /v2/avm/messages/{hash}"));
    }
}

/// GOSH Sandbox §2: the customer's order is deployed over its committed code with nonce 1 from the
/// code files alone; without them nothing is sent. A consumed deploy ends it, only the node's own
/// code refuses it, and after another error it stays open.
#[tokio::test]
async fn a_client_signs_its_order_deploy_itself() {
    let release = tempfile::tempdir().unwrap();
    let artifacts = BookArtifacts {
        wasm: release.path().join("contract.wasm"),
        acab: release.path().join("contract.acab"),
        descriptor: release.path().join("contract.descriptor"),
    };
    let seed = hex::encode(SEED);
    let deploy = async |chain: NetworkChain| {
        let sent = chain.deploy_order(seed.as_bytes(), &artifacts, &[0x97; 32], b"order", b"init");
        sent.await
    };
    let unsent = deploy(client("http://127.0.0.1:0".into()).await).await;
    assert!(matches!(unsent, Err(SendError::Refused(_))));
    std::fs::write(&artifacts.wasm, b"code").unwrap();
    std::fs::write(&artifacts.descriptor, b"descriptor").unwrap();
    let (url, served) = node(vec![refused("MESSAGE_REJECTED")]);
    let error = Err(SendError::Refused("the node's text".into()));
    assert_eq!(deploy(client(url).await).await, error);
    let (head, body, _) = posted(&served.join().unwrap()[0].1);
    let blake3 = tee_market_api::blake3::hash;
    let code =
        tee_market_api::k1::selected_code(&[0x97; 32], &blake3(b"code"), &blake3(b"descriptor"));
    let key = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
    let account = tee_market_api::k1::account_id(&code.package_id, &key, b"order", b"init");
    let envelope = tee_market_api::k1::deploy_envelope(&code, &key, b"order", b"init");
    assert_eq!(body, envelope);
    assert_eq!(head[..4], [1, 3, 0, 0]);
    assert_eq!(head[8..16], [0; 8]);
    assert_eq!(head[32..40], 1u64.to_le_bytes());
    assert_eq!(head[48..], [account, account].concat());
    let queued = Answer::Of(|request| state(&posted(request).2, "queued"));
    let (url, _) = node(vec![queued, status("", "consumed")]);
    assert_eq!(deploy(client(url).await).await, Ok(()));
    let (url, _) = node(vec![refused("INTERNAL")]);
    let open = deploy(client(url).await).await;
    assert!(matches!(open, Err(SendError::Unknown { .. })));
}

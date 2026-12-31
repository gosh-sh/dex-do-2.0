//! The exact bytes that a customer pays for, and what the storage's answer to an upload means.

use super::*;
use crate::export::{put, Storage, Upload};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Interfaces §1, §2 OrderInit, Terms, Profile and ReferralPolicy: the Init of an order is exactly this
/// canonical text of the release and the request, every value of its own; the principal is the
/// rent and the native fees.
#[test]
fn the_init_bytes_of_an_order_are_the_exact_canonical_text() {
    let vector = sandbox_records::sbc3::Vector::fresh(core::array::from_fn(|at| (at % 251) as u8));
    let ours = NetworkRelease {
        network: [0xa1; 32],
        market_package_vector: vector,
        ..release()
    };
    let (customer, access) = (public(0x51), public(0x52));
    let asked = Request {
        customer_pubkey: customer,
        access_key: access,
        profile: Profile {
            vcpu: 3,
            ram_mib: 5120,
            disk_mib: 30720,
        },
        seconds: 61,
        price_per_second: 11,
        native_fees: 13,
        features: Features {
            byop: true,
            ..Features::default()
        },
        seller_wallet: [0xb7; 64],
        ..request()
    };
    let expected = format!(
        concat!(
            r#"{{"market_package_vector":"{}","network":"{}","terms":{{"access_key":"{}","byop":true,"#,
            r#""customer_pubkey":"{}","inference":false,"price_per_second":"11","#,
            r#""profile":{{"disk_mib":"30720","ram_mib":"5120","vcpu":"3"}},"#,
            r#""referral_policy":{{"covered":false}},"seconds":"61","seller_wallet":"{}"}}}}"#
        ),
        hex::encode(vector),
        "a1".repeat(32),
        hex::encode(access),
        hex::encode(customer),
        "b7".repeat(64),
    );
    let order = prepare(&ours, &asked).unwrap();
    let expected = format!(
        r#"{{"domain":"{}","funding_wallet":{},"order":{}}}"#,
        sandbox_records::OrderInitV2::DOMAIN,
        String::from_utf8(funding_wallet().to_canonical()).unwrap(),
        expected
    );
    assert_eq!(String::from_utf8(order.init_bytes).unwrap(), expected);
    assert_eq!(order.principal, 2_000_000_000 + 61 * 11 + 13 + 61 * 979);
}

/// A storage service that gives one answer to every request and keeps the requests.
async fn storage(answer: &'static str) -> (Storage, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(vec![]));
    let kept = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (mut bytes, mut length) = (Vec::new(), None);
            while length.is_none_or(|end| bytes.len() < end) {
                assert_ne!(stream.read_buf(&mut bytes).await.unwrap(), 0);
                let text = String::from_utf8_lossy(&bytes).to_lowercase();
                if let (None, Some(head)) = (length, text.find("\r\n\r\n")) {
                    let body = text[..head]
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .map_or(0, |value| value.parse().unwrap());
                    length = Some(head + 4 + body);
                }
            }
            kept.lock().unwrap().push(bytes);
            let answer =
                format!("HTTP/1.1 {answer}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    let storage = Storage {
        endpoint,
        region: "us-east-1".into(),
        bucket: "bucket".into(),
        access_key_id: "id".into(),
        secret_access_key: Zeroizing::new("secret".into()),
        session_token: None,
    };
    (storage, seen)
}

/// FR-12 "upload already downloaded data after stop allowed": the data that the customer read before
/// the close of the order goes to the customer's storage after it, whole and confirmed.
#[tokio::test]
async fn a_file_read_before_the_close_is_uploaded_after_it() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    let data = sandbox.read(None, "result").await.unwrap();
    assert!(!data.is_empty());
    client.kill(&prepared()).await.unwrap();
    assert_eq!(chain.state.lock().unwrap().closes, 1);
    let (storage, seen) = storage("200 OK").await;
    let http = reqwest::Client::builder();
    let stored = put(http, &storage, "result", data.clone(), Upload::Single).await;
    assert_eq!(stored, Ok(()));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].ends_with(&data));
}

/// FR-12 "foreign destination credential", Extensions X8: storage that refuses the credential has nothing;
/// neither form of an upload reports the object as stored, and nothing is sent after the refusal.
#[tokio::test]
async fn an_upload_under_a_refused_credential_is_never_reported_as_stored() {
    for upload in [Upload::Single, Upload::Multipart { part_size: 4 }] {
        let (storage, seen) = storage("403 Forbidden").await;
        let http = reqwest::Client::builder();
        let stored = put(http, &storage, "result", b"ten bytes!".to_vec(), upload).await;
        assert!(stored.is_err());
        assert_eq!(seen.lock().unwrap().len(), 1);
    }
}

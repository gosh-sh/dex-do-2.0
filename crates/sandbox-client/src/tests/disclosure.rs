//! What the storage service, the daughter and an auditor see of the customer's secrets.

use super::*;
use crate::{
    capsule,
    export::{decrypt, encrypt, export, Storage, Upload},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// Extensions X8 "no third-party storage credential in a public record or trusted parent": the
/// daughter gets nothing of the storage account, and the storage service neither the secret key,
/// the customer's encryption key nor the plaintext, its name or its digest.
#[tokio::test]
async fn an_export_discloses_no_storage_or_encryption_key() {
    let (client, _, seen, _) = client(Submission::Accepted, envd_answers());
    let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
    let plaintext = sandbox.read(None, "private-name").await.unwrap();
    assert!(!plaintext.is_empty());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let service = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut bytes, mut length) = (Vec::new(), None);
        while length.is_none_or(|end| bytes.len() < end) {
            assert_ne!(stream.read_buf(&mut bytes).await.unwrap(), 0);
            let text = String::from_utf8_lossy(&bytes).to_lowercase();
            if let (None, Some(head)) = (length, text.find("\r\n\r\n")) {
                let at = text.find("content-length: ").unwrap() + 16;
                let body: usize = text[at..].lines().next().unwrap().parse().unwrap();
                length = Some(head + 4 + body);
            }
        }
        let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
        stream.write_all(answer).await.unwrap();
        bytes
    });
    let storage = Storage {
        endpoint,
        region: "us-east-1".into(),
        bucket: "bucket".into(),
        access_key_id: "CANARY-ID".into(),
        secret_access_key: Zeroizing::new("canary-secret".into()),
        session_token: None,
    };
    let own = [0x6b; 32];
    let http = reqwest::Client::builder();
    export(
        &mut sandbox,
        None,
        "private-name",
        Some(&own),
        http,
        &storage,
        "o",
        Upload::Single,
    )
    .await
    .unwrap();
    let holds = |all: &[u8], part: &[u8]| all.windows(part.len()).any(|w| w == part);
    let stored = service.await.unwrap();
    assert!(holds(&stored, b"CANARY-ID"), "the signed request itself");
    let hex = hex::encode(own);
    for private in [b"canary-secret", &own[..], hex.as_bytes(), &plaintext] {
        assert!(!holds(&stored, private));
    }
    // The object is the file read over the attested connection, and nothing around it names the
    // file, the order, the access token or a digest of the plaintext.
    let head = stored.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert_eq!(decrypt(&own, &stored[head + 4..]).unwrap(), plaintext);
    let order = hex::encode(prepared().address);
    let digest = hex::encode(sha256(&plaintext));
    for private in [
        "private-name",
        &order,
        &order[..64],
        &digest,
        &"7a".repeat(32),
    ] {
        assert!(!holds(&stored[..head], private.as_bytes()), "{private}");
    }
    let seen = seen.lock().unwrap();
    assert!(seen.requests.iter().any(|r| r.1.starts_with("/files")));
    for (_, path, headers, body) in &seen.requests {
        let all = [format!("{path} {headers:?} ").as_bytes(), body].concat();
        for private in [&b"CANARY-ID"[..], b"canary-secret", &own, hex.as_bytes()] {
            assert!(!holds(&all, private), "{path}");
        }
    }
}

/// Acceptance §9 "a destination digest drawn from a small known set": an auditor that knows the
/// few possible values finds the policy behind its public digest, which the public Terms disclose
/// anyway, but not the seed behind the capsule's digest, even with the capsule and every
/// candidate seed; and lengths say nothing.
#[test]
fn only_the_public_policy_is_guessed_from_its_commitment() {
    let policies: Vec<_> = (1..=3)
        .map(|n| {
            let mut policy = inference_request().inference.unwrap().inference_policy;
            policy.max_total_spend = n;
            policy
        })
        .collect();
    let committed = policies[1].sha256();
    let found: Vec<_> = policies
        .iter()
        .filter(|p| p.sha256() == committed)
        .collect();
    assert_eq!(found, [&policies[1]]);
    let mut request = inference_request();
    request.inference.as_mut().unwrap().inference_policy = policies[1].clone();
    let public = prepare(&release(), &request).unwrap().init_bytes;
    let opening = policies[1].to_canonical();
    assert!(public.windows(opening.len()).any(|w| w == opening));

    let m = prepared_session();
    let seal =
        |seed: &[u8; 32]| capsule::seal(&recovery_key(), &m.network, &m.lease, seed).unwrap();
    let seeds = [[1; 32], [2; 32], [3; 32]];
    let sealed = seal(&seeds[1]);
    for seed in &seeds {
        let guess = seal(seed);
        assert_ne!(sha256(&guess), sha256(&sealed));
        assert_eq!(guess.len(), sealed.len());
        assert!(!sealed.windows(32).any(|w| w == seed));
    }
    // The customer's own encryption of an export hides which of two equal-length files it is.
    let files = [encrypt(&[9; 32], b"yes"), encrypt(&[9; 32], b"no!")];
    assert_eq!(files[0].len(), files[1].len());
    assert_ne!(files[0], encrypt(&[9; 32], b"yes"));
}

/// Interfaces §2 Terms: the client's default is an order without inference and without BYOP, and
/// the Terms digest binds the feature that the customer selects instead.
#[test]
fn the_default_features_are_off_and_a_selected_one_is_bound_by_the_terms() {
    let default = request();
    assert_eq!(default.features, Features::default());
    let terms = |features| {
        let prepared = prepare(
            &release(),
            &Request {
                features,
                ..request()
            },
        )
        .unwrap();
        let text = String::from_utf8(prepared.init.order.terms.to_canonical()).unwrap();
        (text, prepared.terms_sha256)
    };
    let (text, digest) = terms(Features::default());
    assert!(text.contains(r#""byop":false"#), "{text}");
    assert!(text.contains(r#""inference":false"#), "{text}");
    let (text, selected) = terms(Features {
        byop: true,
        ..Features::default()
    });
    assert!(text.contains(r#""byop":true"#), "{text}");
    assert_ne!(selected, digest);
}

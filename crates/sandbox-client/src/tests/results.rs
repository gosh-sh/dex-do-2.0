//! What the customer client reports as a result: the export into the customer's own storage and
//! the outcome of a command, against a storage double that checks the signature and the content.

use super::*;
use crate::export::{decrypt, encrypt, export, put, Storage, Upload};
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// What happens to an upload on its way.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    None,
    /// The content changes before the storage service gets it.
    WrongCopy,
    /// The object is stored, its confirmation is lost.
    LostConfirmation,
}

#[derive(Default)]
struct Bucket {
    objects: BTreeMap<String, Vec<u8>>,
    parts: BTreeMap<u32, Vec<u8>>,
}

/// AWS Signature Version 4 of the request with the owner's `secret`, from the request alone.
fn signature(request: &http::request::Parts, secret: &str) -> Option<String> {
    let header = |name: &str| request.headers.get(name)?.to_str().ok();
    let sent = header("authorization")?;
    let field = |name: &str| sent.split(name).nth(1)?.split(',').next();
    let (scope, signed) = (field("Credential=")?, field("SignedHeaders=")?);
    let scope = scope.split_once('/')?.1;
    let mut canonical = format!(
        "{}\n{}\n{}\n",
        request.method,
        request.uri.path(),
        request.uri.query().unwrap_or("")
    );
    for name in signed.split(';') {
        canonical += &format!("{name}:{}\n", header(name)?);
    }
    canonical += &format!("\n{signed}\n{}", header("x-amz-content-sha256")?);
    let text = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        header("x-amz-date")?,
        hex::encode(Sha256::digest(canonical))
    );
    let sign = |key: &[u8], data: &str| {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
        mac.update(data.as_bytes());
        mac.finalize().into_bytes().to_vec()
    };
    let key = scope
        .split('/')
        .fold(format!("AWS4{secret}").into_bytes(), |k, part| {
            sign(&k, part)
        });
    Some(hex::encode(sign(&key, &text)))
}

/// The storage service of the customer `AK`, who owns the bucket `b`; another credential or
/// bucket gets 403, a content other than the signed one 400.
async fn storage(fault: Fault) -> (Storage, Arc<Mutex<Bucket>>) {
    let bucket = Arc::new(Mutex::new(Bucket::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let shared = bucket.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let shared = shared.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let shared = shared.clone();
                    async move {
                        let (head, body) = request.into_parts();
                        let mut body = body.collect().await.unwrap().to_bytes().to_vec();
                        if fault == Fault::WrongCopy && head.method == "PUT" {
                            body[0] ^= 1;
                        }
                        let sent = head.headers["authorization"].to_str().unwrap();
                        let owner = sent.contains("Credential=AK/")
                            && signature(&head, "secret")
                                .is_some_and(|s| sent.ends_with(&format!("Signature={s}")));
                        let digest = hex::encode(Sha256::digest(&body));
                        let (path, query) = (head.uri.path(), head.uri.query().unwrap_or(""));
                        let mut stored = shared.lock().unwrap();
                        let (status, answer) = if !owner || !path.starts_with("/b/") {
                            (403, "<Error><Code>AccessDenied</Code></Error>".to_owned())
                        } else if head.headers["x-amz-content-sha256"] != digest.as_str() {
                            (
                                400,
                                "<Error><Code>XAmzContentSHA256Mismatch</Code></Error>".into(),
                            )
                        } else if query == "uploads=" {
                            (200, "<R><UploadId>u</UploadId></R>".into())
                        } else if let Some(part) = query.strip_prefix("partNumber=") {
                            let number = part.split('&').next().unwrap();
                            stored.parts.insert(number.parse().unwrap(), body);
                            (200, String::new())
                        } else {
                            if head.method == "POST" {
                                body = stored.parts.values().flatten().copied().collect();
                            }
                            stored.objects.insert(path.to_owned(), body);
                            if fault == Fault::LostConfirmation {
                                return Err(std::io::Error::other("connection lost"));
                            }
                            let key = path.trim_start_matches("/b/");
                            (200, format!("<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>{key}</Key><ETag>e</ETag></CompleteMultipartUploadResult>"))
                        };
                        let response = hyper::Response::builder()
                            .status(status)
                            .header("etag", "e");
                        Ok(response
                            .body(Full::new(bytes::Bytes::from(answer)))
                            .unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let storage = Storage {
        endpoint,
        region: "us-east-1".into(),
        bucket: "b".into(),
        access_key_id: "AK".into(),
        secret_access_key: Zeroizing::new("secret".into()),
        session_token: None,
    };
    (storage, bucket)
}

const UPLOADS: [Upload; 2] = [Upload::Single, Upload::Multipart { part_size: 4 }];

/// FR-12, A14, SEC-20, Extensions X8: the stored copy has the bytes read from the live session,
/// in the clear or under the customer's key; after the lease ended nothing more is read from the
/// guest or stored, while the copy already downloaded is still uploaded.
#[tokio::test]
async fn a_downloaded_copy_is_exported_after_the_lease_ended() {
    let http = reqwest::Client::builder;
    let key_bytes = [3; 32];
    let (live, ..) = client(Submission::Accepted, envd_answers());
    let mut live = live.create(&request(), &key(ACCESS)).await.unwrap();
    let mut answers = envd_answers();
    answers.insert("/files".into(), Some((503, b"{}".to_vec())));
    let (ended, ..) = client(Submission::Accepted, answers);
    let mut ended = ended.create(&request(), &key(ACCESS)).await.unwrap();
    let downloaded = live.read(None, "out").await.unwrap();
    assert_eq!(downloaded, b"file bytes");
    for upload in UPLOADS {
        for encryption in [None, Some(&key_bytes)] {
            let opened = |stored: &[u8]| match encryption {
                Some(key) => decrypt(key, stored).unwrap(),
                None => stored.to_vec(),
            };
            let (own, bucket) = storage(Fault::None).await;
            export(
                &mut live,
                None,
                "out",
                encryption,
                http(),
                &own,
                "o",
                upload,
            )
            .await
            .unwrap();
            assert_eq!(opened(&bucket.lock().unwrap().objects["/b/o"]), downloaded);

            let (own, bucket) = storage(Fault::None).await;
            let refused = export(
                &mut ended,
                None,
                "out",
                encryption,
                http(),
                &own,
                "o",
                upload,
            );
            assert_eq!(refused.await, Err(Error::Status(503)));
            assert!(bucket.lock().unwrap().objects.is_empty());
            let copy = match encryption {
                Some(key) => encrypt(key, &downloaded),
                None => downloaded.clone(),
            };
            put(http(), &own, "o", copy, upload).await.unwrap();
            assert_eq!(opened(&bucket.lock().unwrap().objects["/b/o"]), downloaded);
        }
    }
}

/// FR-12, A14, SEC-20, Extensions X8: a foreign credential, a bucket of another owner and a copy
/// that changed on its way are never reported as stored, and a stored object whose confirmation
/// was lost stays unknown.
#[tokio::test]
async fn only_the_owners_confirmed_exact_copy_is_reported_as_stored() {
    let http = reqwest::Client::builder;
    for upload in UPLOADS {
        let (own, bucket) = storage(Fault::None).await;
        let set = |edit: fn(&mut Storage)| {
            let mut other = Storage {
                endpoint: own.endpoint.clone(),
                region: own.region.clone(),
                bucket: own.bucket.clone(),
                access_key_id: own.access_key_id.clone(),
                secret_access_key: own.secret_access_key.clone(),
                session_token: None,
            };
            edit(&mut other);
            other
        };
        for foreign in [
            set(|s| s.access_key_id = "AK2".into()),
            set(|s| s.secret_access_key = Zeroizing::new("secret2".into())),
            set(|s| s.bucket = "c".into()),
        ] {
            let result = put(http(), &foreign, "o", b"content".to_vec(), upload).await;
            assert_eq!(result, Err(Error::Status(403)));
        }
        assert!(bucket.lock().unwrap().objects.is_empty());
        put(http(), &own, "o", b"content".to_vec(), upload)
            .await
            .unwrap();
        assert_eq!(bucket.lock().unwrap().objects["/b/o"], b"content");

        let (own, bucket) = storage(Fault::WrongCopy).await;
        let result = put(http(), &own, "o", b"content".to_vec(), upload).await;
        assert_eq!(result, Err(Error::Status(400)));
        assert!(bucket.lock().unwrap().objects.is_empty());

        let (own, bucket) = storage(Fault::LostConfirmation).await;
        let result = put(http(), &own, "o", b"content".to_vec(), upload).await;
        assert_eq!(result, Err(Error::Unresolved));
        assert_eq!(bucket.lock().unwrap().objects["/b/o"], b"content");
    }
}

/// I10, FR-11, SEC-19, EP-11: a program's output that calls itself a proof, or imitates the
/// protocol's own frames, comes back as its exact bytes; the outcome is the real end of the
/// process, a failed or killed one is no success, and no evidence is asked for or changed.
#[tokio::test]
async fn a_claimed_proof_is_returned_as_output_and_never_as_a_result() {
    use base64::Engine;
    let mut claim = process_stream(
        &[
            serde_json::json!({ "end": { "exitCode": 0, "exited": true, "status": "exit status 0" } }),
        ],
        true,
    );
    claim.extend(world().evidence.to_canonical());
    claim.extend_from_slice(b"{\"proof\":\"00\",\"verified\":true}");
    for (end, exit_code, exited) in [
        (
            serde_json::json!({ "exitCode": 3, "exited": true, "status": "exit status 3" }),
            3,
            true,
        ),
        (
            serde_json::json!({ "exitCode": -1, "status": "signal: killed" }),
            -1,
            false,
        ),
    ] {
        let status = end["status"].as_str().unwrap().to_owned();
        let stdout = base64::engine::general_purpose::STANDARD.encode(&claim);
        let mut answers = envd_answers();
        answers.insert(
            "/process.Process/Start".into(),
            Some((
                200,
                process_stream(
                    &[
                        serde_json::json!({ "start": { "pid": 42 } }),
                        serde_json::json!({ "data": { "stdout": stdout } }),
                        serde_json::json!({ "end": end }),
                    ],
                    true,
                ),
            )),
        );
        let (client, _, seen, _) = client(Submission::Accepted, answers);
        let mut sandbox = client.create(&request(), &key(ACCESS)).await.unwrap();
        let (delivery, asked) = (
            sandbox.selected.delivery_bytes.clone(),
            seen.lock().unwrap().requests.len(),
        );
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut output = Output {
            stdout: &mut |b| out.extend_from_slice(b),
            stderr: &mut |b| err.extend_from_slice(b),
        };
        let envs = BTreeMap::new();
        let outcome = sandbox.run(None, "prove", &envs, None, &mut output).await;
        assert_eq!(
            outcome,
            Ok(Outcome::Finished {
                pid: Some(42),
                exit_code,
                exited,
                status,
                error: None
            })
        );
        assert_eq!((out, err), (claim.clone(), Vec::new()));
        assert_eq!(sandbox.selected.delivery_bytes, delivery);
        assert_eq!(seen.lock().unwrap().requests.len(), asked + 1);
    }
}

/// Interfaces §2 Terms: a request that names no feature is offline, and each selected feature is
/// bound by its own terms_sha256 and order address.
#[test]
fn no_feature_is_selected_unless_the_customer_names_it() {
    let offline = prepared();
    assert!(offline.init.order.terms.inference.is_none() && !offline.init.order.terms.byop);
    let text = String::from_utf8(offline.init_bytes.clone()).unwrap();
    assert!(text.contains(r#""inference":false"#) && text.contains(r#""byop":false"#));
    let inference = prepare(&release(), &inference_request()).unwrap();
    let text = String::from_utf8(inference.init_bytes.clone()).unwrap();
    assert!(text.contains(r#""inference":true"#));
    assert_ne!(inference.terms_sha256, offline.terms_sha256);
    assert_ne!(inference.address, offline.address);
}

/// Interfaces §4.2 "collateral has exactly one element": a live or an original opening with none
/// or two, whose hashes and signatures are otherwise right, is not verified.
#[test]
fn an_opening_has_exactly_one_collateral_object() {
    let w = world();
    let placement = &w.evidence.boot.record.placement;
    let live = opening(&w.delivery.manifest, sbc3::STAGE_SESSION, [0x44; 32]);
    let one = live.collateral.clone();
    for count in 0..3 {
        let collateral = one.iter().cycle().take(count).cloned().collect::<Vec<_>>();
        let mut live = live.clone();
        live.collateral = collateral.clone();
        let checked = session::check_live(
            &live,
            &w.delivery.manifest,
            placement,
            &SPKI,
            &platform(),
            None,
        );
        assert_eq!(checked.is_ok(), count == 1, "live with {count}");
        for of_boot in [true, false] {
            let mut other = w.clone();
            if of_boot {
                other.evidence.boot.collateral = collateral.clone();
            } else {
                other.evidence.session.collateral = collateral.clone();
            }
            other.delivery.evidence_sha256 = other.evidence.sha256();
            other.sign();
            let checked =
                session::check_evidence(&other.selected(), &other.evidence, &platform(), None);
            assert_eq!(checked.is_ok(), count == 1, "original with {count}");
        }
    }
}

/// Interfaces §5 get_info: only the order's proved facts: absent and unreadable are errors, a
/// pending order names no provider, times or endpoint, and a delivered one its proved ones.
#[tokio::test]
async fn get_info_invents_no_provider_status() {
    let (client, chain, _, _) = client(Submission::Accepted, envd_answers());
    let order = prepared();
    let unreadable = || chain.state.lock().unwrap().failing_reads = 1;
    assert_eq!(
        client.get_info(&order).await.err(),
        Some(Error::State("absent"))
    );
    chain.state.lock().unwrap().visible.extend(created(&order));
    unreadable();
    let failed = client.get_info(&order).await.err();
    assert!(matches!(failed, Some(Error::Transport(_))));
    let info = client.get_info(&order).await.unwrap();
    assert_eq!(
        (info.order, info.state, info.profile),
        (order.address, "pending", profile())
    );
    assert_eq!((info.seller_wallet, info.endpoint), (None, None));
    assert_eq!((info.starts_at, info.ends_at), (None, None));
    assert!(info.closed.is_none());
    let delivered = chain.world.delivered();
    chain.state.lock().unwrap().visible.push(delivered);
    unreadable();
    let failed = client.get_info(&order).await.err();
    assert!(matches!(failed, Some(Error::Transport(_))));
    let info = client.get_info(&order).await.unwrap();
    let proved = chain.world.selected().delivered;
    assert_eq!(info.state, "active");
    assert_eq!(info.seller_wallet, Some(proved.seller_wallet));
    assert_eq!(
        (info.starts_at, info.ends_at),
        (Some(proved.starts_at), Some(proved.ends_at))
    );
    assert_eq!(info.endpoint, Some(chain.world.delivery.manifest.endpoint));
}

/// The chain double that also keeps the exact order of every deploy and of the funding.
struct Kept {
    chain: Arc<FakeChain>,
    deploys: Arc<Mutex<Vec<Prepared>>>,
}

#[async_trait]
impl Chain for Kept {
    async fn deploy(&self, order: &Prepared) -> (Submission, Option<(String, String)>) {
        self.deploys.lock().unwrap().push(order.clone());
        self.chain.deploy(order).await
    }
    async fn fund(&self, to: &A64, value: u128) -> (Submission, Option<(String, String)>) {
        self.chain.fund(to, value).await
    }
    async fn pay_rent(
        &self,
        order: &Prepared,
    ) -> (Submission, Option<u64>, Option<(String, String)>) {
        self.chain.pay_rent(order).await
    }
    async fn close(&self, order: &A64) -> (Submission, Option<u64>, Option<(String, String)>) {
        self.chain.close(order).await
    }
    async fn events(
        &self,
        order: &A64,
        after: Option<String>,
    ) -> crate::Result<(Vec<Event>, Option<String>)> {
        self.chain.events(order, after).await
    }
    async fn account_events(
        &self,
        account: &A64,
        name: Option<&str>,
        after: Option<String>,
    ) -> crate::Result<(Vec<Event>, Option<String>)> {
        self.chain.account_events(account, name, after).await
    }
    async fn account(&self, address: &A64) -> crate::Result<crate::sandbox::Account> {
        self.chain.account(address).await
    }
    async fn newest_block_time(&self) -> crate::Result<u64> {
        self.chain.newest_block_time().await
    }
    fn block_production(&self) -> std::time::Duration {
        self.chain.block_production()
    }
    fn code_store(&self) -> A64 {
        self.chain.code_store()
    }
    fn order_fees(&self) -> u128 {
        self.chain.order_fees()
    }
    fn order_code(&self) -> crate::Result<([u8; 32], [u8; 32])> {
        self.chain.order_code()
    }
    fn payer_address(&self) -> A64 {
        self.chain.payer_address()
    }
    fn wallet_pubkey(&self) -> crate::Result<[u8; 32]> {
        self.chain.wallet_pubkey()
    }
}

/// GOSH Sandbox §2: every retry at the still uninitialized funded address deploys the same
/// validated init bytes at the same address, and the principal goes there once.
#[tokio::test]
async fn a_repeated_deploy_has_the_same_body_and_address() {
    let (made, chain, _, _) = client(Submission::Accepted, envd_answers());
    let deploys = Arc::new(Mutex::new(Vec::new()));
    let client = Client {
        chain: Kept {
            chain: chain.clone(),
            deploys: deploys.clone(),
        },
        release: made.release,
        connector: made.connector,
        trust: made.trust,
        nitro_verifier_wasms: made.nitro_verifier_wasms,
        manifests: made.manifests,
        proved: made.proved,
    };
    chain.state.lock().unwrap().deploy_outcomes = vec![Submission::Refused; 2];
    for _ in 0..2 {
        let refused = client.create(&request(), &key(ACCESS)).await.err();
        assert_eq!(refused, Some(Error::Refused));
    }
    assert!(client.create(&request(), &key(ACCESS)).await.is_ok());
    let order = prepared();
    let deploys = deploys.lock().unwrap();
    assert_eq!(deploys.len(), 3);
    for deploy in deploys.iter() {
        assert_eq!(
            (&deploy.init_bytes, deploy.salt, deploy.address),
            (&order.init_bytes, order.salt, order.address)
        );
    }
    let funds = &chain.state.lock().unwrap().funds;
    assert_eq!(*funds, [(order.address, order.reserve())]);
}

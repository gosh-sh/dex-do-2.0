//! Independent T §10.11 to §10.13 contracts (market canon r18), written before
//! the endpoints exist. The miner runs with a `seller` and a second tool and no
//! provider; the configuration arrives only through the operator API.
use super::*;
use hpke::OpModeR;

pub(super) struct Endpoints {
    #[cfg_attr(not(feature = "test-certificates"), allow(dead_code))]
    pub(super) miner: Arc<Miner>,
    _directory: SocketDirectory,
    tasks: Vec<JoinHandle<()>>,
    pub(super) operator: reqwest::Client,
    pub(super) operator_url: String,
    pub(super) seller: reqwest::Client,
    pub(super) beta: reqwest::Client,
    owner: SigningKey,
    seq: Mutex<u64>,
}
impl Drop for Endpoints {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
/// T §4: the canonical endpoint of the fixture profile.
pub(super) const ENDPOINT: &str = "https://bench.example/v1";
impl Endpoints {
    pub(super) async fn start() -> Self {
        let directory = socket_directory();
        let profiles = json!({"v":1,"profiles":{ENDPOINT:{"plugin":"bench",
            "origins":{"api":"https://provider.invalid"},"params":{},
            "data_policy":"unspecified",
            "models":{"canonical":{"provider_model":"provider/model","reported":["provider/model"]}}}}});
        let miner = Miner::new_for_test(
            &serde_json::to_vec(&profiles).unwrap(),
            vec!["seller".into(), "beta".into()],
            vec![Box::new(super::bench::BenchPlugin::default())],
            Arc::new(MockAttestor::default()),
            reqwest::Client::new(),
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let operator_url = format!("http://{}", listener.local_addr().unwrap());
        let router = miner.clone().operator_router();
        let mut tasks = vec![tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        })];
        let mut clients = Vec::new();
        for tool in ["seller", "beta"] {
            let path = directory.path().join(format!("{tool}.sock"));
            let listener = UnixListener::bind(&path).unwrap();
            let router = miner.clone().tool_router(tool);
            tasks.push(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            }));
            clients.push(
                reqwest::Client::builder()
                    .no_proxy()
                    .unix_socket(path)
                    .build()
                    .unwrap(),
            );
        }
        let beta = clients.pop().unwrap();
        let seller = clients.pop().unwrap();
        Self {
            miner,
            _directory: directory,
            tasks,
            operator: reqwest::Client::builder().no_proxy().build().unwrap(),
            operator_url,
            seller,
            beta,
            owner: SigningKey::from_bytes(&[0x17; 32]),
            seq: Mutex::new(0),
        }
    }
    pub(super) async fn status(&self) -> Value {
        self.seller
            .get("http://miner/v1/status")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    fn sign(status: &Value) -> [u8; 32] {
        decode32(status["key_manifest"]["sign"].as_str().unwrap())
    }
    /// Sends `seller/config` through the operator API (T §9.4, market P2).
    pub(super) async fn config(&self, address: &str) {
        assert_eq!(self.send_config(address).await.status(), 200);
        let seq = *self.seq.lock().unwrap();
        assert_eq!(
            self.applied(json!({"config_seq":seq,"models":{}}))
                .await
                .status(),
            200
        );
    }
    /// The seller's `sale_capacity` observation (T §9.1, §10.13).
    async fn applied(&self, observation: Value) -> reqwest::Response {
        self.seller
            .put("http://miner/v1/tool/admitted")
            .json(&json!({"sale_capacity":observation}))
            .send()
            .await
            .unwrap()
    }
    async fn send_config(&self, address: &str) -> reqwest::Response {
        let config = json!({"address":address,"cache_key":hex::encode([0x41;32]),
            "models":{"canonical":{ENDPOINT:{"prices":[1,1,1],"deals":1}}}});
        self.send_config_bytes(&serde_json::to_vec(&config).unwrap())
            .await
    }
    pub(super) async fn send_config_bytes(&self, config: &[u8]) -> reqwest::Response {
        let status = self.status().await;
        let seq = {
            let mut seq = self.seq.lock().unwrap();
            *seq += 1;
            *seq
        };
        if seq == 1 {
            let response = self
                .operator
                .put(format!("{}/v1/operator", self.operator_url))
                .json(&owner_binding::signed_operator_request(
                    &self.owner,
                    &status,
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
        }
        let secret = secret_request(
            &self.owner,
            Self::sign(&status),
            decode32(status["key_manifest"]["kem"].as_str().unwrap()),
            "tool_data",
            "seller/config",
            seq,
            config,
        );
        self.operator
            .post(format!("{}/v1/secrets", self.operator_url))
            .json(&secret)
            .send()
            .await
            .unwrap()
    }
    async fn handover(&self, body: &Value) -> reqwest::Response {
        self.seller
            .post("http://miner/v1/handover")
            .json(body)
            .send()
            .await
            .unwrap()
    }
}

const STREAM: [u8; 64] = [0x24; 64];

pub(super) fn buyer_box() -> (<X25519HkdfSha256 as Kem>::PrivateKey, [u8; 32]) {
    let secret = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&[0x33; 32]).unwrap();
    let public = X25519HkdfSha256::sk_to_pk(&secret).to_bytes().into();
    (secret, public)
}

pub(super) use tee_buyer::handover_info;

/// Checks the T §10.11 answer shape and the miner signature; returns the
/// `enc` and `ciphertext` bytes.
async fn signed_handover(
    response: reqwest::Response,
    sign: [u8; 32],
    stream: &[u8; 64],
) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(response.status(), 200);
    let answer: Value = response.json().await.unwrap();
    assert_eq!(answer.as_object().unwrap().len(), 3, "{answer}");
    let enc = hex::decode(answer["enc"].as_str().unwrap()).unwrap();
    let ciphertext = hex::decode(answer["ciphertext"].as_str().unwrap()).unwrap();
    let sig = Signature::from_slice(&hex::decode(answer["miner_sig"].as_str().unwrap()).unwrap())
        .unwrap();
    assert_eq!(enc.len(), 32);
    assert!((16..=299).contains(&ciphertext.len()));
    let mut digest = handover_info(stream);
    digest.extend_from_slice(&enc);
    digest.extend_from_slice(&ciphertext);
    VerifyingKey::from_bytes(&sign)
        .unwrap()
        .verify_strict(&Sha256::digest(&digest), &sig)
        .expect("miner signature over the T §10.11 digest");
    (enc, ciphertext)
}

pub(super) fn open(enc: &[u8], ciphertext: &[u8], stream: &[u8; 64]) -> Result<Vec<u8>, ()> {
    let (secret, _) = buyer_box();
    let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(enc).map_err(|_| ())?;
    let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &secret,
        &enc,
        &handover_info(stream),
    )
    .map_err(|_| ())?;
    receiver.open(ciphertext, b"").map_err(|_| ())
}

#[tokio::test]
async fn handover_encrypts_the_config_address_to_the_buyer_bound_to_the_stream() {
    let h = Endpoints::start().await;
    let (_, public) = buyer_box();
    let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public)});
    // No `config` yet: 503 not_ready.
    assert_error(h.handover(&body).await, 503, "not_ready").await;
    h.config("seller.example:8701").await;
    let sign = Endpoints::sign(&h.status().await);
    let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(ciphertext.len(), "seller.example:8701".len() + 16);
    assert_eq!(
        open(&enc, &ciphertext, &STREAM).unwrap(),
        b"seller.example:8701"
    );
    // The info binds the stream address: another stream does not open it.
    assert!(open(&enc, &ciphertext, &[0x25; 64]).is_err());
    // Fresh encapsulation for every call.
    let (again, _) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_ne!(enc, again);
    // The address follows the current `config`, never the call.
    h.config("[::1]:8701").await;
    let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(open(&enc, &ciphertext, &STREAM).unwrap(), b"[::1]:8701");
    // Another seller program may ask for its own configured endpoint only.
    assert_error(
        h.beta
            .post("http://miner/v1/handover")
            .json(&body)
            .send()
            .await
            .unwrap(),
        503,
        "not_ready",
    )
    .await;
    // Tool-only, like T §10.10.
    assert_error(
        h.operator
            .post(format!("{}/v1/handover", h.operator_url))
            .json(&body)
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

#[tokio::test]
async fn handover_to_a_key_without_a_shared_secret_is_the_signed_void_handover() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    let sign = Endpoints::sign(&h.status().await);
    // Small-order points, whose DH is zero, which RFC 9180 refuses: the all-zero key, the
    // point 1 and a point of order 8.
    for key in [
        "00".repeat(32),
        format!("01{}", "00".repeat(31)),
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".to_owned(),
    ] {
        let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":key});
        let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
        assert_eq!(enc, [0; 32], "{key}");
        assert_eq!(ciphertext, [0; 16], "{key}");
    }
}

#[tokio::test]
async fn handover_address_bound_fits_the_event_limit_and_bodies_are_exact() {
    let h = Endpoints::start().await;
    let sign = Endpoints::sign(&h.status().await);
    let (_, public) = buyer_box();
    let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public)});
    // Market P2, S9, §3.1: the last address whose handover event fits the
    // AVM limit of 500 bytes: 201 bytes and the ciphertext.
    let longest = format!("{}:8701", "a".repeat(278));
    assert_eq!(longest.len(), 283);
    h.config(&longest).await;
    let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(201 + ciphertext.len(), 500);
    assert_eq!(
        open(&enc, &ciphertext, &STREAM).unwrap(),
        longest.as_bytes()
    );
    // Market P2, T §9.4: a `config` whose address breaks P2 is refused and
    // the previous one stays.
    for bad in [
        // The first address whose handover event would exceed it.
        format!("{}:8701", "a".repeat(279)),
        "seller.example:8700".into(),
        ":8701".into(),
        "seller example:8701".into(),
        "seller.example/x:8701".into(),
        "user@seller.example:8701".into(),
        "seller.example?x:8701".into(),
        "seller.example#x:8701".into(),
        "seller\u{1}example:8701".into(),
        "seller.example\u{7f}:8701".into(),
        "::1:8701".into(),
        "[::1:8701".into(),
        "s\u{e9}ller.example:8701".into(),
    ] {
        assert_error(h.send_config(&bad).await, 400, "malformed").await;
        let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
        assert_eq!(
            open(&enc, &ciphertext, &STREAM).unwrap(),
            longest.as_bytes()
        );
    }
    // Only a JSON object: an array is refused like a duplicate `address`.
    for bad in [
        br#"["seller.example:8701"]"#.as_slice(),
        br#"{"address":"seller.example:8701","address":"other.example:8701"}"#,
    ] {
        assert_error(h.send_config_bytes(bad).await, 400, "malformed").await;
    }
    let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(
        open(&enc, &ciphertext, &STREAM).unwrap(),
        longest.as_bytes()
    );
    h.config("seller.example:8701").await;
    let mut cases = vec![
        json!({"stream":hex::encode(STREAM)}),
        json!({"buyer_box_pubkey":hex::encode(public)}),
        json!({"stream":hex::encode([1;63]),"buyer_box_pubkey":hex::encode(public)}),
        json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode([1;31])}),
        json!({"stream":"zz","buyer_box_pubkey":hex::encode(public)}),
        json!([]),
    ];
    let mut extra = body.clone();
    extra["address"] = json!("other.example:8701");
    cases.push(extra);
    for case in cases {
        assert_error(h.handover(&case).await, 400, "malformed").await;
    }
}

#[tokio::test]
async fn tool_state_is_per_seller_program_and_kept_in_memory_unsealed() {
    let h = Endpoints::start().await;
    assert_eq!(h.status().await["sealed"], false);
    let get = |client: &reqwest::Client| client.get("http://miner/v1/tool/state").send();
    assert_error(get(&h.seller).await.unwrap(), 404, "not_found").await;
    let state = vec![0xa5; 256 * 1024];
    let response = h
        .seller
        .put("http://miner/v1/tool/state")
        .body(state.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = get(&h.seller).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "application/octet-stream"
    );
    assert_eq!(response.bytes().await.unwrap(), state);
    // Another seller program never sees it.
    assert_error(get(&h.beta).await.unwrap(), 404, "not_found").await;
    // T §10.12 and §17 bound only the whole sealed state (1 MiB), not one seller program's.
    let state = vec![1; 256 * 1024 + 1];
    let response = h
        .seller
        .put("http://miner/v1/tool/state")
        .body(state.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(get(&h.seller).await.unwrap().bytes().await.unwrap(), state);
    // PUT replaces the state.
    let response = h
        .seller
        .put("http://miner/v1/tool/state")
        .body(b"next".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        get(&h.seller).await.unwrap().bytes().await.unwrap(),
        b"next".as_slice()
    );
    assert_error(
        h.operator
            .get(format!("{}/v1/tool/state", h.operator_url))
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

/// The body of T §10.13 with `count` releases.
pub(super) fn releases(count: usize) -> Value {
    json!({"releases":(0..count).map(|index| json!({
        "release_id":hex::encode([index as u8; 32]),
        "measurements_sha256":hex::encode([0x80 | index as u8; 32])})).collect::<Vec<_>>(),
        "critical_at":0,"transfer_critical_at":0,"chain_time":0,"valid_until":0,"policy_selection":hex::encode([0u8; 32])})
}

#[tokio::test]
async fn admitted_releases_only_from_the_market_seller_with_no_release_count_bound() {
    let h = Endpoints::start().await;
    let put = |client: &reqwest::Client, body: &Value| {
        client
            .put("http://miner/v1/tool/admitted")
            .json(body)
            .send()
    };
    // Before the owner binding too (market P17). T 10.13 bounds no release count.
    for count in [0, 1, 64, 65, 300] {
        let response = put(&h.seller, &releases(count)).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.json::<Value>().await.unwrap(), json!({}));
    }
    let mut bad_hex = releases(1);
    bad_hex["releases"][0]["release_id"] = json!(hex::encode([1; 31]));
    let mut extra = releases(1);
    extra["releases"][0]["platform"] = json!("snp");
    let mut outer = releases(1);
    outer["platform"] = json!("snp");
    let mut no_critical_at = releases(1);
    no_critical_at
        .as_object_mut()
        .unwrap()
        .remove("critical_at");
    let mut no_transfer_critical_at = releases(1);
    no_transfer_critical_at
        .as_object_mut()
        .unwrap()
        .remove("transfer_critical_at");
    // T §10.13: `critical_at` is at most `transfer_critical_at`.
    let mut marks = releases(1);
    marks["critical_at"] = json!(2);
    marks["transfer_critical_at"] = json!(1);
    // T §10.13: the body has no `view_lag_s` (market P17).
    let mut view_lag = releases(1);
    view_lag["view_lag_s"] = json!(10);
    for body in [
        bad_hex,
        extra,
        outer,
        no_critical_at,
        no_transfer_critical_at,
        marks,
        view_lag,
        json!({}),
        json!({"releases":{}}),
    ] {
        assert_error(put(&h.seller, &body).await.unwrap(), 400, "malformed").await;
    }
    assert_error(put(&h.beta, &releases(1)).await.unwrap(), 404, "not_found").await;
    assert_error(
        h.operator
            .put(format!("{}/v1/tool/admitted", h.operator_url))
            .json(&releases(1))
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

/// T §17 bounds the request body of the operator API, not that of the seller-program socket.
#[tokio::test]
async fn seller_socket_json_bodies_above_64_kib_are_accepted() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    super::seller_offer::qualify(&h, true);
    let send = |method: Method, path: &str, body: Value| {
        let mut bytes = body.to_string().into_bytes();
        bytes.extend(vec![b' '; 64 * 1024]);
        h.seller
            .request(method, format!("http://miner{path}"))
            .header("content-type", "application/json")
            .body(bytes)
            .send()
    };
    let (_, public) = buyer_box();
    let mut offer = super::seller_offer::offer();
    offer["slot_backing"] = json!(1);
    let mut statuses = Vec::new();
    for (method, path, body) in [
        (Method::PUT, "/v1/tool/admitted", releases(1)),
        (
            Method::POST,
            "/v1/attest",
            json!({"nonce":hex::encode([0x31; 32])}),
        ),
        (
            Method::PUT,
            "/v1/tool/keys/wallet_ed25519",
            json!({"value":hex::encode([0x22; 32])}),
        ),
        (Method::POST, "/v1/offer", offer),
        (
            Method::POST,
            "/v1/handover",
            json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public)}),
        ),
    ] {
        let response = send(method, path, body).await.unwrap();
        statuses.push((path, response.status().as_u16()));
    }
    assert!(
        statuses.iter().all(|(_, status)| *status == 200),
        "{statuses:?}"
    );
}

/// T §9.4, market P2: the request with which the seller's client sends `config` sets the seller
/// program's tool data `seller/config`.
#[tokio::test]
async fn the_sellers_client_sets_the_config_of_the_seller_program() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    let status = h.status().await;
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let config = br#"{"address":"203.0.113.7:8701","cache_key":"4242424242424242424242424242424242424242424242424242424242424242","models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}"#;
    let request =
        tee_seller_client::config_request(&h.owner, Endpoints::sign(&status), kem, 2, config)
            .unwrap();
    let response = h
        .operator
        .post(format!("{}/v1/secrets", h.operator_url))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let read = h
        .seller
        .get("http://miner/v1/tool/data/config")
        .send()
        .await
        .unwrap();
    assert_eq!(read.status(), 200);
    assert_eq!(&read.bytes().await.unwrap()[..], &config[..]);
}

/// T §8.1 "Test builds", §9.3, §9.4, market P2: the seller's client of a test build trusts only the
/// test CA, so its operator API requests reach a test-build miner at TCP 8700 of its address.
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn the_sellers_client_of_a_test_build_reaches_the_operator_api_of_a_test_build_miner() {
    use tee_seller_client::Miner as _;
    let h = Endpoints::start().await;
    // The owner binding and the first secret.
    h.config("seller.example:8701").await;
    // TCP 8700 of a loopback address of its own, with the certificate that a test build signs for it.
    let listener = super::seller_e2e::listen_at(8700).await;
    let ip = listener.local_addr().unwrap().ip();
    let identity = h.miner.tls_identity();
    let certificates = Arc::new(crate::tls::CertificateState::new(identity.clone()));
    let chain = crate::test_ca::issue(&identity, ip, std::time::SystemTime::now()).unwrap();
    certificates.install(chain, ip).unwrap();
    let (_stop, stop) = tokio::sync::watch::channel(false);
    let router = h.miner.clone().operator_router();
    let server = tokio::spawn(crate::tls::serve(listener, router, certificates, stop));
    let status = h.status().await;
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator =
        tee_seller_client::Operator::new(h.owner.clone(), Endpoints::sign(&status), kem, 2)
            .unwrap();
    assert!(operator.attest(ip, [0x5a; 32]).await.unwrap().is_some());
    let config = br#"{"address":"203.0.113.7:8701","cache_key":"4242424242424242424242424242424242424242424242424242424242424242","models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}"#;
    operator.config(ip, config).await.unwrap();
    let read = h
        .seller
        .get("http://miner/v1/tool/data/config")
        .send()
        .await
        .unwrap();
    assert_eq!(&read.bytes().await.unwrap()[..], &config[..]);
    server.abort();
}

/// T §7.3, §8.1, §9.3, seller SDK proposal §3: the production operator transport of the seller
/// SDK (`tee_seller_client::Https`) reports the SHA-256 SPKI of the leaf of the actual TLS
/// connection. At a test-build miner it equals the `tls_spki_sha256` of the manifest bytes that
/// the miner's `/v1/attest` evidence covers; a connection served with another key's certificate
/// from the same CA reports another key, which `SellerClient::connect` refuses before any binding
/// or secret (`sdk_tests::connect_sends_nothing_to_a_foreign_or_unattested_miner`).
#[cfg(feature = "test-certificates")]
#[tokio::test]
async fn the_seller_sdks_https_transport_reports_the_attested_leaf_key() {
    use tee_seller_client::OperatorApi as _;
    let h = Endpoints::start().await;
    let (_stop, stop) = tokio::sync::watch::channel(false);
    let mut servers = Vec::new();
    let mut ips = Vec::new();
    let other = crate::tls::TlsIdentity::new_for_test([0x26; 32]).unwrap();
    for identity in [h.miner.tls_identity(), other.clone()] {
        let listener = super::seller_e2e::listen_at(8700).await;
        let ip = listener.local_addr().unwrap().ip();
        let certificates = Arc::new(crate::tls::CertificateState::new(identity.clone()));
        let chain = crate::test_ca::issue(&identity, ip, std::time::SystemTime::now()).unwrap();
        certificates.install(chain, ip).unwrap();
        let router = h.miner.clone().operator_router();
        servers.push(tokio::spawn(crate::tls::serve(
            listener,
            router,
            certificates,
            stop.clone(),
        )));
        ips.push(ip);
    }
    let https = tee_seller_client::Https::new().unwrap();
    let nonce = json!({"nonce":hex::encode([0x5a; 32])});
    let mut leaves = Vec::new();
    for ip in &ips {
        let answer = https
            .request(*ip, http::Method::POST, "/v1/attest", Some(&nonce))
            .await
            .unwrap();
        assert_eq!(answer.status, 200);
        let evidence: Value = serde_json::from_slice(&answer.body).unwrap();
        let manifest = BASE64
            .decode(evidence["key_manifest"].as_str().unwrap())
            .unwrap();
        let manifest: Value = serde_json::from_slice(&manifest).unwrap();
        let attested = decode32(manifest["tls_spki_sha256"].as_str().unwrap());
        assert_eq!(attested, h.miner.tls_identity().spki_sha256());
        leaves.push((answer.spki_sha256, attested));
    }
    assert_eq!(leaves[0].0, Some(leaves[0].1));
    assert_eq!(leaves[1].0, Some(other.spki_sha256()));
    assert_ne!(leaves[1].0, Some(leaves[1].1));
    for server in servers {
        server.abort();
    }
}

/// Market P2, T §4, §9.4: the core runs the shared validator, which makes no
/// membership decision: a pair of any canonical endpoint is accepted, while a
/// noncanonical endpoint, an invalid model ID or a cached price above the
/// input price gives `400 malformed` and the accepted `config` stays.
#[tokio::test]
async fn p2_config_pairs_are_canonical_endpoints_without_a_network_list() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    let accepted = h.status().await["tool_data"]["seller"]["config"].clone();
    let config = |models: Value| {
        serde_json::to_vec(&json!({"address":"other.example:8701",
            "cache_key":hex::encode([0x41;32]),"models":models}))
        .unwrap()
    };
    for models in [
        json!({"canonical":{"bench":{"prices":[1,1,1],"deals":1}}}),
        json!({"canonical":{"https://bench.example/v1/":{"prices":[1,1,1],"deals":1}}}),
        json!({"m n":{ENDPOINT:{"prices":[1,1,1],"deals":1}}}),
        json!({"canonical":{ENDPOINT:{"prices":[1,2,1],"deals":1}}}),
        json!({"canonical":{ENDPOINT:{"prices":[1,1,1],"deals":1,"context_length":0}}}),
    ] {
        assert_error(h.send_config_bytes(&config(models)).await, 400, "malformed").await;
    }
    assert_eq!(h.status().await["tool_data"]["seller"]["config"], accepted);
    let other = config(json!({"canonical":{"https://other.example":{"prices":[1,1,1],"deals":1}}}));
    assert_eq!(h.send_config_bytes(&other).await.status(), 200);
}

/// T §10.11, §9.1: the handover signs only the address of the accepted
/// `config` whose sequence the seller reports as applied.
#[tokio::test]
async fn handover_signs_only_the_config_the_seller_applied() {
    let h = Endpoints::start().await;
    let (_, public) = buyer_box();
    let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public)});
    assert_eq!(h.send_config("seller.example:8701").await.status(), 200);
    // Accepted, but not yet applied by the seller program.
    assert_error(h.handover(&body).await, 503, "not_ready").await;
    assert_eq!(
        h.applied(json!({"config_seq":1,"models":{}}))
            .await
            .status(),
        200
    );
    let sign = Endpoints::sign(&h.status().await);
    let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(
        open(&enc, &ciphertext, &STREAM).unwrap(),
        b"seller.example:8701"
    );
    assert_eq!(h.send_config("other.example:8701").await.status(), 200);
    assert_error(h.handover(&body).await, 503, "not_ready").await;
    assert_eq!(h.applied(Value::Null).await.status(), 200);
    assert_error(h.handover(&body).await, 503, "not_ready").await;
    assert_eq!(
        h.applied(json!({"config_seq":2,"models":{}}))
            .await
            .status(),
        200
    );
    let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(
        open(&enc, &ciphertext, &STREAM).unwrap(),
        b"other.example:8701"
    );
}

/// T §9.1, §10.9: the core shows the seller's last `sale_capacity`
/// observation, unpersisted; it sizes no probe group and is no claim; `null`
/// clears it; another shape is malformed.
#[tokio::test]
async fn sale_capacity_observation_is_shown_and_is_no_probe_claim() {
    let h = Endpoints::start().await;
    assert_eq!(h.status().await["sale_capacity"], Value::Null);
    assert_eq!(h.send_config("seller.example:8701").await.status(), 200);
    let observation = json!({"config_seq":1,"models":{
        "canonical":{ENDPOINT:{"requested":2,"reserved":null,"offered":null,"active":null}}}});
    assert_eq!(h.applied(observation.clone()).await.status(), 200);
    assert_eq!(h.status().await["sale_capacity"], observation);
    for bad in [
        json!({"config_seq":7}),
        json!({"config_seq":-1,"models":{}}),
        json!({"config_seq":7,"models":{"canonical":{ENDPOINT:{"requested":2}}}}),
        json!({"config_seq":7,"models":{"canonical":{ENDPOINT:{"requested":4294967296u64,
            "reserved":null,"offered":null,"active":null}}}}),
    ] {
        assert_error(h.applied(bad).await, 400, "malformed").await;
    }
    assert_eq!(h.status().await["sale_capacity"], observation);
    assert_eq!(h.applied(Value::Null).await.status(), 200);
    assert_eq!(h.status().await["sale_capacity"], Value::Null);
    // Another tool has no such socket body.
    assert_error(
        h.beta
            .put("http://miner/v1/tool/admitted")
            .json(&json!({"sale_capacity":null}))
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

/// T §9.1: an observation of another sequence than the accepted seller
/// `config` is stale: the status shows `null` until the seller reports the
/// accepted one.
#[tokio::test]
async fn sale_capacity_of_another_config_sequence_is_unavailable() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    assert_eq!(h.status().await["sale_capacity"]["config_seq"], 1);
    assert_eq!(h.send_config("other.example:8701").await.status(), 200);
    assert_eq!(h.status().await["sale_capacity"], Value::Null);
    assert_eq!(
        h.applied(json!({"config_seq":2,"models":{}}))
            .await
            .status(),
        200
    );
    assert_eq!(h.status().await["sale_capacity"]["config_seq"], 2);
}

/// Formal case TM-19.P10, the core's derivation (technical section 10.11), with an oracle that
/// does not use the buyer client: the signed digest and the HPKE `info` are built here from the
/// literal domain `tee-market/v1/handover`, the byte 0x00 and the 64-byte stream address. The
/// answer opens only with that `info` and the buyer's own key; a buyer key of another deal, the
/// domain without its 0x00 and a swapped order of `enc` and `ciphertext` do not verify or open.
#[tokio::test]
async fn tm19_the_core_handover_matches_the_literal_domain_stream_and_buyer_key() {
    let h = Endpoints::start().await;
    h.config("seller.example:8701").await;
    let sign = VerifyingKey::from_bytes(&Endpoints::sign(&h.status().await)).unwrap();
    let (secret, public) = buyer_box();
    let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public)});
    let response = h.handover(&body).await;
    assert_eq!(response.status(), 200);
    let answer: Value = response.json().await.unwrap();
    let enc = hex::decode(answer["enc"].as_str().unwrap()).unwrap();
    let ciphertext = hex::decode(answer["ciphertext"].as_str().unwrap()).unwrap();
    let sig = Signature::from_slice(&hex::decode(answer["miner_sig"].as_str().unwrap()).unwrap())
        .unwrap();
    let info = [&b"tee-market/v1/handover\0"[..], &STREAM].concat();
    assert_eq!(info.len(), 23 + 64);
    let digest = |parts: &[&[u8]]| Sha256::digest(parts.concat());
    sign.verify_strict(&digest(&[&info, &enc, &ciphertext]), &sig)
        .expect("signature over the literal T 10.11 digest");
    for wrong in [
        digest(&[b"tee-market/v1/handover", &STREAM, &enc, &ciphertext]),
        digest(&[&info, &ciphertext, &enc]),
        digest(&[&info[..23], &[0x25; 64], &enc, &ciphertext]),
    ] {
        assert!(sign.verify_strict(&wrong, &sig).is_err());
    }
    let opened = |key: &<X25519HkdfSha256 as Kem>::PrivateKey, info: &[u8]| {
        let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&enc).unwrap();
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            key,
            &enc,
            info,
        )
        .ok()
        .and_then(|mut receiver| receiver.open(&ciphertext, b"").ok())
    };
    assert_eq!(
        opened(&secret, &info).as_deref(),
        Some(&b"seller.example:8701"[..])
    );
    let other = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&[0x34; 32]).unwrap();
    assert_eq!(opened(&other, &info), None);
    assert_eq!(opened(&secret, &info[..22]), None);
    assert_eq!(opened(&secret, &[&info[..23], &[0x25; 64]].concat()), None);
}

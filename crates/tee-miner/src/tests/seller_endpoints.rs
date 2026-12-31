//! Independent T §10.11 to §10.13 contracts (market canon r18), written before
//! the endpoints exist. The miner runs with a `seller` and a second tool and no
//! provider; the configuration arrives only through the operator API.
use super::*;
use hpke::OpModeR;

pub(super) struct Endpoints {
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
/// The certificate that `identity` signs for itself (T §8.1).
fn certificate(identity: &Arc<crate::tls::TlsIdentity>) -> Arc<rustls::sign::SingleCertAndKey> {
    let certificate = (*identity.self_signed().unwrap()).clone();
    Arc::new(certificate.into())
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
    let (again, second) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
    assert_eq!(
        open(&again, &second, &STREAM).unwrap(),
        b"seller.example:8701"
    );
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
    // Five canonical low-order coordinates, the two noncanonical
    // encodings of zero and one and the high-bit aliases of all seven.
    for encoded in [
        "00".repeat(32),
        format!("01{}", "00".repeat(31)),
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".to_owned(),
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157".to_owned(),
        format!("ec{}7f", "ff".repeat(30)),
        format!("ed{}7f", "ff".repeat(30)),
        format!("ee{}7f", "ff".repeat(30)),
    ] {
        for high_bit in [0, 0x80] {
            let mut bytes = hex::decode(&encoded).unwrap();
            bytes[31] |= high_bit;
            let key = hex::encode(bytes);
            let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":key});
            let (enc, ciphertext) = signed_handover(h.handover(&body).await, sign, &STREAM).await;
            assert_eq!(enc, [0; 32], "{key}");
            assert_eq!(ciphertext, [0; 16], "{key}");
        }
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
        "seller.example:1023".into(),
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
        "measurements_sha256":hex::encode([0x80 | index as u8; 32]),"retire_at":null})).collect::<Vec<_>>(),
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
    let mut precise = releases(1);
    let chain = (1u64 << 53) + 1;
    for limit in [u64::MAX, chain] {
        for field in [
            "critical_at",
            "transfer_critical_at",
            "chain_time",
            "valid_until",
        ] {
            precise[field] = json!(limit);
        }
        precise["releases"][0]["retire_at"] = json!(limit);
        assert_eq!(put(&h.seller, &precise).await.unwrap().status(), 200);
    }
    precise["releases"][0]["retire_at"] = json!(chain + 1);
    precise["valid_until"] = Value::Null;
    let accepted = put(&h.seller, &precise).await.unwrap();
    assert_eq!(accepted.status(), 200);
    assert_eq!(accepted.json::<Value>().await.unwrap(), json!({}));
    for field in [
        "critical_at",
        "transfer_critical_at",
        "chain_time",
        "valid_until",
    ] {
        for bad in [json!(1.0), json!("1"), json!(false)] {
            let mut view = precise.clone();
            view[field] = bad;
            assert_error(put(&h.seller, &view).await.unwrap(), 400, "malformed").await;
        }
    }
    let text = precise
        .to_string()
        .replace(&chain.to_string(), "18446744073709551616");
    assert_ne!(text, precise.to_string());
    let response = h
        .seller
        .put("http://miner/v1/tool/admitted")
        .header("content-type", "application/json")
        .body(text)
        .send()
        .await
        .unwrap();
    assert_error(response, 400, "malformed").await;
    // T §10.13: both cutoffs are explicit; `null` is none known.
    let mut open = releases(1);
    open["valid_until"] = json!(null);
    assert_eq!(put(&h.seller, &open).await.unwrap().status(), 200);
    let mut no_retire_at = releases(1);
    no_retire_at["releases"][0]
        .as_object_mut()
        .unwrap()
        .remove("retire_at");
    let mut no_valid_until = releases(1);
    no_valid_until
        .as_object_mut()
        .unwrap()
        .remove("valid_until");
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
        no_retire_at,
        no_valid_until,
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
            "/v1/tool/keys/wallet_id",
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

/// T §8.1, §9.3, §9.4, market P2: the seller's client compares the miner's self-signed certificate
/// with the attested key, so its operator API requests reach the miner at the port of its address
/// and no server with another key.
#[tokio::test]
async fn the_sellers_client_reaches_the_operator_api_with_the_attested_key_only() {
    use tee_seller_client::Miner as _;
    let h = Endpoints::start().await;
    // The owner binding and the first secret.
    h.config("seller.example:8701").await;
    let listener = super::seller_e2e::listen().await;
    let at = listener.local_addr().unwrap();
    let (_stop, stop) = tokio::sync::watch::channel(false);
    let router = h.miner.clone().operator_router();
    let certificates = certificate(&h.miner.tls_identity());
    let server = tokio::spawn(crate::tls::serve(listener, router, certificates, stop));
    let status = h.status().await;
    let kem = decode32(status["key_manifest"]["kem"].as_str().unwrap());
    let operator = |tls| {
        let sign = Endpoints::sign(&status);
        tee_seller_client::Operator::new(h.owner.clone(), sign, kem, tls, 2).unwrap()
    };
    let other = crate::tls::TlsIdentity::new().unwrap();
    let other = operator(other.spki_sha256());
    assert!(other.attest(at, [0x5a; 32]).await.is_err());
    let operator = operator(h.miner.tls_identity().spki_sha256());
    assert!(operator.attest(at, [0x5a; 32]).await.unwrap().is_some());
    let config = br#"{"address":"203.0.113.7:8701","cache_key":"4242424242424242424242424242424242424242424242424242424242424242","models":{"canonical":{"https://bench.example/v1":{"prices":[1,1,1],"deals":1}}}}"#;
    operator.config(at, config).await.unwrap();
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
/// connection. At a miner it equals the `tls_spki_sha256` of the manifest bytes that the miner's
/// `/v1/attest` evidence covers; a connection served with another key's certificate reports another
/// key, which `SellerClient::connect` refuses before any binding or secret
/// (`sdk_tests::connect_sends_nothing_to_a_foreign_or_unattested_miner`).
#[tokio::test]
async fn the_seller_sdks_https_transport_reports_the_attested_leaf_key() {
    use tee_seller_client::OperatorApi as _;
    let h = Endpoints::start().await;
    let (_stop, stop) = tokio::sync::watch::channel(false);
    let mut servers = Vec::new();
    let mut addresses = Vec::new();
    let other = crate::tls::TlsIdentity::new_for_test([0x26; 32]).unwrap();
    for identity in [h.miner.tls_identity(), other.clone()] {
        let listener = super::seller_e2e::listen().await;
        addresses.push(listener.local_addr().unwrap());
        let router = h.miner.clone().operator_router();
        servers.push(tokio::spawn(crate::tls::serve(
            listener,
            router,
            certificate(&identity),
            stop.clone(),
        )));
    }
    let https = tee_seller_client::Https::new().unwrap();
    let nonce = json!({"nonce":hex::encode([0x5a; 32])});
    let mut leaves = Vec::new();
    for at in addresses {
        let answer = https
            .request(at, http::Method::POST, "/v1/attest", Some(&nonce))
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

/// T §10.13: the local opening of a handoff source is public bytes without authority: it installs
/// no view, and an opening that carries an authority mark is refused and changes no mark.
#[tokio::test]
async fn t10_13_an_authority_mark_in_the_opening_bytes_is_never_imported() {
    let h = Endpoints::start().await;
    let put = |body: &Value| {
        let request = h.seller.put("http://miner/v1/tool/admitted").json(body);
        async move { request.send().await.unwrap().status() }
    };
    let opening = |measurements: Value, collateral: Value| {
        json!({"local_release":"07".repeat(32), "measurements":BASE64.encode(measurements.to_string()),
            "collateral":BASE64.encode(collateral.to_string())})
    };
    let (measurements, collateral) = (
        json!({"os_images":[],"uki":[]}),
        json!({"kind":"nitro","data":{}}),
    );
    let plain = opening(measurements.clone(), collateral.clone());
    assert_eq!(put(&plain).await, 200);
    let mut view = releases(1);
    view["critical_at"] = json!(5);
    view["transfer_critical_at"] = json!(6);
    assert_eq!(put(&view).await, 200);
    let mut marked = vec![(plain, 200)];
    for mark in ["critical_at", "transfer_critical_at", "chain_time"] {
        let (mut one, mut other) = (measurements.clone(), collateral.clone());
        one[mark] = json!(9_000);
        other["data"][mark] = json!(9_000);
        marked.push((opening(one, collateral.clone()), 400));
        marked.push((opening(measurements.clone(), other), 400));
    }
    for (opening, status) in marked {
        assert_eq!(put(&opening).await, status, "{opening}");
        let admitted = h.miner.admitted.lock().unwrap();
        let view = admitted.as_ref().unwrap();
        assert_eq!((view.critical_at, view.transfer_critical_at), (5, 6));
        assert_eq!((view.chain_time, view.releases.len()), (0, 1));
    }
}

/// P2: "one deterministic P2 validator in core and seller": the core's
/// verdict on each shared case; the seller program's own test reads the same
/// file.
#[tokio::test]
async fn p2_the_core_gives_the_shared_config_verdicts() {
    let shared: Value = serde_json::from_str(include_str!(
        "../../../tee-miner-provider-api/tests/p2-config-cases.json"
    ))
    .unwrap();
    let h = Endpoints::start().await;
    for case in shared["cases"].as_array().unwrap() {
        let mut candidate = shared["base"].clone();
        let (parent, field) = case[0].as_str().unwrap().rsplit_once('/').unwrap();
        candidate.pointer_mut(parent).unwrap()[field] = case[1].clone();
        let answer = h
            .send_config_bytes(&serde_json::to_vec(&candidate).unwrap())
            .await;
        let expected = if case[2] == true { 200 } else { 400 };
        assert_eq!(answer.status(), expected, "{case}");
    }
}

#[tokio::test]
async fn seller_changes_address_only_when_config_eight_has_been_applied() {
    let h = Endpoints::start().await;
    for _ in 1..=7 {
        h.config("a.test:9000").await;
    }
    assert_eq!(h.status().await["last_seq"], 7);
    let sign = Endpoints::sign(&h.status().await);
    let (_, public) = buyer_box();
    let body = json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public)});
    let address = async |expected: &str| {
        let response = h.handover(&body).await;
        assert_eq!(response.status(), 200);
        let (enc, ciphertext) = signed_handover(response, sign, &STREAM).await;
        assert_eq!(
            open(&enc, &ciphertext, &STREAM).unwrap(),
            expected.as_bytes()
        );
    };
    address("a.test:9000").await;
    for bad in [
        json!({"stream":hex::encode(STREAM),"buyer_box_pubkey":hex::encode(public),"address":"b.test:9000"}),
        json!({"buyer_box_pubkey":hex::encode(public)}),
        json!({"stream":hex::encode([1;63]),"buyer_box_pubkey":hex::encode(public)}),
    ] {
        assert_error(h.handover(&bad).await, 400, "malformed").await;
    }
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
    assert_eq!(h.send_config("b.test:9000").await.status(), 200);
    assert_error(h.handover(&body).await, 503, "not_ready").await;
    assert_eq!(
        h.applied(json!({"config_seq":8,"models":{}}))
            .await
            .status(),
        200
    );
    address("b.test:9000").await;
}

#[tokio::test]
async fn the_config_read_waits_five_seconds_and_returns_only_the_next_document() {
    let stand = Endpoints::start().await;
    for port in [8701, 8702] {
        assert_eq!(
            stand
                .send_config(&format!("seller.example:{port}"))
                .await
                .status(),
            200
        );
    }
    let body = |port| {
        serde_json::to_vec(
            &json!({"address":format!("seller.example:{port}"),"cache_key":"41".repeat(32),
        "models":{"canonical":{ENDPOINT:{"prices":[1,1,1],"deals":1}}}}),
        )
        .unwrap()
    };
    let first = body(8703);
    let next = body(8704);
    let get = |seq: u64| {
        stand
            .seller
            .get("http://miner/v1/tool/data/config")
            .header("miner-seq", seq)
            .send()
    };
    let check = |answer: reqwest::Response, seq: u64, data: Vec<u8>| async move {
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.headers()["content-type"], "application/octet-stream");
        assert_eq!(answer.headers()["miner-seq"], seq.to_string());
        assert_eq!(answer.bytes().await.unwrap(), data);
    };
    assert_eq!(stand.send_config_bytes(&first).await.status(), 200);
    let response = stand
        .seller
        .get("http://miner/v1/tool/data/config")
        .send()
        .await
        .unwrap();
    check(response, 3, first).await;
    let missing = stand
        .seller
        .get("http://miner/v1/tool/data/none")
        .send()
        .await
        .unwrap();
    assert_error(missing, 404, "not_found").await;
    let waiting = get(3);
    tokio::pin!(waiting);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut waiting)
            .await
            .is_err()
    );
    assert_eq!(stand.send_config_bytes(&next).await.status(), 200);
    check(waiting.await.unwrap(), 4, next.clone()).await;
    check(
        tokio::time::timeout(std::time::Duration::from_secs(1), get(2))
            .await
            .unwrap()
            .unwrap(),
        4,
        next,
    )
    .await;
    assert_error(
        stand
            .beta
            .get("http://miner/v1/tool/data/config")
            .send()
            .await
            .unwrap(),
        404,
        "not_found",
    )
    .await;
}

// T 10.8, M G4/S2, cases 8c9ffa5d and d377a0ea (signer).
#[tokio::test]
async fn invoice_originals_only() {
    let h = Endpoints::start().await;
    let key = h.miner.keys.sign_key();
    let url = "http://miner/v1/invoice";
    let signed = |domain: &[u8], statuses: &[u8]| {
        let mut body = vec![7; 96];
        body.extend_from_slice(&(statuses.len() as u16).to_le_bytes());
        let mut digest = Sha256::new();
        digest.update(domain);
        digest.update(&body);
        for (i, status) in statuses.iter().enumerate() {
            let n = i as u64 + 1;
            let mut cert = [0; 119];
            cert[..4].copy_from_slice(b"TMU5");
            cert[4..36].copy_from_slice(key.verifying_key().as_bytes());
            let mut context = Sha256::new();
            context.update(b"tee-market/v1/context\0");
            context.update([7; 64]);
            context.update(n.to_be_bytes());
            cert[36..68].copy_from_slice(&context.finalize());
            cert[68..100].fill(7);
            cert[108] = *status;
            cert[110] = 11;
            // One used line of a paid result.
            let paid = matches!(status, 1 | 6);
            cert[112] = u8::from(paid);
            cert[118] = u8::from(paid);
            let cert = &cert[..if paid { 119 } else { 113 }];
            body.extend_from_slice(&n.to_le_bytes());
            body.extend_from_slice(cert);
            body.extend_from_slice(&key.sign(&Sha256::digest(cert)).to_bytes());
            digest.update(n.to_le_bytes());
            digest.update(&cert[100..]);
        }
        (body, key.sign(&digest.finalize()).to_bytes())
    };
    let make = |statuses: &[u8]| signed(b"tee-market/v1/invoice\0", statuses);
    // S5: the byte 1 makes an empty bill the last one, signed under its own domain.
    let (mut last, expected) = signed(b"tee-market/v1/invoice-last\0", &[]);
    last.push(1);
    let response = h.seller.post(url).body(last).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), expected);
    let (body, _) = make(&[1, 6]);
    assert_error(
        h.beta.post(url).body(body.clone()).send().await.unwrap(),
        403,
        "forbidden",
    )
    .await;
    for statuses in [
        &[1, 6][..],
        &[3, 4, 5],
        &vec![1; tee_market_api::InvoiceList::MAX_ROWS],
        // S5: the empty bill of a running answer.
        &[],
    ] {
        let (input, expected) = make(statuses);
        let response = h.seller.post(url).body(input).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.bytes().await.unwrap().as_ref(), expected);
    }
    let mut invalid = vec![
        make(&[2]).0,
        make(&[3, 1]).0,
        make(&[6, 5]).0,
        make(&[0]).0,
        body[..body.len() - 1].to_vec(),
        vec![0; 32],
    ];
    for offset in [0, 64, 96, 98, 106, 110, 142, 174, 206, 288] {
        let mut changed = body.clone();
        changed[offset] ^= 1;
        invalid.push(changed);
    }
    // Even correctly signed malformed originals are insufficient.
    // The last ones: the number of lines, and a line that counts nothing.
    for offset in [0, 4, 36, 68, 112, 118] {
        let mut bad = body.clone();
        bad[106 + offset] ^= 1;
        let sig = key.sign(&Sha256::digest(&bad[106..225]));
        bad[225..289].copy_from_slice(&sig.to_bytes());
        invalid.push(bad);
    }
    let mut oversized = make(&vec![1; tee_market_api::InvoiceList::MAX_ROWS]).0;
    oversized.push(0);
    invalid.push(oversized);
    let mut repeated = body.clone();
    repeated.copy_within(98..289, 289);
    invalid.push(repeated);
    for extra in [0, 1] {
        invalid.push([&body[..], &[extra]].concat());
    }
    for extra in [&[0][..], &[2], &[1, 1]] {
        invalid.push([&make(&[]).0[..], extra].concat());
    }
    for input in invalid {
        let response = h.seller.post(url).body(input).send().await.unwrap();
        assert_eq!(response.status(), 400);
    }
}

// T 10.8, G4, G12. Exercise the seller's binary request and actual W4 fields.
#[tokio::test]
async fn seller_invoice_round_trip() {
    let stand = Endpoints::start().await;
    let key = stand.miner.keys.sign_key();
    let stream = [17; 64];
    let model = [24; 32];
    let mut originals = Vec::new();
    let mut expected = vec![0; 113];
    expected.extend_from_slice(&2u16.to_le_bytes());
    for n in [7u64, 3] {
        let mut cert = [0; 183];
        cert[..4].copy_from_slice(b"TMU5");
        cert[4..36].copy_from_slice(key.verifying_key().as_bytes());
        let mut context = Sha256::new();
        context.update(b"tee-market/v1/context\0");
        context.update(stream);
        context.update(n.to_be_bytes());
        cert[36..68].copy_from_slice(&context.finalize());
        cert[68..100].copy_from_slice(&model);
        cert[108] = 1;
        // One used line, 0, with the count `n`.
        cert[112] = 1;
        cert[115..119].copy_from_slice(&(n as u32).to_be_bytes());
        let sig = key.sign(&Sha256::digest(&cert[..119]));
        cert[119..].copy_from_slice(&sig.to_bytes());
        expected.extend_from_slice(&n.to_le_bytes());
        expected.extend_from_slice(&cert[100..119]);
        originals.push((n, tee_market_api::Certificate(cert.to_vec())));
    }
    let mut hash = Sha256::new();
    hash.update(b"tee-market/v1/invoice\0");
    hash.update(stream);
    hash.update(model);
    hash.update(&expected[113..]);
    expected.extend_from_slice(&key.sign(&hash.finalize()).to_bytes());
    let call = tee_seller::sign_invoice(
        &stand.seller,
        stream,
        model,
        key.verifying_key().to_bytes(),
        &originals,
    )
    .await
    .unwrap();
    let body = call.send_body(0).unwrap();
    assert!(body.ends_with(&expected));
    originals[1].1 .0[150] ^= 1;
    assert!(tee_seller::sign_invoice(
        &stand.seller,
        stream,
        model,
        key.verifying_key().to_bytes(),
        &originals
    )
    .await
    .is_err());
}

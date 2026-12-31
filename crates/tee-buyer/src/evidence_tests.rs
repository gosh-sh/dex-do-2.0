//! X6, X6.2: the buyer's verification, custody and withholding of protected packages.

use crate::{
    evidence::{self, Accepted, Channel, Outcome},
    sdk::{self, Receipt, Request},
    Answer, Buyer, Deal, Kept, Keys, Next, Wallet,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use ed25519_dalek::{Signer, SigningKey};
use sandbox_records::protected::{
    g1_context, seller_connection_sha256, AdmittedProfile, Appraisal, AppraisalError,
    AppraisalTime, EvidenceBinding, EvidenceProfile, Package, ProfileOpenings, ProtectedRequest,
    Qualification, VerifiedEvidence, PACKAGE_BOUND,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

const MODEL: &str = "m";
const STREAM: [u8; 64] = [0x24; 64];
const N: u64 = 3;

#[path = "protected_rule_tests.rs"]
mod protected_rule_tests;

fn miner() -> SigningKey {
    SigningKey::from_bytes(&[0x21; 32])
}

fn deal(tls_spki_sha256: [u8; 32]) -> Deal {
    Deal {
        stream: STREAM,
        model: MODEL.into(),
        miner: miner().verifying_key().to_bytes(),
        tls_spki_sha256,
        keys: Keys::fresh(),
    }
}

/// T §12: the original native receipt envelope of request `n` with its TMU5 certificate.
fn native_receipt(key: &SigningKey, n: u64) -> Vec<u8> {
    native_receipt_with(key, n, certificate(key, n))
}

/// The TMU5 certificate of request `n`.
fn certificate(key: &SigningKey, n: u64) -> serde_json::Value {
    let fields = tee_market_api::Tmu5 {
        miner_pubkey: key.verifying_key().to_bytes(),
        context: g1_context(&STREAM, n),
        model_hash: Sha256::digest(MODEL).into(),
        first_token_ms: 7,
        generation_ms: 9,
        status: 1,
        code: 0,
        usage: vec![
            tee_market_api::LineCount { line: 0, count: 10 },
            tee_market_api::LineCount { line: 4, count: 5 },
        ],
    };
    let preimage = fields.preimage();
    json!({
        "preimage": hex::encode(&preimage),
        "sig": hex::encode(key.sign(&Sha256::digest(&preimage)).to_bytes()),
    })
}

/// A receipt of the miner for request `n` with `certificate`, signed by `key`.
fn native_receipt_with(key: &SigningKey, n: u64, certificate: serde_json::Value) -> Vec<u8> {
    let payload = json!({
        "signer": hex::encode(miner().verifying_key().to_bytes()),
        "context": hex::encode(g1_context(&STREAM, n)),
        "model": MODEL,
        "certificate": certificate,
    })
    .to_string();
    let signed = [b"tee-miner/v1/receipt\0".as_slice(), payload.as_bytes()].concat();
    json!({
        "payload": STANDARD.encode(&payload),
        "sig": hex::encode(key.sign(&Sha256::digest(signed)).to_bytes()),
    })
    .to_string()
    .into_bytes()
}

fn qualification(connection: [u8; 32]) -> Qualification {
    Qualification {
        network: [1; 32],
        deal: STREAM,
        book: [2; 64],
        seller_wallet: [3; 64],
        provider: "https://api.example.com/v1".into(),
        model: MODEL.into(),
        registration_sha256: [4; 32],
        seller_tls_spki_sha256: [5; 32],
        seller_connection_sha256: connection,
        tee_profile_sha256: [6; 32],
        upstream_session_sha256: [7; 32],
        evidence_sha256: Sha256::digest(b"evidence").into(),
        challenge: [8; 32],
    }
}

const CONNECTION: [u8; 32] = [9; 32];

/// The package of request `n` under `q`, signed by `key`, with `evidence`.
fn package_of(key: &SigningKey, q: Qualification, n: u64, evidence: &[u8]) -> Vec<u8> {
    let native_receipt = native_receipt(&miner(), n);
    package_with_native(key, q, n, evidence, native_receipt)
}

fn package_with_native(
    key: &SigningKey,
    q: Qualification,
    n: u64,
    evidence: &[u8],
    native_receipt: Vec<u8>,
) -> Vec<u8> {
    let mut q = q;
    q.evidence_sha256 = Sha256::digest(evidence).into();
    let protected = ProtectedRequest {
        network: q.network,
        deal: q.deal,
        request: n,
        qualification_sha256: q.sha256().unwrap(),
        tee_profile_sha256: q.tee_profile_sha256,
        request_sha256: [10; 32],
        response_sha256: Some([11; 32]),
        receipt_sha256: Sha256::digest(&native_receipt).into(),
        provider_receipt_sha256: None,
    };
    Package {
        evidence: evidence.to_vec(),
        native_receipt,
        qualification_signature: hex::encode(q.sign(key).unwrap().to_bytes()),
        signature: hex::encode(key.sign(&protected.sha256()).to_bytes()),
        protected,
        provider_receipt: None,
        qualification: q,
    }
    .canonical()
    .unwrap()
}

/// X6.2: the ordinary receipt envelope bound also applies inside a protected package.
#[test]
fn x6_2_refuses_an_oversized_original_receipt_envelope() {
    let mut native = native_receipt(&miner(), N);
    native.resize(tee_miner_provider_api::RECEIPT_ENVELOPE_BYTES + 1, b' ');
    let package = package_with_native(&miner(), qualification(CONNECTION), N, b"evidence", native);
    assert!(package.len() < PACKAGE_BOUND);
    assert!(!evidence::verified(
        &package,
        &deal([5; 32]),
        N,
        &accepted()
    ));
}

#[test]
fn x6_2_counts_hex_expansion_at_the_exact_package_bound() {
    let mut package = evidence::package(&valid()).unwrap();
    package.evidence.clear();
    let fixed = package.canonical().unwrap().len();
    package.evidence.resize((PACKAGE_BOUND - fixed) / 2, 0x37);
    let expected = package.canonical().unwrap().len();
    assert_eq!(
        package.canonical_bounded(PACKAGE_BOUND).unwrap().len(),
        expected
    );
    assert!(package.canonical_bounded(expected - 1).is_none());
    package.evidence.push(0x37);
    assert!(package.canonical_bounded(PACKAGE_BOUND).is_none());
}

fn accepted() -> Accepted {
    accepted_with(qualification(CONNECTION), b"evidence")
}

fn accepted_with(mut q: Qualification, evidence: &[u8]) -> Accepted {
    q.evidence_sha256 = Sha256::digest(evidence).into();
    Accepted {
        sha256: q.sha256().unwrap(),
        verified: VerifiedEvidence {
            session_sha256: q.upstream_session_sha256,
            instance_sha256: [0x33; 32],
            upstream_key: vec![0x34; 32],
            receipt_key: None,
            valid_until: u64::MAX,
        },
        qualification: q,
        evidence: Arc::from(evidence),
        receipt: None,
        package_bytes: PACKAGE_BOUND,
        appraisal: appraisal_time(),
        valid_until: u64::MAX,
    }
}

fn valid() -> Vec<u8> {
    package_of(&miner(), qualification(CONNECTION), N, b"evidence")
}

/// X6: the complete original package of the request, under the qualification it was sent with
/// and the deal's miner key, is verified.
#[test]
fn x6_a_valid_package_is_accepted() {
    assert!(evidence::verified(&valid(), &deal([5; 32]), N, &accepted()));
}

/// B6 case 600d0ba6: real retained X6 material and exact signed bytes,
/// including both latencies, status and code after the token counters.
#[test]
fn retained_usage_opens_the_identical_report_row() {
    let path = tempfile::tempdir().unwrap();
    let result = certificate(&miner(), N);
    let prefix = crate::field(&result, "preimage");
    let mut row = json!({"n":N,"signed_usage":hex::encode(&prefix[100..])});
    assert!(evidence::matches_report(path.path(), &STREAM, N, &row).unwrap());
    evidence::store(path.path(), &STREAM, N, &valid()).unwrap();
    assert!(evidence::matches_report(path.path(), &STREAM, N, &row).unwrap());
    for at in 0..prefix.len() - 100 {
        let mut edited = prefix[100..].to_vec();
        edited[at] ^= 1;
        row["signed_usage"] = json!(hex::encode(edited));
        assert!(!evidence::matches_report(path.path(), &STREAM, N, &row).unwrap());
    }
}

/// X6, X6.2: a tampered, truncated, foreign-connection, wrong-key, other-request or oversized
/// package is not verified evidence.
#[test]
fn x6_an_altered_or_foreign_package_is_incomplete() {
    let deal = deal([5; 32]);
    let check = |bytes: &[u8]| evidence::verified(bytes, &deal, N, &accepted());
    let good = valid();
    let mut tampered = good.clone();
    let at = tampered.len() - 10;
    tampered[at] = if tampered[at] == b'0' { b'1' } else { b'0' };
    assert!(!check(&tampered));
    let text = String::from_utf8(good.clone()).unwrap();
    let swapped = text.replace(&hex::encode([10u8; 32]), &hex::encode([12u8; 32]));
    assert!(!check(swapped.as_bytes()));
    assert!(!check(&good[..good.len() - 1]));
    assert!(!check(&good[..good.len() / 2]));
    let foreign = package_of(&miner(), qualification([0x99; 32]), N, b"evidence");
    assert!(!check(&foreign));
    let stranger = SigningKey::from_bytes(&[0x22; 32]);
    assert!(!check(&package_of(
        &stranger,
        qualification(CONNECTION),
        N,
        b"evidence"
    )));
    let other = package_of(&miner(), qualification(CONNECTION), N + 1, b"evidence");
    assert!(!check(&other));
    let large = vec![0x55; PACKAGE_BOUND / 2];
    let oversized = package_of(&miner(), qualification(CONNECTION), N, &large);
    assert!(oversized.len() > PACKAGE_BOUND);
    let big = accepted_with(qualification(CONNECTION), &large);
    assert!(!evidence::verified(&oversized, &deal, N, &big));
    // The same package in other bytes is not the canonical one.
    assert!(!check(&[b" ", good.as_slice()].concat()));
    // A native receipt of another key or request, with matching digests; then also with the
    // miner's right certificate.
    let right = || certificate(&miner(), N);
    for native in [
        native_receipt(&stranger, N),
        native_receipt(&miner(), N + 1),
        native_receipt_with(&stranger, N, right()),
        native_receipt_with(&miner(), N + 1, right()),
    ] {
        let q = qualification(CONNECTION);
        let package = package_with_native(&miner(), q, N, b"evidence", native);
        assert!(!check(&package));
    }
    // X6.2: the profile's own limit, below the general one.
    let mut limited = accepted();
    limited.package_bytes = good.len();
    assert!(evidence::verified(&good, &deal, N, &limited));
    limited.package_bytes -= 1;
    assert!(!evidence::verified(&good, &deal, N, &limited));
}

/// X6: a package whose signed request names another number than its native receipt is not
/// verified evidence.
#[test]
fn x6_a_package_has_the_number_of_its_receipt() {
    let native = native_receipt(&miner(), N);
    let q = qualification(CONNECTION);
    let package = package_with_native(&miner(), q, N + 1, b"evidence", native);
    assert!(!evidence::verified(
        &package,
        &deal([5; 32]),
        N,
        &accepted()
    ));
}

/// X6.1: the seller connection binding is SHA-256 of the exporter value.
#[test]
fn x6_the_connection_binding_hashes_the_exporter() {
    assert_eq!(
        seller_connection_sha256(&[1; 32]),
        <[u8; 32]>::from(Sha256::digest([1; 32]))
    );
}

/// A TLS 1.3 seller double that answers every POST on `/v1/sandbox/receipt` with `package`
/// (an acknowledgement with `{}`), announcing `length` when given; its address and SPKI digest.
async fn seller(package: Vec<u8>, length: Option<usize>) -> (String, [u8; 32]) {
    seller_with(move |_, body, _, _| {
        let ack = std::str::from_utf8(body).unwrap().contains("ack_sha256");
        if ack {
            (b"{}".to_vec(), None)
        } else {
            (package.clone(), length)
        }
    })
    .await
}

async fn seller_with(
    answer: impl Fn(&str, &[u8], [u8; 32], [u8; 32]) -> (Vec<u8>, Option<usize>) + Send + Sync + 'static,
) -> (String, [u8; 32]) {
    seller_seeing(move |_, path, body, spki, binding| {
        let (body, length) = answer(path, body, spki, binding);
        (200, body, length)
    })
    .await
}

/// The answer of the double; one that announces more than it has stays open after its bytes.
struct Sent(Option<Bytes>, bool);
impl hyper::body::Body for Sent {
    type Data = Bytes;
    type Error = std::convert::Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        match self.0.take().filter(|bytes| !bytes.is_empty()) {
            Some(bytes) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(bytes)))),
            None if self.1 => std::task::Poll::Pending,
            None => std::task::Poll::Ready(None),
        }
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        match &self.0 {
            Some(bytes) if !self.1 => hyper::body::SizeHint::with_exact(bytes.len() as u64),
            _ => hyper::body::SizeHint::default(),
        }
    }
}

/// As `seller_with`; `answer` also gives the status.
async fn seller_answering(
    answer: impl Fn(&str, &[u8], [u8; 32], [u8; 32]) -> (u16, Vec<u8>, Option<usize>)
        + Send
        + Sync
        + 'static,
) -> (String, [u8; 32]) {
    seller_seeing(move |_, path, body, spki, binding| answer(path, body, spki, binding)).await
}

/// As `seller_answering`; `answer` also sees the headers of the request.
async fn seller_seeing(
    answer: impl Fn(&http::HeaderMap, &str, &[u8], [u8; 32], [u8; 32]) -> (u16, Vec<u8>, Option<usize>)
        + Send
        + Sync
        + 'static,
) -> (String, [u8; 32]) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let spki: [u8; 32] = Sha256::digest(certified.key_pair.public_key_der()).into();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certified.cert.der().clone()], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let connection = tee_seller::evidence::Connection::new(tls);
            let binding = connection.binding(&STREAM).unwrap();
            let answer = answer.clone();
            let service =
                hyper::service::service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let answer = answer.clone();
                    async move {
                        use http_body_util::BodyExt;
                        let path = request.uri().path().to_owned();
                        let headers = request.headers().clone();
                        let body = request.into_body().collect().await?.to_bytes();
                        let (status, answer, length) =
                            answer(&headers, &path, &body, spki, binding);
                        let open = length.is_some_and(|length| length > answer.len());
                        let mut response = http::Response::builder().status(status);
                        if let Some(length) = length {
                            response = response.header(http::header::CONTENT_LENGTH, length);
                        }
                        Ok::<_, hyper::Error>(
                            response.body(Sent(Some(answer.into()), open)).unwrap(),
                        )
                    }
                });
            let io = hyper_util::rt::TokioIo::new(connection);
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(io, service));
        }
    });
    (address, spki)
}

struct UpstreamProof {
    challenge: [u8; 32],
    endpoint: String,
    instance: [u8; 32],
    key: [u8; 32],
    model: String,
    session: [u8; 32],
    valid_until: u64,
}

impl UpstreamProof {
    fn canonical(&self) -> String {
        json!({
            "challenge": hex::encode(self.challenge),
            "endpoint": self.endpoint,
            "instance": hex::encode(self.instance),
            "key": hex::encode(self.key),
            "model": self.model,
            "session": hex::encode(self.session),
            "valid_until": self.valid_until,
        })
        .to_string()
    }

    fn parse(body: &[u8]) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_slice(body).ok()?;
        let digest = |field: &str| hex::decode(value[field].as_str()?).ok()?.try_into().ok();
        let proof = Self {
            challenge: digest("challenge")?,
            endpoint: value["endpoint"].as_str()?.to_owned(),
            instance: digest("instance")?,
            key: digest("key")?,
            model: value["model"].as_str()?.to_owned(),
            session: digest("session")?,
            valid_until: value["valid_until"].as_u64()?,
        };
        (proof.canonical().as_bytes() == body).then_some(proof)
    }
}

fn upstream_key() -> SigningKey {
    SigningKey::from_bytes(&[0x38; 32])
}

fn signed_upstream(source: &UpstreamProof) -> Vec<u8> {
    let body = source.canonical();
    [
        upstream_key().sign(body.as_bytes()).to_bytes().as_slice(),
        body.as_bytes(),
    ]
    .concat()
}

fn upstream(challenge: [u8; 32]) -> UpstreamProof {
    UpstreamProof {
        challenge,
        endpoint: qualification(CONNECTION).provider,
        instance: [0x33; 32],
        key: [0x34; 32],
        model: MODEL.to_owned(),
        session: qualification(CONNECTION).upstream_session_sha256,
        valid_until: 110,
    }
}

fn appraise_fixture(a: &Appraisal<'_>) -> Result<VerifiedEvidence, AppraisalError> {
    let err = AppraisalError::Evidence;
    let (signature, body) = a.evidence.split_at_checked(64).ok_or(err)?;
    let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| err)?;
    let root = ed25519_dalek::VerifyingKey::from_bytes(
        a.openings.trust_roots.try_into().map_err(|_| err)?,
    )
    .map_err(|_| err)?;
    root.verify_strict(body, &signature).map_err(|_| err)?;
    let proof = UpstreamProof::parse(body).ok_or(err)?;
    if proof.endpoint != a.profile.provider {
        return Err(AppraisalError::Endpoint);
    }
    if proof.model != a.profile.model {
        return Err(AppraisalError::Model);
    }
    if proof.key != [0x34; 32] {
        return Err(AppraisalError::Key);
    }
    if proof.instance != [0x33; 32] {
        return Err(AppraisalError::Instance);
    }
    if let EvidenceBinding::Qualification {
        challenge,
        session_sha256,
    } = a.binding
    {
        if proof.challenge != *challenge {
            return Err(AppraisalError::Challenge);
        }
        if proof.session != *session_sha256 {
            return Err(AppraisalError::Session);
        }
    }
    Ok(VerifiedEvidence {
        session_sha256: proof.session,
        instance_sha256: proof.instance,
        upstream_key: proof.key.to_vec(),
        receipt_key: None,
        valid_until: proof.valid_until,
    })
}

fn admitted_fixture() -> AdmittedProfile {
    static ROOT: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let roots = ROOT.get_or_init(|| upstream_key().verifying_key().to_bytes());
    let opening = b"fixture";
    let digest: [u8; 32] = Sha256::digest(opening).into();
    AdmittedProfile {
        profile: EvidenceProfile {
            provider: qualification(CONNECTION).provider,
            model: MODEL.to_owned(),
            plugin_release_id: [0x41; 32],
            evidence_schema_sha256: digest,
            receipt_schema_sha256: digest,
            policy_sha256: digest,
            trust_roots_sha256: Sha256::digest(roots.as_slice()).into(),
            protected_stages_sha256: digest,
            model_scope_sha256: digest,
            connection_binding_sha256: digest,
        },
        openings: ProfileOpenings {
            evidence_schema: opening,
            receipt_schema: opening,
            policy: opening,
            trust_roots: roots,
            protected_stages: opening,
            model_scope: opening,
            connection_binding: opening,
        },
        evidence: appraise_fixture,
        receipt: None,
        package_bytes: PACKAGE_BOUND,
    }
}

fn appraisal_time() -> AppraisalTime {
    AppraisalTime {
        chain_time: 100,
        policy_selection: [0x27; 32],
        policy_effective_at: 20,
        release_id: [0x55; 32],
        measurements_sha256: [0x56; 32],
    }
}

use crate::sdk_tests::one_row;

/// The digest of the registration of `original_sell`.
fn registration_sha256(spki: [u8; 32]) -> [u8; 32] {
    let sell = original_sell(&admitted_fixture(), spki, Vec::new());
    Sha256::digest(tee_market_api::Encode::to_bytes(&sell.registration)).into()
}

/// The admitted fixture for a seller with the TLS key `spki`.
fn context(spki: [u8; 32], valid_until: u64) -> evidence::ProfileContext {
    evidence::ProfileContext {
        profile: admitted_fixture(),
        time: appraisal_time(),
        registration_sha256: registration_sha256(spki),
        network: [1; 32],
        valid_until,
    }
}

fn original_offer(profile: &AdmittedProfile, spki: [u8; 32], evidence: Vec<u8>) -> crate::Offer {
    crate::Offer::stored(&stored_event(&original_sell(profile, spki, evidence))).unwrap()
}

/// The data of the Book's `tee.offer.stored` of `args`, with those of its parts and of the
/// protected listing.
fn stored_event(args: &tee_market_api::SellArgs) -> serde_json::Value {
    let listed = args.protected.as_ref().unwrap();
    json!({
        "seller_wallet": hex::encode(qualification(CONNECTION).seller_wallet),
        "provider": hex::encode(Sha256::digest(&args.offer.provider)),
        "miner_pubkey": hex::encode(args.registration.miner_pubkey),
        "tls_spki_sha256": hex::encode(args.registration.tls_spki_sha256),
        "rates_sha256": hex::encode(Sha256::digest(tee_market_api::Encode::to_bytes(&args.offer.rates))),
        "list": hex::encode([tee_market_api::Encode::to_bytes(&args.offer.rates),args.offer.text.clone()].concat()),
        "signed_at": args.signed_at,
        "expires_at": args.expires_at,
        "endpoint": std::str::from_utf8(&args.offer.provider).unwrap(),
        "protected": {
            "tee_profile_sha256": hex::encode(listed.protected.tee_profile_sha256),
            "offer_evidence_sha256": hex::encode(listed.protected.offer_evidence_sha256),
            "evidence": hex::encode(&listed.evidence),
        },
    })
}

fn original_sell(
    profile: &AdmittedProfile,
    spki: [u8; 32],
    evidence: Vec<u8>,
) -> tee_market_api::SellArgs {
    use sandbox_records::Record as _;
    use tee_market_api::{Registration, SellArgs};
    SellArgs {
        wallet_pubkey: [0x21; 32],
        registration: Registration {
            miner_pubkey: miner().verifying_key().to_bytes(),
            tls_spki_sha256: spki,
            platform: 2,
            release_id: [0x55; 32],
            issued_at: 20,
            expires_at: 200,
        },
        offer: tee_market_api::Offer {
            rates: one_row([1, 0, 1], 128),
            provider: profile.profile.provider.as_bytes().to_vec(),
            text: crate::sdk_tests::LIST_TEXT.to_vec(),
        },
        signed_at: 30,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: 1,
        expires_at: 200,
        offer_sig: [0; 64],
        protected: Some(tee_market_api::ProtectedSell {
            protected: tee_market_api::Protected {
                tee_profile_sha256: profile.profile.sha256(),
                offer_evidence_sha256: Sha256::digest(&evidence).into(),
            },
            evidence,
        }),
    }
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    Missing,
    Unauthenticated,
    Endpoint,
    Model,
    Key,
    Instance,
    Session,
    Challenge,
    Expired,
    Reconnect,
    Rotation,
    /// The core's answer is signed by another key.
    Signature,
    /// It names another registration.
    Registration,
    /// It is the complete earlier answer of this connection.
    Replay,
}

/// A valid miner signature, native listing and seller TLS binding do not replace buyer appraisal.
#[tokio::test]
async fn x6_buyer_appraises_exact_listing_and_fresh_evidence_before_a_private_post() {
    use sandbox_records::Record as _;
    let profile = admitted_fixture();
    let book = qualification(CONNECTION).book;
    for mode in [
        Fault::None,
        Fault::Missing,
        Fault::Unauthenticated,
        Fault::Endpoint,
        Fault::Model,
        Fault::Key,
        Fault::Instance,
        Fault::Session,
        Fault::Challenge,
        Fault::Expired,
        Fault::Reconnect,
        Fault::Rotation,
        Fault::Signature,
        Fault::Registration,
        Fault::Replay,
    ] {
        let private = Arc::new(AtomicUsize::new(0));
        let seen = private.clone();
        let first = std::sync::Mutex::new(None);
        let earlier = std::sync::Mutex::new(None::<Vec<u8>>);
        let profile_sha256 = profile.profile.sha256();
        let (at, spki) = seller_with(move |path, body, spki, binding| {
            if path != "/v1/sandbox/qualify" {
                seen.fetch_add(1, Ordering::SeqCst);
                return (b"{}".to_vec(), None);
            }
            let input: serde_json::Value = serde_json::from_slice(body).unwrap();
            let challenge = hex::decode(input["challenge"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let mut proof = upstream(challenge);
            match mode {
                Fault::Endpoint => proof.endpoint = "https://other.invalid".to_owned(),
                Fault::Model => proof.model = "other".to_owned(),
                Fault::Key => proof.key = [0x95; 32],
                Fault::Instance => proof.instance = [0x95; 32],
                Fault::Session => proof.session = [0x95; 32],
                Fault::Challenge => proof.challenge = [0x95; 32],
                Fault::Expired => proof.valid_until = 100,
                _ => {}
            }
            let mut source = signed_upstream(&proof);
            if matches!(mode, Fault::Missing) {
                source.clear();
            }
            if matches!(mode, Fault::Unauthenticated) {
                source[0] ^= 1;
            }
            let mut q = qualification(binding);
            q.seller_tls_spki_sha256 = spki;
            q.tee_profile_sha256 = profile_sha256;
            q.challenge = challenge;
            q.registration_sha256 = registration_sha256(spki);
            if matches!(mode, Fault::Reconnect) {
                q.seller_connection_sha256 = *first.lock().unwrap().get_or_insert(binding);
            }
            if matches!(mode, Fault::Rotation) {
                q.upstream_session_sha256 = [0x95; 32];
            }
            if matches!(mode, Fault::Registration) {
                q.registration_sha256 = [0x95; 32];
            }
            q.evidence_sha256 = Sha256::digest(&source).into();
            let key = match mode {
                Fault::Signature => SigningKey::from_bytes(&[0x95; 32]),
                _ => miner(),
            };
            let signed = hex::encode(q.sign(&key).unwrap().to_bytes());
            let answer = format!(
                r#"{{"binding":{},"evidence":"{}","signature":"{}"}}"#,
                q.canonical().unwrap(),
                hex::encode(source),
                signed
            )
            .into_bytes();
            let mut earlier = earlier.lock().unwrap();
            let replayed = earlier.get_or_insert_with(|| answer.clone());
            match mode {
                Fault::Replay => (replayed.clone(), None),
                _ => (answer, None),
            }
        })
        .await;
        let mut channel = Channel::connect(&at, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        let context = context(spki, 200);
        let deal = deal(spki);
        let offer = original_offer(&profile, spki, signed_upstream(&upstream([0; 32])));
        if matches!(mode, Fault::Reconnect | Fault::Replay) {
            assert!(evidence::qualify(&channel, &deal, &book, &offer, &context)
                .await
                .is_some());
        }
        if matches!(mode, Fault::Reconnect) {
            let reconnected = Channel::connect(&at, spki, &Keys::fresh().sign)
                .await
                .unwrap();
            assert_ne!(
                channel.binding(&deal.stream),
                reconnected.binding(&deal.stream)
            );
            channel = reconnected;
        }
        let accepted = evidence::qualify(&channel, &deal, &book, &offer, &context).await;
        if matches!(mode, Fault::None) {
            let accepted = accepted.expect("valid source evidence and original listing");
            assert_eq!(
                accepted.valid_until, 110,
                "the evidence ends before the view"
            );
            let headers = [("Tee-Qualification", hex::encode(accepted.sha256))];
            assert!(channel
                .post("/v1/chat/completions", &headers, b"private".to_vec())
                .await
                .is_some());
            assert_eq!(private.load(Ordering::SeqCst), 1);
        } else {
            assert!(accepted.is_none(), "{mode:?}");
            assert_eq!(private.load(Ordering::SeqCst), 0);
        }
        // A newly signed qualification cannot open a different historical listing.
        let forged = original_offer(&profile, spki, b"unverified listing".to_vec());
        assert!(evidence::qualify(&channel, &deal, &book, &forged, &context)
            .await
            .is_none());
    }
}

/// X6: a listing is verified only for its own model and with the evidence that its signed digest
/// names, also when the other evidence is good.
#[test]
fn x6_a_listing_needs_its_own_model_and_evidence() {
    let profile = admitted_fixture();
    let context = context([5; 32], 200);
    let mut offer = original_offer(&profile, [5; 32], signed_upstream(&upstream([0; 32])));
    assert!(evidence::verify_listing(&offer, MODEL, &context));
    assert!(!evidence::verify_listing(&offer, "other", &context));
    let listing = offer.protected.take().unwrap();
    offer.protected = Some(Arc::new(evidence::Listing {
        evidence: signed_upstream(&upstream([1; 32])),
        ..Arc::into_inner(listing).unwrap()
    }));
    assert!(!evidence::verify_listing(&offer, MODEL, &context));
}

/// X6: a validly signed answer that names any other fact than the buyer's own deal, offer and
/// connection is refused.
#[tokio::test]
async fn x6_the_buyer_checks_every_member_of_the_signed_answer() {
    use sandbox_records::Record as _;
    let book = qualification(CONNECTION).book;
    let listed = |spki| {
        let evidence = signed_upstream(&upstream([0; 32]));
        original_offer(&admitted_fixture(), spki, evidence)
    };
    let changes: [fn(&mut Qualification); 11] = [
        |_| (),
        |q| q.network = [0x95; 32],
        |q| q.deal = [0x95; 64],
        |q| q.book = [0x95; 64],
        |q| q.seller_wallet = [0x95; 64],
        |q| q.provider = "https://other.invalid".to_owned(),
        |q| q.model = "other".to_owned(),
        |q| q.registration_sha256 = [0x95; 32],
        |q| q.seller_tls_spki_sha256 = [0x95; 32],
        |q| q.seller_connection_sha256 = [0x95; 32],
        |q| q.tee_profile_sha256 = [0x95; 32],
    ];
    for (at, change) in changes.into_iter().enumerate() {
        let (address, spki) = seller_with(move |_, body, spki, binding| {
            let input: serde_json::Value = serde_json::from_slice(body).unwrap();
            let challenge = hex::decode(input["challenge"].as_str().unwrap()).unwrap();
            let mut q = qualification(binding);
            q.challenge = challenge.try_into().unwrap();
            q.seller_tls_spki_sha256 = spki;
            q.tee_profile_sha256 = admitted_fixture().profile.sha256();
            q.registration_sha256 = registration_sha256(spki);
            let source = signed_upstream(&upstream(q.challenge));
            q.evidence_sha256 = Sha256::digest(&source).into();
            change(&mut q);
            let answer = format!(
                r#"{{"binding":{},"evidence":"{}","signature":"{}"}}"#,
                q.canonical().unwrap(),
                hex::encode(source),
                hex::encode(q.sign(&miner()).unwrap().to_bytes())
            );
            (answer.into_bytes(), None)
        })
        .await;
        let channel = Channel::connect(&address, spki, &Keys::fresh().sign)
            .await
            .unwrap();
        let context = context(spki, 200);
        let accepted =
            evidence::qualify(&channel, &deal(spki), &book, &listed(spki), &context).await;
        assert_eq!(accepted.is_some(), at == 0, "change {at}");
    }
}

#[tokio::test]
async fn x6_buyer_withdrawal_cancels_the_late_response() {
    use http_body_util::BodyExt as _;
    use std::sync::atomic::AtomicBool;
    let (at, spki) = seller(b"private response".to_vec(), None).await;
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let response = channel
        .post("/v1/chat/completions", &[], b"private".to_vec())
        .await
        .unwrap();
    let allowed = Arc::new(AtomicBool::new(true));
    let current = allowed.clone();
    let body =
        evidence::GuardedBody::new(response.into_body(), move || current.load(Ordering::SeqCst));
    allowed.store(false, Ordering::SeqCst);
    assert!(body.collect().await.is_err());
}

/// X6.2: a verified package is stored before its acknowledgement; an invalid or oversized one
/// is incomplete and never stored.
#[tokio::test]
async fn x6_2_only_a_verified_package_is_kept_and_acknowledged() {
    let disk = tempfile::tempdir().unwrap();
    let (at, spki) = seller(valid(), None).await;
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let deal = deal(spki);
    let outcome = evidence::retrieve(&channel, &deal, N, &accepted(), disk.path()).await;
    assert_eq!(outcome.unwrap(), Outcome::Kept);
    let kept = std::fs::read(evidence::custody_file(disk.path(), &STREAM, N)).unwrap();
    assert_eq!(kept, valid());

    let other = tempfile::tempdir().unwrap();
    let mut tampered = valid();
    tampered.pop();
    let (at, spki) = seller(tampered, None).await;
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let outcome = evidence::retrieve(&channel, &deal, N, &accepted(), other.path()).await;
    assert_eq!(outcome.unwrap(), Outcome::Incomplete);
    assert!(!evidence::custody_file(other.path(), &STREAM, N).exists());

    let (at, spki) = seller(vec![b' '; PACKAGE_BOUND + 1], None).await;
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let outcome = evidence::retrieve(&channel, &deal, N, &accepted(), other.path()).await;
    assert_eq!(outcome.unwrap(), Outcome::Incomplete);

    // C3: another TLS key is not the deal's seller.
    assert!(Channel::connect(&at, [0; 32], &Keys::fresh().sign)
        .await
        .is_none());
}

struct Quiet;

#[async_trait::async_trait]
impl Wallet for Quiet {
    async fn account_data(&self, _account: [u8; 64]) -> Option<Vec<u8>> {
        None
    }
    async fn deploy(&self) {}
    async fn send(&self, _: [u8; 64], _: &str, _: Vec<u8>, _: u128) -> crate::Sent {
        crate::Sent::Refused
    }
    async fn balance(&self, _account: [u8; 64]) -> Option<u128> {
        None
    }
    async fn events(&self) -> (Vec<crate::Event>, u64) {
        tokio::task::yield_now().await;
        (Vec::new(), 1)
    }
    fn network_id(&self) -> Option<[u8; 32]> {
        Some([1; 32])
    }
    fn verifier_code(&self, package: &[u8; 32]) -> Option<Arc<[u8]>> {
        let module = verifier_module();
        let own = tee_seller::daughter_chain::package(&tee_market_api::blake3::hash(&module));
        (*package == own).then(|| module.into())
    }
    fn follow(&self, _: [u8; 64]) {}
    async fn initialized_stream(
        &self,
        _: [u8; 64],
        _: [u8; 64],
        _: u64,
    ) -> Option<([u8; 32], Vec<u8>)> {
        None
    }
}

/// K4: a module whose only static data is its policy opening.
fn verifier_module() -> Vec<u8> {
    let opening =
        br#"{"critical":false,"current":{},"effective_at":"7","previous":{},"scope":"snp:*"}"#;
    let length = (opening.len() as u32).to_le_bytes();
    let record = [b"tee.policy.v1\0".as_slice(), &length, opening].concat();
    assert!(record.len() + 3 < 128, "one-byte lengths");
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    // One passive segment in the data section.
    module.extend([11, record.len() as u8 + 3, 1, 1, record.len() as u8]);
    module.extend(record);
    module
}

/// The fields of the platform verifier's selection of the code `verifier_module()`.
fn selection() -> serde_json::Value {
    json!({
        "code_hash": hex::encode(tee_market_api::blake3::hash(&verifier_module())),
        "selected_code_id": hex::encode([0x46; 32]),
    })
}

/// A buyer and the events of a complete protected offer, of a seller wallet that the SNP verifier
/// registered with a release that K3 admitted; `verifier` is that contract.
struct Listed {
    _disk: tempfile::TempDir,
    buyer: Arc<Buyer>,
    model: String,
    offer: crate::Offer,
    events: Vec<crate::Event>,
    release_id: [u8; 32],
    k3: [u8; 64],
    verifier: [u8; 64],
}

fn event(source: [u8; 64], name: &str, block_time: u64, data: serde_json::Value) -> crate::Event {
    crate::Event {
        chain_order: String::new(),
        id: name.as_bytes().to_vec(),
        source,
        name: name.to_owned(),
        data,
        block_time,
    }
}

impl Listed {
    async fn new() -> Self {
        use tee_seller::k1;

        let (_disk, buyer, _, spki) = reading(valid()).await;
        let profile = tee_confidential_verify::release_profile(
            "https://inference.tinfoil.sh/v1",
            "gpt-oss-120b",
        )
        .unwrap();
        let model = profile.profile.model.clone();
        let book = buyer.book(&model);
        let sell = original_sell(&profile, spki, b"evidence".to_vec());
        let stored = stored_event(&sell);
        let offer = crate::Offer::stored(&stored).unwrap();
        let registration = &sell.registration;
        let release = hex::encode(registration.release_id);
        let measured = hex::encode(Sha256::digest(b"measurements"));
        let k3 = k1::code_store(&buyer.packages, &buyer.gosh);
        let verifier = k1::verifier(&buyer.packages, &buyer.gosh, "snp").unwrap();
        let registered = json!({
            "miner_pubkey": stored["miner_pubkey"], "tls_spki_sha256": stored["tls_spki_sha256"],
            // M W3: the wallet emits the name as data bytes.
            "platform": hex::encode("snp"), "release_id": release,
            "issued_at": registration.issued_at, "expires_at": registration.expires_at,
        });
        let admitted =
            json!({"release_id": release, "platform": "snp", "measurements_sha256": measured});
        let events = vec![
            event(k3, "tee.release.admitted", 10, admitted),
            event(verifier, "tee.code.selected", 10, selection()),
            event(offer.seller_wallet, "tee.registration_v2", 20, registered),
            event(book, "tee.offer.stored", 30, stored),
        ];
        Self {
            _disk,
            buyer,
            model,
            offer,
            events,
            release_id: registration.release_id,
            k3,
            verifier,
        }
    }

    /// The selected code of the appraisal of the offer at the time 100; `None` when it is refused.
    fn taken(&self, events: Vec<crate::Event>) -> Option<[u8; 32]> {
        let view = crate::View { events, now: 100 };
        let context = self
            .buyer
            .protected_profile(&self.model, &self.offer, &view)?;
        Some(context.time.policy_selection)
    }

    /// The events with the one named `name` changed.
    fn with(&self, name: &str, change: impl FnOnce(&mut crate::Event)) -> Vec<crate::Event> {
        let mut events = self.events.clone();
        change(events.iter_mut().find(|event| event.name == name).unwrap());
        events
    }

    /// The events without the one named `name`.
    fn without(&self, name: &str) -> Vec<crate::Event> {
        let mut events = self.events.clone();
        events.retain(|event| event.name != name);
        events
    }
}

/// X6.1, K3: a buyer takes a protected offer of the release that the seller's miner runs exactly
/// while K3 admits that release for the miner's platform: the release itself holds the profile,
/// and no constant names the release.
#[tokio::test]
async fn x6_1_a_protected_offer_is_taken_only_from_a_release_that_k3_admitted() {
    let listed = Listed::new().await;
    let taken = Some([0x46; 32]);
    assert_eq!(listed.taken(listed.events.clone()), taken);
    let retired = |at: u64| {
        let id = hex::encode(listed.release_id);
        let mut events = listed.events.clone();
        let data = json!({"release_id": id, "retire_at": at});
        events.push(event(listed.k3, "tee.release.retiring", 40, data));
        events
    };
    assert_eq!(listed.taken(retired(1 << 40)), taken);
    let admitted = |change: &dyn Fn(&mut crate::Event)| listed.with("tee.release.admitted", change);
    for (case, events) in [
        ("not admitted", listed.without("tee.release.admitted")),
        ("retired", retired(100)),
        (
            "admitted by another contract",
            admitted(&|event| event.source = listed.verifier),
        ),
        ("admitted later", admitted(&|event| event.block_time = 101)),
        (
            "another release",
            admitted(&|event| event.data["release_id"] = json!(hex::encode([0x56; 32]))),
        ),
        (
            "admitted for another platform",
            admitted(&|event| event.data["platform"] = json!("tdx")),
        ),
    ] {
        assert_eq!(listed.taken(events), None, "{case}");
    }
}

/// K4, Extensions X12: "Initial selection uses VM-generated avm.account.init": a verifier that was never upgraded runs the code of its deploy, an upgraded one the
/// newest `tee.code.selected`, and the Init of another account selects nothing.
#[tokio::test]
async fn x12_the_code_of_a_verifier_is_its_deploys_until_its_first_upgrade() {
    const INIT: &str = tee_seller::daughter_chain::ACCOUNT_INIT;
    let listed = Listed::new().await;
    let never_upgraded = |source: [u8; 64], data: serde_json::Value| {
        let mut events = listed.without("tee.code.selected");
        events.insert(0, event(source, INIT, 5, data));
        events
    };
    let mut deployed = selection();
    deployed["selected_code_id"] = json!(hex::encode([0x47; 32]));
    let initial = never_upgraded(listed.verifier, deployed.clone());
    assert_eq!(listed.taken(initial.clone()), Some([0x47; 32]));

    // Upgraded: the deploy's code no longer counts, whether the new selection can be read or not.
    let upgraded = |data: serde_json::Value| {
        let mut events = initial.clone();
        events.push(event(listed.verifier, "tee.code.selected", 40, data));
        events
    };
    assert_eq!(listed.taken(upgraded(selection())), Some([0x46; 32]));
    let mut other = selection();
    other["code_hash"] = json!(hex::encode([0x48; 32]));
    for selected in [other, serde_json::Value::Null] {
        assert_eq!(listed.taken(upgraded(selected)), None);
    }

    let tdx = tee_seller::k1::verifier(&listed.buyer.packages, &listed.buyer.gosh, "tdx").unwrap();
    for (case, events) in [
        ("another verifier", never_upgraded(tdx, deployed.clone())),
        ("a foreign account", never_upgraded([0x49; 64], deployed)),
        (
            "without its fields",
            never_upgraded(listed.verifier, serde_json::Value::Null),
        ),
        ("no selection", listed.without("tee.code.selected")),
    ] {
        assert_eq!(listed.taken(events), None, "{case}");
    }
}

/// GOSH Sandbox section 5, X6.2: missing evidence withholds new work also
/// while the deal's qualification is live: no request number is used.
#[tokio::test]
async fn x6_2_a_withheld_deal_with_a_live_qualification_takes_no_request() {
    let (_disk, buyer, open) = qualified(seller(valid(), None).await).await;
    evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
    open.withheld.store(true, Ordering::SeqCst);
    let body = json!({"model": MODEL, "messages": []});
    let (n, answer, next) = buyer.request(&open, &body).await;
    assert!(matches!(answer, Answer::Nothing));
    assert_eq!((n, next, open.next()), (0, Some(Next::Move), 1));
    assert!(buyer.protected.packages.lock().unwrap().is_empty());
}

/// A buyer with `receipt_required` and an open deal whose seller serves `package` for request
/// `N`, with that package waiting to be read.
async fn reading(package: Vec<u8>) -> (tempfile::TempDir, Arc<Buyer>, Arc<crate::Open>, [u8; 32]) {
    reading_from(seller(package, None).await).await
}

/// As `reading`, with the seller at `(at, spki)`.
async fn reading_from(
    seller: (String, [u8; 32]),
) -> (tempfile::TempDir, Arc<Buyer>, Arc<crate::Open>, [u8; 32]) {
    reading_on(Arc::new(Quiet), seller).await
}

/// As `reading_from`, over `wallet`.
async fn reading_on(
    wallet: Arc<dyn Wallet>,
    (at, spki): (String, [u8; 32]),
) -> (tempfile::TempDir, Arc<Buyer>, Arc<crate::Open>, [u8; 32]) {
    let disk = tempfile::tempdir().unwrap();
    let fees = tee_seller::Fees {
        rent_per_day: 1,
        payout: 1,
        invoice_report: 0,
        work: 1,
        deploy: 1,
    };
    let buyer = Buyer::start(
        wallet,
        [7; 64],
        [6; 64],
        tee_seller::k1::PackageIds::fresh([7; 352]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    buyer.protected.required.store(true, Ordering::SeqCst);
    let deal = deal(spki);
    let mut terms = STREAM.to_vec();
    terms.resize(256, 0);
    terms.extend(deal.miner);
    terms.extend(spki);
    terms.resize(352, 0);
    terms.push(32);
    terms.extend([9; 32]);
    let kept = Kept {
        keys: deal.keys.clone(),
        session: "s".into(),
        model: MODEL.into(),
        stream: Some(STREAM),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let open = buyer.open(terms, one_row([1, 0, 1], 128), [2; 64], kept);
    *open.at.lock().unwrap() = at;
    buyer.protected.packages.lock().unwrap().insert(
        (STREAM, N),
        crate::Package {
            deal: open.clone(),
            accepted: accepted(),
            reading: false,
            refused: false,
            outcome: Outcome::Pending,
        },
    );
    (disk, buyer, open, spki)
}

/// GOSH Sandbox §5, X6.2: with `receipt_required`, a deal without its qualification, or whose
/// package was found incomplete, takes no new request: the call moves without a request number.
#[tokio::test]
async fn x6_2_new_work_is_withheld_while_a_package_is_incomplete() {
    let disk = tempfile::tempdir().unwrap();
    let fees = tee_seller::Fees {
        rent_per_day: 1,
        payout: 1,
        invoice_report: 0,
        work: 1,
        deploy: 1,
    };
    let buyer = Buyer::start(
        Arc::new(Quiet),
        [7; 64],
        [6; 64],
        tee_seller::k1::PackageIds::fresh([7; 352]),
        [8; 32],
        fees,
        disk.path().into(),
    )
    .await;
    buyer.protected.required.store(true, Ordering::SeqCst);
    let mut tampered = valid();
    tampered.pop();
    let (at, spki) = seller(tampered, None).await;
    let deal = deal(spki);
    let mut terms = STREAM.to_vec();
    terms.resize(256, 0);
    terms.extend(deal.miner);
    terms.extend(spki);
    terms.resize(352, 0);
    let kept = Kept {
        keys: deal.keys.clone(),
        session: "s".into(),
        model: MODEL.into(),
        stream: Some(STREAM),
        next: 1,
        purchase: None,
        exposure: Default::default(),
        topped: None,
    };
    kept.write(disk.path());
    let open = buyer.open(terms, one_row([1, 0, 1], 128), [2; 64], kept);
    *open.at.lock().unwrap() = at;
    let body = json!({"model": MODEL, "messages": []});
    // No qualification on a live connection: nothing is sent.
    let (_, answer, next) = buyer.request(&open, &body).await;
    assert!(matches!(answer, Answer::Nothing));
    assert_eq!(next, Some(Next::Move));
    assert_eq!(open.next(), 1);
    // The package read in the background is incomplete: the deal is withheld.
    buyer.protected.packages.lock().unwrap().insert(
        (STREAM, N),
        crate::Package {
            deal: open.clone(),
            accepted: accepted(),
            reading: false,
            refused: false,
            outcome: Outcome::Pending,
        },
    );
    let mut reads = tokio::task::JoinSet::new();
    buyer.retrieve(&mut reads);
    while reads.join_next().await.is_some() {}
    let incomplete =
        buyer.protected.packages.lock().unwrap()[&(STREAM, N)].outcome == Outcome::Incomplete;
    assert!(incomplete);
    assert!(open.withheld.load(Ordering::SeqCst));
    let at = open.at.lock().unwrap().clone();
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    *open.route.lock().unwrap() = Some((channel, accepted()));
    let (_, answer, next) = buyer.request(&open, &body).await;
    assert!(matches!(answer, Answer::Nothing));
    assert_eq!(next, Some(Next::Move));
    assert_eq!(open.next(), 1);
}

/// GOSH Sandbox §5 `receipt_required`, X6.1: the ordinary offer of an endpoint whose release also
/// has a protected profile is taken by an ordinary buyer and never by one that requires TEE.
#[tokio::test]
async fn x6_1_a_buyer_that_requires_tee_refuses_an_ordinary_offer() {
    let (_disk, buyer, _, spki) = reading(valid()).await;
    let mut offer = original_offer(&admitted_fixture(), spki, vec![1]);
    offer.provider = "https://inference.tinfoil.sh/v1".to_owned();
    offer.protected = None;
    assert!(!buyer.supports(MODEL, &offer));
    buyer.protected.required.store(false, Ordering::SeqCst);
    assert!(buyer.supports(MODEL, &offer));
}

/// X6.2: a store that fails once is tried again: the package is kept and acknowledged.
#[tokio::test]
async fn x6_2_a_store_that_fails_once_is_tried_again() {
    let disk = tempfile::tempdir().unwrap();
    let (at, spki) = seller(valid(), None).await;
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    evidence::FAILING_STORES.with(|f| f.set(1));
    let outcome = evidence::retrieve(&channel, &deal(spki), N, &accepted(), disk.path()).await;
    assert_eq!(outcome.unwrap(), Outcome::Kept);
    let kept = std::fs::read(evidence::custody_file(disk.path(), &STREAM, N)).unwrap();
    assert_eq!(kept, valid());
}

/// X6.2: a store that fails again is a machine error of the buyer's disk, returned to the
/// caller, and it ends the buyer; the package is not incomplete and the deal is not withheld.
#[tokio::test]
async fn x6_2_a_store_that_fails_again_is_a_machine_error_and_withholds_nothing() {
    let (disk, buyer, open, spki) = reading(valid()).await;
    let at = open.at.lock().unwrap().clone();
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    evidence::FAILING_STORES.with(|f| f.set(2));
    let outcome = evidence::retrieve(&channel, &open.deal, N, &accepted(), disk.path()).await;
    assert!(outcome.is_err());
    assert!(!evidence::custody_file(disk.path(), &STREAM, N).exists());
    evidence::FAILING_STORES.with(|f| f.set(2));
    let follow = tokio::spawn(buyer.clone().follow());
    assert!(follow.await.unwrap_err().is_panic());
    let outcome = &buyer.protected.packages.lock().unwrap()[&(STREAM, N)].outcome;
    assert_eq!(*outcome, Outcome::Pending);
    assert!(!open.withheld.load(Ordering::SeqCst));
}

/// X6.2 for the buyer SDK: the receipt of a protected request is pending until its package is
/// read, then exactly the complete original package that was verified and stored; an incomplete
/// package is never a receipt, and a request without a package has none.
#[tokio::test]
async fn x6_2_the_sdk_receipt_is_the_package_that_the_client_holds() {
    let request = Request {
        stream: STREAM,
        n: N,
    };
    let (_disk, buyer, _, _) = reading(valid()).await;
    assert_eq!(sdk::receipt(&buyer, &request).unwrap(), Receipt::Pending);
    let mut reads = tokio::task::JoinSet::new();
    buyer.retrieve(&mut reads);
    while reads.join_next().await.is_some() {}
    let kept = sdk::receipt(&buyer, &request).unwrap();
    assert_eq!(kept, Receipt::Kept(valid()));
    let other = Request {
        stream: STREAM,
        n: N + 1,
    };
    let none = sdk::receipt(&buyer, &other).unwrap();
    assert_eq!(none, Receipt::NotApplicable);

    let mut tampered = valid();
    tampered.pop();
    let (_disk, buyer, _, _) = reading(tampered).await;
    let mut reads = tokio::task::JoinSet::new();
    buyer.retrieve(&mut reads);
    while reads.join_next().await.is_some() {}
    let incomplete = sdk::receipt(&buyer, &request).unwrap();
    assert_eq!(incomplete, Receipt::Incomplete);
}

/// X6.2: a package that was verified and stored is the request's receipt although its
/// acknowledgement was lost, and a later read of it changes nothing.
#[tokio::test]
async fn x6_2_a_stored_package_is_the_receipt_when_its_acknowledgement_is_lost() {
    let request = Request {
        stream: STREAM,
        n: N,
    };
    let lost = seller_with(|_, body, _, _| {
        let ack = std::str::from_utf8(body).unwrap().contains("ack_sha256");
        (if ack { b"lost".to_vec() } else { valid() }, None)
    })
    .await;
    let (_disk, buyer, _, _) = reading_from(lost).await;
    for _ in 0..2 {
        let mut reads = tokio::task::JoinSet::new();
        buyer.retrieve(&mut reads);
        while reads.join_next().await.is_some() {}
        let pending = &buyer.protected.packages.lock().unwrap()[&(STREAM, N)].outcome;
        assert_eq!(*pending, Outcome::Pending);
        let kept = sdk::receipt(&buyer, &request).unwrap();
        assert_eq!(kept, Receipt::Kept(valid()));
    }
}

/// The answers of a seller that has no package of a request, while its deal lasts and after it.
const ABSENT: [(u16, &str); 2] = [
    (404, r#"{"error":{"code":"not_found","message":"-"}}"#),
    (401, r#"{"error":{"code":"unknown_deal","message":"-"}}"#),
];

async fn read_packages(buyer: &Arc<Buyer>) {
    let mut reads = tokio::task::JoinSet::new();
    buyer.retrieve(&mut reads);
    while reads.join_next().await.is_some() {}
}

/// X6, X6.2: a seller that released the stored package has none after its acknowledgement was
/// lost; the package stays the receipt, and it is read no more.
#[tokio::test]
async fn x6_a_released_package_that_is_stored_is_kept() {
    let request = Request {
        stream: STREAM,
        n: N,
    };
    for (status, absent) in ABSENT {
        let released = Arc::new(AtomicUsize::new(0));
        let reads = released.clone();
        let seller = seller_answering(move |_, body, _, _| {
            if std::str::from_utf8(body).unwrap().contains("ack_sha256") {
                return (503, b"lost".to_vec(), None);
            }
            match reads.fetch_add(1, Ordering::SeqCst) {
                0 => (200, valid(), None),
                _ => (status, absent.into(), None),
            }
        })
        .await;
        let (_disk, buyer, open, _) = reading_from(seller).await;
        for reads in [1, 2, 2] {
            read_packages(&buyer).await;
            assert_eq!(released.load(Ordering::SeqCst), reads);
            let kept = sdk::receipt(&buyer, &request).unwrap();
            assert_eq!(kept, Receipt::Kept(valid()));
        }
        assert!(!open.withheld.load(Ordering::SeqCst));
    }
}

/// X6, X6.2: the absent package of a request that the seller answered is missing evidence: it is
/// incomplete, withholds new work and is read no more.
#[tokio::test]
async fn x6_an_absent_package_of_an_answered_request_is_incomplete() {
    for (status, absent) in ABSENT {
        let reads = Arc::new(AtomicUsize::new(0));
        let seen = reads.clone();
        let seller = seller_answering(move |_, _, _, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            (status, absent.into(), None)
        })
        .await;
        let (_disk, buyer, open, _) = reading_from(seller).await;
        for _ in 0..3 {
            read_packages(&buyer).await;
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        let request = Request {
            stream: STREAM,
            n: N,
        };
        assert_eq!(sdk::receipt(&buyer, &request).unwrap(), Receipt::Incomplete);
        assert!(open.withheld.load(Ordering::SeqCst));
    }
}

/// X6.2: a refused signature does not mean that the seller has no package: it is read again.
#[tokio::test]
async fn x6_2_a_refused_signature_loses_no_package() {
    let reads = Arc::new(AtomicUsize::new(0));
    let seller = seller_answering(move |_, body, _, _| {
        if std::str::from_utf8(body).unwrap().contains("ack_sha256") {
            return (200, b"{}".to_vec(), None);
        }
        match reads.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let refused = r#"{"error":{"code":"bad_signature","message":"-"}}"#;
                (401, refused.into(), None)
            }
            _ => (200, valid(), None),
        }
    })
    .await;
    let (_disk, buyer, open, _) = reading_from(seller).await;
    let request = Request {
        stream: STREAM,
        n: N,
    };
    for receipt in [Receipt::Pending, Receipt::Kept(valid())] {
        read_packages(&buyer).await;
        assert_eq!(sdk::receipt(&buyer, &request).unwrap(), receipt);
        assert!(!open.withheld.load(Ordering::SeqCst));
    }
}

/// M P14, X6: a request that the seller refused before its admission has no certificate and no
/// package; its absence withholds nothing.
#[tokio::test]
async fn x6_a_request_refused_before_its_admission_has_no_package() {
    for (status, absent) in ABSENT {
        let seller = seller_answering(move |path, _, _, _| match path {
            "/v1/sandbox/receipt" => (status, absent.into(), None),
            _ => (503, br#"{"error":{"code":"not_ready"}}"#.to_vec(), None),
        })
        .await;
        let (_disk, buyer, open) = qualified(seller).await;
        evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
        let body = json!({"model": MODEL, "messages": []});
        let (n, answer, _) = buyer.request(&open, &body).await;
        assert!(matches!(answer, Answer::Error(503, _)));
        let request = Request { stream: STREAM, n };
        assert_eq!(sdk::receipt(&buyer, &request).unwrap(), Receipt::Pending);
        read_packages(&buyer).await;
        let none = sdk::receipt(&buyer, &request).unwrap();
        assert_eq!(none, Receipt::NotApplicable);
        assert!(!open.withheld.load(Ordering::SeqCst));
    }
}

/// As `reading_from`, with a live qualification of the deal and no earlier package.
async fn qualified(at: (String, [u8; 32])) -> (tempfile::TempDir, Arc<Buyer>, Arc<crate::Open>) {
    let (disk, buyer, open, spki) = reading_from(at).await;
    buyer.protected.packages.lock().unwrap().clear();
    let at = open.at.lock().unwrap().clone();
    let channel = Channel::connect(&at, spki, &Keys::fresh().sign)
        .await
        .unwrap();
    let q = qualification(channel.binding(&STREAM).unwrap());
    *open.route.lock().unwrap() = Some((channel, accepted_with(q, b"evidence")));
    let offer = original_offer(&admitted_fixture(), spki, b"evidence".to_vec());
    *open.protected_offer.lock().unwrap() = Some(offer);
    (disk, buyer, open)
}

/// §2, C1, X6.2: a protected request that the buyer's own view ends, before it goes out, before its
/// answer or within it, is no failure of the seller; a request counts as one failure at most.
#[tokio::test]
async fn c1_a_request_that_the_buyers_own_view_ends_is_no_failure_of_the_seller() {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let event = format!("data: {token}\n\n").into_bytes();
    for (current, sent) in [
        (vec![true, false], 0),
        (vec![true, true, false], 1),
        (vec![true, true, true], 1),
    ] {
        let posts = Arc::new(AtomicUsize::new(0));
        let (seen, event) = (posts.clone(), event.clone());
        let at = seller_with(move |_, _, _, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            (event.clone(), None)
        })
        .await;
        let (_disk, buyer, open) = qualified(at).await;
        let case = format!("{current:?}");
        let answered = current.iter().all(|current| *current);
        evidence::CURRENT.with(|c| *c.borrow_mut() = current.into());
        let body = json!({"model": MODEL, "messages": []});
        let (n, answer, _) = buyer.request(&open, &body).await;
        assert_eq!((n, posts.load(Ordering::SeqCst)), (1, sent), "{case}");
        // X6: only a request that went out has a package.
        let packages = buyer.protected.packages.lock().unwrap().len();
        assert_eq!(packages, sent, "{case}");
        match answer {
            Answer::Tokens(_, rest) if answered => {
                open.withheld.store(true, Ordering::SeqCst);
                assert!(rest.bytes().await.is_err(), "{case}");
            }
            answer => assert!(!answered && matches!(answer, Answer::Nothing), "{case}"),
        }
        assert!(buyer.failures.lock().unwrap().is_empty(), "{case}");
        // Two reports for one request are one failure.
        for n in [n, n] {
            buyer.saw_failure(&open, n);
        }
        assert_eq!(buyer.failures.lock().unwrap().len(), 1, "{case}");
    }
}

/// C8, X6: a protected answer that its caller read to its end has its usage. One whose caller went
/// away is not read on: its connection carries one answer at a time, and its package has the usage.
#[tokio::test]
async fn c8_a_protected_answer_has_its_usage_when_its_caller_read_it() {
    let token = json!({"id":"x","choices":[{"index":0,"delta":{"content":"a"}}]});
    let event = format!("data: {token}\n\ndata: {{\"usage\":{{\"prompt_tokens\":9}}}}\n\n");
    for reads in [true, false] {
        let event = event.clone().into_bytes();
        let seller = seller_with(move |_, _, _, _| (event.clone(), None)).await;
        let (_disk, buyer, open) = qualified(seller).await;
        evidence::CURRENT.with(|c| *c.borrow_mut() = vec![true; 3].into());
        let body = json!({"model": MODEL, "messages": []});
        let (n, answer, _) = buyer.request(&open, &body).await;
        let Answer::Tokens(_, rest) = answer else {
            panic!("no answer")
        };
        if reads {
            rest.bytes().await.unwrap();
        } else {
            drop(rest);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let request = Request { stream: STREAM, n };
        let usage = buyer.usage(&request).unwrap();
        let usage = usage.map(|usage| usage.reported);
        let read = reads.then(|| r#"{"prompt_tokens":9}"#.to_owned());
        assert_eq!(usage, read);
    }
}

#[path = "evidence_rule_tests.rs"]
mod rule_tests;

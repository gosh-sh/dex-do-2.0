//! GOSH Sandbox §2, Security Protocol S3, Market M 3.1: the parent's appraiser over its real reads
//! of the Block Manager, one row a page.
use super::*;
use crate::avm_events::Event as Row;
use crate::daughter_chain::tests::{
    fx, k3, manifest, pinned_wasm, release, snp, vlek_facts, MINER,
};
use crate::state::support::{books, BOOK, MODEL, PARAMETERS, RELEASES, VERIFIER, WALLET};
use std::sync::Mutex;

/// The fault of one of the three reads, on the page after its last row.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    Failed,
    /// A page that names a next one and has no row.
    Incomplete,
}

/// The rows of the K3 events, of the verifier's Init and of its later selections.
#[derive(Default)]
struct Served {
    rows: [Vec<Row>; 3],
    fault: Option<(usize, Fault)>,
}

/// The row of `event` as the Block Manager answers it.
fn node(event: &Row) -> Value {
    let fields = event.fields.iter();
    json!({
        "block_id": event.block_id, "src_dapp_id": event.src_dapp_id,
        "src_account": event.src_account, "tx_hash": event.tx_hash, "lt": event.lt,
        "time": event.time, "seq": event.seq, "kind": event.kind,
        "event_class": event.event_class, "event_name": event.event_name,
        "topics": event.topics,
        "fields": fields.map(|f| json!({"name": f.name, "type": f.kind, "value": f.value}))
            .collect::<Vec<_>>(),
    })
}

/// The state of the verifier: it runs the code that it selected last.
fn state(served: &Served) -> Value {
    use base64::Engine as _;
    let [_, init, selections] = &served.rows;
    let package = |event: &Row| {
        dc::selected_package(&json!(event
            .fields
            .iter()
            .map(|field| (field.name.clone(), json!(field.value)))
            .collect::<BTreeMap<_, _>>()))
    };
    let runs = selections.last().or(init.first()).and_then(package);
    let known = [pinned_wasm().1, [0x6e; 32]];
    let code = known
        .into_iter()
        .find(|code| Some(dc::package(code)) == runs);
    let code = [&[1][..], &code.unwrap_or_default()].concat();
    let mut boc = vec![2, 0, 0, 0];
    boc.extend(snp());
    boc.extend([0; 25]); // storage, no debt, owner nonce, no currencies.
    boc.extend(&code);
    boc.extend(1u32.to_le_bytes());
    boc.extend(&code);
    boc.push(1);
    boc.extend(blake3::hash(&[]).as_bytes());
    boc.push(1);
    boc.extend(0u64.to_le_bytes());
    let boc = base64::engine::general_purpose::STANDARD.encode(boc);
    json!({"boc": boc, "state_timestamp": synthetic_now() * 1000})
}

fn answer(served: &Served, request: &Value) -> Value {
    let (query, vars) = (request["query"].as_str().unwrap(), &request["variables"]);
    let chain = if query.contains("time_to: $until") {
        // This Block Manager has no deployment that published a code.
        json!({"avm_events": {"edges": [], "pageInfo": {"hasPreviousPage": false}}})
    } else if query.contains("blocks(last: 1)") {
        json!({"blocks": {"edges": [{"node": {"gen_utime": synthetic_now()}}]}})
    } else {
        let (read, source) = match vars["name"].as_str() {
            None => (0, k3()),
            Some(dc::ACCOUNT_INIT) => (1, snp()),
            Some(dc::CODE_SELECTED) => (2, snp()),
            Some(name) => panic!("{name}"),
        };
        assert_eq!(vars["dapp"], json!(hex::encode(&source[..32])));
        assert_eq!(vars["account"], json!(hex::encode(&source[32..])));
        let after = vars["after"].as_str().unwrap_or("0");
        let at: usize = after.parse().unwrap();
        let rows = &served.rows[read];
        let fault = served
            .fault
            .filter(|(of, _)| *of == read && at == rows.len());
        if fault == Some((read, Fault::Failed)) {
            return json!({"errors": [{"message": "Request timeout"}]});
        }
        let edges: Vec<Value> = rows[at..]
            .iter()
            .take(1)
            .map(|event| {
                let mut node = node(event);
                node["chain_order"] = json!((at + 1).to_string());
                json!({"node": node})
            })
            .collect();
        // The fault is on a further page.
        let next = at + 1 < rows.len() || served.fault.is_some_and(|(of, _)| of == read);
        let info = json!({"endCursor": (at + edges.len()).to_string(), "hasNextPage": next});
        json!({"avm_events": {"edges": edges, "pageInfo": info}})
    };
    json!({"data": {"blockchain": chain}})
}

fn synthetic_now() -> u64 {
    crate::daughter::tests::synthetic::NOW
}

/// The appraiser as `SandboxStart::build` makes it, over the Block Manager that serves `served`.
async fn appraiser(served: Arc<Mutex<Served>>) -> ChainAppraiser {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let of = served.clone();
    let post = axum::routing::post(move |axum::Json(request): axum::Json<Value>| async move {
        axum::Json(answer(&of.lock().unwrap(), &request))
    });
    let get = axum::routing::get(move || async move { axum::Json(state(&served.lock().unwrap())) });
    let router = axum::Router::new()
        .route("/graphql", post)
        .route("/v2/account", get);
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, router) = (acceptor.clone(), router.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = hyper_util::service::TowerToHyperService::new(router);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    let mut settings = super::tests::start().settings;
    settings.block_managers = vec![format!("https://127.0.0.1:{port}")];
    settings.roots = vec![cert.cert.der().to_vec()];
    let chain = NetworkChain::new(settings, &[], &[]).unwrap();
    let chain = Arc::new(chain);
    let tls = crate::TlsIdentity::generate().unwrap();
    let identities = crate::Identities {
        wallet: WALLET,
        wallet_address: [0x51; 64],
        miner: [0x52; 32],
        tls_spki_sha256: tls.spki_sha256(),
        parameters: PARAMETERS,
        verifier: VERIFIER,
        book: books(&[(MODEL, BOOK)]),
        releases: RELEASES,
        platform: "snp".into(),
    };
    let fees = super::tests::start().fees;
    let seller = crate::Seller::new(identities, fees).unwrap();
    let socket = PathBuf::from("miner.sock");
    let clock = Arc::new(SystemClock);
    let market = SandboxMarket {
        runtime: crate::Runtime::new(seller, socket.clone(), chain.clone(), tls, clock).unwrap(),
        chain,
        release: release(),
        signer: SandboxMarket::signer(socket).unwrap(),
        nitro_verifier_wasms: Vec::new(),
        nitro_selections: Default::default(),
        facts: Default::default(),
    };
    ChainAppraiser {
        market: Arc::new(market),
        verifier_wasm: pinned_wasm().0,
        manifest: manifest(Some(MINER)),
        facts: tokio::sync::Mutex::new([
            Facts::of(k3(), None),
            Facts::of(snp(), Some(dc::ACCOUNT_INIT)),
            Facts::of(snp(), Some(dc::CODE_SELECTED)),
        ]),
    }
}

/// The checkpoint of the selection in force after a new read, if there is an appraiser.
async fn selection(appraiser: &ChainAppraiser) -> Option<sandbox_records::Checkpoint> {
    let appraiser = appraiser.appraiser().await;
    let view = appraiser.view(&[1; 32]);
    let data = [7; 64];
    let evidence = crate::daughter::tests::synthetic::attestation(&data);
    let collateral = [crate::daughter::tests::synthetic::collateral()];
    let daughter = appraiser.appraise(&evidence, &collateral, &data);
    assert_eq!(daughter.is_some(), view.is_some());
    view.map(|view| view.policies[0].selection)
}

/// "Verify complete ordered source selection observations": the appraiser appraises only after a
/// complete read of the K3 events, the verifier's Init and its selections, under the latest of
/// them. A failed or cut read, a later selection of a code that the parent does not open, rows out
/// of their native order and a read without any selection withhold the appraisal and the view.
#[tokio::test]
async fn the_parent_appraises_only_after_a_complete_ordered_read_of_the_selections() {
    let code_hash = pinned_wasm().1;
    let init = fx::account_init(&snp(), &[0x5d; 32], &code_hash);
    let other = fx::code_selected(&snp(), &[0x6d; 32], &[0x6e; 32]);
    let latest = fx::code_selected(&snp(), &[0x7d; 32], &code_hash);
    let at = |event: &Row| dc::checkpoint(event);
    let served = Arc::new(Mutex::new(Served::default()));
    let mut k3_rows = Vec::new();
    for mut event in vlek_facts(&manifest(Some(MINER))) {
        let parts = std::mem::take(&mut event.parts);
        k3_rows.push(event);
        k3_rows.extend(parts);
    }
    served.lock().unwrap().rows = [k3_rows.clone(), vec![init.clone()], Vec::new()];
    let parent = appraiser(served.clone()).await;
    assert_eq!(selection(&parent).await, at(&init));
    for read in 0..3 {
        for fault in [Fault::Failed, Fault::Incomplete] {
            served.lock().unwrap().fault = Some((read, fault));
            assert_eq!(selection(&parent).await, None, "read {read}");
            served.lock().unwrap().fault = None;
            assert_eq!(selection(&parent).await, at(&init), "read {read}");
        }
    }
    served.lock().unwrap().rows[2].push(other.clone());
    assert_eq!(selection(&parent).await, None, "a code that is not opened");
    served.lock().unwrap().rows[2].push(latest.clone());
    assert_eq!(selection(&parent).await, at(&latest));

    for (inits, selections) in [(vec![init], vec![latest, other]), (Vec::new(), Vec::new())] {
        let rows = [k3_rows.clone(), inits, selections];
        let served = Served { rows, fault: None };
        let parent = appraiser(Arc::new(Mutex::new(served))).await;
        assert_eq!(selection(&parent).await, None);
    }
}

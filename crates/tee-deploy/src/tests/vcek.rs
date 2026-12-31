//! Offline acceptance of the fixed-origin, per-attempt SNP VCEK lookup.

#[path = "vcek_target.rs"]
mod vcek_target;

#[path = "vcek_list_bound.rs"]
mod vcek_list_bound;

use super::super::{
    vcek_fixture::{file, Fault, Fixture, Product, Target, NOW as VCEK_NOW},
    vcek_peer::ReplyMode,
};
use super::*;
use tee_miner_verifier::{
    verify_attestation, Collateral, GovernedTcbStatus, ProviderPolicy, SnpKeyType,
    SnpPlatformPolicy, SnpProduct, TcbRule, VerificationContext, VerifyError,
};

struct Case {
    fixture: Fixture,
    fault: Fault,
    reply: ReplyMode,
    list: ReplyMode,
    adjust: fn(&mut DeploymentInputs),
    spki: Option<[u8; 32]>,
    trust_kds: bool,
    pause: Duration,
}

impl Case {
    fn new(product: Product, target: Target) -> Self {
        let fixture = Fixture::new(product, target);
        Self {
            fixture,
            fault: Fault::None,
            reply: ReplyMode::Der(fixture.leaf()),
            list: ReplyMode::Status(404),
            adjust: |_| {},
            spki: None,
            trust_kds: true,

            pause: Duration::from_secs(10),
        }
    }

    fn inputs(&self) -> DeploymentInputs {
        let id = Sha256::digest(IMAGE).into();
        let mut inputs = DeploymentInputs {
            profiles_json: profiles("vpsbg"),
            releases: vec![Release {
                release_id: id,
                image: IMAGE.to_vec(),
            }],
            daughters: vec![],
            policy: self.fixture.policy(id),
            collateral: vec![self.fixture.collateral()],
            module_release_id: [0x71; 32],
            verifier_executables: vec![],
        };
        (self.adjust)(&mut inputs);
        inputs
    }

    fn first_result(&self) -> Result<tee_miner_verifier::VerifiedTee, VerifyError> {
        let input = self.inputs();
        verify_attestation(
            &self
                .fixture
                .evidence([0x5a; 32], self.spki.unwrap_or([0x33; 32]), self.fault),
            &input.collateral[0],
            &input.policy,
            &VerificationContext {
                now_seconds: VCEK_NOW,
                expected_nonce: [0x5a; 32],
            },
        )
    }
}

struct VcekHarness {
    api: Harness,
    kds: Arc<KdsPeer>,
    module: Arc<Deployment>,
    original_inputs: Vec<u8>,
}

impl VcekHarness {
    async fn start(case: Case) -> Self {
        let tls = target_fixture();
        let fixture = case.fixture;
        let fault = case.fault;
        let spki = case.spki.unwrap_or(tls.spki_hash);
        let miner = Peer::https_with_config(tls.server_config(), &tls.root_der, move |request| {
            assert_eq!(request.method, "POST");
            assert_eq!(request.target, "/v1/attest");
            let request: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(request.as_object().unwrap().len(), 1);
            let nonce = decode(request["nonce"].as_str().unwrap());
            Reply::json(
                200,
                serde_json::to_value(fixture.evidence(nonce, spki, fault)).unwrap(),
            )
        })
        .await;
        // Machine 123 stands for every machine the module orders: the first
        // inspection after a stop confirms it, then a new machine runs.
        let stopped = Arc::new(AtomicBool::new(false));
        let console = Peer::https(move |request| {
            assert_eq!(
                request.headers.get("authorization").map(String::as_str),
                Some(format!("Bearer {TOKEN}").as_str())
            );
            let path = request.target.split('?').next().unwrap();
            match (request.method.as_str(), path) {
                ("GET", "/v1/servers/123") => Reply::json(
                    200,
                    server(456, !stopped.swap(false, Ordering::SeqCst), false, "active"),
                ),
                ("POST", "/v1/servers/123/stop") => {
                    assert!(request.body.is_empty());
                    stopped.store(true, Ordering::SeqCst);
                    Reply::json(200, server(456, true, true, "active"))
                }
                _ => Reply::json(404, json!({"error":"unexpected local console request"})),
            }
        })
        .await;
        let transport = Arc::new(HttpFixtureTransport {
            client: miner.client.clone(),
            endpoint: miner.https_url("/v1/attest"),
            seen: Mutex::new(vec![]),
        });
        let attestor = Arc::new(FixtureAttestor::default());
        let input = case.inputs();
        let original_inputs = serde_json::to_vec(&(&input.policy, &input.collateral)).unwrap();
        let kds = Arc::new(KdsPeer::start_with_list(case.reply, case.list).await);
        let mut controls = options(kds.client_for_console_with_trust(&console, case.trust_kds));
        controls.now_seconds = VCEK_NOW;
        controls.poll_interval = case.pause;
        controls.nonces = vec![[0x5a; 32], [0x5b; 32], [0x5c; 32], [0x5d; 32]];
        let module = Deployment::new_for_test(
            input,
            vec![Box::new(crate::tests::console::TestConsole)],
            attestor.clone(),
            transport.clone(),
            Origins::new,
            controls,
        )
        .unwrap();
        let router = module.clone().operator_router();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let operator_task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let api = Harness {
            deployment: module.clone(),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .build()
                .unwrap(),
            endpoint: format!("http://{address}"),
            console,
            miner,
            transport,
            attestor,
            operator_task,
            _kds: kds.clone(),
        };
        Self {
            api,
            kds,
            module,
            original_inputs,
        }
    }

    async fn recheck(&self) -> reqwest::Response {
        self.api
            .post(
                "/v1/recheck",
                &json!({"provider":"vpsbg","machine_id":MACHINE_ID}),
            )
            .await
    }

    fn unchanged_authority(&self) {
        assert_eq!(
            serde_json::to_vec(&(&self.module.policy, &self.module.collateral)).unwrap(),
            self.original_inputs
        );
    }

    fn stops(&self) -> usize {
        self.api
            .console
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.method == "POST" && request.target == "/v1/servers/123/stop")
            .count()
    }

    fn miner_attempts(&self, count: usize) {
        let seen = self.api.transport.seen.lock().unwrap();
        assert_eq!(seen.len(), count);
        assert_eq!(self.api.miner.count(), count);
        for (index, (address, nonce)) in seen.iter().enumerate() {
            assert_eq!(address.ip().to_string(), MACHINE_ADDRESS);
            assert_eq!(*nonce, [0x5a + index as u8; 32]);
        }
    }

    fn lookup(&self, fixture: Fixture, count: usize) {
        self.lookup_target(&fixture.request_target(), count);
    }

    fn lookup_target(&self, expected: &str, count: usize) {
        let seen = self.kds.requests.lock().unwrap();
        let (lists, vceks): (Vec<_>, Vec<_>) = seen
            .iter()
            .partition(|request| request.target.ends_with("/crl"));
        assert_eq!(
            vceks.len(),
            count,
            "one VCEK GET per failed supplied-VCEK verification"
        );
        assert!(vceks.iter().all(|request| request.target == expected));
        // Each lookup that obtained a VCEK asked for the list of the same product once.
        assert!(lists.is_empty() || lists.len() == count);
        let product = expected.split('/').nth(3).unwrap_or_default();
        for request in lists {
            assert_eq!(request.target, format!("/vcek/v1/{product}/crl"));
        }
        for request in seen.iter() {
            assert_eq!(request.method, "GET");
            assert!(request.body.is_empty());
            assert_eq!(
                request.headers.get("host").map(String::as_str),
                Some("kdsintf.amd.com")
            );
            for header in ["authorization", "proxy-authorization", "cookie"] {
                assert!(
                    !request.headers.contains_key(header),
                    "unexpected KDS credential header: {header}"
                );
            }
            let serialized = format!("{} {:?}", request.target, request.headers);
            assert!(!serialized.contains(TOKEN));
            assert!(!serialized.contains(SECOND_TOKEN));
        }
        assert!(self
            .kds
            .server_names
            .lock()
            .unwrap()
            .iter()
            .all(|name| name == "kdsintf.amd.com"));
        self.unchanged_authority();
    }

    /// The exact requests of `count` lookups that obtained a VCEK, in order.
    fn lookups_with_list(&self, fixture: Fixture, count: usize) {
        let list = format!("/vcek/v1/{}/crl", fixture.product.name());
        let expected = [fixture.request_target(), list].join(" ");
        let seen = self.kds.requests.lock().unwrap();
        let seen: Vec<_> = seen.iter().map(|request| &request.target[..]).collect();
        assert_eq!(seen.join(" "), vec![expected; count].join(" "));
    }

    async fn rejected(&self, lookup_count: usize, fixture: Fixture) {
        self.api.activate().await;
        let answer = self.api.deploy().await;
        assert!(matches!(
            &answer.body,
            crate::answer::AnswerBody::Failure {
                step: crate::answer::Step::Certify,
                ..
            }
        ));
        order_failure(answer, "provider_error");
        assert_eq!(self.stops(), 0);
        self.miner_attempts(1);
        self.lookup(fixture, lookup_count);
    }

    /// T §22.4: a recheck of the machine whose lookup failed answers `502 provider_error` with no
    /// DeployCert, hands no answer to the chain and stops nothing.
    async fn refused_recheck(&self, fixture: Fixture) {
        read_view(&self.module, delivered()).await;
        assert_error(self.recheck().await, 502, "provider_error").await;
        assert!(self.module.rechecks.lock().unwrap().is_empty());
        assert_eq!(self.stops(), 0);
        self.miner_attempts(2);
        self.lookup(fixture, 2);
    }

    fn certificate(&self, status: &Value, response: &Value, fixture: Fixture) {
        assert_eq!(response["machine_id"], MACHINE_ID);
        assert_eq!(response["address"], MACHINE_ADDRESS);
        let certificate: crate::certificate::DeployCert =
            serde_json::from_value(response["deploy_cert"].clone()).unwrap();
        let raw = hex::decode(certificate.preimage).unwrap();
        assert_eq!(raw.len(), 156);
        assert_eq!(&raw[..4], b"TDC1");
        let sign = decode::<32>(status["key_manifest"]["sign"].as_str().unwrap());
        assert_eq!(&raw[4..36], &sign);
        assert_eq!(&raw[36..68], &[0x71; 32]);
        assert_eq!(&raw[68..84], b"vpsbg\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(&raw[84..116], &Sha256::digest(MACHINE_ID.as_bytes())[..]);
        assert_eq!(&raw[116..148], &Sha256::digest(fixture.chip())[..]);
        assert_eq!(&raw[148..156], &VCEK_NOW.to_be_bytes());
        VerifyingKey::from_bytes(&sign)
            .unwrap()
            .verify_strict(
                &Sha256::digest(&raw),
                &Signature::from_bytes(&decode::<64>(&certificate.sig)),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn supplied_vcek_success_never_contacts_kds() {
    let case = Case::new(Product::Genoa, Target::Packaged);
    assert!(case.first_result().is_ok());
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    let status = harness.api.activate().await;
    let body = order_success(harness.api.deploy().await);
    harness.certificate(&status, &body, fixture);
    harness.lookup(fixture, 0);
    assert_eq!(harness.kds.connections.load(Ordering::SeqCst), 0);
    assert_eq!(harness.stops(), 0);
    harness.miner_attempts(1);
}

#[tokio::test]
async fn new_chip_and_reported_tcb_deploy_then_recheck_without_shared_cache() {
    for target in [Target::NewChip, Target::NewTcb] {
        let case = Case::new(Product::Genoa, target);
        assert_eq!(
            case.first_result().unwrap_err(),
            VerifyError::InvalidSnpEvidence
        );
        let fixture = case.fixture;
        let harness = VcekHarness::start(case).await;
        let status = harness.api.activate().await;
        let deployed = order_success(harness.api.deploy().await);
        harness.certificate(&status, &deployed, fixture);
        harness.lookup(fixture, 1);
        let (code, rechecked) = response_json(harness.recheck().await).await;
        assert_eq!(code, 200, "{rechecked}");
        harness.certificate(&status, &rechecked, fixture);
        assert_eq!(deployed["image_id"], "456");
        for field in ["deploy_cert", "machine_id", "address"] {
            assert_eq!(deployed[field], rechecked[field]);
        }
        harness.lookup(fixture, 2);
        harness.lookups_with_list(fixture, 2);
        harness.miner_attempts(2);
        assert_eq!(harness.stops(), 0);
    }
}

#[tokio::test]
async fn each_product_uses_its_exact_hwid_and_reported_tcb_url() {
    for product in [Product::Milan, Product::Genoa, Product::Turin] {
        let case = Case::new(product, Target::NewChip);
        let fixture = case.fixture;
        let harness = VcekHarness::start(case).await;
        let status = harness.api.activate().await;
        let body = order_success(harness.api.deploy().await);
        harness.certificate(&status, &body, fixture);
        harness.lookup(fixture, 1);
        harness.lookups_with_list(fixture, 1);
        harness.miner_attempts(1);
        assert_eq!(harness.stops(), 0);
    }
}

/// The packaged rows and collateral of every fixture product, the case's own
/// collateral last.
fn every_product(input: &mut DeploymentInputs) {
    let own = input.policy.snp.platforms[0].product;
    let own_collateral = input.collateral.remove(0);
    for product in [Product::Milan, Product::Genoa, Product::Turin] {
        let fixture = Fixture::new(product, Target::Packaged);
        let policy = fixture.policy(input.releases[0].release_id);
        if policy.snp.platforms[0].product != own {
            input.policy.snp.platforms.extend(policy.snp.platforms);
            input.policy.snp.uki.extend(policy.snp.uki);
            input.collateral.push(fixture.collateral());
        }
    }
    input.collateral.push(own_collateral);
}

/// Proposed technical section 22.4: with the collateral of every product
/// packaged, a report is verified with its own product's collateral, and a new
/// chip is looked up once at its own product's URL.
#[tokio::test]
async fn each_product_is_verified_with_its_own_packaged_collateral() {
    for product in [Product::Milan, Product::Genoa, Product::Turin] {
        for (target, lookups) in [(Target::Packaged, 0), (Target::NewChip, 1)] {
            let mut case = Case::new(product, target);
            case.adjust = every_product;
            let fixture = case.fixture;
            let harness = VcekHarness::start(case).await;
            let status = harness.api.activate().await;
            let body = order_success(harness.api.deploy().await);
            harness.certificate(&status, &body, fixture);
            harness.lookup(fixture, lookups);
            harness.miner_attempts(1);
            assert_eq!(harness.stops(), 0);
        }
    }
}

/// Proposed technical section 22.4: the supplied collateral of a UKI SNP
/// report of version 3 or later is that of its product; a report of version 2,
/// which names no product, has the packaged collateral only when that of a
/// single product is packaged; other evidence, the dstack form included, gets
/// the first packaged collateral.
#[test]
fn the_supplied_collateral_is_that_of_the_reports_product() {
    fn selected(input: &DeploymentInputs, product: Product, fault: Fault) -> Option<usize> {
        let fixture = Fixture::new(product, Target::NewChip);
        let evidence = fixture.evidence([0x5a; 32], [0x33; 32], fault);
        let chosen = crate::snp_vcek::supplied_collateral(&evidence, &input.collateral)?;
        input
            .collateral
            .iter()
            .position(|collateral| std::ptr::eq(collateral, chosen))
    }
    let mut input = Case::new(Product::Turin, Target::Packaged).inputs();
    every_product(&mut input);
    // The collateral of Milan, Genoa and Turin.
    assert_eq!(selected(&input, Product::Milan, Fault::None), Some(0));
    assert_eq!(selected(&input, Product::Genoa, Fault::None), Some(1));
    assert_eq!(selected(&input, Product::Turin, Fault::None), Some(2));
    // Of two packaged collaterals that name the product, the first one is supplied.
    input.collateral.push(input.collateral[1].clone());
    assert_eq!(selected(&input, Product::Genoa, Fault::None), Some(1));
    input.collateral.pop();
    assert_eq!(selected(&input, Product::Genoa, Fault::Version2), None);
    assert_eq!(selected(&input, Product::Genoa, Fault::Dstack), Some(0));
    input.collateral.remove(1);
    assert_eq!(selected(&input, Product::Genoa, Fault::None), None);
    assert_eq!(selected(&input, Product::Turin, Fault::None), Some(1));
    input.collateral.remove(0);
    assert_eq!(selected(&input, Product::Genoa, Fault::Version2), Some(0));
}

/// Proposed technical section 22.4: a report whose product has no packaged
/// VCEK row, or a report of version 2, which carries no CPUID, under a row
/// that allows its version, gets no lookup (a product without packaged
/// collateral, or a report of version 2 that no row allows, is a wrong host).
#[tokio::test]
async fn a_report_without_a_vcek_row_of_its_product_or_a_cpuid_gets_no_lookup() {
    let mut vlek = Case::new(Product::Genoa, Target::NewChip);
    vlek.adjust = |input| {
        every_product(input);
        input.policy.snp.platforms[0].key_type = SnpKeyType::Vlek;
    };
    let mut version_2 = Case::new(Product::Genoa, Target::NewChip);
    version_2.fault = Fault::Version2;
    version_2.adjust = |input| input.policy.snp.platforms[0].allowed_report_versions = vec![2, 3];
    assert_eq!(
        version_2.first_result().unwrap_err(),
        VerifyError::InvalidSnpEvidence
    );
    for case in [vlek, version_2] {
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(0, fixture).await;
    }
}

#[tokio::test]
async fn reported_tcb_fields_are_hints_and_never_replace_policy_checks() {
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.fault = Fault::LowLaunchTcb;
    assert_eq!(
        case.first_result().unwrap_err(),
        VerifyError::InvalidSnpEvidence
    );
    let fixture = case.fixture;
    // LAUNCH_TCB.microcode is 3, below the policy floor of 4, while the URL hint
    // remains REPORTED_TCB.microcode=4. Full verification still refuses it, and
    // the refused floor makes it a wrong host (T §22.2): each machine of
    // the attempt is stopped before its replacement.
    let harness = VcekHarness::start(case).await;
    harness.api.activate().await;
    let job = launch_deploy(&harness);
    observed(&job, || harness.stops() == 1).await;
    job.abort();
    let _ = job.await;
    assert_eq!(harness.stops(), 1);
    harness.miner_attempts(1);
    harness.lookup(fixture, 1);

    let mut case = Case::new(Product::Turin, Target::NewChip);
    case.fault = Fault::ZeroFmc;
    assert_eq!(
        case.first_result().unwrap_err(),
        VerifyError::InvalidSnpEvidence
    );
    let target = case
        .fixture
        .request_target()
        .replace("fmcSPL=5", "fmcSPL=0");
    let harness = VcekHarness::start(case).await;
    harness.api.activate().await;
    order_failure(harness.api.deploy().await, "provider_error");
    harness.lookup_target(&target, 1);
    harness.miner_attempts(1);
    assert_eq!(harness.stops(), 0);
}

#[tokio::test]
async fn exact_der_limit_is_accepted_without_replacing_packaged_issuer_or_policy() {
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    let leaf = file("genoa-vcek-b-16384.der");
    assert_eq!(leaf.len(), 16384);
    case.reply = ReplyMode::Der(leaf);
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    let status = harness.api.activate().await;
    let body = order_success(harness.api.deploy().await);
    harness.certificate(&status, &body, fixture);
    harness.lookup(fixture, 1);
    harness.miner_attempts(1);
}

#[tokio::test]
async fn fetched_vcek_cannot_authorize_a_different_response_tls_key() {
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.spki = Some([0x55; 32]);
    assert_eq!(
        case.first_result().unwrap_err(),
        VerifyError::InvalidSnpEvidence
    );
    let fixture = case.fixture;
    VcekHarness::start(case).await.rejected(1, fixture).await;
}

#[tokio::test]
async fn only_the_initial_snp_error_allows_one_lookup_and_no_recursive_retry() {
    for fault in [Fault::BadSignature, Fault::WrongNonce] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.fault = fault;
        assert_eq!(
            case.first_result().unwrap_err(),
            VerifyError::InvalidSnpEvidence
        );
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(1, fixture).await;
    }
}

#[tokio::test]
async fn other_initial_verifier_errors_do_not_fetch_or_stop() {
    for fault in [
        Fault::WrongNonce,
        Fault::MissingTlsHash,
        Fault::Malformed,
        Fault::OversizedInput,
        Fault::OuterVersion,
    ] {
        let mut case = Case::new(Product::Genoa, Target::Packaged);
        case.fault = fault;
        assert_ne!(
            case.first_result().unwrap_err(),
            VerifyError::InvalidSnpEvidence,
            "{fault:?}"
        );
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(0, fixture).await;
    }
    // A `PolicyRejected` that the image or the launch causes, alone or with a
    // refused host state, or a row that refuses an FMC on one side only, is no
    // wrong host (T §22.2); nor is a provider placement refusal.
    for (adjust, error) in [
        (
            (|input: &mut DeploymentInputs| input.policy.snp.platforms[0].vmpl = 1)
                as fn(&mut DeploymentInputs),
            VerifyError::PolicyRejected,
        ),
        (
            |input| input.policy.snp.platforms[0].guest_policy = Some(0x30000),
            VerifyError::PolicyRejected,
        ),
        (
            |input| {
                input.policy.snp.platforms[0].vmpl = 1;
                input.policy.snp.platforms[0].min_reported_tcb.microcode = 10;
            },
            VerifyError::PolicyRejected,
        ),
        (
            |input| input.policy.snp.platforms[0].min_reported_tcb.fmc = Some(0),
            VerifyError::PolicyRejected,
        ),
        // A malformed TCB policy (two `OutOfDate` rules) refuses the report, but
        // the host's TCB does not cause it.
        (
            |input| {
                grace(input, Some(VCEK_NOW + 1));
                let rule = input.policy.tcb.rules[0].clone();
                input.policy.tcb.rules.push(rule);
            },
            VerifyError::PolicyRejected,
        ),
        (
            |input| {
                input.policy.provider = ProviderPolicy::B {
                    tdx_ppid_sha256: vec![],
                    snp_chip_ids: vec![[0x11; 64]],
                }
            },
            VerifyError::ProviderRejected,
        ),
    ] {
        let mut case = Case::new(Product::Genoa, Target::Packaged);
        case.adjust = adjust;
        assert_eq!(case.first_result().unwrap_err(), error);
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(0, fixture).await;
    }
}

/// T §22.2, wrong host: "A refusal of the report's launch (VMPL, the guest `POLICY`, the signing key
/// type, the masked chip key, a TCB format of another product) is no wrong host, and neither is a
/// row that names an FMC for a product without one or the reverse." The verifier reads the format
/// from the signed report's own product, so only the row can name another one.
#[tokio::test]
async fn a_masked_key_and_a_turin_row_without_fmc_are_no_wrong_host() {
    let mut masked = Case::new(Product::Genoa, Target::Packaged);
    masked.fault = Fault::MaskedFlag;
    let mut row = Case::new(Product::Turin, Target::Packaged);
    row.adjust = |input| input.policy.snp.platforms[0].min_reported_tcb.fmc = None;
    for case in [masked, row] {
        assert_eq!(
            case.first_result().unwrap_err(),
            VerifyError::PolicyRejected
        );
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(0, fixture).await;
    }
}

/// T §22.4: "TDX and VLEK verification keep their existing supplied-collateral paths": TDX evidence
/// that fails its first verification asks AMD for nothing.
#[tokio::test]
async fn tdx_evidence_that_fails_causes_no_lookup() {
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.fault = Fault::Tdx;
    assert!(case.first_result().is_err());
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    harness.rejected(0, fixture).await;
    assert_eq!(harness.kds.connections.load(Ordering::SeqCst), 0);
}

/// T §22.2: the module stops the machine of the wrong host that `job` got, and goes on to order
/// another one for its miner.
async fn stopped_as_a_wrong_host(
    harness: &VcekHarness,
    job: JoinHandle<crate::answer::Answer>,
    case: &str,
) {
    observed(&job, || {
        let requests = harness.api.console.requests.lock().unwrap();
        requests
            .iter()
            .skip_while(|r| r.method != "POST" || r.target != "/v1/servers/123/stop")
            .any(|r| r.method == "GET" && r.target == "/v1/servers/123")
    })
    .await;
    job.abort();
    let _ = job.await;
    assert_eq!(harness.stops(), 1, "{case}");
}

/// T §22.4: the lookup is "followed by one complete verification with the original policy and
/// current validation time": a grace that ends while the lookup runs refuses the host, and one that
/// still holds a second later admits it.
#[tokio::test]
async fn the_verification_after_the_lookup_uses_the_time_after_the_lookup() {
    for (passed, admitted) in [(9, true), (10, false)] {
        crate::tests::CLOCK_STEP.set(0);
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.adjust = |input| grace(input, Some(VCEK_NOW + 10));
        let harness = VcekHarness::start(case).await;
        harness.api.activate().await;
        let job = launch_deploy(&harness);
        observed(&job, || harness.kds.count() > 0).await;
        crate::tests::CLOCK_STEP.set(passed);
        if admitted {
            let answer = order_success(job.await.unwrap());
            let certificate = answer["deploy_cert"]["preimage"].as_str().unwrap();
            let deployed_at = hex::encode((VCEK_NOW + passed).to_be_bytes());
            assert!(certificate.ends_with(&deployed_at));
            assert_eq!(harness.stops(), 0);
        } else {
            stopped_as_a_wrong_host(&harness, job, "a grace that ended").await;
        }
    }
    crate::tests::CLOCK_STEP.set(0);
}

fn turin_policy(input: &mut DeploymentInputs) {
    let turin = Fixture::new(Product::Turin, Target::Packaged);
    input.policy = turin.policy(input.releases[0].release_id);
    input.collateral = vec![turin.collateral()];
}

/// Proposed T §22.2 wrong host, the product test alone: the returned report's
/// CPUID names the product; a product of no packaged row, Venice among them, and
/// a CPUID that the pinned `sev` cannot identify are a wrong host; a report
/// version without CPUID is not decided here.
#[test]
fn wrong_host_product_is_the_report_cpuid_against_the_packaged_rows() {
    let turin = Fixture::new(Product::Turin, Target::Packaged);
    let policy = turin.policy([0x71; 32]);
    for (family, model, version, expected) in [
        (0x1a, 0x02, 5, false),
        (0x19, 0x01, 5, true),
        (0x19, 0x11, 5, true),
        (0x1a, 0x50, 5, true),
        (0x17, 0x00, 5, true),
        (0x19, 0x01, 2, false),
    ] {
        let mut evidence = turin.evidence([0x5a; 32], [0x33; 32], Fault::None);
        let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
        let report = &mut document["platform"]["data"]["report"];
        report[0] = json!(version);
        report[0x188] = json!(family);
        report[0x189] = json!(model);
        evidence.attestation = crate::tests::tls_fixture::messagepack(&document);
        assert_eq!(
            crate::snp_vcek::unadmitted_host(&evidence, &policy, &[turin.collateral()]),
            expected,
            "{family:#x}/{model:#x} v{version}"
        );
    }
}

/// Proposed T §22.2 wrong host by CPU stepping: a packaged row that names a
/// stepping applies only to a report whose `CPUID_STEP` equals it, so a report
/// of a stepping without a row is a wrong host.
#[test]
fn wrong_host_stepping_is_the_report_cpuid_step_against_the_packaged_rows() {
    let turin = Fixture::new(Product::Turin, Target::Packaged);
    let evidence = turin.evidence([0x5a; 32], [0x33; 32], Fault::None);
    for (stepping, expected) in [(None, false), (Some(1), false), (Some(2), true)] {
        let mut policy = turin.policy([0x71; 32]);
        policy.snp.platforms[0].stepping = stepping;
        assert_eq!(
            crate::snp_vcek::unadmitted_host(&evidence, &policy, &[turin.collateral()]),
            expected,
            "{stepping:?}"
        );
    }
}

/// Proposed T §22.2 wrong host before the lookup, by the report version: a
/// report of version 2, which gets no lookup, is a wrong host when no packaged
/// row that applies to it allows its version; a report of version 3 or later
/// keeps its version for the test after its lookup.
#[test]
fn wrong_host_judges_only_the_version_of_a_report_of_version_2_before_the_lookup() {
    let genoa = Fixture::new(Product::Genoa, Target::NewChip);
    for (fault, versions, stepping, expected) in [
        (Fault::Version2, vec![3], None, true),
        (Fault::Version2, vec![2, 3], None, false),
        (Fault::Version2, vec![2, 3], Some(1), true),
        (Fault::None, vec![2], None, false),
    ] {
        let evidence = genoa.evidence([0x5a; 32], [0x33; 32], fault);
        let mut policy = genoa.policy([0x71; 32]);
        policy.snp.platforms[0].allowed_report_versions = versions;
        policy.snp.platforms[0].stepping = stepping;
        assert_eq!(
            crate::snp_vcek::unadmitted_host(&evidence, &policy, &[genoa.collateral()]),
            expected,
            "{fault:?} {stepping:?}"
        );
    }
}

fn genoa(adjust: fn(&mut DeploymentInputs)) -> Case {
    let mut case = Case::new(Product::Genoa, Target::Packaged);
    case.adjust = adjust;
    assert_eq!(
        case.first_result().unwrap_err(),
        VerifyError::PolicyRejected
    );
    case
}

/// The packaged report is `OutOfDate` against this minimum.
fn out_of_date(input: &mut DeploymentInputs) {
    input.policy.snp.platforms[0]
        .up_to_date_tcb
        .as_mut()
        .unwrap()
        .microcode = 10;
}

fn grace(input: &mut DeploymentInputs, valid_until_seconds: Option<u64>) {
    out_of_date(input);
    input.policy.tcb.rules = vec![TcbRule {
        status: GovernedTcbStatus::OutOfDate,
        allowed_advisory_ids: vec![],
        valid_until_seconds,
    }];
}

/// A second row that would admit the host's state, but that the verifier never
/// selects for this report.
fn unselected_row(input: &mut DeploymentInputs, unselect: fn(&mut SnpPlatformPolicy)) {
    let mut row = input.policy.snp.platforms[0].clone();
    unselect(&mut row);
    input.policy.snp.platforms[0].min_reported_tcb.microcode = 10;
    input.policy.snp.platforms.push(row);
}

#[test]
fn an_out_of_date_host_within_its_grace_is_admitted() {
    let mut case = Case::new(Product::Genoa, Target::Packaged);
    case.adjust = |input| grace(input, Some(VCEK_NOW + 1));
    assert_eq!(case.first_result().unwrap().tcb_status, "OutOfDate");
}

/// Proposed T §22.2 wrong host: a report product without a packaged row of a
/// packaged root, its collateral not packaged included, or a CPU stepping
/// without a packaged row (no lookup), or every row of its product and
/// collateral root that admits its launch, the key type included, refuses the
/// host's own state: REPORTED_TCB below the floor (no lookup) or LAUNCH_TCB
/// below it after the lookup, a report version, a required CURRENT_MIT_VECTOR,
/// LAUNCH_MIT_VECTOR or PLATFORM_INFO bit, or `OutOfDate` without a rule,
/// without a grace end or at its end. Deployment stops each such machine after
/// confirmation and replaces it. Recheck stops nothing.
/// The console double serves the same host for every machine.
#[tokio::test]
async fn wrong_host_machines_are_stopped_only_on_deploy() {
    let mut product = Case::new(Product::Milan, Target::NewChip);
    product.adjust = turin_policy;
    let mut stepping = Case::new(Product::Genoa, Target::NewChip);
    stepping.adjust = |input| input.policy.snp.platforms[0].stepping = Some(2);
    let mut launch = Case::new(Product::Genoa, Target::NewChip);
    launch.fault = Fault::LowLaunchTcb;
    // A packaged row of the report's product under another root does not apply:
    // the module selects rows with the collateral's ARK, as the verifier does.
    let mut foreign = Case::new(Product::Milan, Target::NewChip);
    foreign.adjust = |input| {
        turin_policy(input);
        let mut row = input.policy.snp.platforms[0].clone();
        row.product = SnpProduct::Milan;
        row.ark_sha256 = [0x99; 32];
        input.policy.snp.platforms.push(row);
    };
    // The report's product has packaged rows, but its collateral is not
    // packaged while that of the other products is (T §22.4).
    let mut absent = Case::new(Product::Milan, Target::NewChip);
    absent.adjust = |input| {
        every_product(input);
        input.collateral.pop();
    };
    // A report of version 2 carries no CPUID: with the collateral of several
    // products packaged it has no supplied collateral and gets no lookup, so it
    // is judged by the rows of every packaged root and by its version, which
    // none of them allows, in either order of the bundle (T §22.4).
    // With the first packaged collateral, Genoa's here, its outcome depended on
    // that order.
    let mut version_2 = Case::new(Product::Milan, Target::NewChip);
    version_2.fault = Fault::Version2;
    version_2.adjust = |input| {
        every_product(input);
        input.policy.snp.platforms[0].stepping = Some(1);
    };
    let mut version_2_reversed = Case::new(Product::Milan, Target::NewChip);
    version_2_reversed.fault = Fault::Version2;
    version_2_reversed.adjust = |input| {
        every_product(input);
        input.policy.snp.platforms[0].stepping = Some(1);
        input.collateral.reverse();
    };
    let mut version_only = Case::new(Product::Genoa, Target::NewChip);
    version_only.fault = Fault::Version2;
    version_only.adjust = |input| {
        let row = &mut input.policy.snp.platforms[0];
        row.allowed_report_versions = vec![3, 4, 5];
        row.stepping = None;
    };
    let cases = [
        (version_only, 0),
        (product, 0),
        (foreign, 0),
        (absent, 0),
        (stepping, 0),
        (version_2, 0),
        (version_2_reversed, 0),
        (
            genoa(|input| input.policy.snp.platforms[0].min_reported_tcb.microcode = 10),
            0,
        ),
        (launch, 1),
        (
            genoa(|input| input.policy.snp.platforms[0].allowed_report_versions = vec![2]),
            0,
        ),
        (
            genoa(|input| input.policy.snp.platforms[0].allowed_report_versions = vec![4, 5]),
            0,
        ),
        (
            genoa(|input| input.policy.snp.platforms[0].required_current_mit_vector = 1),
            0,
        ),
        (
            genoa(|input| input.policy.snp.platforms[0].required_launch_mit_vector = 2),
            0,
        ),
        (
            genoa(|input| input.policy.snp.platforms[0].required_platform_info = 4),
            0,
        ),
        (genoa(out_of_date), 0),
        (genoa(|input| grace(input, None)), 0),
        (genoa(|input| grace(input, Some(VCEK_NOW))), 0),
        (
            genoa(|input| unselected_row(input, |row| row.key_type = SnpKeyType::Vlek)),
            0,
        ),
        (
            genoa(|input| unselected_row(input, |row| row.ark_sha256 = [0x99; 32])),
            0,
        ),
        (
            genoa(|input| unselected_row(input, |row| row.product = SnpProduct::Milan)),
            0,
        ),
    ];
    for (index, (case, lookups)) in cases.into_iter().enumerate() {
        assert!(case.first_result().is_err(), "case {index}");
        let fixture = case.fixture;
        let harness = VcekHarness::start(case).await;
        harness.api.activate().await;
        let first = harness.api.console.count();
        assert_error(harness.recheck().await, 502, "provider_error").await;
        {
            let requests = harness.api.console.requests.lock().unwrap();
            assert!(requests.len() > first);
            assert!(requests[first..].iter().all(
                |r| r.method == "GET" && r.target.split('?').next() == Some("/v1/servers/123")
            ));
        }
        assert_eq!(harness.stops(), 0);
        let job = launch_deploy(&harness);
        stopped_as_a_wrong_host(&harness, job, &format!("case {index}")).await;
        let requests = harness.api.console.requests.lock().unwrap();
        let stop = requests
            .iter()
            .position(|request| {
                request.method == "POST" && request.target == "/v1/servers/123/stop"
            })
            .unwrap();
        assert!(
            requests[stop + 1..]
                .iter()
                .any(|request| request.method == "GET" && request.target == "/v1/servers/123"),
            "a wrong-host shutdown is confirmed"
        );
        drop(requests);
        harness.lookup(fixture, lookups * 2);
        harness.miner_attempts(2);
    }
}

#[tokio::test]
async fn closed_report_metadata_cannot_select_a_lookup() {
    for fault in [
        Fault::BadVersion,
        Fault::Truncated,
        Fault::Dstack,
        Fault::Vlek,
        Fault::Masked,
        Fault::MaskedFlag,
    ] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.fault = fault;
        assert!(case.first_result().is_err(), "{fault:?}");
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(0, fixture).await;
    }
    let mut case = Case::new(Product::Turin, Target::NewChip);
    case.fault = Fault::TurinTail;
    let fixture = case.fixture;
    VcekHarness::start(case).await.rejected(0, fixture).await;
}

/// Proposed technical section 22.4: the report's product must be the unique
/// VCEK product of the packaged rows that pin the ARK of its supplied
/// collateral; with the collateral of every product packaged the lookup is
/// available, and a Milan row that pins the Genoa ARK still makes it ambiguous.
/// No row with that ARK, also for one product among several, gives no lookup and
/// no wrong host (T §22.2).
#[tokio::test]
async fn product_selection_requires_a_unique_matching_packaged_vcek_pin() {
    for adjust in [
        // No packaged row has the collateral's root: a packaging mismatch, such
        // as an ARK rollover applied to only one of policy and collateral, is
        // no wrong host (T §22.4: no product, no lookup).
        (|input: &mut DeploymentInputs| input.policy.snp.platforms[0].ark_sha256 = [0x77; 32])
            as fn(&mut DeploymentInputs),
        // The same mismatch for the report's product alone, while the rows of
        // the other products carry their packaged roots: the rule holds per
        // product collateral.
        |input| {
            every_product(input);
            input.policy.snp.platforms[0].ark_sha256 = [0x77; 32];
        },
        |input| {
            let mut other = input.policy.snp.platforms[0].clone();
            other.product = SnpProduct::Milan;
            input.policy.snp.platforms.push(other);
        },
        |input| input.policy.snp.platforms[0].key_type = tee_miner_verifier::SnpKeyType::Vlek,
        |input| {
            every_product(input);
            let mut other = input.policy.snp.platforms[0].clone();
            other.product = SnpProduct::Milan;
            input.policy.snp.platforms.push(other);
        },
    ] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.adjust = adjust;
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(0, fixture).await;
    }
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.adjust = |input| {
        input
            .policy
            .snp
            .platforms
            .push(input.policy.snp.platforms[0].clone())
    };
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    let status = harness.api.activate().await;
    let body = order_success(harness.api.deploy().await);
    harness.certificate(&status, &body, fixture);
    harness.lookup(fixture, 1);
}

#[tokio::test]
async fn malformed_wrong_chip_wrong_tcb_and_wrong_issuer_responses_fail_closed() {
    let mut trailing = file("genoa-vcek-b.der");
    trailing.push(0);
    for reply in [
        ReplyMode::Der(vec![]),
        ReplyMode::Der(vec![0x30, 0]),
        ReplyMode::Der(trailing),
        ReplyMode::Der(file("genoa-vcek-a.der")),
        ReplyMode::Der(file("milan-vcek-b.der")),
        ReplyMode::DerStatus(203, file("genoa-vcek-b.der")),
        ReplyMode::DerStatus(404, file("genoa-vcek-b.der")),
        ReplyMode::Status(204),
        ReplyMode::Status(404),
    ] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.reply = reply;
        let fixture = case.fixture;
        let harness = VcekHarness::start(case).await;
        harness.rejected(1, fixture).await;
        harness.refused_recheck(fixture).await;
    }
    // The chip is identical in this pair; only its reported microcode TCB is
    // new, so the packaged old-TCB leaf must still fail after the one GET.
    let mut case = Case::new(Product::Genoa, Target::NewTcb);
    case.reply = ReplyMode::Der(file("genoa-vcek-a.der"));
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    harness.rejected(1, fixture).await;
    harness.refused_recheck(fixture).await;
}

#[tokio::test]
async fn redirect_and_untrusted_kds_tls_never_expand_the_origin() {
    let destination = Peer::http(|_| Reply::json(200, json!({"untrusted":true}))).await;
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.reply = ReplyMode::Redirect(format!("http://{}/vcek", destination.address));
    let fixture = case.fixture;
    VcekHarness::start(case).await.rejected(1, fixture).await;
    assert_eq!(destination.count(), 0);
    // A peer without a trusted certificate is no answer of the KDS: it is asked again and gets no
    // request.
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.trust_kds = false;
    case.pause = Duration::from_millis(500);
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    harness.api.activate().await;
    let job = launch_deploy(&harness);
    observed(&job, || harness.kds.connections.load(Ordering::SeqCst) >= 2).await;
    job.abort();
    harness.lookup(fixture, 0);
    assert_eq!(harness.stops(), 0);
}

/// Technical section 22.4: a KDS that does not answer fails no attempt; the miner is asked again
/// with a fresh challenge, and one lookup follows its evidence.
#[tokio::test]
async fn an_unavailable_kds_is_asked_again() {
    for status in [408, 429, 503] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        let ReplyMode::Der(der) = case.reply.clone() else {
            unreachable!()
        };
        case.reply = ReplyMode::DerAfter(status, der);
        case.pause = Duration::from_secs(1);
        let fixture = case.fixture;
        let harness = VcekHarness::start(case).await;
        let state = harness.api.activate().await;
        let body = order_success(harness.api.deploy().await);
        harness.certificate(&state, &body, fixture);
        // Only the lookup that obtained the VCEK asks for the list.
        let of_list = |target: &str| target.ends_with("/crl");
        let mut seen = std::mem::take(&mut *harness.kds.requests.lock().unwrap());
        assert_eq!(seen.iter().filter(|r| of_list(&r.target)).count(), 1);
        seen.retain(|r| !of_list(&r.target));
        *harness.kds.requests.lock().unwrap() = seen;
        harness.lookup(fixture, 2);
        harness.miner_attempts(2);
        assert_eq!(harness.stops(), 0);
    }
}

#[tokio::test]
async fn expired_or_revoked_packaged_issuers_remain_unusable_after_fetch() {
    for adjust in [
        (|input: &mut DeploymentInputs| {
            let Collateral::Snp(collateral) = &mut input.collateral[0] else {
                unreachable!()
            };
            collateral.intermediate_der = file("genoa-ask-expired.der");
        }) as fn(&mut DeploymentInputs),
        |input| {
            let Collateral::Snp(collateral) = &mut input.collateral[0] else {
                unreachable!()
            };
            collateral.ark_der = file("genoa-ark-expired.der");
            input.policy.snp.platforms[0].ark_sha256 = Sha256::digest(&collateral.ark_der).into();
        },
        |input| {
            let Collateral::Snp(collateral) = &mut input.collateral[0] else {
                unreachable!()
            };
            collateral.crls_der = vec![file("genoa-ark-crl-expired.der")];
        },
        |input| {
            let Collateral::Snp(collateral) = &mut input.collateral[0] else {
                unreachable!()
            };
            collateral.crls_der = vec![file("genoa-ark-crl-revoked.der")];
        },
    ] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.adjust = adjust;
        assert_eq!(
            case.first_result().unwrap_err(),
            VerifyError::InvalidSnpEvidence
        );
        let fixture = case.fixture;
        VcekHarness::start(case).await.rejected(1, fixture).await;
    }
}

fn list_file(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/tee-verifier/fixtures/synthetic-kds-crl")
            .join(name),
    )
    .unwrap()
}

/// The issuer and the VCEK of `synthetic-kds-crl`, packaged with the list `crl`.
fn package_list(input: &mut DeploymentInputs, crl: &str) {
    let Collateral::Snp(collateral) = &mut input.collateral[0] else {
        unreachable!()
    };
    collateral.ark_der = list_file("genoa-ark.der");
    collateral.intermediate_der = list_file("genoa-ask.der");
    collateral.vek_der = list_file("genoa-vcek-a.der");
    collateral.crls_der = vec![list_file(crl)];
    input.policy.snp.platforms[0].ark_sha256 = Sha256::digest(&collateral.ark_der).into();
}

/// Technical section 22.4: a genuine AMD list is current only under the ARK that signed it, from
/// its `thisUpdate` until before its `nextUpdate`, and only with its exact bytes.
#[test]
fn a_genuine_list_is_current_under_its_ark_within_its_dates() {
    const ARK: &[u8] = include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ark_milan.der");
    const ASK: &[u8] = include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/ask_milan.der");
    const CRL: &[u8] =
        include_bytes!("../../../../tests/tee-verifier/fixtures/sev8/amd_milan_2026_10_27.crl.der");
    // 2026-10-27 06:27:15 and 2026-12-09 01:00:00 UTC.
    let (start, end) = (1_793_082_435, 1_796_778_000);
    let current = crate::snp_vcek::crl_is_current;
    assert!(current(ARK, CRL, start) && current(ARK, CRL, end - 1));
    assert!(!current(ARK, CRL, start - 1) && !current(ARK, CRL, end));
    assert!(!current(ASK, CRL, start) && !current(b"", CRL, start));
    assert!(!current(ARK, b"", start) && !current(ARK, &CRL[1..], start));
    let mut changed = CRL.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert!(!current(ARK, &changed, start));
}

/// A lookup under a packaged list that has ended or still holds, and AMD's answer for the list.
fn list_case(target: Target, ended: bool, list: ReplyMode) -> Case {
    let mut case = Case::new(Product::Genoa, target);
    case.adjust = if ended {
        |input| package_list(input, "crl-expired.der")
    } else {
        |input| package_list(input, "crl-current.der")
    };
    case.reply = ReplyMode::Der(list_file(match target {
        Target::NewChip => "genoa-vcek-b.der",
        _ => "genoa-vcek-a.der",
    }));
    case.list = list;
    assert_eq!(
        case.first_result().unwrap_err(),
        VerifyError::InvalidSnpEvidence
    );
    case
}

async fn certified_with_list(case: Case) {
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    let status = harness.api.activate().await;
    let body = order_success(harness.api.deploy().await);
    harness.certificate(&status, &body, fixture);
    harness.lookup(fixture, 1);
    harness.lookups_with_list(fixture, 1);
    harness.miner_attempts(1);
    assert_eq!(harness.stops(), 0);
}

async fn refused_with_list(case: Case) {
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    harness.rejected(1, fixture).await;
    harness.lookups_with_list(fixture, 1);
}

/// Technical section 22.4: after the end of the packaged list the machine is certified with AMD's
/// current one, also when the packaged VCEK is the machine's own.
#[tokio::test]
async fn an_ended_packaged_list_gives_way_to_amds_current_one() {
    for target in [Target::Packaged, Target::NewChip] {
        let list = ReplyMode::Der(list_file("crl-current.der"));
        certified_with_list(list_case(target, true, list)).await;
    }
}

/// Technical section 22.4: a list that the packaged ARK did not sign or that is not valid now, and
/// a list that did not come, leave the packaged one, which decides as without the request.
#[tokio::test]
async fn an_unusable_fetched_list_leaves_the_packaged_one_to_decide() {
    let current = list_file("crl-current.der");
    let mut trailing = current.clone();
    trailing.push(0);
    for list in [
        ReplyMode::Der(list_file("crl-other-key.der")),
        ReplyMode::Der(list_file("crl-other-product.der")),
        ReplyMode::Der(list_file("crl-expired.der")),
        ReplyMode::Der(list_file("crl-not-yet-valid.der")),
        ReplyMode::Der(trailing),
        ReplyMode::Der(current[..current.len() - 1].to_vec()),
        ReplyMode::DerStatus(203, current.clone()),
        ReplyMode::DerStatus(404, current),
        ReplyMode::Der(vec![]),
        ReplyMode::Status(404),
        ReplyMode::Status(503),
        ReplyMode::Redirect("https://kdsintf.amd.com/vcek/v1/Genoa/other".into()),
        ReplyMode::Oversized(tee_miner_verifier::MAX_CRL_BYTES + 1),
    ] {
        certified_with_list(list_case(Target::NewChip, false, list.clone())).await;
        refused_with_list(list_case(Target::NewChip, true, list)).await;
    }
}

/// Technical section 22.4: a current list that revokes the machine's issuer replaces the packaged
/// one, which does not name it, and the machine is refused.
#[tokio::test]
async fn a_revocation_in_the_fetched_list_refuses_the_machine() {
    let list = ReplyMode::Der(list_file("crl-revoked.der"));
    refused_with_list(list_case(Target::NewChip, false, list)).await;
}

fn other_release(input: &mut DeploymentInputs) {
    let mut requested = input.policy.snp.uki[0].clone();
    requested.measurement = [0x44; 48];
    input.policy.snp.uki[0].release_id = [0x77; 32];
    input.policy.snp.uki.push(requested);
}

#[tokio::test]
async fn authenticated_measurement_or_release_mismatch_still_stops_only_on_deploy() {
    for fetched in [false, true] {
        for release in [false, true] {
            let mut case = Case::new(
                Product::Genoa,
                if fetched {
                    Target::NewChip
                } else {
                    Target::Packaged
                },
            );
            if release {
                case.adjust = other_release;
            } else {
                case.fault = Fault::OtherMeasurement;
            }
            let fixture = case.fixture;
            let harness = VcekHarness::start(case).await;
            harness.api.activate().await;
            assert_error(harness.recheck().await, 409, "measurement_mismatch").await;
            assert_eq!(harness.stops(), 0);
            order_failure(harness.api.deploy().await, "measurement_mismatch");
            assert_eq!(harness.stops(), 1);
            let requests = harness.api.console.requests.lock().unwrap();
            let stop = requests
                .iter()
                .position(|request| {
                    request.method == "POST" && request.target == "/v1/servers/123/stop"
                })
                .unwrap();
            assert!(
                requests[stop + 1..]
                    .iter()
                    .any(|request| request.method == "GET" && request.target == "/v1/servers/123"),
                "409 requires a confirmed stop"
            );
            drop(requests);
            harness.lookup(fixture, if fetched { 2 } else { 0 });
            harness.miner_attempts(2);
        }
    }
}

// Keep real I/O runnable under a clock paused at construction. This prevents
// auto-advancing a production deadline while local TLS is still negotiating.
async fn observed<T>(job: &JoinHandle<T>, predicate: impl Fn() -> bool) {
    let limit = std::time::Instant::now() + Duration::from_secs(10);
    while !predicate() {
        assert!(
            !job.is_finished(),
            "request completed before the local KDS boundary was reached"
        );
        assert!(
            std::time::Instant::now() < limit,
            "local KDS boundary was not reached within the real-I/O watchdog"
        );
        tokio::task::yield_now().await;
    }
}

fn launch_deploy(harness: &VcekHarness) -> JoinHandle<crate::answer::Answer> {
    let module = harness.module.clone();
    tokio::spawn(async move { deploy_order(module, "vpsbg").await })
}

/// Technical section 22.7: no time ends a lookup that stays open, and no second one goes out
/// beside it.
#[tokio::test(start_paused = true)]
async fn an_open_lookup_has_no_time_of_its_own_and_no_second_beside_it() {
    for mode in [ReplyMode::HoldHeaders, ReplyMode::HoldBody] {
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        case.reply = mode;
        let (fixture, pause) = (case.fixture, case.pause);
        let harness = VcekHarness::start(case).await;
        harness.api.activate().await;
        let job = launch_deploy(&harness);
        observed(&job, || harness.kds.count() == 1).await;
        for _ in 0..100 {
            tokio::time::advance(pause).await;
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
        }
        assert!(!job.is_finished(), "the lookup has a time of its own");
        job.abort();
        harness.lookup(fixture, 1);
        harness.miner_attempts(1);
        assert_eq!(harness.stops(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn oversize_chunk_is_rejected_without_waiting_for_end_of_body() {
    let mut case = Case::new(Product::Genoa, Target::NewChip);
    case.reply = ReplyMode::Oversized(16_385);
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    harness.api.activate().await;
    let start = tokio::time::Instant::now();
    let job = launch_deploy(&harness);
    observed(&job, || harness.kds.body_sent.load(Ordering::SeqCst)).await;
    observed(&job, || job.is_finished()).await;
    order_failure(job.await.unwrap(), "provider_error");
    assert!(
        tokio::time::Instant::now() - start < Duration::from_secs(1),
        "a length check after complete body collection is too late"
    );
    harness.lookup(fixture, 1);
    harness.miner_attempts(1);
    assert_eq!(harness.stops(), 0);
}

/// Technical section 22.4: a list that does not come waits no longer than the readiness round, and
/// one above the verifier's bound ends at once; the packaged list then decides.
#[tokio::test(start_paused = true)]
async fn a_list_that_does_not_end_is_bounded_and_leaves_the_packaged_one() {
    for (list, held) in [
        (ReplyMode::HoldHeaders, true),
        (ReplyMode::HoldBody, true),
        (
            ReplyMode::Oversized(tee_miner_verifier::MAX_CRL_BYTES + 1),
            false,
        ),
    ] {
        let case = list_case(Target::NewChip, false, list);
        let (fixture, pause) = (case.fixture, case.pause);
        let harness = VcekHarness::start(case).await;
        harness.api.activate().await;
        let job = launch_deploy(&harness);
        if held {
            observed(&job, || harness.kds.count() == 2).await;
            for _ in 0..100 {
                tokio::time::advance(pause).await;
                for _ in 0..10 {
                    tokio::task::yield_now().await;
                }
            }
            assert!(!job.is_finished(), "the list has a time of its own");
            job.abort();
            continue;
        }
        observed(&job, || job.is_finished()).await;
        order_success(job.await.unwrap());
        harness.lookups_with_list(fixture, 1);
        harness.miner_attempts(1);
    }
}

#[tokio::test]
async fn certify_diagnostics_distinguishes_resolver_local_refusal_and_get_failure() {
    for local in [true, false] {
        let (endpoint, records, task) = super::certify_diagnostics::collector().await;
        let mut case = Case::new(Product::Genoa, Target::NewChip);
        if local {
            case.fault = Fault::Masked;
        } else {
            case.reply = ReplyMode::Status(404);
        }
        let harness = VcekHarness::start(case).await;
        *harness.module.diagnostics.write().unwrap() =
            crate::diagnostics::Diagnostics::manual(reqwest::Client::new(), endpoint, true);
        let machine = Machine {
            machine_id: MACHINE_ID.into(),
            address: MACHINE_ADDRESS.into(),
            running: true,
            image_id: None,
            launch_sha256: None,
        };
        assert_eq!(
            harness
                .module
                .certify(
                    "vpsbg",
                    &crate::tests::support::unused_session(),
                    machine,
                    8700,
                    None
                )
                .await
                .unwrap_err()
                .code,
            "provider_error"
        );
        let records = records.lock().unwrap();
        assert_eq!(
            records
                .iter()
                .find(|v| v["stage"] == "verify_initial")
                .unwrap()["result"],
            "invalid_snp_evidence"
        );
        assert_eq!(
            harness.kds.requests.lock().unwrap().len(),
            usize::from(!local)
        );
        let expected = if local {
            "resolver_local_refused"
        } else {
            "resolver_result"
        };
        assert!(records.iter().any(|v| v["stage"] == expected));
        task.abort();
    }
}

/// T §22.2: a Turin row without a stepping beside a Milan row of stepping 1.
#[test]
fn wrong_host_stepping_counts_only_at_the_row_of_the_reports_product() {
    let turin = Fixture::new(Product::Turin, Target::Packaged);
    let milan = Fixture::new(Product::Milan, Target::Packaged);
    let mut policy = turin.policy([0x71; 32]);
    let mut row = milan.policy([0x71; 32]).snp.platforms.remove(0);
    row.stepping = Some(1);
    policy.snp.platforms.push(row);
    let collateral = [turin.collateral(), milan.collateral()];
    for (fixture, stepping, expected) in [
        (turin, 0, false),
        (turin, 1, false),
        (turin, 7, false),
        (milan, 1, false),
        (milan, 2, true),
    ] {
        let mut evidence = fixture.evidence([0x5a; 32], [0x33; 32], Fault::None);
        let mut document: Value = rmp_serde::from_slice(&evidence.attestation).unwrap();
        let report = &mut document["platform"]["data"]["report"];
        report[0] = json!(5);
        report[0x18a] = json!(stepping);
        evidence.attestation = crate::tests::tls_fixture::messagepack(&document);
        assert_eq!(
            crate::snp_vcek::unadmitted_host(&evidence, &policy, &collateral),
            expected,
            "stepping {stepping}"
        );
    }
}

/// T §22.2: a version that the first row refuses and a second one allows is no wrong host.
#[tokio::test]
async fn a_report_version_that_only_a_second_row_allows_is_certified() {
    let first_row_alone = genoa(|input| {
        input.policy.snp.platforms[0].allowed_report_versions = vec![2];
    });
    let mut both = Case::new(Product::Genoa, Target::Packaged);
    both.adjust = |input| {
        let row = input.policy.snp.platforms[0].clone();
        input.policy.snp.platforms[0].allowed_report_versions = vec![2];
        input.policy.snp.platforms.push(row);
    };
    let harness = VcekHarness::start(first_row_alone).await;
    harness.api.activate().await;
    let job = launch_deploy(&harness);
    stopped_as_a_wrong_host(&harness, job, "the first row alone").await;
    let fixture = both.fixture;
    let harness = VcekHarness::start(both).await;
    let status = harness.api.activate().await;
    let deployed = order_success(harness.api.deploy().await);
    harness.certificate(&status, &deployed, fixture);
    assert_eq!(harness.stops(), 0);
}

/// T §22.2: the packaged policy judges the guest and the host the same under a fetched VCEK.
#[tokio::test]
async fn a_fetched_vcek_changes_no_refusal_of_a_guest_policy_or_host_state() {
    type Adjust = fn(&mut DeploymentInputs);
    let cases: [(Adjust, &str); 2] = [
        (
            // The report has 131072.
            |input| input.policy.snp.platforms[0].guest_policy = Some(131_073),
            "provider_error",
        ),
        (
            |input| input.policy.snp.platforms[0].required_platform_info = 1 << 63,
            "policy_rejected",
        ),
    ];
    for (adjust, code) in cases {
        for target in [Target::Packaged, Target::NewChip] {
            let mut case = Case::new(Product::Genoa, target);
            assert!(matches!(target, Target::NewChip) || case.first_result().is_ok());
            case.adjust = adjust;
            let fixture = case.fixture;
            let harness = VcekHarness::start(case).await;
            harness.api.activate().await;
            if code == "policy_rejected" {
                let job = launch_deploy(&harness);
                stopped_as_a_wrong_host(&harness, job, code).await;
            } else {
                order_failure(harness.api.deploy().await, code);
            }
            let attempts = harness.api.miner.count();
            let fetched = matches!(target, Target::NewChip);
            harness.lookup(fixture, if fetched { attempts } else { 0 });
            harness.unchanged_authority();
        }
    }
}

#[tokio::test]
async fn version_two_with_no_stepping_uses_the_packaged_authority_only() {
    let mut case = Case::new(Product::Genoa, Target::Packaged);
    case.fault = Fault::Version2;
    case.adjust = |input| {
        let row = &mut input.policy.snp.platforms[0];
        row.allowed_report_versions = vec![2, 3];
        row.stepping = None;
    };
    let fixture = case.fixture;
    let harness = VcekHarness::start(case).await;
    let status = harness.api.activate().await;
    let result = order_success(harness.api.deploy().await);
    harness.certificate(&status, &result, fixture);
    harness.lookup(fixture, 0);
    assert_eq!(harness.kds.count(), 0);
    assert_eq!(harness.stops(), 0);
}

#[tokio::test]
async fn closed_metadata_and_a_bad_report_cannot_be_rescued_on_recheck() {
    for (fault, lookups) in [(Fault::TurinTail, 0), (Fault::BadSignature, 1)] {
        let mut case = Case::new(Product::Turin, Target::NewChip);
        case.fault = fault;
        let fixture = case.fixture;
        let harness = VcekHarness::start(case).await;
        harness.rejected(lookups, fixture).await;
        read_view(&harness.module, delivered()).await;
        assert_error(harness.recheck().await, 502, "provider_error").await;
        assert!(harness.module.rechecks.lock().unwrap().is_empty());
        assert_eq!(harness.stops(), 0);
        harness.miner_attempts(2);
        harness.lookup(fixture, 2 * lookups);
    }
}

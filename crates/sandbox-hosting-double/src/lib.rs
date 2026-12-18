//! Test-only hosting of GOSH Sandbox daughters for the seller program's Sandbox run
//! (`tee_seller::sandbox_run`): each rental gets the real daughter supervisor
//! (`sandbox_supervisor::lease::Lease`, its envd gateway and its TLS listener) started in this
//! process on a local port, under a certificate of a test CA for the rental's Origin IP.
//!
//! Its doubles are test evidence only, never TEE or hardware evidence: the attestor answers with
//! the synthetic VLEK-signed reports of `tests/sandbox/synthetic_daughter.rs`, and the workload is
//! a local envd double instead of gVisor. This crate is never published and never a dependency of
//! a release build.
#![forbid(unsafe_code)]

use async_trait::async_trait;
use axum::{body::Bytes, http::StatusCode, response::Response, routing::post, Router};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rcgen::{BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair};
use rustls::{
    pki_types::PrivateKeyDer,
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sandbox_records::{
    canon::Origin, crypto::sha256, Artifacts, Assignment, Boot, BootKey, NetworkRelease, Placement,
    Profile, Record, A64,
};
use sandbox_supervisor::{
    chain::{Events, ProvedChain},
    gateway::Gateway,
    lease::{Byop, Chain, Lease, Workload},
    serve::{serve, Transport},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
};
use tee_event_proof::{Event, Inbound};
use tee_seller::daughter_tls::{Tls, TlsExchange};
use tee_seller::sandbox::Outcome;
use tee_seller::sandbox_run::{Connection, Found, Hosting, Placed, Rental};
use tee_seller::stand::StandProofs;
use tokio::task::JoinHandle;

use tee_miner_verifier as verifier;

#[path = "../../../tests/sandbox/synthetic_daughter.rs"]
pub mod synthetic;

/// The daughter's attestor: the synthetic VLEK-signed measured-UKI report that binds the
/// requested REPORT_DATA.
pub struct SyntheticAttestor;

#[async_trait]
impl tee_miner::Attestor for SyntheticAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        Ok(synthetic::attestation(&report_data))
    }
}

/// The lease workload in place of gVisor: started and stopped by the supervisor; its envd double
/// serves only while it runs.
#[derive(Default)]
pub struct LocalWorkload {
    running: AtomicBool,
    starts: AtomicUsize,
}

impl LocalWorkload {
    /// How many times the supervisor started the workload.
    pub fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

impl Workload for LocalWorkload {
    fn start(&self, _requested: &Profile, _byop: Option<&Byop>) -> Result<(), String> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn stop(&self) -> Result<(), String> {
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// One Connect envelope.
fn frame(flags: u8, message: &Value) -> Vec<u8> {
    let body = message.to_string().into_bytes();
    let mut out = vec![flags];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// envd `Process.Start` of the double: runs the requested process with only its requested
/// environment and answers with its start, output and end events.
async fn start(workload: Arc<LocalWorkload>, body: Bytes) -> Response {
    let refuse = |status: StatusCode| {
        Response::builder()
            .status(status)
            .body(axum::body::Body::empty())
            .unwrap_or_default()
    };
    if !workload.running.load(Ordering::SeqCst) {
        return refuse(StatusCode::SERVICE_UNAVAILABLE);
    }
    let Some(request) = body
        .get(5..)
        .and_then(|m| serde_json::from_slice::<Value>(m).ok())
    else {
        return refuse(StatusCode::BAD_REQUEST);
    };
    let process = &request["process"];
    let (Some(cmd), Some(args)) = (process["cmd"].as_str(), process["args"].as_array()) else {
        return refuse(StatusCode::BAD_REQUEST);
    };
    let args: Vec<&str> = args.iter().filter_map(Value::as_str).collect();
    let envs: Vec<(String, String)> = process["envs"]
        .as_object()
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    let Ok(child) = tokio::process::Command::new(cmd)
        .args(args)
        .env_clear()
        .envs(envs)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let pid = child.id().unwrap_or(0);
    let Ok(output) = child.wait_with_output().await else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let code = output.status.code().unwrap_or(-1);
    let mut out = frame(0, &json!({"event": {"start": {"pid": pid}}}));
    if !output.stdout.is_empty() {
        out.extend(frame(
            0,
            &json!({"event": {"data": {"stdout": b64(&output.stdout)}}}),
        ));
    }
    if !output.stderr.is_empty() {
        out.extend(frame(
            0,
            &json!({"event": {"data": {"stderr": b64(&output.stderr)}}}),
        ));
    }
    out.extend(frame(
        0,
        &json!({"event": {"end": {"exitCode": code, "exited": true,
            "status": format!("exit status {code}")}}}),
    ));
    out.extend(frame(2, &json!({})));
    Response::builder()
        .header("content-type", "application/connect+json")
        .body(axum::body::Body::from(out))
        .unwrap_or_default()
}

/// The envd double on a unix socket in its own temporary directory. The socket is named through
/// `/proc/self/fd`, so its path fits `SUN_LEN` whatever the directory's real location.
struct Envd {
    _dir: tempfile::TempDir,
    _handle: std::fs::File,
    socket: PathBuf,
    server: JoinHandle<()>,
}

fn envd(workload: Arc<LocalWorkload>) -> Result<Envd, String> {
    let dir = tempfile::tempdir().map_err(|_| "cannot create the envd directory")?;
    let handle = std::fs::File::open(dir.path()).map_err(|_| "cannot open the envd directory")?;
    let socket = PathBuf::from(format!(
        "/proc/self/fd/{}/envd.sock",
        std::os::fd::AsRawFd::as_raw_fd(&handle)
    ));
    let listener =
        tokio::net::UnixListener::bind(&socket).map_err(|_| "cannot bind the envd socket")?;
    let app = Router::new().route(
        "/process.Process/Start",
        post(move |body: Bytes| start(workload.clone(), body)),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(Envd {
        _dir: dir,
        _handle: handle,
        socket,
        server,
    })
}

/// The supervisor's fixed certificate.
#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// What every daughter of this hosting route is: its release, profile and artifacts, the VLEK
/// `CSP_ID` of its placement, and the direct renter's assignment key (GOSH Sandbox §3).
pub struct Daughters {
    pub release: NetworkRelease,
    pub release_id: [u8; 32],
    pub profile: Profile,
    pub artifacts: Artifacts,
    pub csp_id: Vec<u8>,
    /// X3: the admitted hosting profile digest of its placement.
    pub hosting_profile_sha256: [u8; 32],
    pub assignment_key: SigningKey,
}

/// One started supervisor.
struct Running {
    placed: Placed,
    address: SocketAddr,
    lease: Arc<Lease>,
    workload: Arc<LocalWorkload>,
    server: JoinHandle<()>,
    envd: Envd,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.server.abort();
        self.envd.server.abort();
    }
}

/// The direct VLEK hosting route of the test: `provision` starts one local supervisor per
/// rental, `find` reports it, `clean` stops it and `connect` opens TLS to it, validated for
/// the rental's Origin IP under the test CA.
pub struct SupervisorHosting {
    daughters: Daughters,
    chain: Arc<dyn Chain>,
    ca: (Certificate, KeyPair),
    tls: Tls,
    running: Mutex<BTreeMap<[u8; 32], Running>>,
}

impl SupervisorHosting {
    /// `chain` is the supervisors' verified chain reading.
    pub fn new(daughters: Daughters, chain: Arc<dyn Chain>) -> Result<Self, String> {
        let key = KeyPair::generate().map_err(|_| "cannot generate the CA key")?;
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(|_| "invalid CA parameters")?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = params.self_signed(&key).map_err(|_| "cannot sign the CA")?;
        let tls = Tls::new(&[ca.der().to_vec()])?;
        Ok(Self {
            daughters,
            chain,
            ca: (ca, key),
            tls,
            running: Mutex::default(),
        })
    }

    /// The trust roots that validate every daughter's certificate.
    pub fn roots(&self) -> Vec<Vec<u8>> {
        vec![self.ca.0.der().to_vec()]
    }

    fn running(&self) -> MutexGuard<'_, BTreeMap<[u8; 32], Running>> {
        self.running.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn at(&self, endpoint: &Origin) -> Option<(SocketAddr, Arc<Lease>, Arc<LocalWorkload>)> {
        self.running()
            .values()
            .find(|r| r.placed.endpoint == *endpoint)
            .map(|r| (r.address, r.lease.clone(), r.workload.clone()))
    }

    /// A new TLS connection to the daughter at `endpoint`, validated for its IP.
    pub async fn open(&self, endpoint: &Origin) -> Option<TlsExchange> {
        let (address, ..) = self.at(endpoint)?;
        self.tls.open_at(address, endpoint.0).await.ok()
    }

    /// The supervisor of the daughter at `endpoint`.
    pub fn lease(&self, endpoint: &Origin) -> Option<Arc<Lease>> {
        self.at(endpoint).map(|(_, lease, _)| lease)
    }

    /// The workload of the daughter at `endpoint`.
    pub fn workload(&self, endpoint: &Origin) -> Option<Arc<LocalWorkload>> {
        self.at(endpoint).map(|(.., workload)| workload)
    }

    /// The number of supervisors running.
    pub fn count(&self) -> usize {
        self.running().len()
    }

    /// Starts the supervisor of `rental` with a fresh TLS key whose SPKI its Boot binds.
    async fn start(&self, rental: &Rental, index: usize) -> Result<Running, String> {
        let d = &self.daughters;
        let endpoint = Origin::parse(&format!("https://203.0.113.{}:8700", index + 1))
            .map_err(|_| "invalid endpoint")?;
        let key = KeyPair::generate().map_err(|_| "cannot generate the TLS key")?;
        let placement = Placement::Vlek {
            hosting_profile_sha256: d.hosting_profile_sha256,
            csp_id: d.csp_id.clone(),
            allocation_id: hex::encode(rental.identity).into_bytes(),
        };
        let boot = Boot {
            network: d.release.network,
            placement: placement.clone(),
            daughter_release: d.release_id,
            profile: d.profile,
            tls_spki_sha256: sha256(&key.public_key_der()),
            endpoint,
            key: BootKey::AssignmentPubkey(d.assignment_key.verifying_key().to_bytes()),
        };
        let workload = Arc::new(LocalWorkload::default());
        let lease = Lease::new(
            boot,
            d.profile,
            d.artifacts,
            vec![synthetic::collateral()],
            Arc::new(SyntheticAttestor),
            self.chain.clone(),
            workload.clone(),
        )?;
        let envd = envd(workload.clone())?;
        // The one double serves the root envd's and every user's own envd's operations.
        let gateway = Gateway::new(
            envd.socket.clone(),
            std::array::from_fn(|_| envd.socket.clone()),
            lease.clone(),
        );
        let router = lease.clone().router().fallback_service(gateway.router());
        let leaf = CertificateParams::new(vec![endpoint.0.to_string()])
            .map_err(|_| "invalid certificate parameters")?
            .signed_by(&key, &self.ca.0, &self.ca.1)
            .map_err(|_| "cannot sign the certificate")?;
        let signing = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            key.serialize_der().into(),
        ))
        .map_err(|_| "invalid TLS key")?;
        let certified = Arc::new(CertifiedKey::new(vec![leaf.der().clone()], signing));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "cannot bind the supervisor")?;
        let address = listener.local_addr().map_err(|_| "no local address")?;
        let closed = lease.clone();
        let transport = Transport::new(Arc::new(Fixed(certified)))?;
        let server = tokio::spawn(async move {
            let _ = serve(listener, transport, router, move |c| {
                closed.connection_closed(c)
            })
            .await;
        });
        Ok(Running {
            placed: Placed {
                placement,
                endpoint,
                lineage: None,
            },
            address,
            lease,
            workload,
            server,
            envd,
        })
    }
}

#[async_trait]
impl Hosting for SupervisorHosting {
    async fn find(&self, rental: &Rental) -> Result<Found, String> {
        Ok(match self.running().get(&rental.identity) {
            Some(r) => Found::Placed(Box::new(r.placed.clone())),
            None => Found::None,
        })
    }

    async fn provision(&self, rental: &Rental) -> Outcome {
        let index = {
            let running = self.running();
            if running.contains_key(&rental.identity) {
                return Outcome::Accepted;
            }
            running.len()
        };
        match self.start(rental, index).await {
            Ok(r) => {
                self.running().insert(rental.identity, r);
                Outcome::Accepted
            }
            Err(_) => Outcome::Refused,
        }
    }

    async fn co_sign(&self, placed: &Placed, assignment: &Assignment) -> Option<[u8; 64]> {
        let ours = self.running().values().any(|r| r.placed == *placed);
        ours.then(|| {
            self.daughters
                .assignment_key
                .sign(&assignment.sha256())
                .to_bytes()
        })
    }

    async fn clean(&self, rental: &Rental, _placed: &Placed) -> Result<bool, String> {
        let running = self.running().remove(&rental.identity);
        if let Some(r) = running {
            r.lease.closed().await;
        }
        Ok(true)
    }

    async fn connect(&self, endpoint: &Origin) -> Option<Box<dyn Connection>> {
        let exchange = self.open(endpoint).await?;
        Some(Box::new(exchange))
    }
}

/// The supervisor's proven events on the stand: the event frames and the execution trace the
/// stand bridge gives (`tee_seller::stand::StandProofs`).
pub struct StandEvents(pub StandProofs);

#[async_trait]
impl Events for StandEvents {
    async fn events(
        &self,
        account: &A64,
        name: Option<&str>,
    ) -> Result<Vec<(Event, Inbound)>, String> {
        Ok(self.0.proved(Some(account), name, None).await?.0)
    }
    async fn newest_block_time(&self) -> Result<u64, String> {
        self.0.newest_block_time().await
    }
}

/// The supervisor's verified chain reading on the stand at `endpoint`: `pending_order`,
/// `parent`, `module_lineage` and `delivery` from proven events, as on a network, for the
/// daughter release `daughter_release`. Without `ProvedChain::with_verifier` no current K4
/// selection opens, so new sensitive operations are refused (GOSH Sandbox S3).
pub fn stand_chain(
    release: NetworkRelease,
    daughter_release: [u8; 32],
    endpoint: String,
) -> Result<ProvedChain<StandEvents>, String> {
    Ok(ProvedChain::new(
        release,
        daughter_release,
        StandEvents(StandProofs::new(endpoint)?),
    ))
}

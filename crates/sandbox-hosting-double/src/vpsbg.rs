//! The VPSBG double: its HTTPS API with the requests of the console plugin (`tee_deploy_vpsbg`),
//! and its machines. A machine that starts the daughter UKI runs the supervisor's measured boot
//! (`sandbox_supervisor::bootstrap`) in this process with the NoCloud seed that the API got and
//! with synthetic SNP reports.

use crate::{stand_chain, synthetic, LocalWorkload, Served, StandEvents, Supervisor};
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Bytes},
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use ed25519_dalek::SigningKey;
use rustls::{pki_types::PrivatePkcs8KeyDer, server::NoClientAuth, sign::SingleCertAndKey};
use sandbox_records::{canon::Origin, crypto::sha256, Artifacts, NetworkRelease, Profile};
use sandbox_supervisor::{
    bootstrap,
    image::{self, Machine},
    lease::{Chain, Lease},
    release::Loaded,
    serve::{serve, Transport},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard},
};
use tee_deploy::{HttpsMinerTransport, MinerAttestation, MinerTransport};
use tee_miner::tls::TlsIdentity;
use tee_miner_provider_api::daughter_locator;
use tee_seller::daughter_tls::{Tls, TlsExchange};

/// The daughter's launch artifact, whose SHA-256 is its release id, and the artifacts inside it.
pub const DAUGHTER_UKI: &[u8] = b"MZ\0test-only synthetic daughter UKI";
const LOADED: Loaded<'_> = Loaded {
    rootfs: b"test-only rootfs",
    runsc: b"test-only runsc",
    enforcement: b"test-only enforcement",
};
/// The plan of the module's console profile and the bearer token of its operator.
pub const PLAN: &str = "test-plan";
pub const TOKEN: &str = "synthetic-console-token";
const HOST: &str = "api.vpsbg.eu";

pub fn artifacts() -> Artifacts {
    Artifacts {
        rootfs_sha256: sha256(LOADED.rootfs),
        runsc_sha256: sha256(LOADED.runsc),
        enforcement_sha256: sha256(LOADED.enforcement),
    }
}

/// The machine's attestor: the synthetic VCEK-signed measured-UKI report that binds the
/// requested REPORT_DATA.
struct SyntheticVcek;

#[async_trait]
impl tee_miner::Attestor for SyntheticVcek {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        Ok(synthetic::vcek_attestation(&report_data))
    }
}

/// A started daughter and the module's transport to it, over a relay as in the enclave.
struct Daughter {
    endpoint: Origin,
    supervisor: Supervisor,
    transport: Arc<HttpsMinerTransport>,
    _relay: Served,
}

struct Server {
    hostname: String,
    address: Ipv4Addr,
    os_image: Value,
    /// The NoCloud user data of the last reinstall.
    seed: Option<String>,
    kernel: Option<u64>,
    daughter: Option<Daughter>,
}

struct Image {
    name: String,
    bytes: Bytes,
}

#[derive(Default)]
struct Account {
    /// The last id that the API gave.
    last: u64,
    servers: BTreeMap<u64, Server>,
    images: BTreeMap<u64, Image>,
}

/// What the measured daughter image and its machines hold: the network, the chain endpoint, the
/// size and the SNP and Nitro verifier executables.
pub struct Daughters {
    pub release: NetworkRelease,
    pub endpoint: String,
    pub profile: Profile,
    pub verifier_wasm: Vec<u8>,
    pub nitro_verifier_wasm: Vec<u8>,
}

pub struct Vpsbg {
    daughters: Daughters,
    /// Where the API listens, and its self-signed certificate.
    api: SocketAddr,
    root: reqwest::Certificate,
    account: Mutex<Account>,
}

type Answer = Result<(StatusCode, Value), StatusCode>;

impl Vpsbg {
    /// Starts the API on a local port.
    pub async fn start(daughters: Daughters) -> Result<Arc<Self>, String> {
        let api = rcgen::generate_simple_self_signed([HOST.to_owned()])
            .map_err(|_| "cannot certify the API")?;
        let root =
            reqwest::Certificate::from_der(api.cert.der()).map_err(|_| "invalid API root")?;
        let certificate = rustls::sign::CertifiedKey::from_der(
            vec![api.cert.into()],
            PrivatePkcs8KeyDer::from(api.key_pair.serialize_der()).into(),
            &rustls::crypto::ring::default_provider(),
        )
        .map_err(|_| "invalid API key")?;
        let certificate = Arc::new(SingleCertAndKey::from(certificate));
        let transport = Transport::new(certificate, Arc::new(NoClientAuth))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "cannot bind the API")?;
        let api = listener.local_addr().map_err(|_| "no local address")?;
        let vpsbg = Arc::new(Self {
            daughters,
            api,
            root,
            account: Mutex::default(),
        });
        let router = Router::new().fallback(answer).with_state(vpsbg.clone());
        tokio::spawn(serve(listener, transport, router, |_| {}));
        Ok(vpsbg)
    }

    /// The module's HTTP client: the API's own origin, at this double.
    pub fn client(&self) -> Result<reqwest::Client, String> {
        reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(self.root.clone())
            .https_only(true)
            .tls_info(true)
            .no_proxy()
            .resolve(HOST, self.api)
            .build()
            .map_err(|_| "cannot build the API client".to_owned())
    }

    fn account(&self) -> MutexGuard<'_, Account> {
        self.account.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The number of machines of the account.
    pub fn count(&self) -> usize {
        self.account().servers.len()
    }

    /// What `of` gives of the daughter that runs at `endpoint`.
    fn at<T>(&self, endpoint: &Origin, of: impl FnOnce(&Daughter) -> T) -> Option<T> {
        let account = self.account();
        let mut daughters = account.servers.values().filter_map(|s| s.daughter.as_ref());
        daughters.find(|d| d.endpoint == *endpoint).map(of)
    }

    /// A new TLS connection of the client with `key` to the daughter at `endpoint`.
    pub async fn open(&self, endpoint: &Origin, key: &SigningKey) -> Option<TlsExchange> {
        let address = self.at(endpoint, |d| d.supervisor.address)?;
        Tls::new()
            .ok()?
            .open_at(address, endpoint.0, key)
            .await
            .ok()
    }

    /// The daughter's measured boot on the machine at `address` with the NoCloud `seed`.
    async fn boot(&self, address: Ipv4Addr, seed: &str) -> Result<Daughter, String> {
        let d = &self.daughters;
        let (locator, machine, port) = daughter_locator::parse(seed.as_bytes())?;
        let dir = tempfile::tempdir().map_err(|_| "cannot create the runtime directory")?;
        for (name, value) in [
            (image::R2_LOCATOR, locator.to_vec()),
            (image::PUBLIC_IP, address.to_string().into_bytes()),
            (image::MACHINE_ID, machine.to_string().into_bytes()),
            (image::PORT, port.to_string().into_bytes()),
        ] {
            std::fs::write(dir.path().join(name), value).map_err(|_| "cannot write the seed")?;
        }
        let events = StandEvents(tee_seller::stand::StandEvents::new(d.endpoint.clone())?);
        let observed = Machine {
            vcpu: d.profile.vcpu,
            // The workspace quota is dedicated beside the RAM.
            memory_mib: d.profile.ram_mib + d.profile.disk_mib,
        };
        let inputs = bootstrap::initialize(
            &events,
            (&d.release.network, &d.release.market_package_vector),
            dir.path(),
            dir.path(),
            &observed,
            &LOADED,
            async || {
                serde_json::from_slice(&synthetic::vcek_collateral())
                    .map_err(|_| "invalid synthetic collateral".into())
            },
        )
        .await?;
        let tls = TlsIdentity::new()?;
        let (host, release_id) = (inputs.host, inputs.manifest.release_id);
        let endpoint = host.endpoint;
        let boot = host.boot(inputs.release.network, release_id, tls.spki_sha256());
        let chain = stand_chain(inputs.release, release_id, d.endpoint.clone())?
            .with_verifier(inputs.manifest.platform(), Some(d.verifier_wasm.clone()))
            .with_nitro_verifiers(vec![d.nitro_verifier_wasm.clone()])
            .with_module(inputs.module);
        let chain = Arc::new(chain);
        let workload = Arc::new(LocalWorkload::default());
        let lease = Lease::new(
            boot,
            observed.with_workspace(host.profile.disk_mib),
            inputs.artifacts,
            host.collateral,
            Arc::new(SyntheticVcek),
            chain.clone() as Arc<dyn Chain>,
            workload.clone(),
        )?;
        let known = inputs.known;
        let known = move |key: &[u8; 32]| known.contains(key) || chain.knows_module(key);
        let supervisor = Supervisor::start(&tls, lease, workload, known).await?;
        let daughter = supervisor.address;
        let relay = Served::new(move |listener| async move {
            while let Ok((mut from, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut to) = tokio::net::TcpStream::connect(daughter).await {
                        let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                    }
                });
            }
        })?;
        Ok(Daughter {
            endpoint,
            supervisor,
            transport: Arc::new(HttpsMinerTransport::new(None, Some(&relay.socket))?),
            _relay: relay,
        })
    }

    /// The API's answer to the plugin's request `method` `path`.
    async fn answer(self: &Arc<Self>, method: Method, path: &str, body: Bytes) -> Answer {
        let path: Vec<&str> = path.split('/').skip(2).collect();
        let id = path.get(1).and_then(|id| id.parse::<u64>().ok());
        let value: Value = serde_json::from_slice(&body).unwrap_or_default();
        let ok = |value| Ok((StatusCode::OK, value));
        if let (&Method::DELETE, ["servers", _]) = (&method, path.as_slice()) {
            let server = id.and_then(|id| self.account().servers.remove(&id));
            if let Some(daughter) = server.ok_or(StatusCode::NOT_FOUND)?.daughter {
                daughter.supervisor.lease.closed().await;
            }
            return Ok((StatusCode::NO_CONTENT, Value::Null));
        }
        let mut account = self.account();
        match (method, path.as_slice()) {
            (Method::GET, ["user"]) => ok(json!({"id":1})),
            (Method::GET, ["servers", "plans"]) => {
                ok(json!({"data":[{"key":PLAN,"available":true}]}))
            }
            (Method::GET, ["servers"]) => {
                let servers = account.servers.iter();
                ok(json!({"data":servers.map(|(id, s)| s.shown(*id)).collect::<Vec<_>>()}))
            }
            (Method::POST, ["servers"]) => {
                let hostname = value["name"].as_str().ok_or(StatusCode::BAD_REQUEST)?;
                if value["plan"] != PLAN || value["amd_sev_level"] != 3 {
                    return Err(StatusCode::BAD_REQUEST);
                }
                account.last += 1;
                let id = account.last;
                let host = u8::try_from(id).map_err(|_| StatusCode::CONFLICT)?;
                let server = Server {
                    hostname: hostname.to_owned(),
                    // A public address, as the plugin requires; nothing connects to it.
                    address: Ipv4Addr::new(8, 8, 8, host),
                    os_image: value["image_id"].clone(),
                    seed: None,
                    kernel: None,
                    daughter: None,
                };
                let shown = server.shown(id);
                account.servers.insert(id, server);
                Ok((StatusCode::CREATED, json!({"data":[shown]})))
            }
            (Method::GET, ["measured-boot-images"]) => {
                let used = |id| account.servers.values().any(|s| s.kernel == Some(id));
                let images = account.images.iter();
                let images =
                    images.map(|(id, image)| json!({"id":id,"name":image.name,"in_use":used(*id)}));
                ok(json!({"data":images.collect::<Vec<_>>()}))
            }
            (Method::POST, ["measured-boot-images"]) => {
                let (name, bytes) = uploaded(&body).ok_or(StatusCode::BAD_REQUEST)?;
                account.last += 1;
                let (id, size) = (account.last, bytes.len());
                account.images.insert(id, Image { name, bytes });
                Ok((StatusCode::CREATED, json!({"id":id,"size":size})))
            }
            (Method::DELETE, ["measured-boot-images", _]) => {
                let id = id.ok_or(StatusCode::NOT_FOUND)?;
                if account.servers.values().any(|s| s.kernel == Some(id)) {
                    return Err(StatusCode::CONFLICT);
                }
                account.images.remove(&id).ok_or(StatusCode::NOT_FOUND)?;
                Ok((StatusCode::NO_CONTENT, Value::Null))
            }
            (method, ["servers", _, action @ ..]) => {
                let id = id.ok_or(StatusCode::NOT_FOUND)?;
                let image = value["kernel_image_id"].as_u64();
                let uki = image.and_then(|id| account.images.get(&id));
                let daughter = uki.is_some_and(|image| image.bytes == DAUGHTER_UKI);
                let server = account.servers.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
                match (method, action) {
                    (Method::GET, []) => return ok(server.shown(id)),
                    (Method::POST, ["reinstall"]) if value["image_id"] == server.os_image => {
                        server.seed = value["user_data"].as_str().map(str::to_owned);
                    }
                    (Method::POST, ["measured-boot"]) if daughter => {
                        server.kernel = image;
                        let (address, seed) = (server.address, server.seed.clone());
                        let vpsbg = self.clone();
                        tokio::spawn(async move {
                            let seed = seed.unwrap_or_default();
                            match vpsbg.boot(address, &seed).await {
                                // A machine deleted meanwhile keeps nothing.
                                Ok(started) => {
                                    if let Some(server) = vpsbg.account().servers.get_mut(&id) {
                                        server.daughter = Some(started);
                                    }
                                }
                                Err(error) => println!("the daughter does not start: {error}"),
                            }
                        });
                    }
                    _ => return Err(StatusCode::BAD_REQUEST),
                }
                ok(json!({"id":id}))
            }
            _ => Err(StatusCode::NOT_FOUND),
        }
    }
}

impl Server {
    /// The API's record of the server `id`.
    fn shown(&self, id: u64) -> Value {
        let script = self.seed.as_ref().map_or(json!({"exists":false}), |seed| {
            json!({"exists":true,"type":"cloud_init","bytes":seed.len(),
                "sha256":hex::encode(Sha256::digest(seed))})
        });
        json!({"id":id,"hostname":self.hostname,"status":"active","locked":false,
            "ip_addresses":[{"ip_address":self.address.to_string()}],
            "server_image":{"id":self.os_image},"startup_script":script,
            "state":{"running":true,"amd_sev_level":3,"cloud_init_installing":false,
                "measured_boot":{"kernel_image":self.kernel.map(|id| json!({"id":id}))}}})
    }
}

/// The file name, of which the API keeps the first 20 characters, and the bytes of the one
/// multipart part of an upload.
fn uploaded(body: &Bytes) -> Option<(String, Bytes)> {
    let find = |from: usize, what: &[u8]| {
        let at = body[from..].windows(what.len()).position(|w| w == what)?;
        Some(from + at)
    };
    let line = find(0, b"\r\n")?;
    let name = find(0, b"filename=\"")? + 10;
    let name = std::str::from_utf8(&body[name..find(name, b"\"")?]).ok()?;
    let start = find(0, b"\r\n\r\n")? + 4;
    let end = find(start, &[b"\r\n", &body[..line], b"--"].concat())?;
    Some((name.chars().take(20).collect(), body.slice(start..end)))
}

async fn answer(State(vpsbg): State<Arc<Vpsbg>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bearer = |headers: &HeaderMap| {
        headers
            .get(header::AUTHORIZATION)
            .is_some_and(|value| value.as_bytes() == format!("Bearer {TOKEN}").as_bytes())
    };
    if !bearer(&parts.headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(body) = to_bytes(body, 1 << 20).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    match vpsbg.answer(parts.method, parts.uri.path(), body).await {
        Ok((StatusCode::NO_CONTENT, _)) => StatusCode::NO_CONTENT.into_response(),
        Ok((status, value)) => (status, Json(value)).into_response(),
        Err(status) => status.into_response(),
    }
}

/// The module's transport to the machines: the enclave's HTTPS transport with each daughter's
/// relay. The double starts no miner.
#[async_trait]
impl MinerTransport for Vpsbg {
    async fn attest(&self, _: SocketAddr, _nonce: [u8; 32]) -> Result<MinerAttestation, String> {
        Err("no miner here".to_owned())
    }
    async fn daughter_boot(
        &self,
        address: SocketAddr,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let endpoint = Origin(address.ip(), address.port());
        let transport = self.at(&endpoint, |d| d.transport.clone());
        let transport = transport.ok_or("no daughter at the address")?;
        transport.daughter_boot(address, challenge, key).await
    }
}

use crate::{
    key_mark::{Handoff, KeyMark},
    seal::{Found, Snp, Store},
    Attestor, Miner, Seed,
};
use async_trait::async_trait;
use hyper::service::Service as _;
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};
use tee_miner_provider_api::{state_disk_candidates, Origins};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::Mutex,
    task::JoinSet,
};

#[derive(Default)]
pub struct DstackAttestor {
    lock: Arc<Mutex<()>>,
    #[cfg(test)]
    get_report: Option<Arc<GetDstackReport>>,
}

#[cfg(test)]
type GetDstackReport = dyn Fn([u8; 64]) -> futures_util::future::BoxFuture<'static, Result<Vec<u8>, String>>
    + Send
    + Sync;

#[cfg(test)]
impl DstackAttestor {
    pub(crate) fn new_for_test(
        get_report: impl Fn([u8; 64]) -> futures_util::future::BoxFuture<'static, Result<Vec<u8>, String>>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        Self {
            get_report: Some(Arc::new(get_report)),
            ..Self::default()
        }
    }
}

#[cfg(test)]
type GetReport = dyn Fn([u8; 64]) -> Result<(Vec<u8>, Vec<u8>), String> + Send + Sync;

#[derive(Default)]
pub struct SnpAttestor {
    lock: Arc<Mutex<()>>,
    #[cfg(test)]
    get_report: Option<Arc<GetReport>>,
}

#[cfg(test)]
impl SnpAttestor {
    pub(crate) fn new_for_test(
        get_report: impl Fn([u8; 64]) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    ) -> Self {
        Self::with_host_certificates(move |report_data| Ok((get_report(report_data)?, Vec::new())))
    }

    /// A source whose host also fills the certificate buffer of `SNP_GET_EXT_REPORT`.
    pub(crate) fn with_host_certificates(
        get_report: impl Fn([u8; 64]) -> Result<(Vec<u8>, Vec<u8>), String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            get_report: Some(Arc::new(get_report)),
            ..Self::default()
        }
    }
}

#[async_trait]
impl Attestor for SnpAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        let guard = self.lock.clone().lock_owned().await;
        #[cfg(test)]
        let get_report = self.get_report.clone();
        tokio::task::spawn_blocking(move || {
            // A timed-out request cannot cancel an ioctl. Keep serialization
            // until the blocking call returns, even if its caller has left.
            let _guard = guard;
            #[cfg(test)]
            if let Some(get_report) = get_report {
                let (report, certificates) = get_report(report_data)?;
                return snp_attestation(&report, host_vlek(&report, &certificates), &report_data);
            }
            let (report, certificates) =
                ext_report(report_data).map_err(|_| "snp attestation unavailable".to_owned())?;
            snp_attestation(&report, host_vlek(&report, &certificates), &report_data)
        })
        .await
        .map_err(|_| "snp attestation unavailable".to_owned())?
    }
}

/// §7.1: `SNP_GET_EXT_REPORT` of Linux `uapi/linux/sev-guest.h` at VMPL 0: the report, and the
/// buffer of the host's certificate table, empty when the host returns none. The first request has
/// no buffer; a host with certificates refuses it with `SNP_GUEST_VMM_ERR_INVALID_LEN` and names
/// the length of its table, which the second request has.
fn ext_report(report_data: [u8; 64]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    #[repr(C)]
    struct GuestRequest {
        msg_version: u8,
        req_data: u64,
        resp_data: u64,
        exitinfo2: u64,
    }
    /// `struct snp_ext_report_req`: `struct snp_report_req`, then the certificate buffer.
    #[repr(C)]
    struct ExtReportRequest {
        user_data: [u8; 64],
        vmpl: u32,
        reserved: [u8; 28],
        certs_address: u64,
        certs_len: u32,
    }
    const _: () = assert!(std::mem::size_of::<ExtReportRequest>() == 112);
    // _IOWR('S', 2, struct snp_guest_request_ioctl)
    const SNP_GET_EXT_REPORT: u64 = 0xc020_5302;
    const SNP_GUEST_VMM_ERR_INVALID_LEN: u64 = 1;
    use std::os::fd::AsRawFd;
    let device = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")?;
    let mut certificates = Vec::new();
    loop {
        let mut request = ExtReportRequest {
            user_data: report_data,
            vmpl: 0,
            reserved: [0; 28],
            certs_address: certificates.as_mut_ptr() as u64,
            certs_len: u32::try_from(certificates.len()).map_err(|_| io::ErrorKind::InvalidData)?,
        };
        // `struct snp_report_resp`: the status of `MSG_REPORT_RSP`, the report's size, 24 reserved
        // bytes and the 1184-byte report.
        let mut response = [0u8; 4000];
        let mut call = GuestRequest {
            msg_version: 1,
            req_data: &mut request as *mut ExtReportRequest as u64,
            resp_data: response.as_mut_ptr() as u64,
            exitinfo2: 0,
        };
        if unsafe { libc::ioctl(device.as_raw_fd(), SNP_GET_EXT_REPORT as _, &mut call) } == 0 {
            if response[..4] != [0; 4] {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok((response[0x20..0x20 + 1184].to_vec(), certificates));
        }
        let error = io::Error::last_os_error();
        if !certificates.is_empty()
            || request.certs_len == 0
            || call.exitinfo2 >> 32 != SNP_GUEST_VMM_ERR_INVALID_LEN
        {
            return Err(error);
        }
        certificates = vec![0; request.certs_len as usize];
    }
}

/// §7.1: of a report signed with a VLEK (`SIGNING_KEY = 1`, bits 4:2 of `KEY_INFO` at 0x48), the
/// VLEK certificate in the host's certificate table at the start of `buffer`: 24-byte entries of a
/// GUID, an offset from the table's start and a length, both 32-bit little-endian, up to an entry
/// with a zero GUID. None of another report, or when the table has no VLEK that fits the buffer.
pub(crate) fn host_vlek<'a>(report: &[u8], buffer: &'a [u8]) -> &'a [u8] {
    /// a8074bc2-a25a-483e-aae6-39c045a0b8a1 (the GHCB specification).
    const VLEK: [u8; 16] = [
        0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8,
        0xa1,
    ];
    if report.get(0x48).map(|key_info| (key_info >> 2) & 7) != Some(1) {
        return &[];
    }
    for entry in buffer.as_chunks::<24>().0 {
        if entry[..16] == [0; 16] {
            break;
        }
        if entry[..16] == VLEK {
            let offset = u32::from_le_bytes([entry[16], entry[17], entry[18], entry[19]]) as usize;
            let length = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]) as usize;
            let end = offset.saturating_add(length);
            return buffer.get(offset..end).unwrap_or_default();
        }
    }
    &[]
}

pub(crate) fn snp_attestation(
    report: &[u8],
    vlek: &[u8],
    report_data: &[u8; 64],
) -> Result<Vec<u8>, String> {
    // The frozen v1 MessagePack container uses named maps and numeric byte
    // arrays, not binary strings. Only the array payloads vary: the report,
    // the host's VLEK certificate as the one entry of `cert_chain`, if any,
    // and `report_data`.
    let mut attestation =
        b"\x83\xa7version\x01\xa8platform\x82\xa4kind\xa7sev-snp\xa4data\x83\xa6report".to_vec();
    bytes(&mut attestation, report)?;
    attestation.extend_from_slice(b"\xaacert_chain");
    if vlek.is_empty() {
        attestation.push(0x90);
    } else {
        attestation.push(0x91);
        bytes(&mut attestation, vlek)?;
    }
    attestation.extend_from_slice(
        b"\xa9mr_config\xa2{}\xa5stack\x82\xa4kind\xa3uki\xa4data\x81\xabreport_data",
    );
    bytes(&mut attestation, report_data)?;
    Ok(attestation)
}

/// `bytes` as a MessagePack array 16 of numbers.
fn bytes(attestation: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = u16::try_from(bytes.len()).map_err(|_| "snp attestation unavailable".to_owned())?;
    attestation.push(0xdc);
    attestation.extend_from_slice(&len.to_be_bytes());
    for &byte in bytes {
        if byte >= 0x80 {
            attestation.push(0xcc);
        }
        attestation.push(byte);
    }
    Ok(())
}

pub(crate) fn use_sev_guest(dstack_socket: &Path, sev_guest: &Path) -> Result<bool, String> {
    match (
        dstack_socket
            .try_exists()
            .map_err(|_| "cannot check /var/run/dstack.sock")?,
        sev_guest
            .try_exists()
            .map_err(|_| "cannot check /dev/sev-guest")?,
    ) {
        (true, false) => Ok(false),
        (false, true) => Ok(true),
        (true, true) => Err("both /var/run/dstack.sock and /dev/sev-guest are present".to_owned()),
        (false, false) => {
            Err("neither /var/run/dstack.sock nor /dev/sev-guest is present".to_owned())
        }
    }
}

#[async_trait]
impl Attestor for DstackAttestor {
    async fn attest(&self, report_data: [u8; 64]) -> Result<Vec<u8>, String> {
        let guard = self.lock.clone().lock_owned().await;
        #[cfg(test)]
        let get_report = self.get_report.clone();
        tokio::spawn(async move {
            // Keep the outstanding source call serialized after a request
            // times out or its generation retires. Queued waiters spawn no work.
            let _guard = guard;
            #[cfg(test)]
            if let Some(get_report) = get_report {
                return get_report(report_data).await;
            }
            let client = dstack_sdk::DstackClientV1::new(Some("/var/run/dstack.sock"));
            client
                .attest(report_data.to_vec(), false)
                .await
                .map(|response| response.attestation)
                .map_err(|_| "dstack attestation unavailable".to_owned())
        })
        .await
        .map_err(|_| "dstack attestation unavailable".to_owned())?
    }
}

/// Sections 4 and 18.7: the release holds only the shared OpenAI-compatible
/// adapter; the historical OpenRouter plugin serves the test profile file of
/// test builds.
#[cfg(not(feature = "test-certificates"))]
pub fn plugins() -> Vec<Box<dyn tee_miner_provider_api::ProviderPlugin>> {
    vec![
        Box::new(tee_miner_provider_openai::OpenAiCompatible),
        Box::new(tee_miner_provider_confidential::TinfoilRouter),
    ]
}

pub(crate) fn evidence_profile(
    endpoint: &str,
    model: &str,
    digest: &[u8; 32],
) -> Option<Arc<crate::qualified::AdmittedProfile>> {
    let profile = tee_confidential_verify::release_profile(endpoint, model)?;
    profile
        .matches(endpoint, model, digest)
        .then(|| Arc::new(profile))
}

#[cfg(feature = "test-certificates")]
pub fn plugins() -> Vec<Box<dyn tee_miner_provider_api::ProviderPlugin>> {
    vec![
        Box::new(tee_miner_provider_openai::OpenAiCompatible),
        Box::new(tee_miner_provider_openrouter::OpenRouter),
        Box::new(tee_miner_provider_confidential::TinfoilRouter),
    ]
}

/// Sections 4 and 6, start step 1: the production miner has no static
/// catalogue and starts with no inference provider until the operator grants
/// an endpoint (section 9.4); only a test build reads the test profile file.
#[cfg(not(feature = "test-certificates"))]
pub(crate) async fn launch_profiles() -> Result<Vec<u8>, String> {
    Ok(br#"{"v":1,"profiles":{}}"#.to_vec())
}

#[cfg(feature = "test-certificates")]
pub(crate) async fn launch_profiles() -> Result<Vec<u8>, String> {
    tokio::fs::read("/etc/tee-miner/profiles.json")
        .await
        .map_err(|_| "cannot read profiles".to_owned())
}

/// Technical section 16, items 2 and 10: a panic prints only its status, to stdout. The default
/// hook includes the panic payload, which may contain plugin data.
pub fn hide_panic_payloads() {
    std::panic::set_hook(Box::new(|_| println!("tee-miner: status=500")));
}

pub fn start(run: impl std::future::Future<Output = Result<(), String>>) -> Result<(), String> {
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .map_err(|_| "cannot start runtime".to_owned())?;
    let result = runtime.block_on(run);
    runtime.shutdown_background();
    result
}

pub fn arguments(args: impl IntoIterator<Item = String>) -> Result<(Vec<String>, u16), String> {
    let mut args = args.into_iter();
    let mut tools = Vec::new();
    let mut port = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--tool" => tools.push(args.next().ok_or("expected tool id")?),
            "--port" if port.is_none() => {
                let text = args.next().ok_or("expected port")?;
                port = Some(text.parse().map_err(|_| "invalid port")?);
            }
            _ => return Err("expected --tool <id> or one --port <port>".to_owned()),
        }
    }
    if tools.is_empty() {
        return Err("expected --tool <id>".to_owned());
    }
    // T §3.4: a machine without launch data has its operator API on TCP 8700.
    Ok((tools, port.unwrap_or(8700)))
}

/// T §3.4: the listener on `port` for every configured address family. A system without IPv6 has
/// the IPv4 one alone.
async fn bind_every_family(port: u16) -> io::Result<TcpListener> {
    match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).await {
        Err(error) if error.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await
        }
        bound => bound,
    }
}

pub async fn run(tools: Vec<String>, port: u16) -> Result<(), String> {
    let snp = use_sev_guest(
        Path::new("/var/run/dstack.sock"),
        Path::new("/dev/sev-guest"),
    )?;
    let source = SnpAttestor::default();
    let chip = Snp(source.lock.clone());
    let attestor: Arc<dyn Attestor> = if snp {
        Arc::new(source)
    } else {
        Arc::new(DstackAttestor::default())
    };
    let profiles = launch_profiles().await?;
    // Checks the profiles at once (section 6, start step 1); the keys come
    // with the first body of section 10.13 (section 6.1, key mark).
    Miner::check(&profiles, tools.clone(), plugins())?;
    // The approved NetworkRelease release input of a sandbox parent (GOSH Sandbox
    // Interfaces §3); an image without it signs no sandbox record (`503 not_ready`).
    let network_release = match tokio::fs::read("/etc/tee-miner/network-release.json").await {
        Ok(bytes) => Some(
            <sandbox_records::NetworkRelease as sandbox_records::Record>::from_canonical(&bytes)
                .map_err(|_| "invalid network release")?,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("cannot read network release".into()),
    };
    let tools_for_keys = tools.clone();
    let policy = crate::handoff::Policy::compiled()?;
    // Sections 3.5 and 6.1, Start; TDX does not seal.
    let found = if snp {
        let disks: Vec<_> = state_disk_candidates(Path::new("/sys/block"))
            .unwrap_or_default()
            .into_iter()
            .map(|name| Path::new("/dev").join(name))
            .collect();
        let start = move || Store::start(&disks, Arc::new(chip));
        tokio::task::spawn_blocking(start).await.unwrap_or_default()
    } else {
        Found::default()
    };
    let (key_mark, failed) = KeyMark::new(found, move |seed| {
        let seed = Seed {
            policy: policy.clone(),
            ..seed
        };
        let miner = Miner::build(
            &profiles,
            tools_for_keys.clone(),
            plugins(),
            attestor.clone(),
            Origins::new,
            seed,
        )?;
        if let Some(network_release) = &network_release {
            miner.set_network_release(*network_release);
        }
        Ok(miner)
    });
    // Bound before any tool socket exists, so a seller tool cannot take the
    // port; HTTPS is served on it only once the first keys exist.
    let operator = bind_every_family(port)
        .await
        .map_err(|_| "cannot bind operator API")?;
    let mut sockets = Vec::new();
    for tool in tools {
        let path = format!("/run/miner/{tool}/miner.sock");
        match tokio::fs::remove_file(&path).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot remove old tool socket".to_owned()),
        }
        let listener =
            UnixListener::bind(Path::new(&path)).map_err(|_| "cannot bind tool socket")?;
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .await
            .map_err(|_| "cannot set tool socket permissions")?;
        sockets.push((tool, listener));
    }
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "cannot register SIGTERM")?;
    let (stop, _) = tokio::sync::watch::channel(false);
    let mut servers = JoinSet::<Result<(), String>>::new();
    for (tool, listener) in sockets {
        let router = key_mark.clone().tool_router(&tool);
        servers.spawn(serve_tools(listener, router));
    }
    serve_until(sigterm.recv(), key_mark, failed, operator, stop, servers).await
}

pub(crate) async fn serve_tools(
    mut listener: UnixListener,
    router: axum::Router,
) -> Result<(), String> {
    // Like axum::serve, listener acceptance retries transient failures and
    // dropping this server starts graceful shutdown of its connections.
    let (close, _) = tokio::sync::watch::channel(());
    loop {
        let (stream, _) = axum::serve::Listener::accept(&mut listener).await;
        let mut closed = close.subscribe();
        let router = hyper_util::service::TowerToHyperService::new(router.clone());
        tokio::spawn(async move {
            // X6.2: dropped at the end of this connection.
            let (_open, ended) = tokio::sync::watch::channel(());
            let service = hyper::service::service_fn(
                move |mut request: hyper::Request<hyper::body::Incoming>| {
                    request
                        .extensions_mut()
                        .insert(crate::ToolConnection(ended.clone()));
                    Handoff::new(router.call(request))
                },
            );
            let builder =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
            let connection = builder
                .serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(stream), service);
            tokio::pin!(connection);
            tokio::select! {
                _ = &mut connection => {}
                _ = closed.changed() => {
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
}

/// Serves the operator API once the first keys exist, until `terminate` (SIGTERM), a
/// finished handoff (section 6.2) or the end of a server, which is an error. Technical section 6,
/// "Stop on SIGTERM": stop accepting, abort the unfinished requests to the provider (they are not
/// certified) and exit with code 0.
pub(crate) async fn serve_until(
    terminate: impl std::future::Future,
    key_mark: Arc<KeyMark>,
    mut failed: tokio::sync::mpsc::UnboundedReceiver<String>,
    operator: TcpListener,
    stop: tokio::sync::watch::Sender<bool>,
    mut servers: JoinSet<Result<(), String>>,
) -> Result<(), String> {
    tokio::pin!(terminate);
    let mut operator = Some(operator);
    let result = async {
        loop {
            tokio::select! {
                _ = &mut terminate => return Ok(()),
                _ = key_mark.exited() => return Ok(()),
                _ = servers.join_next() => return Err("API server stopped".to_owned()),
                error = failed.recv() => return Err(error.unwrap_or_else(|| "key mark stopped".to_owned())),
                ready = key_mark.wait_ready(), if operator.is_some() => {
                    ready?;
                    if let Some(operator) = operator.take() {
                        servers.spawn(crate::tls::serve(operator, key_mark.clone().operator_router(), key_mark.clone(), stop.subscribe()));
                    }
                }
            }
        }
    }.await;
    stop.send_replace(true);
    key_mark.shutdown();
    servers.abort_all();
    while servers.join_next().await.is_some() {}
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T §3.4: the HTTPS listener serves every configured address family.
    #[tokio::test]
    async fn t3_4_the_listener_serves_ipv4_and_ipv6() {
        let listener = bind_every_family(0).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for local in ["127.0.0.1", "::1"] {
            tokio::net::TcpStream::connect((local, port)).await.unwrap();
        }
    }

    /// T §17: a seller program's socket has none of the 30 s bounds of the operator API: a head, a
    /// body and the taking of an answer may each pause longer and still end normally.
    #[tokio::test(start_paused = true)]
    async fn t17_a_tool_socket_has_no_time_bound_of_its_own() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        const LENGTH: usize = 8 << 20;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tool.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handler = |body: axum::body::Bytes| async move {
            assert_eq!(body, "xy");
            vec![b'a'; LENGTH]
        };
        let router = axum::Router::new().route("/", axum::routing::post(handler));
        let serving = tokio::spawn(serve_tools(listener, router));
        let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
        for part in [
            "POST / HTTP/1.1\r\nHost: miner\r\nConnection: close\r\n",
            "Content-Length: 2\r\n\r\nx",
            "y",
        ] {
            client.write_all(part.as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(90)).await;
        }
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let head = answer.windows(4).position(|part| part == b"\r\n\r\n");
        assert_eq!(answer.len() - head.unwrap() - 4, LENGTH);
        serving.abort();
    }
}

use crate::{
    key_mark::{Handoff, KeyMark},
    seal::{Found, Snp, Store},
    Attestor, Miner, Seed,
};
use async_trait::async_trait;
use hyper::service::Service as _;
use std::{io, os::unix::fs::PermissionsExt, path::Path, sync::Arc};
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
        .then(|| Arc::new(profile.clone()))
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

pub fn arguments(
    args: impl IntoIterator<Item = String>,
) -> Result<(Vec<String>, Option<std::net::IpAddr>), String> {
    let mut args = args.into_iter();
    let mut tools = Vec::new();
    let mut tls_ip = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--tool" => tools.push(args.next().ok_or("expected tool id")?),
            "--tls-ip" if tls_ip.is_none() => {
                tls_ip = Some(
                    args.next()
                        .ok_or("expected TLS IP")?
                        .parse()
                        .map_err(|_| "invalid literal TLS IP")?,
                );
            }
            _ => return Err("expected --tool <id> or one --tls-ip <literal-IP>".to_owned()),
        }
    }
    if tools.is_empty() {
        return Err("expected --tool <id>".to_owned());
    }
    Ok((tools, tls_ip))
}

pub(crate) struct PreparedRuntime {
    pub(crate) public_ip: std::net::IpAddr,
    pub(crate) inherited_http01: Option<std::net::TcpListener>,
}

// This must be the first descriptor operation before Tokio or client setup.
fn original_http01() -> Result<Option<std::net::TcpListener>, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let flags = unsafe { libc::fcntl(3, libc::F_GETFD) };
    if flags < 0 {
        if io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
            return Ok(None);
        }
        return Err("cannot inspect inherited HTTP-01 descriptor".to_owned());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(3) };
    for (option, expected) in [
        (libc::SO_TYPE, libc::SOCK_STREAM),
        (libc::SO_ACCEPTCONN, 1),
        (libc::SO_PROTOCOL, libc::IPPROTO_TCP),
    ] {
        let mut value: libc::c_int = 0;
        let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&mut value as *mut libc::c_int).cast(),
                &mut size,
            )
        } < 0
            || size as usize != std::mem::size_of_val(&value)
            || value != expected
        {
            return Err("inherited HTTP-01 descriptor is not a listening TCP socket".to_owned());
        }
    }
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err("cannot protect inherited HTTP-01 descriptor".to_owned());
    }
    let listener = std::net::TcpListener::from(fd);
    if listener
        .local_addr()
        .map_err(|_| "invalid inherited HTTP-01 address")?
        .port()
        != 80
    {
        return Err("inherited HTTP-01 listener must use port 80".to_owned());
    }
    Ok(Some(listener))
}

fn configured_addresses() -> Result<Vec<std::net::IpAddr>, String> {
    let mut first = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut first) } < 0 {
        return Err("cannot enumerate configured addresses".to_owned());
    }
    struct Interfaces(*mut libc::ifaddrs);
    impl Drop for Interfaces {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
    let _interfaces = Interfaces(first);
    let mut at = first;
    let mut result = Vec::new();
    while !at.is_null() {
        let interface = unsafe { &*at };
        if !interface.ifa_addr.is_null() && interface.ifa_flags & libc::IFF_UP as u32 != 0 {
            match unsafe { (*interface.ifa_addr).sa_family as libc::c_int } {
                libc::AF_INET => {
                    let address = unsafe { &*interface.ifa_addr.cast::<libc::sockaddr_in>() };
                    result.push(
                        std::net::Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into(),
                    );
                }
                libc::AF_INET6 => {
                    let address = unsafe { &*interface.ifa_addr.cast::<libc::sockaddr_in6>() };
                    result.push(std::net::Ipv6Addr::from(address.sin6_addr.s6_addr).into());
                }
                _ => {}
            }
        }
        at = interface.ifa_next;
    }
    Ok(result)
}

pub(crate) fn prepare_runtime(tls_ip: Option<std::net::IpAddr>) -> Result<PreparedRuntime, String> {
    let inherited_http01 = original_http01()?;
    let public_ip = match tls_ip {
        Some(ip) => tee_miner_provider_api::select_public_ip([ip]),
        None => tee_miner_provider_api::select_public_ip(configured_addresses()?),
    }
    .ok_or("no usable public TLS IP")?;
    if let Some(listener) = &inherited_http01 {
        if listener
            .local_addr()
            .map_err(|_| "invalid inherited HTTP-01 address")?
            .is_ipv6()
            != public_ip.is_ipv6()
        {
            return Err("inherited HTTP-01 listener address family mismatch".to_owned());
        }
    }
    Ok(PreparedRuntime {
        public_ip,
        inherited_http01,
    })
}

// Evaluation of run(...) precedes start(...), which constructs Tokio.
pub fn run(
    tools: Vec<String>,
    tls_ip: Option<std::net::IpAddr>,
) -> impl std::future::Future<Output = Result<(), String>> {
    let prepared = prepare_runtime(tls_ip);
    async move { run_prepared(tools, prepared?).await }
}

fn bind_address(ip: std::net::IpAddr, port: u16) -> std::net::SocketAddr {
    let wildcard = if ip.is_ipv4() {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    };
    std::net::SocketAddr::new(wildcard, port)
}

async fn run_prepared(tools: Vec<String>, prepared: PreparedRuntime) -> Result<(), String> {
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
    let challenges = crate::acme::ChallengeState::new();
    let public_ip = prepared.public_ip;
    #[cfg(not(feature = "test-certificates"))]
    let acme_challenges = challenges.clone();
    let tools_for_keys = tools.clone();
    let policy = crate::handoff::Policy::compiled()?;
    // Sections 3.5 and 6.1, Start; TDX does not seal.
    let found = if snp {
        let disks: Vec<_> = state_disk_candidates(Path::new("/sys/block"), Path::new("/dev"))
            .unwrap_or_default()
            .into_iter()
            .map(|name| Path::new("/dev").join(name))
            .collect();
        let start = move || Store::start(&disks, Arc::new(chip));
        tokio::task::spawn_blocking(start).await.unwrap_or_default()
    } else {
        Found::default()
    };
    let (key_mark, failed) = KeyMark::new(found, move |seed, stop| {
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
        let identity = miner.tls_identity();
        let certificates = Arc::new(crate::tls::CertificateState::new(identity.clone()));
        // A test build signs its certificate at once and uses no ACME
        // (technical section 8.1, "Test builds").
        #[cfg(feature = "test-certificates")]
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> = {
            certificates.install(
                crate::test_ca::issue(&identity, public_ip, std::time::SystemTime::now())?,
                public_ip,
            )?;
            let mut stop = stop;
            Box::pin(async move {
                let _ = stop.wait_for(|stopped| *stopped).await;
                Ok(())
            })
        };
        #[cfg(not(feature = "test-certificates"))]
        let maintain: futures_util::future::BoxFuture<'static, Result<(), String>> =
            Box::pin(crate::acme::maintain(
                crate::acme::AcmeClient::new(miner.acme_key.clone())?,
                public_ip,
                identity,
                certificates.clone(),
                acme_challenges.clone(),
                stop,
            ));
        Ok((miner, certificates, maintain))
    });
    let http01 = match prepared.inherited_http01 {
        Some(listener) => {
            listener
                .set_nonblocking(true)
                .map_err(|_| "cannot configure inherited HTTP-01 listener")?;
            TcpListener::from_std(listener).map_err(|_| "cannot adopt HTTP-01 listener")?
        }
        None => TcpListener::bind(bind_address(prepared.public_ip, 80))
            .await
            .map_err(|_| "cannot bind HTTP-01 listener")?,
    };
    // Bound before any tool socket exists, so a seller tool cannot take the
    // port; HTTPS is served on it only once a certificate is installed.
    let operator = TcpListener::bind(bind_address(prepared.public_ip, 8700))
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
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let mut servers = JoinSet::<Result<(), String>>::new();
    servers.spawn(crate::tls::serve_http(
        http01,
        challenges.clone().router(),
        receiver.clone(),
    ));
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
            let service = hyper::service::service_fn(
                move |request: hyper::Request<hyper::body::Incoming>| {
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

/// Serves the operator API once a certificate is installed, until `terminate` (SIGTERM), a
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

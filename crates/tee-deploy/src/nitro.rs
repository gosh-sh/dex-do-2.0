//! The AWS Nitro Enclave transport (technical section 22). The enclave has no
//! network: the operator API listens on vsock, and each outbound connection
//! leaves through an in-process relay to the parent instance, which resolves
//! the destination name and carries the module's TLS bytes. The parent and
//! the vsock path are untrusted byte transports.

use crate::{HttpsMinerTransport, MinerAttestation, MinerTransport};
use async_trait::async_trait;
use avm_network_client::Connection;
use axum::serve::Listener;
use ed25519_dalek::SigningKey;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tee_miner_provider_api::{room::Room, select_public_ip, Origins, Profile, Watch};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener},
    sync::Semaphore,
    task::JoinHandle,
};
use tokio_vsock::{VsockAddr, VsockListener, VsockStream, VMADDR_CID_ANY};

/// The operator API port: vsock inside the enclave, TCP on the parent.
pub const API_PORT: u16 = 8700;
/// The parent's vsock port for the module's outbound connections.
pub const EGRESS_PORT: u32 = 8701;
/// The parent instance's vsock CID in AWS Nitro Enclaves.
const PARENT_CID: u32 = 3;
/// A destination line holds `host:port` with a DNS name of at most 253 bytes.
const MAX_DESTINATION: usize = 253 + 1 + 5;
/// Relay sockets live on the enclave's tmpfs.
const RELAY_DIRECTORY: &str = "/run/tee-deploy";

/// The buffer of one direction of a relay, as that of `tokio::io::copy`.
const BUFFER: usize = 8 * 1024;

/// A vsock endpoint; tests substitute a local TCP address.
#[derive(Clone, Copy)]
pub(crate) enum Endpoint {
    Vsock(VsockAddr),
    #[cfg(test)]
    Tcp(SocketAddr),
}

impl Endpoint {
    /// Connects, writes `preface`, then carries bytes both ways until either
    /// side ends. `module`: as in `splice`.
    async fn carry(
        self,
        local: impl AsyncRead + AsyncWrite + Unpin,
        preface: Vec<u8>,
        module: bool,
    ) {
        match self {
            Self::Vsock(address) => {
                if let Ok(remote) = VsockStream::connect(address).await {
                    splice(local, remote, &preface, module).await;
                }
            }
            #[cfg(test)]
            Self::Tcp(address) => {
                if let Ok(remote) = TcpStream::connect(address).await {
                    splice(local, remote, &preface, module).await;
                }
            }
        }
    }
}

/// Writes `preface` to `remote`, then carries bytes both ways. When either
/// direction ends, both streams close, so a peer that keeps its side open
/// cannot hold the connection after the other side has closed. When `local` is
/// the `module`'s own client, an answer sent before the whole request was read
/// still reaches it: a refused write waits for the rest of the answer, and the
/// client closes after its end.
pub(crate) async fn splice(
    local: impl AsyncRead + AsyncWrite + Unpin,
    mut remote: impl AsyncRead + AsyncWrite + Unpin,
    preface: &[u8],
    module: bool,
) {
    if remote.write_all(preface).await.is_err() {
        return;
    }
    let (mut local_read, mut local_write) = tokio::io::split(local);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote);
    let send = async {
        let mut buffer = vec![0; BUFFER];
        while let Ok(length @ 1..) = local_read.read(&mut buffer).await {
            if remote_write.write_all(&buffer[..length]).await.is_err() {
                if module {
                    std::future::pending::<()>().await;
                }
                return;
            }
        }
    };
    tokio::select! {
        () = send => return,
        _ = tokio::io::copy(&mut remote_read, &mut local_write) => {}
    }
    if module {
        drop((remote_read, remote_write));
        let _ = local_write.shutdown().await;
        // Only the in-process Unix client needs its upload drained after EOF:
        // a broken pipe can hide an early TLS reply. Release the parent TCP
        // socket and its watch even if the enclave never writes again.
        if !preface.is_empty() {
            let _ = tokio::io::copy(&mut local_read, &mut tokio::io::sink()).await;
        }
    }
}

/// In-process Unix sockets whose connections leave the enclave through the
/// parent. Each relay prefixes its destination line, the only plaintext it
/// adds; the caller's TLS runs end to end over the carried bytes.
#[derive(Clone)]
pub struct Relays {
    directory: PathBuf,
    parent: Endpoint,
}

impl Relays {
    pub fn enclave() -> Self {
        Self {
            directory: PathBuf::from(RELAY_DIRECTORY),
            parent: Endpoint::Vsock(VsockAddr::new(PARENT_CID, EGRESS_PORT)),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(directory: PathBuf, parent: SocketAddr) -> Self {
        Self {
            directory,
            parent: Endpoint::Tcp(parent),
        }
    }

    fn socket(&self) -> Result<PathBuf, String> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        std::fs::create_dir_all(&self.directory).map_err(|_| "cannot open outbound relay")?;
        Ok(self
            .directory
            .join(format!("{}.sock", NEXT.fetch_add(1, Ordering::Relaxed))))
    }

    /// Serves `socket` until the returned task is aborted.
    fn relay(&self, socket: &Path, destination: String) -> Result<JoinHandle<()>, String> {
        let mut listener = UnixListener::bind(socket).map_err(|_| "cannot open outbound relay")?;
        let parent = self.parent;
        let line = format!("{destination}\n").into_bytes();
        Ok(tokio::spawn(async move {
            loop {
                let (local, _) = Listener::accept(&mut listener).await;
                tokio::spawn(parent.carry(local, line.clone(), true));
            }
        }))
    }

    /// One console profile's origins, through a relay to the profile's single
    /// origin for the life of the process.
    pub(crate) fn origins(
        &self,
        profile: &Profile,
        miner_pubkey: [u8; 32],
    ) -> Result<Origins, String> {
        let destination = profile_destination(&profile.origins)?;
        let socket = self.socket()?;
        let origins = Origins::through(profile, miner_pubkey, &socket)?;
        // Dropping the handle detaches the relay; it serves until exit.
        drop(self.relay(&socket, destination)?);
        Ok(origins)
    }

    /// A client of the Block Manager at the `https://` `origin` (`TEE_Market.md` D1): its
    /// connections leave through a relay to the origin's `host:port`, and TLS under `roots`
    /// ends in the module, so the parent cannot invent orders. Built as the seller program's.
    pub(crate) fn block_manager_client(
        &self,
        origin: &str,
        roots: &[Vec<u8>],
    ) -> Result<reqwest::Client, String> {
        let destination = origin
            .strip_prefix("https://")
            .and_then(authority_destination)
            .ok_or("Block Manager origin is not one exact https host")?;
        let socket = self.socket()?;
        let mut client = reqwest::Client::builder()
            .unix_socket(socket.as_path())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_built_in_root_certs(false);
        for root in roots {
            let root = reqwest::Certificate::from_der(root).map_err(|_| "invalid trust root")?;
            client = client.add_root_certificate(root);
        }
        let client = client
            .build()
            .map_err(|_| "cannot build the Block Manager client")?;
        drop(self.relay(&socket, destination)?);
        Ok(client)
    }

    /// One connection to the node `origin` (`https://host:port`) for the AVM
    /// SDK network client, which opens one per request to the first node and to each producer
    /// it follows (market D2). TLS under `roots` ends in the module, and the SDK's exchange
    /// deadline bounds the underlying I/O, including TLS handshake reads and writes.
    pub fn node_connection(
        &self,
        runtime: &tokio::runtime::Handle,
        origin: &str,
        roots: &rustls::RootCertStore,
        deadline: Instant,
    ) -> io::Result<NodeConnection> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid node origin");
        let (host, port) = origin
            .strip_prefix("https://")
            .and_then(|authority| authority.rsplit_once(':'))
            .ok_or_else(invalid)?;
        let destination = host_port(host, port).ok_or_else(invalid)?;
        let name =
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| invalid())?;
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        let connection = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
            .map_err(io::Error::other)?;
        remaining(deadline)?;
        let other = |_: String| io::Error::other("cannot open outbound relay");
        let socket = self.socket().map_err(other)?;
        let relay = {
            let _entered = runtime.enter();
            Relay(
                self.relay(&socket, destination).map_err(other)?,
                socket.clone(),
            )
        };
        // This is the first connection to the freshly bound local listener. The parent
        // connection and DNS are serviced by the relay when it starts carrying TLS bytes.
        let stream = DeadlineStream {
            socket: UnixStream::connect(&socket)?,
            deadline,
        };
        Ok(NodeConnection {
            stream: rustls::StreamOwned::new(connection, stream),
            reached: Default::default(),
            _relay: relay,
        })
    }

    #[cfg(any(test, feature = "test-certificates"))]
    pub(crate) fn stand_client(
        &self,
        config: &crate::runtime::StandConfig,
    ) -> Result<reqwest::Client, String> {
        let socket = self.socket()?;
        let client = reqwest::Client::builder()
            .unix_socket(socket.as_path())
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|_| "cannot build stand client")?;
        drop(self.relay(&socket, config.destination().into())?);
        Ok(client)
    }
}

/// The deployment's `OriginsFactory` inside the enclave.
pub fn origins(profile: &Profile, miner_pubkey: [u8; 32]) -> Result<Origins, String> {
    Relays::enclave().origins(profile, miner_pubkey)
}

/// The local stand's explicit trusted development bridge, not a chain node.
#[cfg(feature = "test-certificates")]
pub(crate) fn stand_client(
    config: &crate::runtime::StandConfig,
) -> Result<reqwest::Client, String> {
    Relays::enclave().stand_client(config)
}

/// The section 22.1 miner and daughter checks from inside the enclave. Each call has its own
/// relay to exactly the machine's address, under the unchanged HTTPS checks.
pub struct NitroMinerTransport {
    relays: Relays,
    #[cfg(any(test, feature = "test-certificates"))]
    pub(crate) diagnostics: Option<crate::diagnostics::Diagnostics>,
}

impl NitroMinerTransport {
    #[cfg(feature = "test-certificates")]
    pub(crate) fn with_diagnostics(
        mut self,
        diagnostics: Option<crate::diagnostics::Diagnostics>,
    ) -> Self {
        self.diagnostics = diagnostics;
        self
    }
    pub fn new() -> Self {
        Self {
            relays: Relays::enclave(),
            #[cfg(any(test, feature = "test-certificates"))]
            diagnostics: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(relays: Relays) -> Self {
        Self {
            relays,
            diagnostics: None,
        }
    }
}

impl Default for NitroMinerTransport {
    fn default() -> Self {
        Self::new()
    }
}

/// A per-call relay; dropping it closes the socket.
struct Relay(JoinHandle<()>, PathBuf);

/// A node connection with the relay that carries it.
pub struct NodeConnection {
    stream: rustls::StreamOwned<rustls::ClientConnection, DeadlineStream>,
    /// Set before the first request byte can leave for the authenticated node.
    pub(crate) reached: Arc<AtomicBool>,
    _relay: Relay,
}

impl Read for NodeConnection {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer)
    }
}

impl Write for NodeConnection {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        // The handshake ends first, so a failure in it proves that no request byte left.
        while self.stream.conn.is_handshaking() {
            self.stream.conn.complete_io(&mut self.stream.sock)?;
        }
        self.reached.store(true, Ordering::Relaxed);
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Connection for NodeConnection {
    fn set_io_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        let deadline = &mut self.stream.sock.deadline;
        *deadline = (*deadline).min(Instant::now() + timeout);
        remaining(*deadline).map(|_| ())
    }
}

/// Rustls can perform several socket operations during one SDK read or write.
struct DeadlineStream {
    socket: UnixStream,
    deadline: Instant,
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "node I/O deadline passed"))
}

impl Read for DeadlineStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.socket
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.socket.read(buffer)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.socket
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.socket.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.0.abort();
        let _ = std::fs::remove_file(&self.1);
    }
}

impl NitroMinerTransport {
    /// The HTTPS transport to the public `address` and the relay that carries it.
    fn connect(&self, address: SocketAddr) -> Result<(HttpsMinerTransport, Relay), String> {
        let destination = address.to_string();
        if !public_miner(&destination) {
            return Err("invalid miner address".to_owned());
        }
        let socket = self.relays.socket()?;
        let transport = HttpsMinerTransport::new(None, Some(&socket))?;
        #[cfg(any(test, feature = "test-certificates"))]
        let transport = HttpsMinerTransport {
            diagnostics: self.diagnostics.clone(),
            ..transport
        };
        let relay = Relay(self.relays.relay(&socket, destination)?, socket);
        Ok((transport, relay))
    }
}

#[async_trait]
impl MinerTransport for NitroMinerTransport {
    async fn attest(
        &self,
        address: SocketAddr,
        nonce: [u8; 32],
    ) -> Result<MinerAttestation, String> {
        let (transport, _relay) = self.connect(address)?;
        transport.attest(address, nonce).await
    }

    async fn daughter_boot(
        &self,
        address: SocketAddr,
        challenge: [u8; 32],
        key: &SigningKey,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (transport, _relay) = self.connect(address)?;
        transport.daughter_boot(address, challenge, key).await
    }
}

/// Canonical `host:port`: a lowercase DNS name or dotted address and a
/// decimal port from 1 without leading zeros.
fn host_port(host: &str, port: &str) -> Option<String> {
    let name = host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    let number: u16 = port.parse().ok().filter(|number| *number > 0)?;
    (name && number.to_string() == port).then(|| format!("{host}:{port}"))
}

/// The canonical `host:port` of an origin's authority without a path; port 443 if none.
fn authority_destination(authority: &str) -> Option<String> {
    match authority.split_once(':') {
        Some((host, port)) => host_port(host, port),
        None => host_port(authority, "443"),
    }
}

/// The single `host:port` all `https` origins of one profile name. The enclave
/// relays a profile to one destination, and the parent allows exactly these.
fn profile_destination(origins: &BTreeMap<String, String>) -> Result<String, String> {
    let destinations = origins
        .values()
        .map(|origin| {
            let authority = origin.strip_prefix("https://")?;
            match authority.split_once(':') {
                Some((host, port)) => host_port(host, port),
                None => host_port(authority, "443"),
            }
        })
        .collect::<Option<BTreeSet<_>>>()
        .ok_or("console origin is not one exact https host")?;
    let mut destinations = destinations.into_iter();
    match (destinations.next(), destinations.next()) {
        (Some(destination), None) => Ok(destination),
        _ => Err("console profile needs one origin host".to_owned()),
    }
}

/// The IANA special-purpose IPv6 entries inside `2000::/3` (snapshot of
/// 2025-10-09). A miner check refuses every one, globally reachable or not:
/// Teredo and 6to4 carry IPv4 addresses, and the others are no ordinary hosts.
const SPECIAL_IPV6: [(u128, u32); 5] = [
    (0x2001_0000 << 96, 23), // IETF protocol assignments: Teredo, ORCHID, anycast
    (0x2001_0db8 << 96, 32), // Documentation
    (0x2002 << 112, 16),     // 6to4
    (0x2620_004f_8000 << 80, 48), // AS112 direct delegation
    (0x3fff << 112, 20),     // Documentation
];

/// The IANA special-purpose IPv4 entries (the same snapshot) that the section
/// 8.1 classifier `select_public_ip` admits as globally reachable, with
/// `192.0.0.0/24` whole. Beside that classifier a miner check refuses every
/// IPv4 special-purpose entry, globally reachable or not, as for IPv6.
const SPECIAL_IPV4: [(u32, u32); 4] = [
    (u32::from_be_bytes([192, 0, 0, 0]), 24), // IETF protocol assignments: PCP and TURN anycast
    (u32::from_be_bytes([192, 31, 196, 0]), 24), // AS112-v4
    (u32::from_be_bytes([192, 52, 193, 0]), 24), // AMT
    (u32::from_be_bytes([192, 175, 48, 0]), 24), // AS112 direct delegation
];

/// `<miner address>:<port>`, the only destination of a section 22.1 check: a
/// public IPv4 address outside every special-purpose entry, or a bracketed
/// RFC 5952 IPv6 address in `2000::/3` outside every special-purpose entry, and
/// a port from 1024. The NAT64 prefixes lie outside `2000::/3`.
pub(crate) fn public_miner(destination: &str) -> bool {
    let Some((host, _)) = tee_miner_provider_api::endpoint::host_port(destination) else {
        return false;
    };
    match host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        Some(host) => host
            .parse::<Ipv6Addr>()
            .ok()
            .filter(|ip| ip.to_string() == host)
            .is_some_and(|ip| {
                let value = u128::from(ip);
                value >> 125 == 1
                    && !SPECIAL_IPV6
                        .iter()
                        .any(|(prefix, length)| value >> (128 - length) == prefix >> (128 - length))
            }),
        None => host
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| ip.to_string() == host)
            .is_some_and(|ip| {
                let value = u32::from(ip);
                select_public_ip([IpAddr::V4(ip)]).is_some()
                    && !SPECIAL_IPV4
                        .iter()
                        .any(|(prefix, length)| value >> (32 - length) == prefix >> (32 - length))
            }),
    }
}

/// Reads the destination line one byte at a time, so no TLS byte after it is
/// consumed.
async fn read_destination(stream: &mut (impl AsyncRead + Unpin)) -> Option<String> {
    let mut line = Vec::new();
    loop {
        match stream.read_u8().await.ok()? {
            b'\n' => return String::from_utf8(line).ok(),
            byte if byte.is_ascii_graphic() && line.len() < MAX_DESTINATION => line.push(byte),
            _ => return None,
        }
    }
}

/// Forwards each connection on the parent's TCP port to the enclave's vsock
/// port byte for byte; TLS ends inside the enclave. At most `table` connections are open
/// (section 17) while the free memory covers them; a further one is closed before its leg to
/// the enclave opens, so the module's own connections find their place.
pub(crate) async fn serve_ingress<L: Listener>(mut listener: L, enclave: Endpoint, table: usize) {
    let places = Arc::new(Semaphore::new(table.min(Semaphore::MAX_PERMITS)));
    loop {
        let (client, _) = listener.accept().await;
        let mut buffers = Room::default();
        let Ok(place) = places.clone().try_acquire_owned() else {
            continue;
        };
        if !buffers.holds(2 * BUFFER) {
            continue;
        }
        tokio::spawn(async move {
            enclave.carry(client, Vec::new(), false).await;
            drop((place, buffers));
        });
    }
}

/// Carries each module connection to the destination its first line names,
/// whatever it names (section 22): the parent is untrusted and cannot know the
/// network nodes that the AVM SDK selects.
pub(crate) async fn serve_egress<L: Listener>(mut listener: L) {
    // The latest successful dial and the latest one on a different IP.
    let recent = Arc::new(std::sync::Mutex::new([None::<SocketAddr>; 2]));
    loop {
        let (mut module, _) = listener.accept().await;
        let recent = recent.clone();
        tokio::spawn(async move {
            let Some(destination) = read_destination(&mut module).await else {
                return;
            };
            println!("outbound connect attempt destination={destination}");
            match TcpStream::connect(destination.as_str()).await {
                Ok(remote) => {
                    let Ok(address) = remote.peer_addr() else {
                        return;
                    };
                    {
                        let mut peers = recent.lock().unwrap();
                        if peers[0].is_some_and(|last| last.ip() != address.ip()) {
                            peers[1] = peers[0];
                        }
                        peers[0] = Some(address);
                    }
                    let _watch = Watch::relay(&remote, move || {
                        recent
                            .lock()
                            .unwrap()
                            .iter()
                            .flatten()
                            .copied()
                            .find(|other| other.ip() != address.ip())
                    });
                    println!("outbound connect success destination={destination}");
                    splice(module, remote, &[], true).await;
                }
                Err(_) => println!("outbound connect failure destination={destination}"),
            }
        });
    }
}

/// The untrusted parent-instance helper: TCP 8700 to the enclave's vsock 8700,
/// and the module's outbound connections.
pub async fn parent(enclave_cid: u32) -> Result<(), String> {
    let ingress = TcpListener::bind(("0.0.0.0", API_PORT))
        .await
        .map_err(|_| "cannot bind TCP 8700")?;
    let egress = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, EGRESS_PORT))
        .map_err(|_| "cannot bind the vsock egress port")?;
    let enclave = Endpoint::Vsock(VsockAddr::new(enclave_cid, API_PORT.into()));
    // Each connection holds two descriptors here: half of those left stay for the module's own.
    let table = tee_miner::tls::table();
    tokio::join!(serve_ingress(ingress, enclave, table), serve_egress(egress));
    Ok(())
}

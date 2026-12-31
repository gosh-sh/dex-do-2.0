//! Test-only stand-in for the daughter supervisor, for `deploy/uki/test_qemu_daughter.py`.
//!
//! The test builds this example for the static musl target and packages it only into the
//! test guest's initrd in place of `/usr/bin/sandbox-supervisor`, never into a release. It
//! starts the lease workload through the supervisor's own [`Runsc`] with customer BYOP
//! (GOSH Sandbox §5 "Customer BYOP"): [`launcher::Egress::measured`] builds the egress, and
//! runsc runs gVisor's network stack in the lease namespace with the launcher's own OCI
//! configuration and envd command. A test world behind the daughter's uplink holds a public
//! resolver, a public server and the parent. Then a workload process inside gVisor, as the
//! default workload user, resolves through its own resolver configuration, connects to the
//! address it resolved, uploads a file it made to the public server and starts connections and
//! datagrams to the parent, an address of every nonpublic kind, the daughter's own addresses, a
//! name whose second answer is nonpublic and a public port that is not DNS, which must never
//! arrive. Then the supervisor's stop ends a workload that sends without a pause.
//!
//! The bundle's rootfs is the measured image's rootfs, unpacked as the supervisor does
//! ([`image::unpack`]), with its envd. The workload process is this binary, run with the
//! argument `client`: the probe uploads it into the default user's home and starts it
//! through the supervisor's gateway and envd, as a renter's own program is started.
//!
//! No step waits on a timer: readiness is polled by running the next command, the resolver
//! answer is a blocking receive and what was dropped is checked without blocking after
//! a later permitted exchange on the same path succeeded.

#[path = "common/envd.rs"]
mod envd;

use envd::Client;
use sandbox_records::Profile;
use sandbox_supervisor::{
    image,
    launcher::{self, Egress, Launch, Runsc, WORKLOAD_USERS},
    lease::{Byop, Workload},
};
use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
};

/// Public addresses of the test world: a server and the parent; the resolver is the
/// launcher's default one.
const SERVER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PARENT: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
/// The test world's own nonpublic address, and one address of every other kind that is not
/// public or not classified, the metadata service among them. The test world has them all and
/// the daughter a route to each, so only the egress rules keep the workload from them.
const NONPUBLIC: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const UNREACHED: [Ipv4Addr; 10] = [
    Ipv4Addr::new(100, 64, 0, 9),
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(172, 16, 9, 9),
    Ipv4Addr::new(192, 0, 0, 9),
    Ipv4Addr::new(192, 0, 2, 9),
    Ipv4Addr::new(192, 88, 99, 9),
    Ipv4Addr::new(192, 168, 9, 9),
    Ipv4Addr::new(198, 51, 100, 9),
    Ipv4Addr::new(203, 0, 113, 9),
    Ipv4Addr::new(240, 0, 0, 9),
];
/// A port that every address of the test world and of the daughter listens on, and a UDP port
/// that is not DNS.
const PORT: u16 = 8443;
const NOT_DNS: u16 = 123;
/// The daughter's own addresses: its end of the world link, its end of the lease link and the
/// public address of the test network-config.
const OWN: [Ipv4Addr; 3] = [
    Ipv4Addr::new(10, 99, 0, 1),
    Ipv4Addr::new(198, 18, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
];

fn report(name: &str, ok: bool, detail: &str) {
    println!(
        "daughter-probe {name}: {} {detail}",
        if ok { "ok" } else { "FAIL" }
    );
}

fn run(argv: &[&str]) -> (bool, String) {
    match Command::new(argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) => (
            o.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .trim()
            .replace('\n', " | "),
        ),
        Err(error) => (false, error.to_string()),
    }
}

fn enter(namespace: &str) {
    let file = fs::File::open(format!("/run/netns/{namespace}")).expect("namespace");
    assert_eq!(
        unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) },
        0
    );
}

/// The names of `example.org` and of a server whose address changes after the first answer.
const FIXED: &[u8] = b"\x07example\x03org\x00";
const REBOUND: &[u8] = b"\x06rebind\x03org\x00";

/// A DNS query for the A record of `name`.
fn query(name: &[u8]) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(name);
    q.extend_from_slice(b"\x00\x01\x00\x01");
    q
}

/// The resolver's answer to `request`: its question and one A record of `address`.
fn answer(request: &[u8], address: Ipv4Addr) -> Vec<u8> {
    let mut a = request[..2].to_vec();
    a.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    a.extend_from_slice(&request[12..]);
    a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    a.extend_from_slice(&address.octets());
    a
}

/// The answered address of `name`.
fn resolve(socket: &UdpSocket, resolver: Ipv4Addr, name: &[u8]) -> Option<Ipv4Addr> {
    socket.send_to(&query(name), (resolver, 53)).unwrap();
    let mut buffer = [0u8; 512];
    let n = socket.recv(&mut buffer).unwrap();
    (n >= 4 && buffer[..2] == [0x12, 0x34] && buffer[7] == 1)
        .then(|| Ipv4Addr::new(buffer[n - 4], buffer[n - 3], buffer[n - 2], buffer[n - 1]))
}

/// Sends the first segment of a connection to `address` and does not wait for an answer.
fn knock(address: Ipv4Addr) -> OwnedFd {
    let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK;
    let socket = unsafe { OwnedFd::from_raw_fd(libc::socket(libc::AF_INET, kind, 0)) };
    let mut to: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    to.sin_family = libc::AF_INET as libc::sa_family_t;
    to.sin_port = PORT.to_be();
    to.sin_addr.s_addr = u32::from(address).to_be();
    let length = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    unsafe { libc::connect(socket.as_raw_fd(), (&raw const to).cast(), length) };
    socket
}

/// Puts the file to the storage service at `address`; true once the service confirmed it.
fn put(address: Ipv4Addr, path: &str) -> bool {
    let data = fs::read(path).unwrap();
    let head = format!(
        "PUT /result HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\n\r\n",
        data.len()
    );
    let mut answer = String::new();
    TcpStream::connect((address, 443))
        .and_then(|mut stream| {
            stream.write_all(head.as_bytes())?;
            stream.write_all(&data)?;
            stream.read_to_string(&mut answer)
        })
        .is_ok_and(|_| answer.starts_with("HTTP/1.1 200 "))
}

/// The storage service: hands on each uploaded body and confirms it.
fn serve(server: TcpListener, uploads: mpsc::Sender<Vec<u8>>) {
    while let Ok((mut stream, _)) = server.accept() {
        let mut request = Vec::new();
        let mut buffer = [0u8; 4096];
        let body = loop {
            let Ok(n @ 1..) = stream.read(&mut buffer) else {
                break None;
            };
            request.extend_from_slice(&buffer[..n]);
            let text = String::from_utf8_lossy(&request);
            let length = text
                .split("Content-Length: ")
                .nth(1)
                .and_then(|rest| rest.split("\r\n").next()?.parse::<usize>().ok());
            let start = text.find("\r\n\r\n").map(|at| at + 4);
            if let (Some(length), Some(start)) = (length, start) {
                if request.len() == start + length {
                    break Some(request[start..].to_vec());
                }
            }
        };
        if let Some(body) = body {
            let _ = uploads.send(body);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    }
}

/// The local addresses of the connections that arrived at `listener`.
fn arrived(listener: &TcpListener) -> Vec<IpAddr> {
    listener.set_nonblocking(true).unwrap();
    std::iter::from_fn(|| listener.accept().ok())
        .map(|(stream, _)| stream.local_addr().unwrap().ip())
        .collect()
}

/// The workload process that sends without a pause to the public server and to the daughter.
fn sender() -> ! {
    let mut stream = TcpStream::connect((SERVER, PORT)).unwrap();
    println!("sending");
    let _ = std::io::stdout().flush();
    loop {
        stream.write_all(b"after").unwrap();
        drop(knock(OWN[2]));
    }
}

/// The workload process inside gVisor: one line `uid= resolver= resolved= tcp= rebound= ipv6=
/// uploaded=`.
fn client(file: &str) {
    let uid = unsafe { libc::getuid() };
    let resolver: Option<Ipv4Addr> = fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("nameserver "))
        .and_then(|a| a.trim().parse().ok());
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let mut knocks = Vec::new();
    for address in [PARENT, NONPUBLIC].into_iter().chain(UNREACHED).chain(OWN) {
        let _ = socket.send_to(b"denied", (address, 53));
        knocks.push(knock(address));
    }
    let _ = socket.send_to(b"denied", (SERVER, NOT_DNS));
    let (mut resolved, mut rebound) = (None, None);
    let (mut tcp, mut uploaded) = (false, false);
    if let Some(resolver) = resolver {
        // The first answer names the public server, the second one the nonpublic address.
        let first = resolve(&socket, resolver, REBOUND);
        rebound = resolve(&socket, resolver, REBOUND).filter(|_| first == Some(SERVER));
        knocks.extend(rebound.map(knock));
        resolved = resolve(&socket, resolver, FIXED);
        uploaded = resolved.is_some_and(|a| put(a, file));
        tcp = resolved.is_some_and(|a| TcpStream::connect((a, PORT)).is_ok());
    }
    let public = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
    let ipv6 = TcpStream::connect((public, 443)).is_ok();
    let text = |a: Option<Ipv4Addr>| a.map_or("none".to_owned(), |a| a.to_string());
    println!(
        "uid={uid} resolver={} resolved={} tcp={tcp} rebound={} ipv6={ipv6} uploaded={uploaded}",
        text(resolver),
        text(resolved),
        text(rebound)
    );
}

/// Starts `script` as `user` and returns once it reported that it sends.
fn client_run(client: &Client, user: &str, script: &str) -> bool {
    client.run(user, script, &[], true).output == "sending"
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("client") => return client(&args[2]),
        Some("sender") => sender(),
        _ => {}
    }
    // The test world behind the daughter's uplink.
    let mut world: Vec<String> = [
        "netns add world",
        "link add gosh-up0 type veth peer name gosh-up1 netns world",
        "addr add 10.99.0.1/30 dev gosh-up0",
        "link set gosh-up0 up",
        "-n world addr add 10.99.0.2/30 dev gosh-up1",
        "-n world link set gosh-up1 up",
        "-n world link set lo up",
        "-n world route add default via 10.99.0.1",
    ]
    .map(str::to_owned)
    .to_vec();
    for address in [launcher::DEFAULT_RESOLVER, SERVER, PARENT]
        .into_iter()
        .chain(UNREACHED)
    {
        world.push(format!("-n world addr add {address}/32 dev lo"));
        world.push(format!("route add {address}/32 via 10.99.0.2"));
    }
    for step in &world {
        let mut argv = vec![launcher::IP];
        argv.extend(step.split_whitespace());
        let (ok, text) = run(&argv);
        if !ok {
            report("world", false, &format!("{step}: {text}"));
            println!("daughter-probe: done");
            return;
        }
    }
    report("world", true, "");
    let (resolver, server, dropped_world, world_tcp, not_dns) = thread::spawn(|| {
        enter("world");
        let resolver = UdpSocket::bind((launcher::DEFAULT_RESOLVER, 53)).unwrap();
        let server = TcpListener::bind((SERVER, 443)).unwrap();
        let dropped: Vec<(Ipv4Addr, UdpSocket)> = [PARENT, NONPUBLIC]
            .into_iter()
            .chain(UNREACHED)
            .map(|a| (a, UdpSocket::bind((a, 53)).unwrap()))
            .collect();
        let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)).unwrap();
        let not_dns = UdpSocket::bind((SERVER, NOT_DNS)).unwrap();
        (resolver, server, dropped, tcp, not_dns)
    })
    .join()
    .unwrap();
    thread::spawn(move || {
        let mut buffer = [0u8; 512];
        let mut rebound = false;
        while let Ok((n, from)) = resolver.recv_from(&mut buffer) {
            let changing = buffer[12..n].starts_with(REBOUND);
            let address = if changing && rebound {
                NONPUBLIC
            } else {
                SERVER
            };
            rebound |= changing;
            let _ = resolver.send_to(&answer(&buffer[..n], address), from);
        }
    });
    let (uploads, stored) = mpsc::channel();
    thread::spawn(move || serve(server, uploads));

    // The launch directories exactly as the supervisor's main makes them.
    let base = Path::new(image::LAUNCH);
    let launch = Launch {
        root: base.join("runsc"),
        bundle: base.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: base.join("envd"),
    };
    let rootfs_dir = launch.bundle.join("rootfs");
    fs::create_dir_all(&launch.root).unwrap();
    launcher::envd_dir(&launch.envd_dir, 0, 0).unwrap();
    for (name, id) in WORKLOAD_USERS {
        launcher::envd_dir(&launch.user_envd_dir(name), id, id).unwrap();
    }
    launcher::inference_dir(&launch.inference_dir()).unwrap();
    fs::create_dir_all(&rootfs_dir).unwrap();
    let rootfs = fs::read(image::ROOTFS).unwrap();
    let unpacked = image::unpack(Path::new(image::TAR), &rootfs, &rootfs_dir);
    report("rootfs", unpacked.is_ok(), &format!("{unpacked:?}"));
    let client = Client::new(&launch);
    let workload = Runsc::new(launcher::RUNSC.into(), launch, Egress::measured());
    let requested = Profile {
        vcpu: 1,
        ram_mib: 256,
        disk_mib: 64,
    };
    let started = workload.start(
        &requested,
        Some(&Byop {
            parent: vec![PARENT],
        }),
    );
    report("runsc-start", started.is_ok(), &format!("{started:?}"));
    let netns = Path::new("/run/netns").join(launcher::NETNS).exists();
    report("egress-netns", netns, "");
    if started.is_ok() {
        // The daughter's own addresses, its end of the lease link included, which exists now.
        let own: Vec<(Ipv4Addr, UdpSocket)> = OWN
            .into_iter()
            .map(|a| (a, UdpSocket::bind((a, 53)).unwrap()))
            .collect();
        let own_tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)).unwrap();
        // envd's command has made the homes and the resolver configuration once the default
        // user's resolver file exists; each attempt is one call through envd.
        let user = WORKLOAD_USERS[0];
        let ready = client.ready(user.0, &format!("test -s {}", launcher::RESOLVER_CONFIG));
        report("workload-ready", ready.ok, &ready.output);
        let program = format!("/home/{}/lease-client", user.0);
        let uploaded = client.upload(user.0, &program, fs::read("/proc/self/exe").unwrap());
        report("client-upload", uploaded, "");
        let started = client.run(
            user.0,
            &format!(
                "chmod 755 {program} && /bin/busybox seq 1 20000 > /home/{0}/result && \
                 exec {program} client /home/{0}/result",
                user.0
            ),
            &[],
            false,
        );
        let (ok, line) = (started.ok, started.output);
        let field = |key: &str| {
            line.split_whitespace()
                .find_map(|f| f.strip_prefix(key))
                .unwrap_or("")
                .to_owned()
        };
        report(
            "client-uid",
            ok && field("uid=") == user.1.to_string(),
            &line,
        );
        report(
            "client-resolver",
            field("resolver=") == launcher::DEFAULT_RESOLVER.to_string(),
            "",
        );
        report("dns", field("resolved=") == SERVER.to_string(), "");
        report("tcp-public", field("tcp=") == "true", "");
        report("rebound", field("rebound=") == NONPUBLIC.to_string(), "");
        report("ipv6-unreached", field("ipv6=") == "false", "");
        let made: String = (1..=20000).map(|n| format!("{n}\n")).collect();
        let uploaded = stored.try_recv().is_ok_and(|body| body == made.as_bytes());
        report("upload", field("uploaded=") == "true" && uploaded, "");
        let absent = |socket: &UdpSocket| {
            socket.set_nonblocking(true).unwrap();
            let mut buffer = [0u8; 16];
            matches!(socket.recv(&mut buffer), Err(e) if e.kind() == ErrorKind::WouldBlock)
        };
        for (address, socket) in dropped_world.iter().chain(own.iter()) {
            report(&format!("dropped {address}"), absent(socket), "");
        }
        report("dropped not-dns", absent(&not_dns), "");
        // Of all the connections only the permitted one arrived, and none at the daughter.
        let (outside, inside) = (arrived(&world_tcp), arrived(&own_tcp));
        report(
            "connections",
            outside == [IpAddr::V4(SERVER)] && inside.is_empty(),
            &format!("{outside:?} {inside:?}"),
        );

        // The stop ends the outbound connections of a workload that sends without a pause.
        world_tcp.set_nonblocking(false).unwrap();
        let sending = client_run(&client, user.0, &format!("exec {program} sender"));
        let mut stream = world_tcp.accept().unwrap().0;
        let mut buffer = vec![0u8; 1 << 16];
        let received = stream.read(&mut buffer).unwrap();
        report("sender", sending && received > 0, "");
        let stopped = workload.stop();
        report(
            "stop-while-sending",
            stopped.is_ok(),
            &format!("{stopped:?}"),
        );
        // What was on its way arrives before a later exchange on the same link. The many
        // exchanges after it give a sender that lives on the processor, and nothing arrives.
        stream.set_nonblocking(true).unwrap();
        let (mut reached, mut late) = (0, 0);
        for round in 0..500 {
            reached += u32::from(TcpStream::connect((SERVER, PORT)).is_ok());
            world_tcp.accept().unwrap();
            while let Ok(n @ 1..) = stream.read(&mut buffer) {
                late += if round == 0 { 0 } else { n };
            }
        }
        report("world-reached", reached == 500, &reached.to_string());
        report(
            "silent-after-stop",
            late == 0 && arrived(&own_tcp).is_empty(),
            &late.to_string(),
        );
        let forward = fs::read_to_string(launcher::IP_FORWARD).unwrap_or_default();
        let (listed, tables) = run(&[launcher::NFT, "list", "tables"]);
        report(
            "egress-removed",
            forward.trim() == "0" && listed && tables.is_empty(),
            &tables,
        );
    }
    let stopped = workload.stop();
    report("runsc-stop", stopped.is_ok(), &format!("{stopped:?}"));
    let gone = !Path::new("/run/netns").join(launcher::NETNS).exists();
    report("egress-down", gone, "");
    println!("daughter-probe: done");
}

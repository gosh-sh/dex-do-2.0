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
//! address it resolved and sends datagrams to the parent, a nonpublic address and the
//! daughter's own addresses, which must never arrive.
//!
//! The bundle's rootfs is the measured image's rootfs, unpacked as the supervisor does
//! ([`image::unpack`]), with its envd. The workload process is this binary, run with the
//! argument `client`: the probe uploads it into the default user's home and starts it
//! through the supervisor's gateway and envd, as a renter's own program is started.
//!
//! No step waits on a timer: readiness is polled by running the next command, the resolver
//! answer is a blocking receive and the dropped datagrams are checked without blocking after
//! the resolver answered.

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
    io::ErrorKind,
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    path::Path,
    process::{Command, Stdio},
    thread,
};

/// Public addresses of the test world: a server and the parent; the resolver is the
/// launcher's default one.
const SERVER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PARENT: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
/// A nonpublic address of the test world and the daughter's own addresses: its end of the
/// world link, its end of the lease link and the public address of the test network-config.
const NONPUBLIC: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const OWN: [Ipv4Addr; 3] = [
    Ipv4Addr::new(10, 99, 0, 1),
    Ipv4Addr::new(198, 18, 0, 1),
    Ipv4Addr::new(212, 73, 134, 32),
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

/// A DNS query for `example.org` A.
fn query() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x07example\x03org\x00\x00\x01\x00\x01");
    q
}

/// The resolver's answer to `request`: its question and one A record of [`SERVER`].
fn answer(request: &[u8]) -> Vec<u8> {
    let mut a = request[..2].to_vec();
    a.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    a.extend_from_slice(&request[12..]);
    a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    a.extend_from_slice(&SERVER.octets());
    a
}

/// The workload process inside gVisor: one line `uid= resolver= resolved= tcp=`.
fn client() {
    let uid = unsafe { libc::getuid() };
    let resolver: Option<Ipv4Addr> = fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("nameserver "))
        .and_then(|a| a.trim().parse().ok());
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    for address in [PARENT, NONPUBLIC].into_iter().chain(OWN) {
        let _ = socket.send_to(b"denied", (address, 53));
    }
    let mut resolved = None;
    let mut tcp = false;
    if let Some(resolver) = resolver {
        socket.send_to(&query(), (resolver, 53)).unwrap();
        let mut buffer = [0u8; 512];
        let n = socket.recv(&mut buffer).unwrap();
        resolved = (n >= 4 && buffer[..2] == [0x12, 0x34] && buffer[7] == 1)
            .then(|| Ipv4Addr::new(buffer[n - 4], buffer[n - 3], buffer[n - 2], buffer[n - 1]));
        tcp = resolved.is_some_and(|a| TcpStream::connect((a, 443)).is_ok());
    }
    println!(
        "uid={uid} resolver={} resolved={} tcp={tcp}",
        resolver.map_or("none".to_owned(), |a| a.to_string()),
        resolved.map_or("none".to_owned(), |a| a.to_string())
    );
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("client") {
        client();
        return;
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
    for address in [launcher::DEFAULT_RESOLVER, SERVER, PARENT] {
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
    let (resolver, server, dropped_world) = thread::spawn(|| {
        enter("world");
        let resolver = UdpSocket::bind((launcher::DEFAULT_RESOLVER, 53)).unwrap();
        let server = TcpListener::bind((SERVER, 443)).unwrap();
        let dropped: Vec<(Ipv4Addr, UdpSocket)> = [PARENT, NONPUBLIC]
            .into_iter()
            .map(|a| (a, UdpSocket::bind((a, 53)).unwrap()))
            .collect();
        (resolver, server, dropped)
    })
    .join()
    .unwrap();
    thread::spawn(move || {
        let mut buffer = [0u8; 512];
        while let Ok((n, from)) = resolver.recv_from(&mut buffer) {
            let _ = resolver.send_to(&answer(&buffer[..n]), from);
        }
    });
    thread::spawn(move || while server.accept().is_ok() {});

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
            &format!("chmod 755 {program} && exec {program} client"),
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
        for (address, socket) in dropped_world.iter().chain(own.iter()) {
            socket.set_nonblocking(true).unwrap();
            let mut buffer = [0u8; 16];
            let absent =
                matches!(socket.recv(&mut buffer), Err(e) if e.kind() == ErrorKind::WouldBlock);
            report(&format!("dropped {address}"), absent, "");
        }
    }
    let stopped = workload.stop();
    report("runsc-stop", stopped.is_ok(), &format!("{stopped:?}"));
    let gone = !Path::new("/run/netns").join(launcher::NETNS).exists();
    report("egress-down", gone, "");
    println!("daughter-probe: done");
}

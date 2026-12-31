//! Test-only stand-in for the daughter supervisor, for `test_qemu_daughter.py`.
//!
//! The test compiles this file alone with `rustc` for the static musl target and packages it
//! only into the test guest's initrd in place of `/usr/bin/sandbox-supervisor`, never into a
//! release. Init starts it as root once the egress modules are loaded. It checks the image's
//! BYOP egress tools and modules, accepts the supervisor's egress ruleset with `nft -c`, then
//! builds that egress exactly as `sandbox_supervisor::launcher::Egress` does next to a test
//! "world" namespace and reports what the lease reaches. Each report line goes to the console.
//!
//! No step waits on a timer. A dropped datagram is shown absent after a later datagram on the
//! same single path was answered: with one vCPU the veth path delivers in order, so an earlier
//! datagram that passed would already be queued at its socket.

use std::{
    fs,
    io::ErrorKind,
    net::{Ipv4Addr, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    process::Command,
    thread,
};

extern "C" {
    fn setns(fd: i32, nstype: i32) -> i32;
}
const CLONE_NEWNET: i32 = 0x4000_0000;

/// The egress ruleset of `sandbox_supervisor::launcher::egress_ruleset` with the parent
/// address [`PARENT`], which the test writes into the guest.
const RULESET: &str = "/probe/egress.nft";
/// The egress modules of `tee-miner-init`.
const MODULES: [&str; 11] = [
    "nfnetlink",
    "libcrc32c",
    "nf_tables",
    "nf_defrag_ipv4",
    "nf_defrag_ipv6",
    "nf_conntrack",
    "nft_ct",
    "nf_nat",
    "nft_chain_nat",
    "nft_masq",
    "veth",
];
/// Public addresses of the test world: a resolver, a server and the parent.
const RESOLVER: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
const SERVER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PARENT: Ipv4Addr = Ipv4Addr::new(8, 8, 4, 4);
/// A nonpublic address of the test world and the daughter's own addresses: its end of the
/// world link, its end of the lease link and the public address of the test network-config.
const NONPUBLIC: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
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
    match Command::new(argv[0]).args(&argv[1..]).output() {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            (o.status.success(), text.trim().replace('\n', " | "))
        }
        Err(error) => (false, error.to_string()),
    }
}

/// Runs every command; reports the first failure under `name`.
fn steps(name: &str, commands: &[Vec<String>]) -> bool {
    for argv in commands {
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let (ok, text) = run(&argv);
        if !ok {
            report(name, false, &format!("{argv:?}: {text}"));
            return false;
        }
    }
    report(name, true, "");
    true
}

fn argv(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

fn enter(namespace: &str) {
    let file = fs::File::open(format!("/run/netns/{namespace}")).expect("namespace");
    assert_eq!(unsafe { setns(file.as_raw_fd(), CLONE_NEWNET) }, 0);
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

fn main() {
    // The image's tools and the libraries they load, without a loader cache.
    report(
        "no-ld-cache",
        !std::path::Path::new("/etc/ld.so.cache").exists(),
        "",
    );
    let (ok, text) = run(&["/usr/sbin/ip", "-V"]);
    report("ip", ok, &text);
    let (ok, text) = run(&["/usr/sbin/nft", "--version"]);
    report("nft", ok, &text);
    let loaded: Vec<String> = fs::read_to_string("/proc/modules")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    let missing: Vec<&str> = MODULES
        .iter()
        .copied()
        .filter(|m| !loaded.iter().any(|l| l == m))
        .collect();
    report(
        "modules",
        missing.is_empty(),
        &format!("missing={missing:?}"),
    );
    let (ok, text) = run(&["/usr/sbin/nft", "-c", "-f", RULESET]);
    report("ruleset-check", ok, &text);

    // The test world behind the daughter's uplink.
    let mut world = vec![
        argv("/usr/sbin/ip netns add world"),
        argv("/usr/sbin/ip link add gosh-up0 type veth peer name gosh-up1 netns world"),
        argv("/usr/sbin/ip addr add 10.99.0.1/30 dev gosh-up0"),
        argv("/usr/sbin/ip link set gosh-up0 up"),
        argv("/usr/sbin/ip -n world addr add 10.99.0.2/30 dev gosh-up1"),
        argv("/usr/sbin/ip -n world link set gosh-up1 up"),
        argv("/usr/sbin/ip -n world link set lo up"),
        argv("/usr/sbin/ip -n world route add default via 10.99.0.1"),
    ];
    for address in [RESOLVER, SERVER, PARENT] {
        world.push(argv(&format!(
            "/usr/sbin/ip -n world addr add {address}/32 dev lo"
        )));
        world.push(argv(&format!(
            "/usr/sbin/ip route add {address}/32 via 10.99.0.2"
        )));
    }
    // `Egress::up`: the rules, the namespace and its link, then forwarding.
    let egress = vec![
        argv(&format!("/usr/sbin/nft -f {RULESET}")),
        argv("/usr/sbin/ip netns add gosh-lease"),
        argv("/usr/sbin/ip link add gosh-byop0 type veth peer name gosh-byop1 netns gosh-lease"),
        argv("/usr/sbin/ip addr add 198.18.0.1/30 dev gosh-byop0"),
        argv("/usr/sbin/ip link set gosh-byop0 up"),
        argv("/usr/sbin/ip -n gosh-lease addr add 198.18.0.2/30 dev gosh-byop1"),
        argv("/usr/sbin/ip -n gosh-lease link set gosh-byop1 up"),
        argv("/usr/sbin/ip -n gosh-lease route add default via 198.18.0.1"),
    ];
    if !steps("world", &world) || !steps("egress-up", &egress) {
        println!("daughter-probe: done");
        return;
    }
    let forwarding = fs::write("/proc/sys/net/ipv4/ip_forward", "1").is_ok();
    report("forwarding", forwarding, "");

    // The world's sockets and the daughter's own.
    let (resolver, server, dropped_world) = thread::spawn(|| {
        enter("world");
        let resolver = UdpSocket::bind((RESOLVER, 53)).unwrap();
        let server = std::net::TcpListener::bind((SERVER, 443)).unwrap();
        let dropped: Vec<(Ipv4Addr, UdpSocket)> = [PARENT, NONPUBLIC]
            .into_iter()
            .map(|a| (a, UdpSocket::bind((a, 53)).unwrap()))
            .collect();
        (resolver, server, dropped)
    })
    .join()
    .unwrap();
    let own: Vec<(Ipv4Addr, UdpSocket)> = OWN
        .into_iter()
        .map(|a| (a, UdpSocket::bind((a, 53)).unwrap()))
        .collect();
    thread::spawn(move || {
        let mut buffer = [0u8; 512];
        while let Ok((n, from)) = resolver.recv_from(&mut buffer) {
            let _ = resolver.send_to(&answer(&buffer[..n]), from);
        }
    });
    thread::spawn(move || while server.accept().is_ok() {});

    // The lease: datagrams to every denied address, then DNS through the public resolver and
    // a TCP connection to the address it resolved.
    let (dns, tcp) = thread::spawn(|| {
        enter("gosh-lease");
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        for address in [PARENT, NONPUBLIC].into_iter().chain(OWN) {
            let _ = socket.send_to(b"denied", (address, 53));
        }
        socket.send_to(&query(), (RESOLVER, 53)).unwrap();
        let mut buffer = [0u8; 512];
        let n = socket.recv(&mut buffer).unwrap();
        let resolved = (n >= 4 && buffer[..2] == [0x12, 0x34] && buffer[7] == 1)
            .then(|| Ipv4Addr::new(buffer[n - 4], buffer[n - 3], buffer[n - 2], buffer[n - 1]));
        let tcp = resolved.map(|a| TcpStream::connect((a, 443)).is_ok());
        (resolved, tcp)
    })
    .join()
    .unwrap();
    report("dns", dns == Some(SERVER), &format!("resolved={dns:?}"));
    report("tcp-public", tcp == Some(true), "");
    for (address, socket) in dropped_world.iter().chain(own.iter()) {
        socket.set_nonblocking(true).unwrap();
        let mut buffer = [0u8; 16];
        let absent =
            matches!(socket.recv(&mut buffer), Err(e) if e.kind() == ErrorKind::WouldBlock);
        report(&format!("dropped {address}"), absent, "");
    }
    println!("daughter-probe: done");
}

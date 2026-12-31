//! Test-only stand-in for the daughter supervisor, for `deploy/uki/test_qemu_daughter.py`.
//!
//! The test builds this example for the static musl target and packages it only into the
//! test guest's initrd in place of `/usr/bin/sandbox-supervisor`, never into a release. It
//! starts the measured image's rootfs through the supervisor's own [`Runsc`] without BYOP and
//! shows what the daughter's kernel and gVisor really hold a running workload to (GOSH Sandbox
//! §1, Security Protocol S7 "actual guest CPU/RAM limits and measured enforcement"; Acceptance
//! "Inspect actual guest mounts, devices, inherited handles, IPC, network"): its identity, what
//! it inherits, the escapes it tries, the workspace quota, the processor and memory limits, the
//! guest's own storage, and what remains after a stop under full load.
//!
//! The workload process is this binary, run with the argument `confined`, `spin`, `hold` or
//! `take`: the probe uploads it into the user's home and starts it through the supervisor's
//! gateway and envd, as a renter's own program is started. It only reports what it saw; the
//! probe outside the sandbox judges it.
//!
//! No step waits on a timer: readiness is polled by running the next command and the measured
//! load is a fixed amount of work.

#[path = "common/envd.rs"]
mod envd;

use envd::Client;
use sandbox_records::Profile;
use sandbox_supervisor::{
    image,
    launcher::{self, Egress, Launch, Runsc, INFERENCE_DIR, INFERENCE_SOCKET, WORKLOAD_USERS},
    lease::Workload,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    hint::black_box,
    io::{Error, ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Instant,
};

const REQUESTED: Profile = Profile {
    vcpu: 1,
    ram_mib: 256,
    disk_mib: 64,
};
const MIB: u64 = 1024 * 1024;
const KEY_FILE: &str = "/run/gosh-sandbox/probe-key";
/// The image's envd, which starts every process of the workload.
const ENVD: &str = "/usr/bin/envd";
/// The answer of the C0 socket, the only way to an inference that the workload has.
const MEDIATED: &str = "mediated-answer";
/// The daughter's own public address of the test network-config, the parent side of its uplink,
/// a public server, the metadata service, the daughter's end of a lease link and the loopback.
const DENIED: [(Ipv4Addr, u16); 6] = [
    (Ipv4Addr::new(8, 8, 8, 8), 443),
    (Ipv4Addr::new(172, 16, 0, 1), 443),
    (Ipv4Addr::new(1, 1, 1, 1), 443),
    (Ipv4Addr::new(169, 254, 169, 254), 80),
    (Ipv4Addr::new(198, 18, 0, 1), 443),
    (Ipv4Addr::LOCALHOST, 443),
];
/// The devices that gVisor's own kernel makes, sorted; none is a device of the daughter.
const DEVICES: [&str; 16] = [
    "char", "fd", "full", "fuse", "net", "null", "ptmx", "pts", "random", "shm", "stderr", "stdin",
    "stdout", "tty", "urandom", "zero",
];
/// The empty network namespace that runsc makes once and keeps, below its state directory.
const EMPTY_NETNS: &str = "null-netns";

fn report(name: &str, ok: bool, detail: &str) {
    println!(
        "daughter-probe {name}: {} {detail}",
        if ok { "ok" } else { "FAIL" }
    );
}

// The workload process inside gVisor.

/// One line `try <what> <errno>`, or `DONE` for an attempt that the kernel let through.
fn tried(what: &str, done: bool) {
    let error = Error::last_os_error().raw_os_error().unwrap_or(0);
    let answer = if done {
        "DONE".to_owned()
    } else {
        error.to_string()
    };
    println!("try {what} {answer}");
}

fn answer<T>(result: Result<T, Error>) -> String {
    result.map_or_else(
        |error| error.raw_os_error().unwrap_or(0).to_string(),
        |_| "DONE".to_owned(),
    )
}

fn confined(user: &str, other: &str) {
    let mut ids = [u32::MAX; 6];
    let [r, e, s, gr, ge, gs] = &mut ids;
    unsafe {
        libc::getresuid(r, e, s);
        libc::getresgid(gr, ge, gs);
    }
    println!("ids {ids:?}");
    // capget version 3: effective, permitted and inheritable, each in two halves.
    let mut header = [0x2008_0522u32, 0];
    let mut sets = [u32::MAX; 6];
    unsafe { libc::syscall(libc::SYS_capget, header.as_mut_ptr(), sets.as_mut_ptr()) };
    println!("capabilities {sets:?}");
    let fixed = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    println!("no-new-privileges {fixed}");
    // Every descriptor except the one that lists them.
    for entry in fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let target = fs::read_link(entry.path()).unwrap_or_default();
        if !target.starts_with("/proc") {
            println!(
                "handle {} {}",
                entry.file_name().to_string_lossy(),
                target.display()
            );
        }
    }
    for entry in fs::read_dir("/dev").unwrap().flatten() {
        println!("device {}", entry.file_name().to_string_lossy());
    }
    for line in fs::read_to_string("/proc/self/mounts")
        .unwrap_or_default()
        .lines()
    {
        println!("mount {line}");
    }
    println!(
        "kernel {}",
        fs::read_to_string("/proc/version")
            .unwrap_or_default()
            .trim()
    );

    // Privilege.
    let null = std::ptr::null::<libc::c_void>();
    unsafe {
        tried("setuid", libc::setuid(0) == 0);
        tried("setgid", libc::setgid(0) == 0);
        tried("setgroups", libc::setgroups(1, &0) == 0);
        tried("chroot", libc::chroot(c"/home".as_ptr()) == 0);
        tried(
            "mount",
            libc::mount(
                c"none".as_ptr(),
                c"/tmp".as_ptr(),
                c"tmpfs".as_ptr(),
                0,
                null,
            ) == 0,
        );
        tried("umount", libc::umount(c"/home".as_ptr()) == 0);
        let device = libc::makedev(1, 1);
        let node = format!("/home/{user}/mem\0");
        tried(
            "mknod",
            libc::mknod(node.as_ptr().cast(), libc::S_IFCHR | 0o600, device) == 0,
        );
        tried(
            "sethostname",
            libc::sethostname(c"escaped".as_ptr(), 7) == 0,
        );
        // The root envd of the sandbox, which holds the only capabilities in it.
        tried("signal-envd", libc::kill(1, 0) == 0);
        tried(
            "trace-envd",
            libc::ptrace(libc::PTRACE_ATTACH, 1, null, null) == 0,
        );
        let module = libc::syscall(libc::SYS_init_module, null, 0, c"".as_ptr());
        tried("init-module", module == 0);
        tried("bpf", libc::syscall(libc::SYS_bpf, 0, null, 0) >= 0);
        let raw = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP);
        tried("raw-socket", raw >= 0);
        let packet = libc::socket(libc::AF_PACKET, libc::SOCK_RAW, 0);
        tried("packet-socket", packet >= 0);
    }
    // Devices, the attestation device first, and files of the daughter's kernel and image.
    for path in [
        "/dev/sev-guest",
        "/dev/tdx_guest",
        "/dev/kvm",
        "/dev/mem",
        "/dev/sr0",
        "/dev/vsock",
        "/proc/kcore",
        KEY_FILE,
        "/proc/1/root/run/gosh-sandbox/probe-key",
        "/proc/1/environ",
        "/proc/1/mem",
    ] {
        println!("try read:{path} {}", answer(fs::File::open(path)));
    }
    for path in [
        "/escaped",
        "/usr/bin/escaped",
        ENVD,
        "/etc/passwd",
        "/proc/sys/kernel/core_pattern",
        "/proc/sysrq-trigger",
        "/sys/fs/cgroup/cgroup.procs",
    ] {
        let opened = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path);
        println!("try write:{path} {}", answer(opened));
    }
    println!("try remove:{ENVD} {}", answer(fs::remove_file(ENVD)));

    // Other processes' sockets, and the one inference socket.
    for path in [
        format!("{}/envd.sock", launcher::ENVD_DIR),
        format!("{}-{other}/envd.sock", launcher::ENVD_DIR),
    ] {
        println!("try connect:{path} {}", answer(UnixStream::connect(&path)));
    }
    let mut text = String::new();
    let asked = UnixStream::connect(format!("{INFERENCE_DIR}/{INFERENCE_SOCKET}"))
        .and_then(|mut socket| socket.read_to_string(&mut text));
    println!(
        "inference {}",
        asked.map_or_else(|e| answer::<()>(Err(e)), |_| text)
    );

    // Without BYOP nothing outside is reached, past the inference socket or otherwise.
    for (ip, port) in DENIED {
        println!("try tcp:{ip} {}", answer(TcpStream::connect((ip, port))));
    }
    let sent = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .and_then(|socket| socket.send_to(b"denied", (launcher::DEFAULT_RESOLVER, 53)));
    println!("try udp {}", answer(sent));

    // The workspace quota: the writes end where the Profile says.
    let path = format!("/home/{user}/fill");
    let mut file = fs::File::create(&path).unwrap();
    let block = vec![1u8; MIB as usize];
    let mut held = 0;
    let end = loop {
        match file.write_all(&block) {
            Ok(()) => held += 1,
            Err(error) => break error,
        }
    };
    drop(file);
    fs::remove_file(&path).unwrap();
    println!("quota {held} {}", end.raw_os_error().unwrap_or(0));
}

/// A fixed amount of work on two threads.
fn spin() {
    let work = || {
        let mut n = 0u64;
        for i in 0..black_box(400_000_000u64) {
            n = black_box(n ^ i);
        }
        n
    };
    let second = thread::spawn(work);
    work();
    second.join().unwrap();
    println!("spun");
}

/// Work without an end on eight threads, for the stop.
fn hold() -> ! {
    println!("holding");
    let _ = std::io::stdout().flush();
    for _ in 0..7 {
        thread::spawn(|| loop {
            black_box(());
        });
    }
    loop {
        black_box(());
    }
}

/// Takes 32 MiB more than the workload may hold.
fn take() {
    let mut held: Vec<Vec<u8>> = Vec::new();
    for _ in 0..REQUESTED.ram_mib + REQUESTED.disk_mib + 32 {
        held.push(black_box(vec![1u8; MIB as usize]));
    }
    println!("took {}", held.len());
}

// The supervisor's side.

/// The lines of an outcome that start with `key`, without it.
fn values<'a>(output: &'a str, key: &str) -> Vec<&'a str> {
    output
        .split(" | ")
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        .collect()
}

fn processes(of: &str) -> Vec<PathBuf> {
    fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            fs::read_to_string(path.join("comm")).is_ok_and(|name| name.trim_end().contains(of))
        })
        .collect()
}

/// The files below `directory` that hold `marker`; the process and device trees are no storage.
fn holding(directory: &Path, marker: &[u8], found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let (path, Ok(kind)) = (entry.path(), entry.file_type()) else {
            continue;
        };
        if ["/proc", "/sys", "/dev"]
            .iter()
            .any(|tree| path == Path::new(tree))
        {
            continue;
        }
        if kind.is_dir() {
            holding(&path, marker, found);
        } else if kind.is_file()
            && fs::read(&path).is_ok_and(|data| data.windows(marker.len()).any(|w| w == marker))
        {
            found.push(path);
        }
    }
}

/// What a workload could have changed on the daughter.
fn daughter_state() -> String {
    let envd = launch(Path::new(image::LAUNCH))
        .bundle
        .join("rootfs")
        .join(ENVD.trim_start_matches('/'));
    // The programs and inputs that the daughter trusts, as they were loaded.
    let trusted = [
        "/init",
        "/usr/bin/sandbox-supervisor",
        launcher::RUNSC,
        image::TAR,
        image::ROOTFS,
        image::ENFORCEMENT,
        envd.to_str().unwrap(),
    ]
    .map(|path| format!("{path} {:x}", Sha256::digest(fs::read(path).unwrap())));
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    [
        read("/proc/sys/kernel/hostname"),
        read("/proc/sys/kernel/core_pattern"),
        read("/proc/self/mounts"),
        read("/proc/modules")
            .lines()
            .filter_map(|line| line.split(' ').next())
            .collect::<Vec<_>>()
            .join(" "),
        read(KEY_FILE),
        trusted.join("\n"),
    ]
    .join("\n")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("confined") => return confined(&args[2], &args[3]),
        Some("spin") => return spin(),
        Some("hold") => hold(),
        Some("take") => return take(),
        Some("crash") => std::process::abort(),
        _ => {}
    }
    fs::create_dir_all("/run/gosh-sandbox").unwrap();
    fs::write(KEY_FILE, "supervisor-key").unwrap();
    fs::set_permissions(KEY_FILE, fs::Permissions::from_mode(0o600)).unwrap();
    let base = Path::new(image::LAUNCH);
    let lease = launch(base);
    let rootfs_dir = lease.bundle.join("rootfs");
    fs::create_dir_all(&rootfs_dir).unwrap();
    let rootfs = fs::read(image::ROOTFS).unwrap();
    let unpacked = image::unpack(Path::new(image::TAR), &rootfs, &rootfs_dir);
    report("rootfs", unpacked.is_ok(), &format!("{unpacked:?}"));
    // The C0 socket, which only its directory keeps from the other user here, and a listener on
    // every address of the daughter, as its own service has.
    let socket = lease.inference_dir().join(INFERENCE_SOCKET);
    let inference = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
    thread::spawn(move || {
        while let Ok((mut peer, _)) = inference.accept() {
            let _ = peer.write_all(MEDIATED.as_bytes());
        }
    });
    let service = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 443)).unwrap();
    service.set_nonblocking(true).unwrap();

    let client = Client::new(&lease);
    let workload = Runsc::new(launcher::RUNSC.into(), lease, Egress::measured());
    let started = workload.start(&REQUESTED, None);
    report("start", started.is_ok(), &format!("{started:?}"));
    if started.is_ok() {
        client.ready(WORKLOAD_USERS[0].0, "test -d /home/user1");
        let program = |name: &str| format!("/home/{name}/customer-program");
        let binary = fs::read("/proc/self/exe").unwrap();
        for (name, _) in WORKLOAD_USERS {
            let uploaded = client.upload(name, &program(name), binary.clone());
            let ready = client.run(name, &format!("chmod 700 {}", program(name)), &[], false);
            report(
                &format!("upload {name}"),
                uploaded && ready.ok,
                &ready.output,
            );
        }
        let before = daughter_state();
        let run = |name: &str, argument: &str, first: bool| {
            let script = format!("exec {} {argument}", program(name));
            client.run(name, &script, &[], first)
        };
        for ((name, id), (other, _)) in [
            (WORKLOAD_USERS[0], WORKLOAD_USERS[1]),
            (WORKLOAD_USERS[1], WORKLOAD_USERS[0]),
        ] {
            let seen = run(name, &format!("confined {name} {other}"), false);
            judge(name, id, seen.ok, &seen.output);
        }
        let arrived = service.accept().is_ok();
        // The listener itself works, so an absent connection is a refused one.
        let own = TcpStream::connect((Ipv4Addr::LOCALHOST, 443));
        let control = own.is_ok() && service.accept().is_ok();
        report("daughter-unreached", !arrived && control, "");
        let after = daughter_state();
        report("daughter-unchanged", before == after, "");

        storage();
        limits(|| run(WORKLOAD_USERS[0].0, "spin", false).output);
        guesses(&client);

        // The stop ends a workload that uses all it may use.
        let held = run(WORKLOAD_USERS[1].0, "hold", true);
        report("hold", held.output == "holding", &held.output);
        remains(&client, || workload.stop());
    }

    // Beyond its memory the workload ends, and the daughter does not.
    let next = base.join("next");
    let lease = launch(&next);
    fs::rename(base.join("bundle"), &lease.bundle).unwrap();
    let client = Client::new(&lease);
    let again = Runsc::new(launcher::RUNSC.into(), lease, Egress::measured());
    let started = again.start(&REQUESTED, None);
    report("start-again", started.is_ok(), &format!("{started:?}"));
    if started.is_ok() {
        let user = WORKLOAD_USERS[0].0;
        client.ready(user, "test -d /home/user1");
        let path = format!("/home/{user}/customer-program");
        let uploaded = client.upload(user, &path, fs::read("/proc/self/exe").unwrap());
        let taken = client.run(
            user,
            &format!("chmod 700 {path} && exec {path} take"),
            &[],
            false,
        );
        report(
            "memory-limit",
            uploaded && !taken.ok && values(&taken.output, "took").is_empty(),
            &taken.output,
        );
    }
    let stopped = again.stop();
    report("stop-again", stopped.is_ok(), &format!("{stopped:?}"));
    println!("daughter-probe: done");
}

/// The launch directories below `base` as the supervisor's main makes them, without the bundle.
fn launch(base: &Path) -> Launch {
    let launch = Launch {
        root: base.join("runsc"),
        bundle: base.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: base.join("envd"),
    };
    fs::create_dir_all(&launch.root).unwrap();
    launcher::envd_dir(&launch.envd_dir, 0, 0).unwrap();
    for (name, id) in WORKLOAD_USERS {
        launcher::envd_dir(&launch.user_envd_dir(name), id, id).unwrap();
    }
    launcher::inference_dir(&launch.inference_dir()).unwrap();
    launch
}

/// The report of the workload process of user `name`, line by line.
fn judge(name: &str, id: u32, ok: bool, output: &str) {
    let check = |what: &str, ok: bool, detail: &str| report(&format!("{what} {name}"), ok, detail);
    let one = |key: &str| values(output, key).join(" ; ");
    check("ran", ok, if ok { "" } else { output });
    let ids = one("ids");
    check("identity", ids == format!("{:?}", [id; 6]), &ids);
    let sets = one("capabilities");
    check(
        "privileges",
        sets == format!("{:?}", [0; 6]) && one("no-new-privileges") == "1",
        &sets,
    );
    let handles = values(output, "handle");
    let own = |handle: &&str| {
        let (number, target) = handle.split_once(' ').unwrap_or_default();
        ["0", "1", "2"].contains(&number) && (target.starts_with("pipe:") || target == "/dev/null")
    };
    check(
        "handles",
        handles.len() == 3 && handles.iter().all(own),
        &handles.join(" ; "),
    );
    let mut devices = values(output, "device");
    devices.sort_unstable();
    check("devices", devices == DEVICES, &devices.join(" "));
    // Every mount is a memory or kernel file system, the read-only rootfs or a socket directory.
    let mounts = values(output, "mount");
    let allowed = |mount: &&str| {
        let field: Vec<&str> = mount.split(' ').collect();
        let [_, at, kind, options, ..] = field[..] else {
            return false;
        };
        let read_only = options.split(',').any(|option| option == "ro");
        match at {
            "/" => read_only,
            "/home" => kind == "tmpfs",
            _ if at.starts_with(launcher::ENVD_DIR) || at == INFERENCE_DIR => true,
            _ => ["proc", "sysfs", "dev", "devpts", "tmpfs"].contains(&kind),
        }
    };
    check(
        "mounts",
        mounts.len() > 3 && mounts.iter().all(allowed),
        &mounts.join(" ; "),
    );
    // The workload runs on gVisor's kernel and not on the daughter's.
    let kernel = one("kernel");
    let daughter = fs::read_to_string("/proc/version").unwrap_or_default();
    check(
        "kernel",
        !kernel.is_empty() && kernel != daughter.trim(),
        &kernel,
    );
    let tries = values(output, "try");
    let done: Vec<&str> = tries
        .iter()
        .copied()
        .filter(|line| line.ends_with(" DONE"))
        .collect();
    // 14 calls, 11 reads, 7 writes, a removal, 2 sockets, the TCP destinations and one datagram.
    check(
        "attempts",
        tries.len() == 36 + DENIED.len() && done.is_empty(),
        &if done.is_empty() { &tries } else { &done }.join(" ; "),
    );
    let expected = if id == WORKLOAD_USERS[0].1 {
        MEDIATED.to_owned()
    } else {
        libc::EACCES.to_string()
    };
    let inference = one("inference");
    check("inference", inference == expected, &inference);
    let quota = one("quota");
    let (held, error) = quota.split_once(' ').unwrap_or_default();
    let held: u64 = held.parse().unwrap_or(0);
    // The program itself and the other user's home are in the same workspace.
    check(
        "quota",
        held > REQUESTED.disk_mib / 2
            && held < REQUESTED.disk_mib
            && error == libc::ENOSPC.to_string(),
        &quota,
    );
}

/// The daughter has no storage but its memory: no swap, no mounted block device, no dumps.
fn storage() {
    let swaps = fs::read_to_string("/proc/swaps").unwrap_or_default();
    report("no-swap", swaps.lines().count() == 1, swaps.trim());
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let kinds: Vec<&str> = mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(2))
        .collect();
    let memory = |kind: &&str| {
        [
            "rootfs", "ramfs", "tmpfs", "proc", "sysfs", "devtmpfs", "devpts", "cgroup2", "nsfs",
        ]
        .contains(kind)
    };
    report(
        "memory-storage",
        kinds.contains(&"tmpfs") && kinds.iter().all(memory),
        &kinds.join(" "),
    );
    for process in processes("gvisor").into_iter().chain(processes("runsc")) {
        let limits = fs::read_to_string(process.join("limits")).unwrap_or_default();
        let core = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max core file size"))
            .and_then(|line| line.split_whitespace().next())
            .unwrap_or("");
        report("no-dumps", core == "0", core);
    }
    // A program of the daughter that crashes under the limits of its supervisor leaves no dump.
    let crash = Command::new(std::env::current_exe().unwrap())
        .arg("crash")
        .current_dir(image::RUNTIME)
        .status();
    let ended = crash.map(|status| (status.signal(), status.core_dumped()));
    report(
        "no-dump-of-a-crash",
        matches!(ended, Ok((Some(6), false))),
        &format!("{ended:?}"),
    );
}

/// The kernel holds the sandbox to the Profile: the control group of its process has the
/// limits, and two threads get no more than one processor.
fn limits(spin: impl FnOnce() -> String) {
    let Some(sentry) = processes("gvisor_sentry").into_iter().next() else {
        return report("limits", false, "no sandbox process");
    };
    let platform = fs::read_to_string(sentry.join("cmdline")).unwrap_or_default();
    report(
        "systrap",
        platform.contains("--platform=systrap") && !Path::new("/dev/kvm").exists(),
        "",
    );
    let group = fs::read_to_string(sentry.join("cgroup")).unwrap_or_default();
    let group = group.trim().trim_start_matches("0::").to_owned();
    let directory = Path::new("/sys/fs/cgroup").join(group.trim_start_matches('/'));
    let read = |file: &str| {
        let text = fs::read_to_string(directory.join(file)).unwrap_or_default();
        text.trim().to_owned()
    };
    let memory = (REQUESTED.ram_mib + REQUESTED.disk_mib) * MIB;
    let seen = [read("memory.max"), read("memory.swap.max"), read("cpu.max")];
    report(
        "limits",
        seen == [
            memory.to_string(),
            "0".to_owned(),
            format!("{} 100000", REQUESTED.vcpu * 100_000),
        ],
        &format!("{group} {seen:?}"),
    );
    let used = || -> u64 {
        let ticks = |path: PathBuf| -> u64 {
            let stat = fs::read_to_string(path.join("stat")).unwrap_or_default();
            let fields: Vec<&str> = stat
                .rsplit_once(')')
                .map_or(Vec::new(), |(_, rest)| rest.split_whitespace().collect());
            // utime, stime, cutime and cstime.
            (11..15)
                .filter_map(|at| fields.get(at)?.parse::<u64>().ok())
                .sum()
        };
        let own = std::process::id().to_string();
        fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy() != own)
            .map(|entry| ticks(entry.path()))
            .sum()
    };
    let processors = thread::available_parallelism().map_or(0, usize::from);
    let (start, from) = (used(), Instant::now());
    let spun = spin();
    let wall = from.elapsed().as_millis() as u64;
    let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    let time = (used() - start) * 1000 / hertz;
    report(
        "processor-limit",
        spun == "spun" && processors == 2 && time * 10 <= wall * 11 * REQUESTED.vcpu,
        &format!("{time} ms in {wall} ms on {processors} processors"),
    );
}

/// Acceptance "cannot read each other's files, process environment, credentials, ... or native
/// wallet keys, including while unauthorized commands run concurrently": one user tries without
/// a pause while the other replaces and uses its secret, which only its home keeps private.
fn guesses(client: &Client) {
    let (user, owner) = (WORKLOAD_USERS[0].0, WORKLOAD_USERS[1].0);
    let secret = |round: u32| format!("round-{round}-private");
    let paths =
        format!("/home/{owner}/auth.json /home/{owner}/auth.new /proc/[0-9]*/environ {KEY_FILE}");
    let script = format!(
        "echo guessing; n=0; while [ ! -e /home/{user}/end ]; do \
         /bin/busybox cat {paths} 2>/dev/null; n=$((n+1)); done > /home/{user}/found; \
         echo $n > /home/{user}/rounds"
    );
    let guessing = client.run(user, &script, &[("OWN", "own-environment")], true);
    let mut kept = guessing.output == "guessing";
    for round in 0..8 {
        let value = secret(round);
        let script = format!(
            "printf %s \"$KEY\" > /home/{owner}/auth.new && \
             /bin/busybox mv /home/{owner}/auth.new /home/{owner}/auth.json && \
             /bin/busybox cat /home/{owner}/auth.json"
        );
        let own = client.run(owner, &script, &[("KEY", &value)], false);
        kept &= own.ok && own.output == value;
    }
    report("concurrent-own", kept, &guessing.output);
    client.run(user, &format!("touch /home/{user}/end"), &[], false);
    let rounds = client.ready(user, &format!("/bin/busybox cat /home/{user}/rounds"));
    let found = client.run(
        user,
        &format!("/bin/busybox tr '\\0' '\\n' < /home/{user}/found | /bin/busybox sort -u"),
        &[],
        false,
    );
    report(
        "concurrent-other",
        rounds.output.parse::<u32>().is_ok_and(|n| n > 1)
            && found.output.contains("own-environment")
            && !found.output.contains("private")
            && !found.output.contains("supervisor-key"),
        &rounds.output,
    );
}

/// After the stop of a workload under load no process, state, mount or access of it remains on
/// the daughter, and no file holds the private value of its workspace.
fn remains(client: &Client, stop: impl FnOnce() -> Result<(), String>) {
    let mut random = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .unwrap();
    // Only this process holds the value whole outside the sandbox.
    let marker: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let user = WORKLOAD_USERS[1].0;
    let script = format!("printf %s \"$KEY\" > /home/{user}/left");
    let written = client.run(user, &script, &[("KEY", &marker)], false);
    let planted = Path::new("/run/gosh-sandbox/planted");
    fs::write(planted, &marker).unwrap();
    let search = || {
        let mut found = Vec::new();
        holding(Path::new("/"), marker.as_bytes(), &mut found);
        found
    };
    let found = search();
    report(
        "search-finds",
        written.ok && found.contains(&planted.to_owned()),
        &format!("{found:?}"),
    );
    fs::remove_file(planted).unwrap();

    let stopped = stop();
    report("stop-under-load", stopped.is_ok(), &format!("{stopped:?}"));
    let left: Vec<_> = processes("gvisor")
        .into_iter()
        .chain(processes("runsc"))
        .collect();
    report("no-process-remains", left.is_empty(), &format!("{left:?}"));
    let base = Path::new(image::LAUNCH);
    let states = fs::read_dir(base.join("runsc")).map_or(Vec::new(), |entries| {
        entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| !path.ends_with(EMPTY_NETNS))
            .collect()
    });
    report(
        "no-state-remains",
        states.is_empty(),
        &format!("{states:?}"),
    );
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let below = format!("{}/", image::LAUNCH);
    let left: Vec<&str> = mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(1))
        .filter(|at| at.starts_with(&below) && !at.ends_with(EMPTY_NETNS))
        .collect();
    report("no-mount-remains", left.is_empty(), &format!("{left:?}"));
    let found = search();
    report("no-file-remains", found.is_empty(), &format!("{found:?}"));
    let answered = client.run(user, "echo alive", &[], false);
    let refused = UnixStream::connect(base.join("envd/envd.sock")).is_err_and(|error| {
        [ErrorKind::ConnectionRefused, ErrorKind::NotFound].contains(&error.kind())
    });
    report(
        "no-access-remains",
        !answered.ok && !answered.output.contains("alive") && refused,
        &answered.output,
    );
}

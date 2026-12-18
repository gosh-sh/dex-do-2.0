use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, TcpListener},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
};
use tee_miner_init::{
    configure_child, keep_capabilities, miner_arguments, parse_network, parse_tools, plan_network,
    public_tls_ip, tool_capabilities, Interface, NetworkPlan, ToolRecord, MAX_NETWORK_BYTES,
    MINER_GID, MINER_UID,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(test)]
mod daughter_launch_tests;

/// GOSH Sandbox §5 "Customer BYOP": the kernel modules of the supervisor's egress ruleset
/// (`sandbox_supervisor::launcher::egress_ruleset`: nf_tables, conntrack for `ct state`, the
/// nat chain type and masquerade) and of its veth link, in dependency order. A daughter loads
/// them before its supervisor starts.
const EGRESS_MODULES: [&str; 11] = [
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

/// The measured daughter supervisor; an image that holds it is a GOSH Sandbox daughter
/// image, whose init starts it instead of the miner.
const SUPERVISOR: &str = "/usr/bin/sandbox-supervisor";
fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn at<T>(operation: &str, result: io::Result<T>) -> Result<T> {
    result.map_err(|error| format!("{operation}: {error}").into())
}

fn trace(line: &str) -> Result<()> {
    let mut output = io::stdout().lock();
    writeln!(output, "{line}")?;
    output.flush()?;
    Ok(())
}

fn console_fd(file: File, path: &str) -> Result<OwnedFd> {
    // PID 1 may start without fd 0/1/2. Keep both source descriptors above
    // them so dup2 and dropping the original Files cannot close the new stdio.
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    at(&format!("duplicate {path}"), check(fd))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn mount(source: &str, target: &str, kind: &str, readonly: bool, dry: bool) -> Result<()> {
    if dry {
        return Ok(());
    }
    let operation = format!("mount {source} {target} {kind}");
    at(&operation, fs::create_dir_all(target))?;
    let (source, target, kind) = (
        CString::new(source)?,
        CString::new(target)?,
        CString::new(kind)?,
    );
    let flags = libc::MS_NOSUID
        | libc::MS_NOEXEC
        | if kind.as_bytes() == b"devtmpfs" {
            0
        } else {
            libc::MS_NODEV
        }
        | if readonly { libc::MS_RDONLY } else { 0 };
    // The initramfs is the root. The only block-device mount is the read-only
    // NoCloud ISO; it is removed before the miner starts.
    at(
        &operation,
        check(unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                kind.as_ptr(),
                flags,
                std::ptr::null(),
            )
        }),
    )?;
    Ok(())
}

fn module(path: &str, dry: bool) -> Result<()> {
    let operation = format!("finit_module {path}");
    trace(&operation)?;
    if !dry {
        let file = File::open(path)?;
        let result =
            unsafe { libc::syscall(libc::SYS_finit_module, file.as_raw_fd(), c"".as_ptr(), 0) };
        if result < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

fn bounded_file(path: impl AsRef<Path>) -> Result<String> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_NETWORK_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_NETWORK_BYTES {
        return Err("network-config exceeds 64 KiB".into());
    }
    Ok(String::from_utf8(bytes)?)
}

fn wait_path(path: &str, dry: bool) -> Result<()> {
    let operation = format!("wait {path}");
    trace(&operation)?;
    if dry {
        return Ok(());
    }
    // The kernel reports the node's creation; init sets no time of its own.
    let parent = Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .ok_or("wait path has no parent")?;
    let events = watch(parent, libc::IN_CREATE | libc::IN_MOVED_TO)?;
    while !at(&operation, Path::new(path).try_exists())? {
        read_events(&events)?;
    }
    Ok(())
}

/// An inotify descriptor that reports the `mask` events of the entries of `dir`.
fn watch(dir: &str, mask: u32) -> Result<OwnedFd> {
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
    check(fd)?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let dir = CString::new(dir)?;
    check(unsafe { libc::inotify_add_watch(fd.as_raw_fd(), dir.as_ptr(), mask) })?;
    Ok(fd)
}

/// Blocks until `fd` has data and consumes what one read returns.
fn read_events(fd: &OwnedFd) -> Result<()> {
    let mut buffer = [0u8; 4096];
    loop {
        let read = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if read >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error.into());
        }
    }
}

/// Waits without a time limit until one of `fds` is readable; returns which are.
fn wait_readable(fds: &[&OwnedFd]) -> Result<Vec<bool>> {
    let mut polls: Vec<_> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    while unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as _, -1) } < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error.into());
        }
    }
    Ok(polls.iter().map(|poll| poll.revents != 0).collect())
}

fn interfaces() -> Result<Vec<Interface>> {
    let mut result = Vec::new();
    for entry in at("read /sys/class/net", fs::read_dir("/sys/class/net"))? {
        let entry = at("read /sys/class/net", entry)?;
        let address = entry.path().join("address");
        result.push(Interface {
            name: entry
                .file_name()
                .into_string()
                .map_err(|_| "invalid interface name")?,
            macaddress: at(
                &format!("read {}", address.display()),
                fs::read_to_string(&address),
            )?
            .trim()
            .to_owned(),
        });
    }
    Ok(result)
}

fn socket_address(ip: Ipv4Addr) -> libc::sockaddr {
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    };
    // Linux's IPv4 ioctl ABI embeds sockaddr_in in a sockaddr of the same size.
    unsafe { std::mem::transmute(address) }
}

fn ifreq(name: &str) -> libc::ifreq {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dest, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *dest = byte as _;
    }
    request
}

fn configure_network(plan: &NetworkPlan, dry: bool) -> Result<()> {
    for address in &plan.addresses {
        trace(&format!(
            "network {} {}/{}",
            address.interface,
            address.address,
            u32::from(address.netmask).count_ones()
        ))?;
    }
    let socket = if dry {
        None
    } else {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        at("socket AF_INET SOCK_DGRAM", check(fd))?;
        Some(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    for address in &plan.addresses {
        for (operation, number, ip) in [
            ("SIOCSIFADDR", libc::SIOCSIFADDR, address.address),
            ("SIOCSIFNETMASK", libc::SIOCSIFNETMASK, address.netmask),
        ] {
            let operation = format!("{operation} {} {ip}", address.interface);
            trace(&operation)?;
            if let Some(socket) = &socket {
                let mut request = ifreq(&address.interface);
                request.ifr_ifru.ifru_addr = socket_address(ip);
                at(
                    &operation,
                    check(unsafe { libc::ioctl(socket.as_raw_fd(), number as _, &request) }),
                )?;
            }
        }
    }
    // Loopback carries the operator's SSH-tunnel endpoint inside the guest.
    for name in ["lo", plan.interface.as_str()] {
        let mut request = ifreq(name);
        let operation = format!("SIOCGIFFLAGS {name}");
        trace(&operation)?;
        if let Some(socket) = &socket {
            at(
                &operation,
                check(unsafe {
                    libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request)
                }),
            )?;
        }
        let operation = format!("SIOCSIFFLAGS {name} up");
        trace(&operation)?;
        if let Some(socket) = &socket {
            request.ifr_ifru.ifru_flags =
                unsafe { request.ifr_ifru.ifru_flags } | libc::IFF_UP as libc::c_short;
            at(
                &operation,
                check(unsafe {
                    libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request)
                }),
            )?;
        }
    }
    let device = CString::new(plan.interface.as_str())?;
    for route in &plan.routes {
        let operation = format!(
            "SIOCADDRT {} {}/{} {}",
            plan.interface,
            route.destination,
            u32::from(route.netmask).count_ones(),
            route
                .gateway
                .map(|ip| format!("via {ip}"))
                .unwrap_or("direct".into())
        );
        trace(&operation)?;
        if let Some(socket) = &socket {
            let mut request: libc::rtentry = unsafe { std::mem::zeroed() };
            request.rt_dst = socket_address(route.destination);
            request.rt_genmask = socket_address(route.netmask);
            request.rt_gateway = socket_address(route.gateway.unwrap_or(Ipv4Addr::UNSPECIFIED));
            request.rt_flags = (libc::RTF_UP
                | if route.gateway.is_some() {
                    libc::RTF_GATEWAY
                } else {
                    libc::RTF_HOST
                }) as _;
            request.rt_dev = device.as_ptr().cast_mut();
            at(
                &operation,
                check(unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCADDRT as _, &request) }),
            )?;
        }
    }
    trace("write /etc/resolv.conf")?;
    for line in plan.resolv_conf.lines() {
        trace(line)?;
    }
    if !dry {
        at(
            "write /etc/resolv.conf",
            fs::write("/etc/resolv.conf", &plan.resolv_conf),
        )?;
    }
    Ok(())
}

/// Only the miner user opens the device at `path`, a block device if `block`,
/// else a character device.
fn owner(path: &str, block: bool, dry: bool) -> Result<()> {
    let operation = format!("chown {path} {MINER_UID}:{MINER_GID} mode=0600");
    trace(&operation)?;
    if !dry {
        let kind = at(&operation, fs::metadata(path))?.file_type();
        if block && !kind.is_block_device() {
            return Err(format!("{operation}: not a block device").into());
        }
        if !block && !kind.is_char_device() {
            return Err(format!("{operation}: not a character device").into());
        }
        let name = CString::new(path)?;
        at(
            &operation,
            check(unsafe { libc::chown(name.as_ptr(), MINER_UID, MINER_GID) }),
        )?;
        at(
            &operation,
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)),
        )?;
    }
    Ok(())
}

extern "C" fn signal_handler(_: libc::c_int) {}

fn spawn_child(
    program: &str,
    args: &[String],
    (uid, gid): (u32, u32),
    capabilities: u64,
    cwd: &str,
    signals: libc::sigset_t,
    http01: Option<&TcpListener>,
) -> Result<libc::pid_t> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            check(libc::setgroups(0, std::ptr::null()))?;
            // T §3: only the capabilities of the record survive the uid change.
            check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
            check(libc::setgid(gid))?;
            check(libc::setuid(uid))?;
            keep_capabilities(capabilities)?;
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_DFL;
            check(libc::sigaction(
                libc::SIGTERM,
                &action,
                std::ptr::null_mut(),
            ))?;
            check(libc::sigprocmask(
                libc::SIG_UNBLOCK,
                &signals,
                std::ptr::null_mut(),
            ))
        });
    }
    configure_child(&mut command, http01)?;
    Ok(at(&format!("exec {program}"), command.spawn())?.id() as libc::pid_t)
}

/// The number of the blocked signal that `signal_fd` delivers next.
fn read_signal(signal_fd: &OwnedFd) -> Result<u32> {
    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    loop {
        let read = unsafe {
            libc::read(
                signal_fd.as_raw_fd(),
                (&mut info as *mut libc::signalfd_siginfo).cast(),
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        if read >= 0 {
            return Ok(info.ssi_signo);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            return Err(error.into());
        }
    }
}

/// The uid and gid of the tool at this zero-based `tools.json` record index.
fn tool_uid(index: usize) -> u32 {
    1001 + index as u32
}

fn tool_launch_trace(tool: &ToolRecord, argv: &[String], index: usize) -> Result<()> {
    let uid = tool_uid(index);
    trace(&format!(
        "exec tool {} uid={uid} gid={uid} groups=[] cwd=/run/miner/{} env=[] stdin=/dev/null no_new_privs=true caps={} argv={}",
        tool.id,
        tool.id,
        if tool_capabilities(&tool.id) == 0 { "[]" } else { "[CAP_SYS_TIME]" },
        serde_json::to_string(argv)?,
    ))
}

fn supervise(tools: &[ToolRecord], tls_ip: Ipv4Addr, dry: bool) -> Result<()> {
    let miner_args = miner_arguments(tools, tls_ip);
    let launches: Vec<_> = tools
        .iter()
        .enumerate()
        .filter_map(|(index, tool)| tool.argv.as_deref().map(|argv| (index, tool, argv)))
        .collect();
    trace(&format!(
        "exec /tee-miner{} uid={MINER_UID} gid={MINER_GID} groups=[] env=[] stdin=/dev/null no_new_privs=true",
        if miner_args.is_empty() { String::new() } else { format!(" {}", miner_args.join(" ")) }
    ))?;
    if dry {
        for &(index, tool, argv) in &launches {
            trace(&format!("wait /run/miner/{}/miner.sock", tool.id))?;
            trace(&format!(
                "ready /run/miner/{}/miner.sock socket=true other_write=true",
                tool.id
            ))?;
            tool_launch_trace(tool, argv, index)?;
        }
        trace("reap children; forward SIGTERM; power-off on miner exit")?;
        return Ok(());
    }
    let http01 = at(
        "bind HTTP-01 listener",
        TcpListener::bind((Ipv4Addr::UNSPECIFIED, 80)),
    )?;
    let mut signals: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut signals);
        libc::sigaddset(&mut signals, libc::SIGTERM);
        libc::sigaddset(&mut signals, libc::SIGCHLD);
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = signal_handler as *const () as usize;
        check(libc::sigaction(
            libc::SIGTERM,
            &action,
            std::ptr::null_mut(),
        ))?;
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &signals,
            std::ptr::null_mut(),
        ))?;
    }
    let miner = spawn_child(
        "/tee-miner",
        &miner_args,
        (MINER_UID, MINER_GID),
        0,
        "/",
        signals,
        Some(&http01),
    )?;
    drop(http01);
    trace(&format!("tee-miner-init: miner started pid={miner}"))?;
    let mut children = vec![(miner, None)];
    let (mut stopping, mut next_tool) = (false, 0);
    // The blocked SIGTERM and SIGCHLD arrive here; a socket wait adds the
    // kernel's reports on the socket's directory. No time of init's own.
    let signal_fd = unsafe { libc::signalfd(-1, &signals, libc::SFD_CLOEXEC) };
    check(signal_fd)?;
    let signal_fd = unsafe { OwnedFd::from_raw_fd(signal_fd) };
    let mut socket_watch: Option<OwnedFd> = None;
    trace("reap children; forward SIGTERM; power-off on miner exit")?;
    loop {
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid == miner {
                println!("tee-miner-init: miner exited status={status}; powering off");
                return Ok(());
            }
            if pid == 0 {
                break;
            }
            if pid < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(error.into());
            }
            if let Some(position) = children.iter().position(|&(child, _)| child == pid) {
                if let (_, Some(id)) = children.swap_remove(position) {
                    trace(&format!("tee-miner-init: tool {id} exited status={status}"))?;
                }
            }
        }
        if !stopping && next_tool < launches.len() {
            let (index, tool, argv) = launches[next_tool];
            let path = format!("/run/miner/{}/miner.sock", tool.id);
            if socket_watch.is_none() {
                trace(&format!("wait {path}"))?;
                let dir = Path::new(&path).parent().and_then(Path::to_str);
                socket_watch = Some(watch(
                    dir.ok_or("socket path has no parent")?,
                    libc::IN_CREATE | libc::IN_ATTRIB | libc::IN_MOVED_TO,
                )?);
            }
            let ready = match fs::metadata(&path) {
                Ok(metadata) => {
                    metadata.file_type().is_socket() && metadata.permissions().mode() & 0o002 != 0
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(format!("wait {path}: {error}").into()),
            };
            if ready {
                trace(&format!("ready {path} socket=true other_write=true"))?;
                tool_launch_trace(tool, argv, index)?;
                let uid = tool_uid(index);
                let pid = spawn_child(
                    &argv[0],
                    &argv[1..],
                    (uid, uid),
                    tool_capabilities(&tool.id),
                    &format!("/run/miner/{}", tool.id),
                    signals,
                    None,
                )?;
                children.push((pid, Some(tool.id.as_str())));
                trace(&format!(
                    "tee-miner-init: tool {} started pid={pid}",
                    tool.id
                ))?;
                next_tool += 1;
                socket_watch = None;
                continue;
            }
        }
        // Without a time of its own, init waits for a signal or, while a
        // socket is awaited, for a change in the socket's directory.
        if stopping {
            socket_watch = None;
        }
        let mut fds = vec![&signal_fd];
        fds.extend(socket_watch.as_ref());
        let readable = wait_readable(&fds)?;
        if let (Some(true), Some(events)) = (readable.get(1), &socket_watch) {
            read_events(events)?;
        }
        if readable[0] && read_signal(&signal_fd)? == libc::SIGTERM as u32 {
            stopping = true;
            for &(pid, _) in &children {
                if unsafe { libc::kill(pid, libc::SIGTERM) } < 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(libc::ESRCH) {
                        return Err(error.into());
                    }
                }
            }
        }
    }
}

/// Read only the exact locator frame from the provider's NoCloud seed. The
/// provider can put the submitted data in vendor-data and its own cloud-config
/// in user-data. Neither file is executed by the measured init.
fn read_daughter_locator(cidata: &Path) -> Result<Option<[u8; 40]>> {
    use tee_miner_provider_api::daughter_locator::{self, FRAME_BYTES, HEADER_BYTES, MARKER};

    let mut locator = None;
    for name in ["user-data", "vendor-data"] {
        let path = cidata.join(name);
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return at("read NoCloud locator", Err(error)),
        };
        let mut bytes = Vec::with_capacity(FRAME_BYTES + 1);
        at(
            "read NoCloud locator header",
            (&mut file)
                .take(HEADER_BYTES as u64)
                .read_to_end(&mut bytes),
        )?;
        if bytes.windows(MARKER.len()).any(|part| part == MARKER) {
            let remaining = FRAME_BYTES + 1 - bytes.len();
            at(
                "read NoCloud locator",
                file.take(remaining as u64).read_to_end(&mut bytes),
            )?;
            if locator.replace(daughter_locator::parse(&bytes)?).is_some() {
                return Err("duplicate daughter R2 locator".into());
            }
        }
    }
    Ok(locator)
}

/// An instance-id can open the VPSBG console identity only in its exact
/// positive decimal spelling. It is checked against the console before TDA2.
fn machine_id(metadata: &str) -> Option<u64> {
    let mut values = metadata
        .lines()
        .filter_map(|line| line.strip_prefix("instance-id:"));
    let value = values.next()?.trim();
    if values.next().is_some() {
        return None;
    }
    let value = value
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .or_else(|| {
            value
                .strip_prefix('\'')
                .and_then(|text| text.strip_suffix('\''))
        })
        .unwrap_or(value);
    let id: u64 = value.parse().ok()?;
    (id != 0 && id.to_string() == value).then_some(id)
}

fn private_directory(path: &Path) -> Result<()> {
    at("create private daughter inputs", fs::create_dir_all(path))?;
    at(
        "scope private daughter inputs",
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)),
    )?;
    Ok(())
}

fn private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    at(
        "write private daughter input",
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
            .write_all(bytes),
    )?;
    Ok(())
}

/// Module startup stages only discovery bytes and native provider observations.
/// The direct VLEK and stand paths keep their existing opening files.
fn daughter_inputs(cidata: &Path, runtime: &Path, etc: &Path, tls_ip: Ipv4Addr) -> Result<()> {
    let locator = read_daughter_locator(cidata)?;
    private_directory(runtime)?;
    if let Some(locator) = locator {
        private_file(&runtime.join("r2-locator"), &locator)?;
        private_file(&runtime.join("public-ip"), tls_ip.to_string().as_bytes())?;
        let path = cidata.join("meta-data");
        if let Some(id) = bounded_file(&path).ok().as_deref().and_then(machine_id) {
            private_file(&runtime.join("machine-id"), id.to_string().as_bytes())?;
        }
        return Ok(());
    }

    if !cidata.join("boot-input.json").try_exists()? {
        return Err("missing original R2 locator or direct VLEK inputs".into());
    }
    private_directory(etc)?;
    for (name, dir) in [
        ("boot-input.json", runtime),
        ("network-release.json", etc),
        ("daughter-manifest.json", etc),
    ] {
        let source = cidata.join(name);
        match fs::read(source) {
            Ok(bytes) => private_file(&dir.join(name), &bytes)?,
            Err(error) if name != "boot-input.json" && error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return at("read direct daughter input", Err(error)),
        }
    }
    Ok(())
}

/// Starts the daughter supervisor as root (it starts runsc), forwards SIGTERM to it and
/// returns, so that init powers off, once it exits.
/// The daughter's root for runsc, which pivots its Sentry and Gofer into private roots: a
/// pivot needs a root mount with a parent, which the initramfs is not. As switch_root does,
/// init copies the initramfs into a tmpfs, moves its mounts there, frees the initramfs and
/// makes the tmpfs the root. runsc then needs `/tmp` for the Sentry's chroot, and the
/// launch directory (the supervisor's `image::LAUNCH`) on a mount that allows exec, since the
/// Gofer remounts the bundle's rootfs without `noexec`.
fn daughter_root() -> Result<()> {
    const NEW: &str = "/sysroot";
    const MOVED: [&str; 4] = ["/dev", "/proc", "/sys", "/run"];
    trace(&format!("mount tmpfs {NEW} tmpfs exec"))?;
    tmpfs_exec(NEW)?;
    let keep = |name: &str| name == &NEW[1..] || MOVED.iter().any(|m| name == &m[1..]);
    let entries: Vec<_> = at("read /", fs::read_dir("/"))?
        .collect::<io::Result<Vec<_>>>()
        .map_err(|error| format!("read /: {error}"))?;
    for entry in &entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !keep(&name) {
            trace(&format!("copy /{name} {NEW}/{name}"))?;
            copy_tree(&entry.path(), &Path::new(NEW).join(&name))?;
        }
    }
    for source in MOVED {
        let target = format!("{NEW}{source}");
        trace(&format!("move {source} {target}"))?;
        at(&format!("mkdir {target}"), fs::create_dir_all(&target))?;
        move_mount(source, &target)?;
    }
    for entry in &entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !keep(&name) {
            let path = entry.path();
            let removed = if entry.file_type().is_ok_and(|t| t.is_dir()) {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            at(&format!("free /{name}"), removed)?;
        }
    }
    trace(&format!("switch root {NEW}"))?;
    at("chdir", std::env::set_current_dir(NEW))?;
    move_mount(".", "/")?;
    at("chroot", check(unsafe { libc::chroot(c".".as_ptr()) }))?;
    at("chdir /", std::env::set_current_dir("/"))?;
    // The supervisor's egress loads its ruleset with `nft -f -`, which opens `/dev/stdin`;
    // devtmpfs has no such link.
    trace("link /dev/stdin /proc/self/fd/0")?;
    at(
        "link /dev/stdin",
        std::os::unix::fs::symlink("/proc/self/fd/0", "/dev/stdin"),
    )?;
    trace("mkdir /tmp mode=1777")?;
    at("mkdir /tmp", fs::create_dir_all("/tmp"))?;
    at(
        "chmod /tmp",
        fs::set_permissions("/tmp", fs::Permissions::from_mode(0o1777)),
    )?;
    trace(&format!("mount tmpfs {LAUNCH} tmpfs exec"))?;
    tmpfs_exec(LAUNCH)
}

/// The launch directory of the supervisor (`sandbox_supervisor::image::LAUNCH`).
const LAUNCH: &str = "/run/gosh-sandbox/launch";

fn tmpfs_exec(target: &str) -> Result<()> {
    at(&format!("mkdir {target}"), fs::create_dir_all(target))?;
    let target = CString::new(target)?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV;
    at(
        "mount tmpfs",
        check(unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                target.as_ptr(),
                c"tmpfs".as_ptr(),
                flags,
                std::ptr::null(),
            )
        }),
    )
}

fn move_mount(source: &str, target: &str) -> Result<()> {
    let (source, target) = (CString::new(source)?, CString::new(target)?);
    at(
        "move mount",
        check(unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_MOVE,
                std::ptr::null(),
            )
        }),
    )
}

fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    let operation = format!("copy {}", source.display());
    let meta = at(&operation, fs::symlink_metadata(source))?;
    let kind = meta.file_type();
    if kind.is_symlink() {
        let link = at(&operation, fs::read_link(source))?;
        at(&operation, std::os::unix::fs::symlink(link, target))?;
    } else if kind.is_dir() {
        at(&operation, fs::create_dir(target))?;
        for entry in at(&operation, fs::read_dir(source))? {
            let entry = at(&operation, entry)?;
            copy_tree(&entry.path(), &target.join(entry.file_name()))?;
        }
        at(&operation, fs::set_permissions(target, meta.permissions()))?;
    } else {
        at(&operation, fs::copy(source, target))?;
    }
    Ok(())
}

fn supervise_daughter() -> Result<()> {
    let mut signals: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut signals);
        libc::sigaddset(&mut signals, libc::SIGTERM);
        libc::sigaddset(&mut signals, libc::SIGCHLD);
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = signal_handler as *const () as usize;
        check(libc::sigaction(
            libc::SIGTERM,
            &action,
            std::ptr::null_mut(),
        ))?;
        check(libc::sigprocmask(
            libc::SIG_BLOCK,
            &signals,
            std::ptr::null_mut(),
        ))?;
    }
    trace(&format!(
        "exec {SUPERVISOR} uid=0 gid=0 env=[] stdin=/dev/null"
    ))?;
    let mut command = Command::new(SUPERVISOR);
    command
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    unsafe {
        command.pre_exec(move || {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = libc::SIG_DFL;
            check(libc::sigaction(
                libc::SIGTERM,
                &action,
                std::ptr::null_mut(),
            ))?;
            check(libc::sigprocmask(
                libc::SIG_UNBLOCK,
                &signals,
                std::ptr::null_mut(),
            ))
        });
    }
    let supervisor = at(&format!("exec {SUPERVISOR}"), command.spawn())?.id() as libc::pid_t;
    trace(&format!(
        "tee-miner-init: supervisor started pid={supervisor}"
    ))?;
    let signal_fd = unsafe { libc::signalfd(-1, &signals, libc::SFD_CLOEXEC) };
    check(signal_fd)?;
    let signal_fd = unsafe { OwnedFd::from_raw_fd(signal_fd) };
    trace("reap children; forward SIGTERM; power-off on supervisor exit")?;
    loop {
        if read_signal(&signal_fd)? == libc::SIGTERM as u32 {
            if unsafe { libc::kill(supervisor, libc::SIGTERM) } < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error.into());
                }
            }
            continue;
        }
        loop {
            let mut status = 0;
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid == supervisor {
                println!("tee-miner-init: supervisor exited status={status}; powering off");
                return Ok(());
            }
            if pid == 0 {
                break;
            }
            if pid < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(error.into());
            }
        }
    }
}

fn boot(dry: Option<(&str, Vec<Interface>, Option<&str>)>) -> Result<()> {
    let planning = dry.is_some();
    let daughter = !planning && Path::new(SUPERVISOR).exists();
    let mounts = [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
        ("tmpfs", "/run", "tmpfs"),
    ];
    let inherited_output = planning || unsafe { libc::fcntl(1, libc::F_GETFD) } >= 0;
    for (source, target, kind) in mounts {
        if inherited_output {
            trace(&format!("mount {source} {target} {kind}"))?;
        }
        mount(source, target, kind, false, planning)?;
    }
    if !planning {
        let console = console_fd(
            at(
                "open /dev/console",
                OpenOptions::new().write(true).open("/dev/console"),
            )?,
            "/dev/console",
        )?;
        let null = console_fd(at("open /dev/null", File::open("/dev/null"))?, "/dev/null")?;
        for fd in [1, 2] {
            at(
                "console /dev/console stdout/stderr",
                check(unsafe { libc::dup2(console.as_raw_fd(), fd) }),
            )?;
        }
        at(
            "console stdin=/dev/null",
            check(unsafe { libc::dup2(null.as_raw_fd(), 0) }),
        )?;
        if !inherited_output {
            // The archive has no device nodes. Replay the completed early
            // mounts once devtmpfs has supplied a usable console.
            for (source, target, kind) in mounts {
                trace(&format!("mount {source} {target} {kind}"))?;
            }
        }
    }
    trace("console /dev/console stdin=/dev/null")?;
    module("/lib/modules/isofs.ko", planning)?;
    wait_path("/dev/sr0", planning)?;
    trace("label /dev/sr0 cidata")?;
    if !planning {
        let operation = "label /dev/sr0 cidata";
        let mut iso = at(operation, File::open("/dev/sr0"))?;
        at(operation, iso.seek(SeekFrom::Start(16 * 2048 + 40)))?;
        let mut label = [0; 32];
        at(operation, iso.read_exact(&mut label))?;
        if !std::str::from_utf8(&label)?
            .trim()
            .eq_ignore_ascii_case("cidata")
        {
            return Err("/dev/sr0 is not the cidata ISO".into());
        }
    }
    trace("mount /dev/sr0 /run/cidata iso9660 ro")?;
    mount("/dev/sr0", "/run/cidata", "iso9660", true, planning)?;
    let (path, interfaces, tools_override) = match dry {
        Some(value) => value,
        None => ("/run/cidata/network-config", interfaces()?, None),
    };
    trace("read /run/cidata/network-config")?;
    let text = bounded_file(path).map_err(|error| format!("read {path}: {error}"))?;
    let config = parse_network(&text).map_err(|error| format!("parse {path}: {error}"))?;
    let plan =
        plan_network(&config, &interfaces).map_err(|error| format!("plan {path}: {error}"))?;
    let tls_ip = public_tls_ip(&plan).map_err(|error| format!("plan {path}: {error}"))?;
    configure_network(&plan, planning)?;
    if daughter {
        daughter_inputs(
            Path::new("/run/cidata"),
            Path::new("/run/gosh-sandbox"),
            Path::new("/etc/gosh-sandbox"),
            tls_ip,
        )?;
    }
    trace("unmount /run/cidata")?;
    if !planning {
        at(
            "unmount /run/cidata",
            check(unsafe { libc::umount(c"/run/cidata".as_ptr()) }),
        )?;
    }
    // T §3.5: the candidates are on any bus. The kernel has its NVMe driver as
    // modules; loading one returns after its probe, so the list sees the disks.
    module("/lib/modules/nvme-auth.ko", planning)?;
    module("/lib/modules/nvme-core.ko", planning)?;
    module("/lib/modules/nvme.ko", planning)?;
    // T §3.5: only the miner user can open the candidates for the state disk.
    if !daughter {
        trace("list /sys/block")?;
    }
    if !planning && !daughter {
        let disks = tee_miner_provider_api::state_disk_candidates(
            Path::new("/sys/block"),
            Path::new("/dev"),
        )
        .map_err(|error| format!("list /sys/block: {error}"))?;
        for name in disks {
            let path = format!("/dev/{name}");
            wait_path(&path, planning)?;
            owner(&path, true, planning)?;
        }
    }
    module("/lib/modules/tsm.ko", planning)?;
    module("/lib/modules/sev-guest.ko", planning)?;
    wait_path("/dev/sev-guest", planning)?;
    if daughter {
        for name in EGRESS_MODULES {
            module(&format!("/lib/modules/{name}.ko"), planning)?;
        }
        daughter_root()?;
        // GOSH Sandbox §1 "native cgroups": runsc applies the workload's Profile limits in
        // the daughter's cgroup hierarchy.
        trace("mount cgroup2 /sys/fs/cgroup cgroup2")?;
        mount("cgroup2", "/sys/fs/cgroup", "cgroup2", false, planning)?;
        return supervise_daughter();
    }
    trace("read /etc/tee-miner/tools.json")?;
    let tool_file = if planning {
        match tools_override {
            Some(path) => at(&format!("read {path}"), fs::read_to_string(path))?,
            None => include_str!("../../../deploy/uki/tools.json").to_owned(),
        }
    } else {
        at(
            "read /etc/tee-miner/tools.json",
            fs::read_to_string("/etc/tee-miner/tools.json"),
        )?
    };
    let tools = parse_tools(&tool_file)
        .map_err(|error| format!("parse /etc/tee-miner/tools.json: {error}"))?;
    for (index, tool) in tools.iter().enumerate() {
        let path = format!("/run/miner/{}", tool.id);
        let operation = format!("mkdir {path}");
        trace(&operation)?;
        if !planning {
            at(&operation, fs::create_dir_all(&path))?;
        }
        // Only the miner (owner) and this tool (group) can reach its socket.
        let gid = tool_uid(index);
        let operation = format!("chown {path} {MINER_UID}:{gid} mode=0750");
        trace(&operation)?;
        if !planning {
            at(
                &operation,
                fs::set_permissions(&path, fs::Permissions::from_mode(0o750)),
            )?;
            let name = CString::new(path)?;
            at(
                &operation,
                check(unsafe { libc::chown(name.as_ptr(), MINER_UID, gid) }),
            )?;
        }
        // T §3.5: the record's own directory on the memory-only `/run`, for the key files of
        // T §16, item 1.
        let path = format!("/run/tool/{}", tool.id);
        let operation = format!("mkdir {path}");
        trace(&operation)?;
        if !planning {
            at(&operation, fs::create_dir_all(&path))?;
        }
        let operation = format!("chown {path} {gid}:{gid} mode=0700");
        trace(&operation)?;
        if !planning {
            at(
                &operation,
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)),
            )?;
            let name = CString::new(path)?;
            at(
                &operation,
                check(unsafe { libc::chown(name.as_ptr(), gid, gid) }),
            )?;
        }
    }
    owner("/dev/sev-guest", false, planning)?;
    supervise(&tools, tls_ip, planning)
}

fn dry_run(args: &[String]) -> Result<()> {
    if args.first().is_some_and(|arg| arg == "--check-tools") {
        if args.len() != 2 {
            return Err("usage: tee-miner-init --check-tools path".into());
        }
        let path = &args[1];
        let text = at(&format!("read {path}"), fs::read_to_string(path))?;
        parse_tools(&text).map_err(|error| format!("parse {path}: {error}"))?;
        return Ok(());
    }
    if args.len() < 4 || args[0] != "--plan" || !args.len().is_multiple_of(2) {
        return Err("usage: tee-miner-init --plan network-config --interface name=mac [--interface name=mac] [--tools-file path]".into());
    }
    let mut interfaces = Vec::new();
    let mut tools_file = None;
    for pair in args[2..].as_chunks::<2>().0 {
        match pair[0].as_str() {
            "--interface" => {
                let (name, macaddress) = pair[1].split_once('=').ok_or("expected name=mac")?;
                interfaces.push(Interface {
                    name: name.into(),
                    macaddress: macaddress.into(),
                });
            }
            "--tools-file" if tools_file.is_none() => tools_file = Some(pair[1].as_str()),
            _ => return Err("expected --interface name=mac or one --tools-file path".into()),
        }
    }
    if interfaces.is_empty() {
        return Err("at least one --interface name=mac required".into());
    }
    boot(Some((&args[1], interfaces, tools_file)))
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        if let Err(error) = dry_run(&args) {
            println!("tee-miner-init: {error}");
            std::process::exit(1);
        }
        return;
    }
    if unsafe { libc::getpid() } != 1 {
        println!("tee-miner-init: boot requires PID 1; use --plan for a dry run");
        std::process::exit(1);
    }
    std::panic::set_hook(Box::new(|_| {
        println!("tee-miner-init: panic; powering off");
        let _ = io::stdout().flush();
    }));
    match std::panic::catch_unwind(|| boot(None)) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => println!("tee-miner-init: {error}; powering off"),
        Err(_) => {}
    }
    let _ = io::stdout().flush();
    unsafe {
        libc::reboot(libc::RB_POWER_OFF);
    }
    loop {
        unsafe {
            libc::pause();
        }
    }
}

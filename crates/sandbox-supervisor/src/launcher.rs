//! The gVisor launch of the lease workload (GOSH Sandbox §1, §5, Interfaces §5).
//!
//! GOSH Sandbox §1: one lease, one daughter CVM and gVisor Systrap; separate users,
//! namespaces, private rootfs/workspace, restricted devices/capabilities, native cgroups
//! and deny-by-default egress; no CVM root, launcher socket or keys for the workload;
//! workspace in guest-private memory. The base has no inference, so the
//! workload has no network at all (`--network=none`), except explicit customer BYOP
//! (GOSH Sandbox §5 "Customer BYOP"): then gVisor's own network stack runs in a
//! dedicated namespace whose only route leads through [`egress_ruleset`], which admits
//! new outbound TCP and DNS to public IPv4 destinations other than the parent's only.
//! The workload's resolver is its own ordinary configuration: the image's
//! `/etc/resolv.conf` links to [`RESOLVER_CONFIG`] in the workspace, which starts with
//! [`DEFAULT_RESOLVER`] and which the default workload user may change.
//! envd, which is untrusted, runs as root inside gVisor with only the capabilities it
//! needs to start processes and write files as the workload users, and serves the trusted
//! gateway through a Unix socket in a root-only host directory that no workload user can
//! reach.
//!
//! What this isolates: Linux processes and files of different workload users of one lease,
//! by ordinary uids, private homes and the kernel's (gVisor's) permission checks. It is not
//! application end-user authorization: the lease has one administrative principal, the
//! renter, whose access token may act as any workload user (Interfaces §4.3), and the gateway
//! authenticates no other principal (GOSH Sandbox §9 is not implemented here).

use crate::lease::{Byop, Workload};
use sandbox_records::Profile;
use serde_json::{json, Value};
use std::{
    fs::{DirBuilder, Permissions},
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::{chown, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
};

/// The runsc binary of the measured image.
pub const RUNSC: &str = "/usr/bin/runsc";
/// The fixed unprivileged users of the measured rootfs (name, uid = gid), each with its
/// own home `/home/<name>` mode 0700 on the one lease workspace; envd starts each process
/// and writes each file as the user the request selects, never root. Two is the minimum
/// that separates workloads of one lease at all (GOSH Sandbox §9: a shared UID gives no
/// mutual confidentiality; Acceptance "separately authorized workloads cannot read each
/// other's files"): `user`, E2B's default (Interfaces §5 pins E2B), and `user1`. Users are
/// not created on demand: the rootfs, with its `/etc/passwd`, is read-only and measured, and
/// no workload process runs as root (Interfaces §5 "no arbitrary system users").
pub const WORKLOAD_USERS: [(&str, u32); 2] = [("user", 1000), ("user1", 1001)];
/// The lease workspace (Interfaces §5 "lease-workspace paths"): the users' homes.
pub const WORKSPACE: &str = "/home";
/// Where envd's socket directory appears inside the sandbox; each workload user's own
/// envd has its socket directory at `ENVD_DIR-<name>`.
pub const ENVD_DIR: &str = "/run/envd";

/// Interfaces §5 "Native inference test path": where the workload finds the private socket of
/// the test buyer's C0 handler.
pub const INFERENCE_DIR: &str = "/run/inference";

/// The C0 socket's name in [`INFERENCE_DIR`].
pub const INFERENCE_SOCKET: &str = "inference.sock";
/// The capabilities of envd, which runs as root inside gVisor (never on the daughter):
/// giving each workload user its home (chown, dac_override), starting that user's own
/// envd and a process as a workload user (setgid, setuid) and signalling it (kill). A
/// started process, and each user's own envd, changes to an unprivileged uid and so
/// keeps none of them, and `noNewPrivileges` stops it from gaining any.
pub const ENVD_CAPABILITIES: [&str; 5] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
];

/// The adapted envd of the image (Interfaces §5: built from the pinned source), serving
/// only the Unix socket in `ENVD_DIR`, outside Firecracker and without its own cgroups
/// (gVisor and the OCI limits enforce them). Before envd starts, the fresh workspace gets
/// each user's private home and [`RESOLVER_CONFIG`] with [`DEFAULT_RESOLVER`]. The image's
/// `/tmp` is a plain directory: gVisor mounts its own memory-backed tmpfs there, which it
/// cannot do on a link into the workspace that does not exist yet at sandbox setup. One envd per workload user plus the root one, and no fewer: the root envd
/// starts processes as the selected user (envd sets the user's uid, gid and groups, and
/// setting groups needs `CAP_SETGID`, so an envd running as a workload user cannot start
/// processes), but its file operations open the path as root and so would follow a link
/// the user planted into another user's home; each user's own envd, running as that user,
/// serves that user's file operations, so the kernel checks every path with that user's
/// permissions.
pub fn envd_argv() -> [String; 3] {
    let (_, owner) = WORKLOAD_USERS[0];
    let mut script = format!(
        "echo 'nameserver {DEFAULT_RESOLVER}' > {RESOLVER_CONFIG} \
         && chown {owner}:{owner} {RESOLVER_CONFIG}"
    );
    for (name, id) in WORKLOAD_USERS {
        script.push_str(&format!(
            " && mkdir -m 700 {WORKSPACE}/{name} && chown {id}:{id} {WORKSPACE}/{name} \
             && {{ su -s /bin/sh -c 'exec /usr/bin/envd -isnotfc -no-cgroups \
             -socket {ENVD_DIR}-{name}/envd.sock' {name} & }}"
        ));
    }
    script.push_str(" && exec /usr/bin/envd -isnotfc -no-cgroups -socket /run/envd/envd.sock");
    ["/bin/sh".to_owned(), "-c".to_owned(), script]
}

/// The public resolver the BYOP workload uses unless the customer configures another
/// (GOSH Sandbox §5 "Customer BYOP").
pub const DEFAULT_RESOLVER: Ipv4Addr = Ipv4Addr::new(9, 9, 9, 9);
/// The workload's resolver configuration, the target of the image's `/etc/resolv.conf`
/// link: on the workspace, so it shares its size limit, and owned by the default workload
/// user `user`, so the customer selects another resolver by ordinary workload
/// configuration. No resolver is trusted: the egress filters actual destinations, so a
/// nonpublic resolver or the parent is never reached whatever this file names.
pub const RESOLVER_CONFIG: &str = "/home/.resolv.conf";

/// Destinations the BYOP workload never reaches: nonpublic, loopback, link-local (and so
/// metadata), shared, documentation, benchmark (the lease link itself), multicast and
/// reserved IPv4 ranges.
pub const NONPUBLIC: [(Ipv4Addr, u8); 14] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];

/// A public IPv4 address: in none of the [`NONPUBLIC`] ranges.
pub fn public(ip: Ipv4Addr) -> bool {
    let ip = u32::from(ip);
    NONPUBLIC
        .iter()
        .all(|(net, len)| (ip ^ u32::from(*net)) >> (32 - u32::from(*len)) != 0)
}

/// The iproute2 and nftables binaries and the IPv4 forwarding switch of the measured
/// image, which build and remove the BYOP egress.
pub const IP: &str = "/usr/sbin/ip";
pub const NFT: &str = "/usr/sbin/nft";
pub const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// The named network namespace of the BYOP workload.
pub const NETNS: &str = "gosh-lease";
/// The daughter-side and namespace-side ends of the namespace's one veth link.
pub const HOST_IF: &str = "gosh-byop0";
pub const LEASE_IF: &str = "gosh-byop1";
const HOST_ADDR: &str = "198.18.0.1/30";
const LEASE_ADDR: &str = "198.18.0.2/30";
const GATEWAY: &str = "198.18.0.1";

/// The BYOP egress enforcement (GOSH Sandbox §5 "Customer BYOP"). It filters actual
/// destination addresses, not names, so a rebound DNS answer reaches nothing more. From
/// the lease link only IPv4 passes; [`NONPUBLIC`] destinations and the parent's
/// addresses are dropped; the daughter itself (its endpoint and every service) is never
/// reached; only new TCP connections and DNS (UDP port 53) start, and replies return
/// only on connections the lease opened, so there is no inbound listener. All other
/// forwarding of the daughter stays dropped.
pub fn egress_ruleset(parent: &[Ipv4Addr]) -> String {
    let set = |elements: Vec<String>| {
        if elements.is_empty() {
            String::new()
        } else {
            format!("\n\t\telements = {{ {} }}", elements.join(", "))
        }
    };
    let nonpublic = set(NONPUBLIC.iter().map(|(n, l)| format!("{n}/{l}")).collect());
    let parent = set(parent.iter().map(Ipv4Addr::to_string).collect());
    format!(
        r#"table inet gosh_byop {{
	set nonpublic {{
		type ipv4_addr
		flags interval{nonpublic}
	}}
	set parent {{
		type ipv4_addr{parent}
	}}
	chain input {{
		type filter hook input priority filter; policy accept;
		iifname "gosh-byop0" drop
	}}
	chain forward {{
		type filter hook forward priority filter; policy drop;
		iifname "gosh-byop0" meta nfproto != ipv4 drop
		iifname "gosh-byop0" ip daddr @nonpublic drop
		iifname "gosh-byop0" ip daddr @parent drop
		iifname "gosh-byop0" ct state established,related accept
		oifname "gosh-byop0" ct state established,related accept
		iifname "gosh-byop0" ct state new meta l4proto tcp accept
		iifname "gosh-byop0" ct state new udp dport 53 accept
	}}
	chain postrouting {{
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 198.18.0.2 oifname != "gosh-byop0" masquerade
	}}
}}
"#
    )
}

/// The measured image's tools of the BYOP egress; a test substitutes stand-ins.
pub struct Egress {
    pub ip: PathBuf,
    pub nft: PathBuf,
    pub ip_forward: PathBuf,
}

impl Egress {
    pub fn measured() -> Self {
        Self {
            ip: IP.into(),
            nft: NFT.into(),
            ip_forward: IP_FORWARD.into(),
        }
    }

    /// The namespace, its veth link and its one default route, in order.
    pub fn up_argv(&self) -> Vec<Vec<String>> {
        let ip = self.ip.display().to_string();
        let argv = |args: &[&str]| {
            std::iter::once(ip.clone())
                .chain(args.iter().map(|a| (*a).to_owned()))
                .collect()
        };
        vec![
            argv(&["netns", "add", NETNS]),
            argv(&[
                "link", "add", HOST_IF, "type", "veth", "peer", "name", LEASE_IF, "netns", NETNS,
            ]),
            argv(&["addr", "add", HOST_ADDR, "dev", HOST_IF]),
            argv(&["link", "set", HOST_IF, "up"]),
            argv(&["-n", NETNS, "addr", "add", LEASE_ADDR, "dev", LEASE_IF]),
            argv(&["-n", NETNS, "link", "set", LEASE_IF, "up"]),
            argv(&["-n", NETNS, "route", "add", "default", "via", GATEWAY]),
        ]
    }

    /// Removes the rules and the namespace with its link (and so every lease connection).
    pub fn down_argv(&self) -> Vec<Vec<String>> {
        let (ip, nft) = (
            self.ip.display().to_string(),
            self.nft.display().to_string(),
        );
        vec![
            vec![
                nft,
                "delete".into(),
                "table".into(),
                "inet".into(),
                "gosh_byop".into(),
            ],
            vec![ip, "netns".into(), "delete".into(), NETNS.into()],
        ]
    }

    /// Builds the egress: rules first, then the namespace, then forwarding.
    fn up(&self, parent: &[Ipv4Addr]) -> Result<(), String> {
        let mut nft = Command::new(&self.nft)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "cannot start nft".to_owned())?;
        let written = nft
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(egress_ruleset(parent).as_bytes()).is_ok());
        if !(nft.wait().is_ok_and(|s| s.success()) && written) {
            return Err("cannot install the egress rules".to_owned());
        }
        for argv in self.up_argv() {
            if !run(&argv) {
                return Err("cannot create the egress namespace".to_owned());
            }
        }
        std::fs::write(&self.ip_forward, "1").map_err(|_| "cannot enable forwarding".to_owned())
    }

    /// Adds an address to the parent's; its rule precedes the one that admits open connections.
    fn deny(&self, parent: Ipv4Addr) -> bool {
        let add = ["add", "element", "inet", "gosh_byop", "parent"];
        let mut argv = vec![self.nft.display().to_string()];
        argv.extend(add.map(str::to_owned));
        argv.push(format!("{{ {parent} }}"));
        run(&argv)
    }

    /// Ends forwarding, then removes the rules and the namespace; each step runs even if
    /// an earlier one failed.
    fn down(&self) {
        let _ = std::fs::write(&self.ip_forward, "0");
        for argv in self.down_argv() {
            run(&argv);
        }
    }
}

fn run(argv: &[String]) -> bool {
    Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The requested Profile ceilings (Interfaces §2 Profile: all positive).
pub struct Limits {
    pub vcpu: u64,
    pub ram_mib: u64,
    pub disk_mib: u64,
}

/// Host-side locations of one launch.
pub struct Launch {
    /// runsc state directory.
    pub root: PathBuf,
    /// OCI bundle holding `config.json` and the read-only `rootfs`.
    pub bundle: PathBuf,
    pub id: String,
    /// Empty host directory for envd's socket.
    pub envd_dir: PathBuf,
}

impl Launch {
    /// The empty host directory for the socket of workload user `name`'s own envd: next
    /// to `envd_dir`, named `<envd_dir>-<name>`.
    pub fn user_envd_dir(&self, name: &str) -> PathBuf {
        let mut dir = self.envd_dir.clone().into_os_string();
        dir.push(format!("-{name}"));
        dir.into()
    }

    /// The host directory of the C0 inference socket (Interfaces §5): next to `envd_dir`,
    /// named `<envd_dir>-inference`.
    pub fn inference_dir(&self) -> PathBuf {
        self.user_envd_dir("inference")
    }
}

/// Interfaces §5 "Native inference test path": the C0 socket's directory, owned by root with
/// mode 0750 and the group of the first workload user, the authorized one: no other workload
/// user can search it.
pub fn inference_dir(path: &Path) -> std::io::Result<()> {
    let (_, gid) = WORKLOAD_USERS[0];
    DirBuilder::new().recursive(true).mode(0o750).create(path)?;
    chown(path, Some(0), Some(gid))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o750))
}

/// Creates envd's socket directory owned by `uid`/`gid` with mode 0700: envd, root inside
/// gVisor, creates its socket there, and no workload user can search the directory to
/// connect to it (GOSH Sandbox §1 "No ... launcher/admin socket ... from the workload");
/// production passes 0 for both, and a workload user's own uid and gid for that user's
/// own envd ([`Launch::user_envd_dir`]), which no other user can reach.
pub fn envd_dir(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    chown(path, Some(uid), Some(gid))?;
    std::fs::set_permissions(path, Permissions::from_mode(0o700))
}

fn root_flag(launch: &Launch) -> String {
    format!("--root={}", launch.root.display())
}

/// `byop` runs gVisor's own network stack in the BYOP namespace; otherwise there is no
/// network. Raw sockets stay off (runsc's default).
pub fn run_argv(launch: &Launch, byop: bool) -> Vec<String> {
    let network = if byop { "sandbox" } else { "none" };
    vec![
        RUNSC.to_owned(),
        root_flag(launch),
        "--platform=systrap".to_owned(),
        format!("--network={network}"),
        // envd creates its socket in the bound directory; the workload opens the bound C0
        // inference socket (Interfaces §5).
        "--host-uds=all".to_owned(),
        // The rootfs is read-only; writes go only to the memory-backed workspace.
        "--overlay2=none".to_owned(),
        "run".to_owned(),
        "--bundle".to_owned(),
        launch.bundle.display().to_string(),
        launch.id.clone(),
    ]
}

/// Stops every process of the sandbox (GOSH Sandbox §5 "stop workload").
pub fn kill_argv(launch: &Launch) -> Vec<String> {
    vec![
        RUNSC.to_owned(),
        root_flag(launch),
        "kill".to_owned(),
        "--all".to_owned(),
        launch.id.clone(),
        "KILL".to_owned(),
    ]
}

/// Destroys the sandbox and with it the memory-backed workspace (GOSH Sandbox §1
/// "destroy key and backing after use").
pub fn delete_argv(launch: &Launch) -> Vec<String> {
    vec![
        RUNSC.to_owned(),
        root_flag(launch),
        "delete".to_owned(),
        "--force".to_owned(),
        launch.id.clone(),
    ]
}

/// The OCI runtime configuration; refuses a zero or overflowing Profile. With `byop` the
/// network namespace is the BYOP namespace; the daughter's resolver configuration is never
/// used (the workload's is [`RESOLVER_CONFIG`]).
pub fn oci_config(limits: &Limits, launch: &Launch, byop: bool) -> Result<Value, String> {
    if limits.vcpu == 0 || limits.ram_mib == 0 || limits.disk_mib == 0 {
        return Err("profile values must be positive".to_owned());
    }
    // The workspace is memory too, so the limit holds the RAM and the workspace quota.
    let memory = limits
        .ram_mib
        .checked_add(limits.disk_mib)
        .ok_or("memory limit overflows")?
        .checked_mul(1024 * 1024)
        .filter(|m| i64::try_from(*m).is_ok())
        .ok_or("memory limit overflows")?;
    let period: u64 = 100_000;
    let quota = limits
        .vcpu
        .checked_mul(period)
        .filter(|q| i64::try_from(*q).is_ok())
        .ok_or("cpu quota overflows")?;
    let no_caps: Vec<String> = Vec::new();
    let envd_caps = ENVD_CAPABILITIES.to_vec();
    let mut config = json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": {"uid": 0, "gid": 0},
            "args": envd_argv(),
            "env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
            "cwd": "/",
            "capabilities": {
                "bounding": envd_caps,
                "effective": envd_caps,
                "inheritable": no_caps,
                "permitted": envd_caps,
                "ambient": no_caps,
            },
            "noNewPrivileges": true,
            // Out of guest memory, the kernel ends the sandbox and never the supervisor.
            "oomScoreAdj": 1000,
        },
        "root": {"path": "rootfs", "readonly": true},
        "hostname": "sandbox",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {
                "destination": WORKSPACE,
                "type": "tmpfs",
                "source": "tmpfs",
                "options": [
                    "nosuid",
                    "nodev",
                    "mode=0755",
                    format!("size={}m", limits.disk_mib),
                ],
            },
            {
                "destination": ENVD_DIR,
                "type": "bind",
                "source": launch.envd_dir.display().to_string(),
                "options": ["rbind", "nosuid", "nodev", "noexec"],
            },
        ],
        "linux": {
            "namespaces": [
                {"type": "pid"},
                {"type": "network"},
                {"type": "ipc"},
                {"type": "uts"},
                {"type": "mount"},
            ],
            "resources": {
                // Swap equal to the limit: no swap beyond guest-private memory.
                "memory": {"limit": memory, "swap": memory},
                "cpu": {"quota": quota, "period": period},
            },
        },
    });
    if let Some(mounts) = config["mounts"].as_array_mut() {
        mounts.push(json!({
            "destination": INFERENCE_DIR,
            "type": "bind",
            "source": launch.inference_dir().display().to_string(),
            "options": ["rbind", "nosuid", "nodev", "noexec"],
        }));
    }
    for (name, _) in WORKLOAD_USERS {
        if let Some(mounts) = config["mounts"].as_array_mut() {
            mounts.push(json!({
                "destination": format!("{ENVD_DIR}-{name}"),
                "type": "bind",
                "source": launch.user_envd_dir(name).display().to_string(),
                "options": ["rbind", "nosuid", "nodev", "noexec"],
            }));
        }
    }
    if byop {
        config["linux"]["namespaces"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .filter(|n| n["type"] == "network")
            .for_each(|n| n["path"] = json!(format!("/run/netns/{NETNS}")));
    }
    Ok(config)
}

/// The production lease workload: one runsc sandbox of the requested Profile.
pub struct Runsc {
    binary: PathBuf,
    launch: Launch,
    egress: Egress,
    /// The run and whether it has the BYOP egress.
    run: Mutex<Option<(Child, bool)>>,
}

impl Runsc {
    /// `binary` is [`RUNSC`] and `egress` is [`Egress::measured`] in the measured image.
    pub fn new(binary: PathBuf, launch: Launch, egress: Egress) -> Self {
        Self {
            binary,
            launch,
            egress,
            run: Mutex::new(None),
        }
    }

    fn command(&self, argv: &[String]) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    }
}

impl Workload for Runsc {
    fn start(&self, requested: &Profile, byop: Option<&Byop>) -> Result<(), String> {
        let limits = Limits {
            vcpu: requested.vcpu,
            ram_mib: requested.ram_mib,
            disk_mib: requested.disk_mib,
        };
        let config = oci_config(&limits, &self.launch, byop.is_some())?;
        let mut run = self.run.lock().unwrap_or_else(|e| e.into_inner());
        if run.is_some() {
            return Err("already started".to_owned());
        }
        std::fs::write(self.launch.bundle.join("config.json"), config.to_string())
            .map_err(|_| "cannot write the OCI configuration".to_owned())?;
        // A daughter unable to enforce the requested mode does not run it (GOSH Sandbox §5).
        if let Some(b) = byop {
            if let Err(error) = self.egress.up(&b.parent) {
                self.egress.down();
                return Err(error);
            }
        }
        let child = match self
            .command(&run_argv(&self.launch, byop.is_some()))
            .spawn()
        {
            Ok(child) => child,
            Err(_) => {
                if byop.is_some() {
                    self.egress.down();
                }
                return Err("cannot start runsc".to_owned());
            }
        };
        *run = Some((child, byop.is_some()));
        Ok(())
    }

    fn deny(&self, parent: Ipv4Addr) -> Result<(), String> {
        let run = self.run.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*run, Some((_, true))) && self.egress.deny(parent) {
            return Ok(());
        }
        Err("cannot deny the parent's address".to_owned())
    }

    /// Kills every process of the sandbox, waits for the run to end and destroys the
    /// sandbox with its memory-backed workspace. An error when the end of the run or the
    /// delete is not shown: the run stays, and the next stop tries again (Security Protocol S6:
    /// on inability to prove termination keep STOPPING and never claim success).
    fn stop(&self) -> Result<(), String> {
        let mut run = self.run.lock().unwrap_or_else(|e| e.into_inner());
        let Some((child, byop)) = run.as_mut() else {
            return Ok(());
        };
        let killed = self
            .command(&kill_argv(&self.launch))
            .status()
            .is_ok_and(|s| s.success());
        if !killed {
            // The run itself ends then; the delete below removes what remains.
            let _ = child.kill();
        }
        let ended = child.wait().is_ok();
        // GOSH Sandbox §4 "Customer BYOP": outbound connections close on native stop.
        if *byop {
            self.egress.down();
        }
        if !ended {
            return Err("cannot wait for the end of the run".to_owned());
        }
        let deleted = self
            .command(&delete_argv(&self.launch))
            .status()
            .is_ok_and(|s| s.success());
        if !deleted {
            return Err("cannot delete the sandbox".to_owned());
        }
        *run = None;
        Ok(())
    }
}

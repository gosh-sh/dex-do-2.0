//! The gVisor launch of the lease workload (GOSH Sandbox §1, §5; Interfaces §5).

use sandbox_supervisor::launcher::{self, Launch, Limits};
use sandbox_supervisor::lease::Byop;
use serde_json::Value;
use std::net::Ipv4Addr;
use std::path::PathBuf;

fn launch() -> Launch {
    Launch {
        root: PathBuf::from("/run/sandbox/runsc"),
        bundle: PathBuf::from("/run/sandbox/bundle"),
        id: "lease".to_owned(),
        envd_dir: PathBuf::from("/run/sandbox/envd"),
    }
}

fn limits() -> Limits {
    Limits {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    }
}

/// envd creates its socket in this directory, owned by the given owner with mode 0700.
/// The test uses its own uid, which needs no privilege; production passes root, so no
/// workload user can reach the socket (`tests/isolation.rs`).
#[test]
fn the_envd_directory_belongs_to_its_owner_only() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let own = std::fs::metadata(dir.path()).unwrap();
    let (uid, gid) = (own.uid(), own.gid());
    let envd = dir.path().join("launch").join("envd");
    launcher::envd_dir(&envd, uid, gid).unwrap();
    let meta = std::fs::metadata(&envd).unwrap();
    assert!(meta.is_dir());
    assert_eq!((meta.uid(), meta.gid()), (uid, gid));
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    assert_eq!(std::fs::read_dir(&envd).unwrap().count(), 0);
    // A second start on the same directory keeps it.
    launcher::envd_dir(&envd, uid, gid).unwrap();
}

/// Interfaces §5: the C0 inference socket's directory is root's with the first workload user's
/// group and mode 0750: `user1` and every other user can neither search nor connect.
#[test]
fn only_the_authorized_workload_user_reaches_the_inference_socket() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: needs root to chown");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("envd-inference");
    launcher::inference_dir(&path).unwrap();
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (0, launcher::WORKLOAD_USERS[0].1));
    assert_eq!(meta.permissions().mode() & 0o7777, 0o750);
    assert_ne!(launcher::WORKLOAD_USERS[1].1, launcher::WORKLOAD_USERS[0].1);
}

/// `--host-uds=all` reaches only host sockets under the bound directories: the bind mounts are
/// exactly envd's own, each user's own envd and the inference socket's directory, none of them
/// executable, set-id or a device.
#[test]
fn the_only_bound_socket_directories_are_envds_and_the_inference_one() {
    for byop in [false, true] {
        let config = launcher::oci_config(&limits(), &launch(), byop).unwrap();
        let mounts = config["mounts"].as_array().unwrap();
        let mut binds: Vec<&str> = Vec::new();
        for m in mounts.iter().filter(|m| m["type"] == "bind") {
            let options = m["options"].as_array().unwrap();
            for option in ["nosuid", "nodev", "noexec"] {
                assert!(options.iter().any(|o| o == option), "{m}");
            }
            binds.push(m["source"].as_str().unwrap());
        }
        binds.sort();
        assert_eq!(
            binds,
            [
                "/run/sandbox/envd",
                "/run/sandbox/envd-inference",
                "/run/sandbox/envd-user",
                "/run/sandbox/envd-user1",
            ]
        );
        let others: Vec<_> = mounts.iter().filter(|m| m["type"] != "bind").collect();
        assert!(others
            .iter()
            .all(|m| m["type"] == "proc" || m["type"] == "tmpfs"));
    }
}

#[test]
fn runsc_uses_systrap_without_network() {
    let argv = launcher::run_argv(&launch(), false);
    assert_eq!(argv[0], "/usr/bin/runsc");
    for flag in [
        "--root=/run/sandbox/runsc",
        "--platform=systrap",
        "--network=none",
        "--host-uds=all",
        "--overlay2=none",
    ] {
        assert!(argv.iter().any(|a| a == flag), "missing {flag}: {argv:?}");
    }
    assert!(!argv.iter().any(|a| a.starts_with("--platform=kvm")));
    assert!(!argv
        .iter()
        .any(|a| a == "--network=host" || a == "--network=sandbox"));
    assert_eq!(
        &argv[argv.len() - 4..],
        ["run", "--bundle", "/run/sandbox/bundle", "lease"]
    );
}

#[test]
fn teardown_kills_and_deletes_the_exact_sandbox() {
    assert_eq!(
        launcher::kill_argv(&launch()),
        [
            "/usr/bin/runsc",
            "--root=/run/sandbox/runsc",
            "kill",
            "--all",
            "lease",
            "KILL"
        ]
    );
    assert_eq!(
        launcher::delete_argv(&launch()),
        [
            "/usr/bin/runsc",
            "--root=/run/sandbox/runsc",
            "delete",
            "--force",
            "lease"
        ]
    );
}

/// GOSH Sandbox §1 "Separate users ... restricted devices/capabilities": envd runs as
/// root inside gVisor with only the capabilities it needs to act as the fixed workload
/// users; every started process changes to an unprivileged user and gains nothing.
#[test]
fn envd_runs_as_root_with_minimal_capabilities_and_the_users_get_private_homes() {
    let config = launcher::oci_config(&limits(), &launch(), false).unwrap();
    let process = &config["process"];
    assert_eq!(process["user"], serde_json::json!({"uid": 0, "gid": 0}));
    assert_eq!(process["noNewPrivileges"], true);
    let envd = serde_json::json!([
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID"
    ]);
    for set in ["bounding", "effective", "permitted"] {
        assert_eq!(process["capabilities"][set], envd, "{set}");
    }
    for set in ["inheritable", "ambient"] {
        assert_eq!(process["capabilities"][set], Value::Array(vec![]), "{set}");
    }
    assert_eq!(process["cwd"], "/");
    assert_eq!(
        process["env"],
        serde_json::json!(["PATH=/usr/local/bin:/usr/bin:/bin"])
    );
    // envd serves only its socket, outside Firecracker and without cgroups, after the
    // fresh workspace got the sticky /tmp target and one private home per fixed user, and
    // each user got its own envd, running as that user, for its file operations.
    let user = |name: &str, id: u32| {
        format!(
            " && mkdir -m 700 /home/{name} && chown {id}:{id} /home/{name} \
             && {{ su -s /bin/sh -c 'exec /usr/bin/envd -isnotfc -no-cgroups \
             -socket /run/envd-{name}/envd.sock' {name} & }}"
        )
    };
    let script = format!(
        "echo 'nameserver 9.9.9.9' > /home/.resolv.conf \
         && chown 1000:1000 /home/.resolv.conf{}{} \
         && exec /usr/bin/envd -isnotfc -no-cgroups -socket /run/envd/envd.sock",
        user("user", 1000),
        user("user1", 1001)
    );
    assert_eq!(
        process["args"],
        serde_json::json!(["/bin/sh", "-c", script])
    );
    assert_eq!(launcher::WORKLOAD_USERS, [("user", 1000), ("user1", 1001)]);
    assert_eq!(config["root"]["readonly"], true);
    let namespaces: Vec<&str> = config["linux"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["type"].as_str().unwrap())
        .collect();
    for ns in ["pid", "network", "ipc", "uts", "mount"] {
        assert!(namespaces.contains(&ns), "missing namespace {ns}");
    }
    assert!(config["linux"].get("devices").is_none());
}

#[test]
fn mounts_are_private_workspace_and_envd_socket_only() {
    let config = launcher::oci_config(&limits(), &launch(), false).unwrap();
    let mounts = config["mounts"].as_array().unwrap();
    let workspace = mounts.iter().find(|m| m["destination"] == "/home").unwrap();
    assert_eq!(workspace["type"], "tmpfs");
    let options: Vec<&str> = workspace["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap())
        .collect();
    assert!(options.contains(&"size=8192m"));
    assert!(options.contains(&"nosuid") && options.contains(&"nodev"));
    // Root owns the workspace root; each home is its user's alone.
    assert!(options.contains(&"mode=0755"));
    assert!(!options
        .iter()
        .any(|o| o.starts_with("uid=") || o.starts_with("gid=")));
    let binds: Vec<(&str, &str)> = mounts
        .iter()
        .filter(|m| m["type"] == "bind")
        .map(|m| {
            (
                m["source"].as_str().unwrap(),
                m["destination"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        binds,
        [
            ("/run/sandbox/envd", "/run/envd"),
            ("/run/sandbox/envd-inference", "/run/inference"),
            ("/run/sandbox/envd-user", "/run/envd-user"),
            ("/run/sandbox/envd-user1", "/run/envd-user1"),
        ]
    );
    for m in mounts {
        let source = m["source"].as_str().unwrap_or_default();
        assert!(!source.starts_with("/dev/sev") && !source.starts_with("/dev/tdx"));
        assert!(!source.contains("supervisor"));
    }
}

#[test]
fn resources_follow_the_requested_profile() {
    let config = launcher::oci_config(&limits(), &launch(), false).unwrap();
    let resources = &config["linux"]["resources"];
    // Security Protocol S7: the workspace quota is dedicated, beside the whole RAM.
    let memory = (4096u64 + 8192) * 1024 * 1024;
    assert_eq!(resources["memory"]["limit"], memory);
    assert_eq!(resources["memory"]["swap"], memory);
    assert_eq!(config["process"]["oomScoreAdj"], 1000);
    assert_eq!(resources["cpu"]["quota"], 200_000);
    assert_eq!(resources["cpu"]["period"], 100_000);
}

#[test]
fn zero_or_overflowing_profile_is_refused() {
    for bad in [
        Limits {
            vcpu: 0,
            ..limits()
        },
        Limits {
            ram_mib: 0,
            ..limits()
        },
        Limits {
            disk_mib: 0,
            ..limits()
        },
        Limits {
            ram_mib: u64::MAX,
            ..limits()
        },
        Limits {
            disk_mib: u64::MAX,
            ..limits()
        },
        Limits {
            vcpu: u64::MAX,
            ..limits()
        },
    ] {
        assert!(launcher::oci_config(&bad, &launch(), false).is_err());
    }
}

/// A stand-in runsc that records each invocation's arguments.
fn recording_runsc(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let log = dir.join("calls");
    let binary = dir.join("runsc");
    std::fs::write(
        &binary,
        format!("#!/bin/sh\necho \"$*\" >> {}\n", log.display()),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    (binary, log)
}

fn launch_in(dir: &std::path::Path) -> Launch {
    std::fs::create_dir(dir.join("bundle")).unwrap();
    Launch {
        root: dir.join("state"),
        bundle: dir.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: dir.join("envd"),
    }
}

#[test]
fn the_runsc_workload_writes_the_config_runs_and_stops_the_sandbox() {
    use sandbox_records::Profile;
    use sandbox_supervisor::lease::Workload;
    let dir = tempfile::tempdir().unwrap();
    let (binary, log) = recording_runsc(dir.path());
    let workload = launcher::Runsc::new(binary, launch_in(dir.path()), unused_egress(dir.path()));
    let requested = Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    };
    workload.start(&requested, None).unwrap();
    let written: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("bundle/config.json")).unwrap())
            .unwrap();
    assert_eq!(
        written,
        launcher::oci_config(&limits(), &launch_in_existing(dir.path()), false).unwrap()
    );
    workload.stop().unwrap();
    let calls = std::fs::read_to_string(&log).unwrap();
    let args = |argv: Vec<String>| argv[1..].join(" ");
    let launch = launch_in_existing(dir.path());
    let mut calls: Vec<_> = calls.lines().map(str::to_owned).collect();
    // The delete follows the end of the run; the run's own start may record after the kill.
    assert_eq!(calls.pop(), Some(args(launcher::delete_argv(&launch))));
    calls.sort();
    let mut expected = vec![
        args(launcher::run_argv(&launch, false)),
        args(launcher::kill_argv(&launch)),
    ];
    expected.sort();
    assert_eq!(calls, expected);
}

#[test]
fn the_runsc_workload_refuses_an_invalid_profile_without_running() {
    use sandbox_records::Profile;
    use sandbox_supervisor::lease::Workload;
    let dir = tempfile::tempdir().unwrap();
    let (binary, log) = recording_runsc(dir.path());
    let workload = launcher::Runsc::new(binary, launch_in(dir.path()), unused_egress(dir.path()));
    let zero = Profile {
        vcpu: 0,
        ram_mib: 4096,
        disk_mib: 8192,
    };
    assert!(workload.start(&zero, None).is_err());
    // Nothing started, so nothing is stopped either.
    workload.stop().unwrap();
    assert!(!log.exists());
}

/// Security Protocol S6: a delete that fails shows no termination; the run stays and the next
/// stop deletes it.
#[test]
fn a_failed_delete_is_not_a_stop_and_the_next_stop_deletes_the_sandbox() {
    use sandbox_supervisor::lease::Workload;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (log, failing) = (dir.path().join("calls"), dir.path().join("failing"));
    let binary = dir.path().join("runsc");
    std::fs::write(
        &binary,
        format!(
            "#!/bin/sh\necho \"$*\" >> {}\ncase \"$*\" in *delete*) [ -e {} ] && exit 1;; esac\nexit 0\n",
            log.display(),
            failing.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let workload = launcher::Runsc::new(binary, launch_in(dir.path()), unused_egress(dir.path()));
    workload.start(&requested(), None).unwrap();
    std::fs::write(&failing, "").unwrap();
    assert!(workload.stop().is_err());
    let delete = launcher::delete_argv(&launch_in_existing(dir.path()))[1..].join(" ");
    let deletes = || {
        std::fs::read_to_string(&log)
            .unwrap()
            .lines()
            .filter(|l| *l == delete.as_str())
            .count()
    };
    assert_eq!(deletes(), 1);
    std::fs::remove_file(&failing).unwrap();
    workload.stop().unwrap();
    assert_eq!(deletes(), 2);
    workload.stop().unwrap();
    assert_eq!(deletes(), 2);
}

fn launch_in_existing(dir: &std::path::Path) -> Launch {
    Launch {
        root: dir.join("state"),
        bundle: dir.join("bundle"),
        id: "lease".to_owned(),
        envd_dir: dir.join("envd"),
    }
}

/// Egress tools that must not run: the base workload has no network.
fn unused_egress(dir: &std::path::Path) -> launcher::Egress {
    launcher::Egress {
        ip: dir.join("no-ip"),
        nft: dir.join("no-nft"),
        ip_forward: dir.join("no-ip-forward"),
    }
}

// ---- GOSH Sandbox §4 "Customer BYOP": bounded, isolated public egress ----

#[test]
fn a_byop_run_uses_the_gvisor_network_stack_without_raw_sockets() {
    let argv = launcher::run_argv(&launch(), true);
    assert!(argv.iter().any(|a| a == "--network=sandbox"), "{argv:?}");
    assert!(!argv
        .iter()
        .any(|a| a == "--network=none" || a == "--network=host" || a.starts_with("--net-raw")));
    for flag in ["--platform=systrap", "--host-uds=all", "--overlay2=none"] {
        assert!(argv.iter().any(|a| a == flag), "missing {flag}");
    }
}

#[test]
fn a_byop_config_joins_the_egress_namespace_and_mounts_nothing_more() {
    let base = launcher::oci_config(&limits(), &launch(), false).unwrap();
    let byop = launcher::oci_config(&limits(), &launch(), true).unwrap();
    let network = |c: &Value| {
        c["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["type"] == "network")
            .cloned()
            .unwrap()
    };
    assert_eq!(network(&base), serde_json::json!({"type": "network"}));
    assert_eq!(
        network(&byop),
        serde_json::json!({"type": "network", "path": "/run/netns/gosh-lease"})
    );
    // No daughter resolver configuration: the workload's own is on its workspace.
    assert!(byop["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["destination"] != "/etc/resolv.conf"));
    // Everything else is the base confinement.
    let mut same = byop.clone();
    same["linux"]["namespaces"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .for_each(|n| {
            n.as_object_mut().unwrap().remove("path");
        });
    assert_eq!(same, base);
}

#[test]
fn the_egress_rules_admit_only_new_public_ipv4_tcp_and_dns_from_the_lease() {
    let parent = Ipv4Addr::new(192, 0, 2, 44);
    let rules = launcher::egress_ruleset(&[parent]);
    for line in [
        "type filter hook input priority filter; policy accept;",
        "iifname \"gosh-byop0\" drop",
        "type filter hook forward priority filter; policy drop;",
        "iifname \"gosh-byop0\" meta nfproto != ipv4 drop",
        "iifname \"gosh-byop0\" ip daddr @nonpublic drop",
        "iifname \"gosh-byop0\" ip daddr @parent drop",
        "elements = { 192.0.2.44 }",
        "iifname \"gosh-byop0\" ct state established,related accept",
        "oifname \"gosh-byop0\" ct state established,related accept",
        "iifname \"gosh-byop0\" ct state new meta l4proto tcp accept",
        "iifname \"gosh-byop0\" ct state new udp dport 53 accept",
        "ip saddr 198.18.0.2 oifname != \"gosh-byop0\" masquerade",
    ] {
        assert!(rules.lines().any(|l| l.trim() == line), "missing {line}");
    }
    // The drops come before any accept of the lease link.
    let at = |line: &str| rules.find(line).unwrap();
    assert!(at("@nonpublic drop") < at("established,related accept"));
    assert!(at("@parent drop") < at("established,related accept"));
    assert!(at("nfproto != ipv4 drop") < at("established,related accept"));
    // No inbound path: no prerouting hook, no destination translation, no new connection
    // towards the lease link.
    assert!(!rules.contains("prerouting") && !rules.contains("dnat"));
    assert!(!rules.contains("oifname \"gosh-byop0\" ct state new"));
    for range in [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/3",
    ] {
        assert!(rules.contains(range), "missing {range}");
    }
    // The parent's signed control-plane addresses and the assigning connection's (NAT) peer.
    let both = launcher::egress_ruleset(&[
        Ipv4Addr::new(198, 51, 100, 7),
        Ipv4Addr::new(203, 0, 113, 1),
    ]);
    assert!(both
        .lines()
        .any(|l| l.trim() == "elements = { 198.51.100.7, 203.0.113.1 }"));
    // Without a known parent address the parent set is empty, never absent.
    let none = launcher::egress_ruleset(&[]);
    assert!(none.contains("set parent {"));
    assert!(none.contains("ip daddr @parent drop"));
    assert_eq!(none.matches("elements =").count(), 1);
}

/// GOSH Sandbox §5 "Customer BYOP": public DNS only; the check uses exactly the ranges
/// the egress drops.
#[test]
fn only_public_ipv4_addresses_are_public() {
    for ip in [
        "9.9.9.9",
        "1.1.1.1",
        "8.8.4.4",
        "100.63.255.255",
        "100.128.0.0",
        "223.255.255.255",
    ] {
        assert!(launcher::public(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.53",
        "169.254.169.254",
        "172.31.255.255",
        "192.0.0.8",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.251",
        "255.255.255.255",
    ] {
        assert!(!launcher::public(ip.parse().unwrap()), "{ip}");
    }
    assert!(launcher::public(launcher::DEFAULT_RESOLVER));
}

/// Stand-in `ip` and `nft` that record their arguments (and nft its input) in one log.
fn recording_egress(dir: &std::path::Path, nft_status: u8) -> (launcher::Egress, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let log = dir.join("egress-calls");
    let ip = dir.join("ip");
    let nft = dir.join("nft");
    std::fs::write(
        &ip,
        format!("#!/bin/sh\necho \"ip $*\" >> {}\n", log.display()),
    )
    .unwrap();
    std::fs::write(
        &nft,
        format!(
            "#!/bin/sh\necho \"nft $*\" >> {log}\nif [ \"$1\" = -f ]; then cat > {rules}; fi\nexit {nft_status}\n",
            log = log.display(),
            rules = dir.join("rules").display(),
        ),
    )
    .unwrap();
    for tool in [&ip, &nft] {
        std::fs::set_permissions(tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let egress = launcher::Egress {
        ip,
        nft,
        ip_forward: dir.join("ip_forward"),
    };
    (egress, log)
}

fn byop() -> Byop {
    Byop {
        parent: vec![Ipv4Addr::new(192, 0, 2, 44)],
    }
}

fn requested() -> sandbox_records::Profile {
    sandbox_records::Profile {
        vcpu: 2,
        ram_mib: 4096,
        disk_mib: 8192,
    }
}

#[test]
fn a_byop_workload_builds_the_egress_before_the_run_and_removes_it_after_the_stop() {
    use sandbox_supervisor::lease::Workload;
    let dir = tempfile::tempdir().unwrap();
    let (binary, runsc_log) = recording_runsc(dir.path());
    let (egress, log) = recording_egress(dir.path(), 0);
    let forward = egress.ip_forward.clone();
    let expected_up: Vec<String> = egress
        .up_argv()
        .into_iter()
        .map(|argv| format!("ip {}", argv[1..].join(" ")))
        .collect();
    let expected_down: Vec<String> = egress
        .down_argv()
        .into_iter()
        .map(|argv| {
            let tool = if argv[0].ends_with("/nft") {
                "nft"
            } else {
                "ip"
            };
            format!("{tool} {}", argv[1..].join(" "))
        })
        .collect();
    let workload = launcher::Runsc::new(binary, launch_in(dir.path()), egress);
    workload.start(&requested(), Some(&byop())).unwrap();
    let written: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("bundle/config.json")).unwrap())
            .unwrap();
    assert_eq!(
        written,
        launcher::oci_config(&limits(), &launch_in_existing(dir.path()), true).unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("rules")).unwrap(),
        launcher::egress_ruleset(&byop().parent)
    );
    assert!(!dir.path().join("bundle/resolv.conf").exists());
    assert_eq!(std::fs::read_to_string(&forward).unwrap(), "1");
    let mut up = vec!["nft -f -".to_owned()];
    up.extend(expected_up);
    let calls = |log: &PathBuf| -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(calls(&log), up);
    // A later address of the parent joins the denied ones.
    workload.deny(Ipv4Addr::new(192, 0, 2, 45)).unwrap();
    up.push("nft add element inet gosh_byop parent { 192.0.2.45 }".to_owned());
    assert_eq!(calls(&log), up);
    workload.stop().unwrap();
    assert_eq!(std::fs::read_to_string(&forward).unwrap(), "0");
    let mut all = up;
    all.extend(expected_down);
    assert_eq!(calls(&log), all);
    let launch = launch_in_existing(dir.path());
    let runs = calls(&runsc_log);
    assert!(runs.contains(&launcher::run_argv(&launch, true)[1..].join(" ")));
    assert_eq!(
        runs.last(),
        Some(&launcher::delete_argv(&launch)[1..].join(" "))
    );
}

/// GOSH Sandbox §4: a daughter unable to enforce the requested mode does not deliver it.
#[test]
fn a_byop_workload_without_its_egress_rules_does_not_run() {
    use sandbox_supervisor::lease::Workload;
    let dir = tempfile::tempdir().unwrap();
    let (binary, runsc_log) = recording_runsc(dir.path());
    let (egress, log) = recording_egress(dir.path(), 1);
    let forward = egress.ip_forward.clone();
    let workload = launcher::Runsc::new(binary, launch_in(dir.path()), egress);
    assert!(workload.start(&requested(), Some(&byop())).is_err());
    assert!(!runsc_log.exists());
    assert!(workload.deny(Ipv4Addr::new(192, 0, 2, 45)).is_err());
    assert_eq!(std::fs::read_to_string(&forward).unwrap(), "0");
    let calls = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        [
            "nft -f -",
            "nft delete table inet gosh_byop",
            "ip netns delete gosh-lease"
        ]
    );
    workload.stop().unwrap();
    assert!(!runsc_log.exists());
}

/// GOSH Sandbox §5 "Customer BYOP": a public resolver by default; the customer may select
/// another public one by ordinary workload configuration, and actual destinations are
/// enforced regardless of name resolution, with no DNS proxy.
#[test]
fn the_default_resolver_is_public_and_a_customer_resolver_is_only_its_own_configuration() {
    // The default: written to the workspace file the image's /etc/resolv.conf links to,
    // owned by the default workload user, so the customer may change it.
    assert_eq!(launcher::RESOLVER_CONFIG, "/home/.resolv.conf");
    assert_eq!(launcher::WORKLOAD_USERS[0], ("user", 1000));
    let script = &launcher::envd_argv()[2];
    let write = script
        .find(
            "echo 'nameserver 9.9.9.9' > /home/.resolv.conf && chown 1000:1000 /home/.resolv.conf",
        )
        .unwrap();
    assert!(write < script.find("exec /usr/bin/envd").unwrap());
    assert!(launcher::public(launcher::DEFAULT_RESOLVER));
    // A customer resolver is accepted as any public destination: DNS to it is admitted by
    // the one rule for every public address; no rule names a resolver.
    let parent = Ipv4Addr::new(192, 0, 2, 44);
    let rules = launcher::egress_ruleset(&[parent]);
    let customer = Ipv4Addr::new(1, 1, 1, 1);
    assert!(launcher::public(customer) && customer != parent);
    assert!(!rules.contains(&launcher::DEFAULT_RESOLVER.to_string()));
    assert!(!rules.contains(&customer.to_string()));
    let at = |line: &str| rules.find(line).unwrap();
    let dns = at("ct state new udp dport 53 accept");
    // A nonpublic resolver (private, the hosting's, metadata, loopback) or the parent as
    // the resolver is dropped before DNS is admitted, so it is never reached.
    assert!(at("ip daddr @nonpublic drop") < dns);
    assert!(at("ip daddr @parent drop") < dns);
    for refused in ["10.0.0.2", "127.0.0.53", "169.254.169.254", "192.168.1.1"] {
        assert!(!launcher::public(refused.parse().unwrap()), "{refused}");
    }
    assert!(rules.contains("elements = { 192.0.2.44 }"));
}

/// GOSH Sandbox §5 "Customer BYOP": a parent behind NAT that reaches the daughter from a
/// private address of a shared network is denied as nonpublic; from its public NAT
/// address, that peer address is the parent set; metadata and control addresses stay
/// denied without any parent address.
#[test]
fn private_metadata_parent_and_nat_addresses_are_denied() {
    let nat = Ipv4Addr::new(100, 128, 0, 9);
    let rules = launcher::egress_ruleset(&[nat]);
    assert!(rules.contains("elements = { 100.128.0.9 }"));
    let dns = rules.find("ct state new udp dport 53 accept").unwrap();
    let tcp = rules.find("ct state new meta l4proto tcp accept").unwrap();
    for drop in ["ip daddr @nonpublic drop", "ip daddr @parent drop"] {
        let at = rules.find(drop).unwrap();
        assert!(at < dns && at < tcp, "{drop}");
    }
    for denied in ["10.0.0.5", "172.16.0.1", "169.254.169.254", "100.64.0.1"] {
        assert!(!launcher::public(denied.parse().unwrap()), "{denied}");
    }
    // The daughter's own services are never reached from the lease link.
    assert!(rules.contains("iifname \"gosh-byop0\" drop"));
}

/// GOSH Sandbox §1 "Use guest-private memory ... for workspace, temporary files and swap", §8
/// "Keep platform ... credentials outside": beside its private tmpfs the workload has no writable
/// place but the socket directories, its memory limit leaves no swap, and its first environment
/// holds the search path alone, in either egress mode.
#[test]
fn the_workload_has_only_guest_memory_and_no_platform_environment() {
    for byop in [false, true] {
        let config = launcher::oci_config(&limits(), &launch(), byop).unwrap();
        assert_eq!(config["root"]["readonly"], true);
        let mounts: Vec<_> = config["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["type"].as_str().unwrap(),
                    m["destination"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            mounts,
            [
                ("proc", "/proc"),
                ("tmpfs", "/home"),
                ("bind", "/run/envd"),
                ("bind", "/run/inference"),
                ("bind", "/run/envd-user"),
                ("bind", "/run/envd-user1"),
            ]
        );
        let memory = &config["linux"]["resources"]["memory"];
        assert_eq!(memory["limit"], memory["swap"]);
        assert_eq!(
            config["process"]["env"],
            serde_json::json!(["PATH=/usr/local/bin:/usr/bin:/bin"])
        );
        for argv in [
            launcher::run_argv(&launch(), byop),
            launcher::kill_argv(&launch()),
            launcher::delete_argv(&launch()),
        ] {
            assert!(!argv.iter().any(|a| a.contains("checkpoint")
                || a.contains("restore")
                || a.contains("image-path")
                || (a.contains("overlay") && a != "--overlay2=none")
                || a.contains("file-access")));
        }
    }
}

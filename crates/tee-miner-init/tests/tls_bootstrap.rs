//! Unprivileged subprocess checks of the actual measured child-launch seam.

use serde_json::{json, Value};
use std::{
    net::{Ipv4Addr, TcpListener},
    os::unix::process::CommandExt,
    process::Command,
};
use tee_miner_init::{
    configure_child, keep_capabilities, miner_arguments, parse_tools, public_tls_ip,
    tool_capabilities, Address, NetworkPlan, CAP_SYS_TIME,
};

fn plan(addresses: &[&str]) -> NetworkPlan {
    NetworkPlan {
        interface: "eth0".to_owned(),
        addresses: addresses
            .iter()
            .map(|address| Address {
                interface: "eth0".to_owned(),
                address: address.parse().unwrap(),
                netmask: Ipv4Addr::new(255, 255, 255, 255),
            })
            .collect(),
        routes: Vec::new(),
        resolv_conf: String::new(),
    }
}

#[test]
fn launcher_selects_the_same_lowest_public_ipv4_without_runtime_image_changes() {
    assert_eq!(
        public_tls_ip(&plan(&["10.0.0.2", "8.8.8.8", "1.1.1.1", "8.8.8.8"])).unwrap(),
        Ipv4Addr::new(1, 1, 1, 1)
    );
    for addresses in [vec![], vec!["10.0.0.2", "127.0.0.1", "192.0.2.31"]] {
        assert!(public_tls_ip(&plan(&addresses)).is_err());
    }
    let tools=parse_tools(r#"{"tools":[{"id":"z-tool","argv":["/tools/z-tool","seller"]},{"id":"seller","argv":["/tools/seller"]}]}"#).unwrap();
    assert_eq!(
        miner_arguments(&tools, Ipv4Addr::new(8, 8, 8, 8)),
        ["--tool", "z-tool", "--tool", "seller", "--tls-ip", "8.8.8.8"]
    );
}

fn listening_port(fd: i32) -> Option<u16> {
    let mut accepting = 0i32;
    let mut size = std::mem::size_of_val(&accepting) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut accepting as *mut i32).cast(),
            &mut size,
        )
    } != 0
        || accepting != 1
    {
        return None;
    }
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&address) as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            fd,
            (&mut address as *mut libc::sockaddr_storage).cast(),
            &mut size,
        )
    } != 0
    {
        return None;
    }
    match address.ss_family as i32 {
        libc::AF_INET => Some(u16::from_be(
            unsafe { &*(&address as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() }
                .sin_port,
        )),
        libc::AF_INET6 => Some(u16::from_be(
            unsafe { &*(&address as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() }
                .sin6_port,
        )),
        _ => None,
    }
}

#[test]
fn descriptor_probe_child() {
    let Ok(port) = std::env::var("TEE_INIT_TEST_LISTENER_PORT") else {
        return;
    };
    let port = port.parse::<u16>().unwrap();
    let matching: Vec<_> = (3..512)
        .filter(|fd| listening_port(*fd) == Some(port))
        .collect();
    let no_new_privs = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let caps: serde_json::Map<String, Value> = status
        .lines()
        .filter_map(|line| line.split_once(":\t"))
        .filter(|(name, _)| ["CapInh", "CapPrm", "CapEff", "CapAmb"].contains(name))
        .map(|(name, value)| (name.to_owned(), json!(value)))
        .collect();
    println!(
        "TLS_BOOTSTRAP_PROBE {}",
        json!({"matching":matching,"no_new_privs":no_new_privs,
        "uid":unsafe{libc::getuid()},"gid":unsafe{libc::getgid()},"caps":caps})
    );
}

fn child(listener: &TcpListener, inherit: bool) -> Value {
    probe(listener, inherit, None).unwrap()
}

/// The probe child, with `capabilities` kept as init keeps a record's.
fn probe(
    listener: &TcpListener,
    inherit: bool,
    capabilities: Option<u64>,
) -> Result<Value, String> {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "descriptor_probe_child", "--nocapture"])
        .env(
            "TEE_INIT_TEST_LISTENER_PORT",
            listener.local_addr().unwrap().port().to_string(),
        );
    if let Some(capabilities) = capabilities {
        unsafe {
            command.pre_exec(move || keep_capabilities(capabilities));
        }
    }
    configure_child(&mut command, inherit.then_some(listener)).unwrap();
    let result = command.output().map_err(|error| error.to_string())?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    let line = stdout
        .lines()
        .find_map(|line| {
            line.split_once("TLS_BOOTSTRAP_PROBE ")
                .map(|(_, json)| json)
        })
        .unwrap();
    Ok(serde_json::from_str(line).unwrap())
}

/// T §3: every record except `seller` keeps no capability; `seller` keeps
/// exactly `CAP_SYS_TIME`, in all four sets across the exec under
/// `no_new_privs`. When the test cannot grant `CAP_SYS_TIME`, it checks
/// that retaining it fails instead of passing silently.
#[test]
fn only_the_seller_record_keeps_cap_sys_time() {
    assert_eq!(tool_capabilities("seller"), 1 << CAP_SYS_TIME);
    for id in ["alpha", "z-tool", "sellers", "seller-2"] {
        assert_eq!(tool_capabilities(id), 0, "{id}");
    }
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let none = format!("{:016x}", 0);
    let other = probe(&listener, false, Some(0)).unwrap();
    assert_eq!(other["no_new_privs"], 1);
    assert_eq!(
        other["caps"],
        json!({"CapInh":none,"CapPrm":none,"CapEff":none,"CapAmb":none})
    );
    let seller = probe(&listener, false, Some(tool_capabilities("seller")));
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let cap_bnd = status
        .lines()
        .find_map(|line| line.strip_prefix("CapBnd:"))
        .expect("missing CapBnd in /proc/self/status");
    let cap_bnd = u64::from_str_radix(cap_bnd.trim(), 16).unwrap();
    if unsafe { libc::geteuid() } == 0 && cap_bnd & (1u64 << CAP_SYS_TIME) != 0 {
        let only = format!("{:016x}", 1u64 << CAP_SYS_TIME);
        let seller = seller.unwrap();
        assert_eq!(seller["no_new_privs"], 1);
        assert_eq!(
            seller["caps"],
            json!({"CapInh":only,"CapPrm":only,"CapEff":only,"CapAmb":only})
        );
    } else {
        assert!(
            seller.is_err(),
            "keeping CAP_SYS_TIME must fail when the test cannot grant it"
        );
    }
}

#[test]
fn miner_alone_inherits_the_exact_listener_at_fd3_with_actual_no_new_privs() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let miner = child(&listener, true);
    assert_eq!(miner["matching"], json!([3]));
    assert_eq!(miner["no_new_privs"], 1);
    assert_eq!(miner["uid"], unsafe { libc::getuid() });
    assert_eq!(miner["gid"], unsafe { libc::getgid() });
    // The parent deliberately retains its socket while the seller starts.
    let seller = child(&listener, false);
    assert_eq!(seller["matching"], json!([]));
    assert_eq!(seller["no_new_privs"], 1);
    assert_eq!(seller["uid"], unsafe { libc::getuid() });
    assert_eq!(seller["gid"], unsafe { libc::getgid() });
    assert!(
        listener.local_addr().is_ok(),
        "child setup cannot consume the parent socket"
    );
}

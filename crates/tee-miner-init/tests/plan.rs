use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

fn tools_record(text: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::var("UKI_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("t-init-records");
    fs::create_dir_all(&root).unwrap();
    let path = root.join(format!(
        "tools-{}-{}.json",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, text).unwrap();
    path
}

fn assert_steps(plan: &str, expected: &[&str]) {
    let mut offset = 0;
    for expected in expected {
        let relative = plan[offset..]
            .lines()
            .position(|line| line == *expected)
            .unwrap_or_else(|| panic!("missing or out of order {expected}: {plan}"));
        for line in plan[offset..].split_inclusive('\n').take(relative + 1) {
            offset += line.len();
        }
    }
}

#[test]
fn dry_run_lists_real_mount_ioctl_and_lifecycle_paths_without_privileges() {
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .args([
            "--plan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/network-config.yaml"),
            "--interface",
            "ens18=bc:24:11:c8:6f:1b",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let plan = String::from_utf8(output.stdout).unwrap();
    assert_ordered(&plan, "ens18");
    assert_steps(
        &plan,
        &[
            "read /etc/tee-miner/tools.json",
            "mkdir /run/miner/seller",
            "chown /run/miner/seller 1000:1001 mode=0750",
            "mkdir /run/tool/seller",
            "chown /run/tool/seller 1001:1001 mode=0700",
            "chown /dev/sev-guest 1000:1000 mode=0600",
            "exec /tee-miner --tool seller uid=1000 gid=1000 groups=[] env=[] stdin=/dev/null no_new_privs=true",
        ],
    );
    assert!(!plan.contains("wait /run/miner/"));
    assert!(!plan.contains("exec tool "));
    assert!(!plan.contains("root="));
}

fn assert_ordered(plan: &str, interface: &str) {
    let address = format!("SIOCSIFADDR {interface} 8.8.8.8");
    let netmask = format!("SIOCSIFNETMASK {interface} 255.255.255.255");
    let flags = format!("SIOCGIFFLAGS {interface}");
    let up = format!("SIOCSIFFLAGS {interface} up");
    let host = format!("SIOCADDRT {interface} 172.16.0.1/32 direct");
    let default = format!("SIOCADDRT {interface} 0.0.0.0/0 via 172.16.0.1");
    let summary = format!("network {interface} 8.8.8.8/32");
    assert_steps(
        plan,
        &[
            "mount proc /proc proc",
            "mount sysfs /sys sysfs",
            "mount devtmpfs /dev devtmpfs",
            "mount tmpfs /run tmpfs",
            "console /dev/console stdin=/dev/null",
            "finit_module /lib/modules/isofs.ko",
            "wait /dev/sr0",
            "label /dev/sr0 cidata",
            "mount /dev/sr0 /run/cidata iso9660 ro",
            "read /run/cidata/network-config",
            &summary,
            &address,
            &netmask,
            "SIOCGIFFLAGS lo",
            "SIOCSIFFLAGS lo up",
            &flags,
            &up,
            &host,
            &default,
            "write /etc/resolv.conf",
            "nameserver 9.9.9.9",
            "nameserver 208.67.222.222",
            "unmount /run/cidata",
            "finit_module /lib/modules/nvme-auth.ko",
            "finit_module /lib/modules/nvme-core.ko",
            "finit_module /lib/modules/nvme.ko",
            "list /sys/block",
            "finit_module /lib/modules/tsm.ko",
            "finit_module /lib/modules/sev-guest.ko",
            "wait /dev/sev-guest",
            "read /etc/tee-miner/tools.json",
            "chown /dev/sev-guest 1000:1000 mode=0600",
        ],
    );
    let miner = plan
        .lines()
        .find(|line| line.starts_with("exec /tee-miner "))
        .unwrap();
    assert!(miner.contains("uid=1000 gid=1000 groups=[]"), "{miner}");
    assert_steps(
        plan,
        &[
            "chown /dev/sev-guest 1000:1000 mode=0600",
            miner,
            "reap children; forward SIGTERM; power-off on miner exit",
        ],
    );
    assert_eq!(
        plan.lines()
            .filter(|line| line.starts_with("finit_module "))
            .collect::<Vec<_>>(),
        [
            "finit_module /lib/modules/isofs.ko",
            "finit_module /lib/modules/nvme-auth.ko",
            "finit_module /lib/modules/nvme-core.ko",
            "finit_module /lib/modules/nvme.ko",
            "finit_module /lib/modules/tsm.ko",
            "finit_module /lib/modules/sev-guest.ko",
        ]
    );
    // Technical section 3.5: the disks are listed once, and no later device is handed over.
    assert_eq!(plan.matches("list ").count(), 1);
    let devices = plan.lines().filter(|line| line.starts_with("chown /dev/"));
    assert_eq!(
        devices.collect::<Vec<_>>(),
        ["chown /dev/sev-guest 1000:1000 mode=0600"]
    );
    // Technical section 3.5: the medium with the network configuration is the only mount of a block
    // device, so the VM disk is never a file system of the guest.
    assert_eq!(
        plan.lines()
            .filter(|line| line.contains("mount "))
            .collect::<Vec<_>>(),
        [
            "mount proc /proc proc",
            "mount sysfs /sys sysfs",
            "mount devtmpfs /dev devtmpfs",
            "mount tmpfs /run tmpfs",
            "mount /dev/sr0 /run/cidata iso9660 ro",
            "unmount /run/cidata",
        ]
    );
}

#[test]
fn measured_tools_plan_orders_miner_socket_waits_and_distinct_unprivileged_launches() {
    let path = tools_record(
        r#"{"tools":[{"id":"z-tool","argv":["/tools/z-tool","seller","argument with spaces","quoted \"value\"","","line\nbreak"]},{"id":"seller","argv":["/tools/seller","--fixed"]}]}"#,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .args([
            "--plan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/network-config.yaml"),
            "--interface",
            "ens18=bc:24:11:c8:6f:1b",
            "--tools-file",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let plan = String::from_utf8(output.stdout).unwrap();
    assert_ordered(&plan, "ens18");
    let miner = plan
        .lines()
        .find(|line| line.starts_with("exec /tee-miner "))
        .unwrap();
    assert!(
        miner
            .starts_with("exec /tee-miner --tool z-tool --tool seller uid=1000 gid=1000 groups=[]"),
        "{miner}"
    );
    assert!(
        miner.contains("env=[] stdin=/dev/null no_new_privs=true"),
        "{miner}"
    );
    assert_steps(
        &plan,
        &[
            "read /etc/tee-miner/tools.json",
            "mkdir /run/miner/z-tool",
            "chown /run/miner/z-tool 1000:1001 mode=0750",
            "mkdir /run/tool/z-tool",
            "chown /run/tool/z-tool 1001:1001 mode=0700",
            "mkdir /run/miner/seller",
            "chown /run/miner/seller 1000:1002 mode=0750",
            "mkdir /run/tool/seller",
            "chown /run/tool/seller 1002:1002 mode=0700",
            "chown /dev/sev-guest 1000:1000 mode=0600",
            miner,
            "wait /run/miner/z-tool/miner.sock",
            "ready /run/miner/z-tool/miner.sock socket=true other_write=true",
            r#"exec tool z-tool uid=1001 gid=1001 groups=[] cwd=/run/miner/z-tool env=[] stdin=/dev/null no_new_privs=true caps=[] argv=["/tools/z-tool","seller","argument with spaces","quoted \"value\"","","line\nbreak"]"#,
            "wait /run/miner/seller/miner.sock",
            "ready /run/miner/seller/miner.sock socket=true other_write=true",
            r#"exec tool seller uid=1002 gid=1002 groups=[] cwd=/run/miner/seller env=[] stdin=/dev/null no_new_privs=true caps=[CAP_SYS_TIME] argv=["/tools/seller","--fixed"]"#,
            "reap children; forward SIGTERM; power-off on miner exit",
        ],
    );
    // Technical section 3.5: the init starts the miner and the seller programs and nothing else.
    assert_eq!(
        plan.lines()
            .filter(|line| line.starts_with("exec "))
            .map(|line| line.split(" uid=").next().unwrap())
            .collect::<Vec<_>>(),
        [
            "exec /tee-miner --tool z-tool --tool seller",
            "exec tool z-tool",
            "exec tool seller",
        ]
    );
    // A socket directory is never the miner's alone; a tool's key directory is its own.
    assert!(!plan
        .lines()
        .any(|line| line.starts_with("chown /run/miner/") && line.contains("mode=0700")));
    assert_eq!(
        plan.lines()
            .filter(|line| line.starts_with("exec tool "))
            .count(),
        2
    );
}

#[test]
fn mixed_tool_plan_keeps_record_indices_and_only_launches_argv_entries() {
    let path = tools_record(
        r#"{"tools":[{"id":"slot-first"},{"id":"launch","argv":["/tools/launch","seller"]},{"id":"slot-last"},{"id":"launch-last","argv":["/tools/launch-last"]}]}"#,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .args([
            "--plan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/network-config.yaml"),
            "--interface",
            "ens18=bc:24:11:c8:6f:1b",
            "--tools-file",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let plan = String::from_utf8(output.stdout).unwrap();
    assert_ordered(&plan, "ens18");
    assert_steps(
        &plan,
        &[
            "mkdir /run/miner/slot-first",
            "chown /run/miner/slot-first 1000:1001 mode=0750",
            "mkdir /run/miner/launch",
            "chown /run/miner/launch 1000:1002 mode=0750",
            "mkdir /run/miner/slot-last",
            "chown /run/miner/slot-last 1000:1003 mode=0750",
            "mkdir /run/miner/launch-last",
            "chown /run/miner/launch-last 1000:1004 mode=0750",
            "chown /dev/sev-guest 1000:1000 mode=0600",
            "exec /tee-miner --tool slot-first --tool launch --tool slot-last --tool launch-last uid=1000 gid=1000 groups=[] env=[] stdin=/dev/null no_new_privs=true",
            "wait /run/miner/launch/miner.sock",
            "ready /run/miner/launch/miner.sock socket=true other_write=true",
            r#"exec tool launch uid=1002 gid=1002 groups=[] cwd=/run/miner/launch env=[] stdin=/dev/null no_new_privs=true caps=[] argv=["/tools/launch","seller"]"#,
            "wait /run/miner/launch-last/miner.sock",
            "ready /run/miner/launch-last/miner.sock socket=true other_write=true",
            r#"exec tool launch-last uid=1004 gid=1004 groups=[] cwd=/run/miner/launch-last env=[] stdin=/dev/null no_new_privs=true caps=[] argv=["/tools/launch-last"]"#,
            "reap children; forward SIGTERM; power-off on miner exit",
        ],
    );
    for id in ["slot-first", "slot-last"] {
        assert!(!plan.contains(&format!("wait /run/miner/{id}/miner.sock")));
        assert!(!plan.contains(&format!("exec tool {id} ")));
    }
    assert_eq!(
        plan.lines()
            .filter(|line| line.starts_with("wait /run/miner/"))
            .count(),
        2
    );
    assert_eq!(
        plan.lines()
            .filter(|line| line.starts_with("exec tool "))
            .count(),
        2
    );
}

#[test]
fn explicit_socket_only_plan_and_invalid_or_missing_records() {
    for (text, valid) in [
        (r#"{"tools":[{"id":"seller"}]}"#, true),
        (r#"{"tools":[]}"#, false),
        ("seller\n", false),
        (r#"{"tools":[{"id":"seller","argv":[]}]}"#, false),
    ] {
        let path = tools_record(text);
        let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
            .args([
                "--plan",
                concat!(env!("CARGO_MANIFEST_DIR"), "/tests/network-config.yaml"),
                "--interface",
                "ens18=bc:24:11:c8:6f:1b",
                "--tools-file",
            ])
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            valid,
            "input={text}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let plan = String::from_utf8(output.stdout).unwrap();
        if valid {
            assert!(plan.contains("exec /tee-miner --tool seller uid=1000"));
            assert!(plan.contains("mkdir /run/miner/seller"));
            assert!(!plan.contains("wait /run/miner/"));
            assert!(!plan.contains("exec tool "));
        } else {
            assert!(!plan.contains("exec /tee-miner"));
        }
    }
    let path = tools_record(r#"{"tools":[{"id":"seller"}]}"#);
    fs::remove_file(&path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .args([
            "--plan",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/network-config.yaml"),
            "--interface",
            "ens18=bc:24:11:c8:6f:1b",
            "--tools-file",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("exec /tee-miner"));
}

#[test]
fn tools_file_override_is_only_a_plan_diagnostic() {
    let path = tools_record(r#"{"tools":[{"id":"seller"}]}"#);
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .arg("--tools-file")
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("mount "));
}

#[test]
fn check_tools_accepts_valid_exact_bytes_without_boot_or_network_inputs() {
    let tool_text =
        "\u{418}\u{43d}\u{441}\u{442}\u{440}\u{443}\u{43c}\u{435}\u{43d}\u{442} \u{1F680}";
    for text in [
        r#"{"tools":[{"id":"seller"}]}"#.to_string(),
        r#" { "tools" : [{"id":"seller","argv":["/tools/seller","TOOL_TEXT",""]}], "extension" : {"values":[null,false,{},[],1e308]} } "#
            .replace("TOOL_TEXT", tool_text),
        // The build rejects duplicate keys separately. This diagnostic preserves
        // the actual init parser's existing serde_json::Value semantics.
        r#"{"tools":[{"id":"seller"}],"extension":1,"extension":2}"#.to_string(),
    ] {
        let path = tools_record(&text);
        let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
            .arg("--check-tools")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "input={text}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        let stdout = String::from_utf8_lossy(&output.stdout);
        for operation in ["mount ", "exec ", "network ", "mkdir "] {
            assert!(
                !stdout.contains(operation),
                "checker performed {operation}: {stdout}"
            );
        }
    }
}

#[test]
fn check_tools_uses_the_real_parser_for_shadowed_values_and_deep_extensions() {
    let mut inputs = vec![
        r#"{"tools":[{"id":"seller"}],"extension":NaN,"extension":0}"#.to_owned(),
        r#"{"tools":[{"id":"seller"}],"extension":Infinity,"extension":0}"#.to_owned(),
        r#"{"tools":[{"id":"seller"}],"extension":-Infinity,"extension":0}"#.to_owned(),
        r#"{"tools":[{"id":"seller"}],"extension":1e10000,"extension":0}"#.to_owned(),
        r#"{"tools":[{"id":"seller"}],"extension":"\ud800","extension":0}"#.to_owned(),
        r#"{"tools":[{"id":"seller"}],"extension":"\udc00","extension":0}"#.to_owned(),
    ];
    inputs.push(format!(
        r#"{{"tools":[{{"id":"seller"}}],"extension":{}0{}}}"#,
        "[".repeat(150),
        "]".repeat(150)
    ));
    for text in inputs {
        let path = tools_record(&text);
        let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
            .arg("--check-tools")
            .arg(&path)
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted exact bytes {text}");
        // T section 16, item 2: the refusal goes to stdout.
        assert!(output.stderr.is_empty());
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("invalid measured tools JSON"), "{stdout}");
        assert!(!stdout.contains("mount "));
    }
}

#[test]
fn check_tools_rejects_non_utf8_missing_files_and_extra_arguments_without_booting() {
    let path = tools_record(r#"{"tools":[{"id":"seller"}]}"#);
    fs::write(
        &path,
        b"{\"tools\":[{\"id\":\"seller\"}],\"extension\":\"\xff\"}",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .arg("--check-tools")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.starts_with("tee-miner-init: read "), "{stdout}");
    assert!(!stdout.contains("usage:"));
    fs::remove_file(&path).unwrap();
    for args in [
        vec![
            "--check-tools".to_owned(),
            path.to_str().unwrap().to_owned(),
        ],
        vec!["--check-tools".to_owned()],
        vec![
            "--check-tools".to_owned(),
            tools_record(r#"{"tools":[{"id":"seller"}]}"#)
                .to_str()
                .unwrap()
                .to_owned(),
            "extra".to_owned(),
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("mount "));
    }
}

#[test]
fn raw_provider_v1_dry_run_selects_eth0_by_mac_and_networks_before_snp() {
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .args([
            "--plan",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/provider-network-config-v1.raw"
            ),
            "--interface",
            "unrelated=02:00:00:00:00:01",
            "--interface",
            "eth0=bc:24:11:c8:6f:1b",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let plan = String::from_utf8(output.stdout).unwrap();
    assert_ordered(&plan, "eth0");
    assert!(!plan.contains("SIOCSIFADDR unrelated"));
}

#[test]
fn ordinary_host_invocation_refuses_boot_actions() {
    let output = Command::new(env!("CARGO_BIN_EXE_tee-miner-init"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    // T section 16, item 2: the log line goes to stdout.
    assert!(output.stderr.is_empty());
    assert!(String::from_utf8_lossy(&output.stdout).contains("PID 1"));
}

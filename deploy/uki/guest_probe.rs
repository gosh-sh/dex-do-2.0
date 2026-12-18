//! Test-only seller-tool stand-in for `test_qemu_guest.py`.
//!
//! The test compiles this file alone with `rustc` for the static musl target
//! and packages it only into the test guest's initrd, never into a release.
//! Usage: `/tools/<id> <other-id>`. Each report line goes to the console.
//! As `seller`, it first sends the miner a body of technical section 10.13,
//! which the miner needs before it creates its keys (section 6.1).

use std::{
    fs,
    io::{ErrorKind, Read, Write},
    net::TcpListener,
    os::unix::net::UnixStream,
    thread,
    time::Duration,
};

fn errno(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(1) => "EPERM".to_owned(),
        Some(2) => "ENOENT".to_owned(),
        Some(13) => "EACCES".to_owned(),
        Some(98) => "EADDRINUSE".to_owned(),
        Some(111) => "ECONNREFUSED".to_owned(),
        code => format!("errno-{code:?}"),
    }
}

/// Selected `/proc/<pid>/status` fields with whitespace-separated values joined by commas.
fn credentials(pid: &str) -> String {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    ["Uid", "Gid", "Groups", "NoNewPrivs", "CapEff"]
        .iter()
        .map(|key| {
            let value = text
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{key}:")))
                .map(|value| value.split_whitespace().collect::<Vec<_>>().join(","))
                .unwrap_or_else(|| "missing".to_owned());
            format!("{key}={value}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

const STATUS: &[u8] = b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const ADMITTED: &[u8] = b"PUT /v1/tool/admitted HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
Content-Type: application/json\r\nContent-Length: 173\r\n\r\n{\"releases\":[],\"critical_at\":0,\"transfer_critical_at\":0,\"chain_time\":0,\"valid_until\":0,\"policy_selection\":\"0000000000000000000000000000000000000000000000000000000000000000\"}";

/// Connects to a tool socket, sends `request` and reads the response's status code.
/// It waits for the miner without a timer of its own: the miner creates every tool
/// socket at start (technical section 6, step 3), and `Connection: close` ends the answer.
fn probe_socket(path: &str, request: &[u8]) -> String {
    loop {
        match UnixStream::connect(path) {
            Ok(mut stream) => {
                let mut response = Vec::new();
                let sent = stream.write_all(request);
                let _ = stream.read_to_end(&mut response);
                let status = String::from_utf8_lossy(&response)
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("none")
                    .to_owned();
                return format!("connect=ok sent={} status={status}", sent.is_ok());
            }
            // The miner may not have created the socket yet; a denial is final.
            Err(error) if error.kind() == ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return format!("connect={}", errno(&error)),
        }
    }
}

/// The three capability sets of this process from `/proc/self/status`.
fn capabilities() -> String {
    let text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    ["CapEff", "CapPrm", "CapAmb"]
        .iter()
        .map(|key| {
            let value = text
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{key}:")))
                .map(str::trim)
                .unwrap_or("missing");
            format!("{key}={value}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}
extern "C" {
    fn clock_gettime(clock: i32, time: *mut Timespec) -> i32;
    fn clock_settime(clock: i32, time: *const Timespec) -> i32;
}

/// Sets `CLOCK_REALTIME` forward by 0 s: to the time it reads now.
fn set_clock() -> String {
    const CLOCK_REALTIME: i32 = 0;
    let mut now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid `timespec` that outlives both calls.
    if unsafe { clock_gettime(CLOCK_REALTIME, &mut now) } != 0 {
        return format!("gettime={}", errno(&std::io::Error::last_os_error()));
    }
    if unsafe { clock_settime(CLOCK_REALTIME, &now) } == 0 {
        "ok".to_owned()
    } else {
        errno(&std::io::Error::last_os_error())
    }
}

fn miner_pid() -> Option<String> {
    fs::read_dir("/proc").ok()?.flatten().find_map(|entry| {
        let pid = entry.file_name().into_string().ok()?;
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        (pid.bytes().all(|b| b.is_ascii_digit())
            && cmdline.split(|b| *b == 0).next() == Some(b"/tee-miner".as_slice()))
        .then_some(pid)
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let own = args[0].rsplit('/').next().unwrap_or_default().to_owned();
    let other = args.get(1).cloned().unwrap_or_default();
    let report = |line: String| println!("guest-probe {own}: {line}");
    report(format!("self {}", credentials("self")));
    report(format!("caps {} settime={}", capabilities(), set_clock()));
    if own == "seller" {
        report(format!(
            "admitted /run/miner/{own}/miner.sock {}",
            probe_socket(&format!("/run/miner/{own}/miner.sock"), ADMITTED)
        ));
    }
    report(format!(
        "own /run/miner/{own}/miner.sock {}",
        probe_socket(&format!("/run/miner/{own}/miner.sock"), STATUS)
    ));
    report(format!(
        "other /run/miner/{other}/miner.sock {}",
        probe_socket(&format!("/run/miner/{other}/miner.sock"), STATUS)
    ));
    report(match TcpListener::bind(("0.0.0.0", 80)) {
        Ok(_) => "bind 0.0.0.0:80 ok".to_owned(),
        Err(error) => format!("bind 0.0.0.0:80 {}", errno(&error)),
    });
    // The miner holds the operator port before it creates any tool socket.
    report(match TcpListener::bind(("0.0.0.0", 8700)) {
        Ok(_) => "bind 0.0.0.0:8700 ok".to_owned(),
        Err(error) => format!("bind 0.0.0.0:8700 {}", errno(&error)),
    });
    match miner_pid() {
        Some(pid) => report(format!("miner pid={pid} {}", credentials(&pid))),
        None => report("miner pid=missing".to_owned()),
    }
    // Columns of /proc/net/tcp: sl local remote st ... uid (index 7).
    let tcp = fs::read_to_string("/proc/net/tcp").unwrap_or_default();
    for fields in tcp
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
    {
        if fields.len() > 7 && fields[3] == "0A" && fields[1].ends_with(":0050") {
            report(format!("tcp-listen {} uid={}", fields[1], fields[7]));
        }
        // Port 8700 is 0x21FC.
        if fields.len() > 7 && fields[3] == "0A" && fields[1].ends_with(":21FC") {
            report(format!("operator-listen {} uid={}", fields[1], fields[7]));
        }
    }
    // T section 3.5: only the miner user opens the attestation device and the
    // candidates for the state disk, here the guest's NVMe and virtio disks.
    for device in ["/dev/sev-guest", "/dev/nvme0n1", "/dev/vda"] {
        report(
            match fs::OpenOptions::new().read(true).write(true).open(device) {
                Ok(_) => format!("open {device} ok"),
                Err(error) => format!("open {device} {}", errno(&error)),
            },
        );
    }
    report("done".to_owned());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// A socket path relative to the working directory: a Unix socket path holds at most
    /// 107 bytes, so its length must not depend on where the test runs.
    fn socket_path(name: &str) -> String {
        let path = format!("guest-probe-{}-{name}.sock", std::process::id());
        let _ = fs::remove_file(&path);
        path
    }

    /// Accepts one connection, reads the request head, waits `delay` and answers 200.
    fn answer_after(listener: UnixListener, delay: Duration) {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
            head.push(byte[0]);
        }
        thread::sleep(delay);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
    }

    #[test]
    fn a_slow_miner_answer_is_read_to_the_end() {
        let path = socket_path("slow");
        let listener = UnixListener::bind(&path).unwrap();
        let server = thread::spawn(move || answer_after(listener, Duration::from_secs(6)));
        assert_eq!(
            probe_socket(&path, STATUS),
            "connect=ok sent=true status=200"
        );
        server.join().unwrap();
    }

    #[test]
    fn a_socket_the_miner_creates_late_is_still_probed() {
        let path = socket_path("late");
        let late = path.clone();
        let server = thread::spawn(move || {
            thread::sleep(Duration::from_secs(11));
            answer_after(UnixListener::bind(&late).unwrap(), Duration::ZERO);
        });
        assert_eq!(
            probe_socket(&path, STATUS),
            "connect=ok sent=true status=200"
        );
        server.join().unwrap();
    }
}

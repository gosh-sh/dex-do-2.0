//! The whole miner program on the dstack source (TDX), in a root directory of its own: the fixed
//! paths of T §§3.3, 3.4, 6 and 7.1 are its own files, and a double of the guest agent answers at
//! `/var/run/dstack.sock`. The change of the root directory needs root. The state disk of this
//! machine is one that a miner of an SNP machine left, so a start that used it would be seen.

use super::MARK;
use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::{
    fs,
    io::{ErrorKind, Read as _},
    net::SocketAddr,
    os::{
        fd::FromRawFd as _,
        unix::{ffi::OsStrExt as _, fs::PermissionsExt as _, process::CommandExt as _},
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tee_miner_provider_api::attested_tls::{client_config, spki_sha256};
use tokio::net::{TcpStream, UnixListener, UnixStream};

/// Two seller programs; `seller` is the one that may put the body of section 10.13.
const TOOLS: [&str; 2] = ["seller", "beta"];

/// What the guest agent double answers as the attestation.
const ATTESTATION: [u8; 48] = [0xa7; 48];

/// One test at a time: a child that another test forks holds this one's port until it runs its own
/// program.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The guest agent's requests, in their order.
type Requests = Arc<Mutex<Vec<Value>>>;

struct Machine {
    root: tempfile::TempDir,
    address: SocketAddr,
    requests: Requests,
}

/// T §16: the key file of one tool's SDK call is not readable for the user of another tool, in a
/// directory that both may search.
#[tokio::test]
#[ignore = "needs root"]
async fn a_key_file_is_not_readable_for_another_user() {
    let memory = tempfile::tempdir_in("/dev/shm").unwrap();
    fs::set_permissions(memory.path(), fs::Permissions::from_mode(0o755)).unwrap();
    for (user, key) in [(0, "a5".repeat(32)), (1002, String::new())] {
        let mut sdk = tokio::process::Command::new("/bin/sh");
        sdk.args(["-c", "cat \"$2\"", "sdk"]).uid(user).gid(user);
        let output = tee_seller::sdk_key_file::run(sdk, &[0xa5; 32], memory.path())
            .await
            .unwrap();
        assert_eq!(output.status.success(), user == 0);
        assert_eq!(String::from_utf8(output.stdout).unwrap(), key);
    }
}

impl Machine {
    /// A machine whose measured profile file is `profiles`, with a guest agent if `dstack`.
    fn new(profiles: &Value, dstack: bool) -> Self {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let machine = Self {
            root: tempfile::tempdir().unwrap(),
            address: free.local_addr().unwrap(),
            requests: Requests::default(),
        };
        let program = env!("CARGO_BIN_EXE_tee-miner");
        machine.copy(program, "/tee-miner");
        let libraries = Command::new("ldd").arg(program).output().unwrap();
        for library in String::from_utf8(libraries.stdout)
            .unwrap()
            .split_whitespace()
            .filter(|word| word.starts_with('/'))
        {
            machine.copy(library, library);
        }
        machine.write("/etc/tee-miner/profiles.json", profiles.to_string());
        let memory = fs::read("/proc/meminfo").unwrap();
        machine.write("/proc/meminfo", memory);
        for tool in TOOLS {
            fs::create_dir_all(machine.path(&format!("/run/miner/{tool}"))).unwrap();
        }
        // The disk as the kernel shows it, with a state that a sealing miner wrote.
        for (flag, value) in [("removable", "0"), ("ro", "0"), ("dev", "254:0")] {
            machine.write(&format!("/sys/block/vda/{flag}"), value);
        }
        fs::create_dir(machine.path("/sys/block/vda/device")).unwrap();
        machine.write("/dev/vda", sealed_disk());
        fs::create_dir_all(machine.path("/var/run")).unwrap();
        if dstack {
            let agent = UnixListener::bind(machine.path("/var/run/dstack.sock")).unwrap();
            let router = Router::new()
                .route("/v1/Attest", post(attest))
                .with_state(machine.requests.clone());
            tokio::spawn(async move { axum::serve(agent, router).await.unwrap() });
        }
        machine
    }

    fn path(&self, path: &str) -> PathBuf {
        self.root.path().join(path.trim_start_matches('/'))
    }

    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) {
        let path = self.path(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn copy(&self, from: &str, to: &str) {
        let to = self.path(to);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(from, to).unwrap();
    }

    fn socket(&self, tool: &str) -> PathBuf {
        self.path(&format!("/run/miner/{tool}/miner.sock"))
    }

    /// The program with this machine's root directory as its own.
    fn start(&self) -> Child {
        let root = self.root.path().to_owned();
        let mut command = Command::new("/tee-miner");
        for tool in TOOLS {
            command.args(["--tool", tool]);
        }
        command
            .args(["--port", &self.address.port().to_string()])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: the closure makes two system calls and touches no memory of the parent.
        unsafe {
            command.pre_exec(move || {
                std::os::unix::fs::chroot(&root)?;
                std::env::set_current_dir("/")
            });
        }
        command.spawn().unwrap()
    }

    /// The program ends by itself with exit code 1 and only this message.
    fn refuses(&self, message: &str) {
        let output = self.start().wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("{MARK}tee-miner: {message}\n")
        );
        assert!(output.stderr.is_empty());
        for tool in TOOLS {
            assert!(!self.socket(tool).exists(), "{message}: a tool socket");
        }
    }

    /// A client of `tool`'s socket once the running `program` answers there.
    async fn tool(&self, program: &mut Child, tool: &str) -> reqwest::Client {
        let path = self.socket(tool);
        while UnixStream::connect(&path).await.is_err() {
            assert_eq!(program.try_wait().unwrap(), None, "the program ended");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        reqwest::Client::builder()
            .no_proxy()
            .unix_socket(path)
            .build()
            .unwrap()
    }
}

/// Both slots with the magic of the sealed state (T §6.1) and unreadable bytes behind it.
fn sealed_disk() -> Vec<u8> {
    let mut disk = vec![0x5a; 4 << 20];
    for slot in [0, 2 << 20] {
        disk[slot..slot + 8].copy_from_slice(b"TMSTATE1");
    }
    disk
}

async fn attest(State(requests): State<Requests>, Json(request): Json<Value>) -> Json<Value> {
    requests.lock().unwrap().push(request);
    Json(json!({"attestation": hex::encode(ATTESTATION), "boottime_gpu_evidence": []}))
}

/// The key that the operator API presents and one request on that connection.
async fn operator(address: SocketAddr, request: String) -> (String, Value) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let stream = TcpStream::connect(address).await.unwrap();
    let name = rustls::pki_types::ServerName::IpAddress(address.ip().into());
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(client_config(None).unwrap()))
        .connect(name, stream)
        .await
        .unwrap();
    let certificate = stream.get_ref().1.peer_certificates().unwrap()[0].clone();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer).await;
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{answer}");
    let key = hex::encode(spki_sha256(&certificate).unwrap());
    (key, serde_json::from_str(body).unwrap())
}

fn get_status() -> String {
    "GET /v1/status HTTP/1.1\r\nhost: miner\r\nconnection: close\r\n\r\n".to_owned()
}

fn attest_request(nonce: [u8; 32]) -> String {
    let body = json!({"nonce": hex::encode(nonce)}).to_string();
    format!(
        "POST /v1/attest HTTP/1.1\r\nhost: miner\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Everything that opens, reads or writes `path` from now on.
fn watch(path: &std::path::Path) -> fs::File {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `path` is a C string that outlives the call; the descriptor is owned by the file.
    unsafe {
        let watch = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
        assert!(watch >= 0);
        let events = libc::IN_OPEN | libc::IN_ACCESS | libc::IN_MODIFY;
        assert!(libc::inotify_add_watch(watch, path.as_ptr(), events) >= 0);
        fs::File::from_raw_fd(watch)
    }
}

/// T §6, start steps 2 to 4, T §3.3, T §6.1 and T §7.1 on dstack, over two starts of the program.
#[tokio::test]
#[ignore = "needs root: run as root with --ignored"]
async fn t6_the_program_on_dstack_starts_fresh_at_every_start_and_asks_only_the_guest_agent() {
    let _one = ONE.lock().await;
    let machine = Machine::new(&json!({"v":1,"profiles":{}}), true);
    // T §8.1: no certificate authority is used. The machine names no resolver, so the program
    // would ask this address for the name of one, as for every other name.
    let names = std::net::UdpSocket::bind("127.0.0.1:53").unwrap();
    names.set_nonblocking(true).unwrap();
    // The socket that an earlier start left: nobody answers there.
    drop(std::os::unix::net::UnixListener::bind(machine.socket("seller")).unwrap());
    assert!(UnixStream::connect(machine.socket("seller")).await.is_err());
    let mut disk = watch(&machine.path("/dev/vda"));
    let mut starts = Vec::new();
    for start in 0..2u8 {
        let mut program = machine.start();
        // T §6, start step 3: the old socket is gone and the new one answers, for each tool.
        let seller = machine.tool(&mut program, "seller").await;
        let beta = machine.tool(&mut program, "beta").await;
        for tool in TOOLS {
            let mode = fs::metadata(machine.socket(tool)).unwrap().permissions();
            assert_eq!(mode.mode() & 0o777, 0o666, "{tool}");
        }
        // T §6, start step 4: a connection before the first keys waits unanswered.
        let early = tokio::spawn(operator(machine.address, get_status()));
        for client in [&seller, &beta] {
            let answer = client.get("http://miner/v1/status").send().await.unwrap();
            assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!early.is_finished());
        // The first body of section 10.13 brings the first keys, and with them HTTPS.
        let body = json!({"releases":[{"release_id":"11".repeat(32),
                "measurements_sha256":"22".repeat(32),"retire_at":null}],
            "critical_at":5,"transfer_critical_at":5,"chain_time":0,"valid_until":0,
            "policy_selection":"00".repeat(32)});
        let answer = seller
            .put("http://miner/v1/tool/admitted")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let (key, status) = early.await.unwrap();
        assert_eq!(status["key_manifest"]["tls_spki_sha256"], key.as_str());
        // T §6.1, "TDX (dstack)": no sealing, no owner and nothing of the seller program.
        assert_eq!(status["sealed"], false);
        assert_eq!(status["owner_binding"], Value::Null);
        let state = "http://miner/v1/tool/state";
        let restored = seller.get(state).send().await.unwrap();
        assert_eq!(restored.status(), StatusCode::NOT_FOUND);
        let kept = seller.put(state).body("state").send().await.unwrap();
        assert_eq!(kept.status(), StatusCode::OK);
        assert_eq!(
            seller
                .get(state)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "state"
        );
        // T §7.1: the source does not change after the start, also when the other one appears.
        for (at, nonce) in [[start; 32], [0x40 | start; 32]].into_iter().enumerate() {
            if at == 1 {
                machine.write("/dev/sev-guest", "");
            }
            let (tls, evidence) = operator(machine.address, attest_request(nonce)).await;
            assert_eq!(tls, key);
            let manifest = STANDARD
                .decode(evidence["key_manifest"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&manifest).unwrap(),
                status["key_manifest"]
            );
            let mut report_data = Sha512::new();
            report_data.update(b"tee-miner/v1/attest\0");
            report_data.update(nonce);
            report_data.update(Sha256::digest(&manifest));
            assert_eq!(
                std::mem::take(&mut *machine.requests.lock().unwrap()),
                [json!({"report_data": hex::encode(report_data.finalize()),
                    "include_boottime_gpu_evidence": false})]
            );
            assert_eq!(evidence["attestation"], hex::encode(ATTESTATION));
        }
        fs::remove_file(machine.path("/dev/sev-guest")).unwrap();
        // T §6, stop: exit code 0, and nothing but the mark of a test build was printed.
        // SAFETY: the child is not reaped yet, so its number is its own.
        assert_eq!(unsafe { libc::kill(program.id() as i32, libc::SIGTERM) }, 0);
        let output = program.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(String::from_utf8(output.stdout).unwrap(), MARK);
        assert!(output.stderr.is_empty());
        starts.push(status);
    }
    // Every start has keys and a nonce of its own.
    for field in ["sign", "kem", "tls_spki_sha256"] {
        assert!(starts[0]["key_manifest"][field].is_string(), "{field}");
        assert_ne!(
            starts[0]["key_manifest"][field], starts[1]["key_manifest"][field],
            "{field}"
        );
    }
    assert_ne!(starts[0]["bootstrap_nonce"], starts[1]["bootstrap_nonce"]);
    let asked = names.recv(&mut [0; 512]).unwrap_err();
    assert_eq!(asked.kind(), ErrorKind::WouldBlock, "a name was looked up");
    // The disk with the sealed state was never opened and holds the same bytes.
    let used = disk.read(&mut [0; 4096]).unwrap_err();
    assert_eq!(used.kind(), ErrorKind::WouldBlock);
    assert!(fs::read(machine.path("/dev/vda")).unwrap() == sealed_disk());
}

/// T §6, start step 3: the operator port is bound before any tool socket exists. A program that
/// holds the port ends the start, and no seller program ever sees a socket.
#[tokio::test]
#[ignore = "needs root: run as root with --ignored"]
async fn t6_a_taken_operator_port_ends_the_start_before_any_tool_socket() {
    let _one = ONE.lock().await;
    let machine = Machine::new(&json!({"v":1,"profiles":{}}), true);
    let _holder = std::net::TcpListener::bind(machine.address).unwrap();
    machine.refuses("cannot bind operator API");
}

/// T §7.1: no source and both sources are startup errors. T §4: a profile that its plugin refuses,
/// here the second of two, ends the program with code 1 before it opens the port.
#[tokio::test]
#[ignore = "needs root: run as root with --ignored"]
async fn t7_1_t4_a_wrong_source_or_profile_ends_the_start_with_code_1() {
    let _one = ONE.lock().await;
    let profile = |path: Value| {
        json!({"plugin":"openai-chat-completions", "origins":{"api":"https://api.example.com"},
            "params":{"base_path":path}, "data_policy":"unspecified", "models":{}})
    };
    let profiles =
        |second| json!({"v":1,"profiles":{"first":profile("/v1".into()),"second":second}});
    Machine::new(&profiles(profile("/v2".into())), false)
        .refuses("neither /var/run/dstack.sock nor /dev/sev-guest is present");
    let both = Machine::new(&profiles(profile("/v2".into())), true);
    both.write("/dev/sev-guest", "");
    both.refuses("both /var/run/dstack.sock and /dev/sev-guest are present");

    // The same two profiles start the program; the refused one ends it, although the port is
    // taken: the profiles are checked before the port is bound.
    let mut program = both_profiles(&profiles(profile("/v2".into()))).await;
    program.kill().unwrap();
    program.wait().unwrap();
    let refused = Machine::new(&profiles(profile(Value::Null)), true);
    let _holder = std::net::TcpListener::bind(refused.address).unwrap();
    refused.refuses(
        "an OpenAI-compatible profile needs one api origin of a public DNS name, its base path, \
         a known data policy if any and request overrides that pin nothing the adapter sets",
    );
}

/// The program, running with `profiles`: its first tool socket answers.
async fn both_profiles(profiles: &Value) -> Child {
    let machine = Machine::new(profiles, true);
    let mut program = machine.start();
    machine.tool(&mut program, TOOLS[0]).await;
    program
}

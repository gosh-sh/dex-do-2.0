//! GOSH Sandbox §5 (Customer BYOP): the subscription login module drives the providers' own
//! official clients inside the lease over the E2B-compatible process channel. Here the lease is
//! a local bash under a fresh home that holds stand-ins of the official clients
//! (`tests/subscription/`), and each exchange runs the Process.Start it receives.

use async_trait::async_trait;
use base64::Engine;
use sandbox_client::connection::Exchange;
use sandbox_client::envd::{envelope, Outcome, Output};
use sandbox_client::subscription::{self, Auth, Provider};
use sandbox_client::{Error, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;

const TOKEN: [u8; 32] = [7; 32];

/// One lease workspace: a fresh home with the stand-in clients in `~/.local/bin`, where the
/// official Claude Code installer puts its client.
struct Lease(PathBuf);

impl Lease {
    fn new(name: &str) -> Self {
        let home = std::env::temp_dir().join(format!("subscription-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let fakes = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/subscription");
        for cli in ["codex", "claude"] {
            std::fs::copy(fakes.join(cli), bin.join(cli)).unwrap();
        }
        // The customer's own profile exports provider API keys; subscription mode never uses them.
        std::fs::write(
            home.join(".bash_profile"),
            "export OPENAI_API_KEY=sk-test CODEX_API_KEY=sk-test ANTHROPIC_API_KEY=sk-ant-test \
             ANTHROPIC_AUTH_TOKEN=test\n",
        )
        .unwrap();
        Lease(home)
    }

    /// A lease workspace whose home holds no client yet.
    fn bare(name: &str) -> Self {
        let lease = Lease::new(name);
        std::fs::remove_dir_all(lease.0.join(".local")).unwrap();
        lease
    }

    fn exchange(&self) -> Process {
        Process {
            home: self.0.clone(),
            started: Vec::new(),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// envd's Process.Start of the lease: the requested process under the lease's home, streamed as
/// Connect `ProcessEvent` envelopes as its output arrives.
struct Process {
    home: PathBuf,
    started: Vec<Value>,
}

fn event(e: Value) -> Vec<u8> {
    envelope(json!({ "event": e }).to_string().as_bytes())
}

fn data(stream: &str, bytes: &[u8]) -> Vec<u8> {
    let b = base64::engine::general_purpose::STANDARD.encode(bytes);
    event(json!({ "data": { stream: b } }))
}

#[async_trait]
impl Exchange for Process {
    fn spki_sha256(&self) -> [u8; 32] {
        [0; 32]
    }

    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> Result<u16> {
        assert!(headers.contains(&("X-Access-Token", hex::encode(TOKEN))));
        // envd's files.write: a relative path is resolved in the user's home.
        if let Some(query) = path.strip_prefix("/files?path=") {
            assert_eq!(method, http::Method::POST);
            let file = query.split('&').next().unwrap();
            assert!(!file.starts_with('/') && !file.contains(".."));
            let target = self.home.join(file);
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, body).unwrap();
            let name = target.file_name().unwrap().to_str().unwrap();
            let entry = json!([{ "name": name, "path": target.to_str().unwrap(), "type": "file" }]);
            sink(entry.to_string().as_bytes());
            return Ok(200);
        }
        assert_eq!(
            (method, path),
            (http::Method::POST, "/process.Process/Start")
        );
        let request: Value = serde_json::from_slice(&body[5..]).unwrap();
        self.started.push(request.clone());
        let p = &request["process"];
        let args: Vec<&str> = p["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        let mut command = Command::new(p["cmd"].as_str().unwrap());
        command
            .args(&args)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in p["envs"].as_object().unwrap() {
            command.env(k, v.as_str().unwrap());
        }
        tokio::task::block_in_place(|| {
            let mut child = command.spawn().unwrap();
            sink(&event(json!({ "start": { "pid": child.id() } })));
            let mut out = child.stdout.take().unwrap();
            let mut buf = [0u8; 256];
            loop {
                let n = out.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                sink(&data("stdout", &buf[..n]));
            }
            let mut err = Vec::new();
            child.stderr.take().unwrap().read_to_end(&mut err).unwrap();
            if !err.is_empty() {
                sink(&data("stderr", &err));
            }
            let code = child.wait().unwrap().code().unwrap();
            sink(&event(
                json!({ "end": { "exitCode": code, "exited": true, "status": "exit" } }),
            ));
            let mut end = vec![2];
            end.extend_from_slice(&2u32.to_be_bytes());
            end.extend_from_slice(b"{}");
            sink(&end);
        });
        Ok(200)
    }
}

/// Runs `$body` with an output `$o` that collects stdout and stderr, and returns its result
/// and the collected text.
macro_rules! with_output {
    (|$o:ident| $body:expr) => {{
        let m = std::sync::Mutex::new(Vec::<u8>::new());
        let mut so = |c: &[u8]| m.lock().unwrap().extend_from_slice(c);
        let mut se = |c: &[u8]| m.lock().unwrap().extend_from_slice(c);
        let mut $o = Output {
            stdout: &mut so,
            stderr: &mut se,
        };
        let r = $body;
        (r, String::from_utf8(m.into_inner().unwrap()).unwrap())
    }};
}

fn exit_code(outcome: &Outcome) -> i32 {
    match outcome {
        Outcome::Finished { exit_code, .. } => *exit_code,
        Outcome::Unknown { .. } => panic!("unknown outcome"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_device_login_status_run_and_logout() {
    let lease = Lease::new("codex");
    let mut ex = lease.exchange();
    let p = Provider::Codex;
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::LoggedOut)
    );
    // Subscription mode refuses to run before the login, so nothing falls back to an API key.
    let (r, _) =
        with_output!(
            |o| subscription::run(&mut ex, &TOKEN, None, p, &["exec", "hi"], &mut o).await
        );
    assert_eq!(r, Err(Error::State("not signed in with a subscription")));

    // The official device authorization: the link and the one-time code reach the customer.
    let (r, text) = with_output!(|o| subscription::login(&mut ex, &TOKEN, None, p, &mut o).await);
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert!(text.contains("https://auth.openai.com/codex/device") && text.contains("TEST-CODE"));
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::Subscription)
    );

    let (r, text) = with_output!(|o| subscription::run(
        &mut ex,
        &TOKEN,
        None,
        p,
        &["exec", "it's done"],
        &mut o
    )
    .await);
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert_eq!(text, "chatgpt: it's done\n");

    subscription::logout(&mut ex, &TOKEN, None, p)
        .await
        .unwrap();
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::LoggedOut)
    );
    assert!(!lease.0.join(".codex/auth.json").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_api_key_login_is_not_a_subscription() {
    let lease = Lease::new("codex-key");
    std::fs::create_dir_all(lease.0.join(".codex")).unwrap();
    std::fs::write(
        lease.0.join(".codex/auth.json"),
        r#"{"auth_mode":"apikey"}"#,
    )
    .unwrap();
    let mut ex = lease.exchange();
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, Provider::Codex).await,
        Ok(Auth::Other)
    );
    let (r, _) = with_output!(|o| subscription::run(
        &mut ex,
        &TOKEN,
        None,
        Provider::Codex,
        &["exec", "x"],
        &mut o
    )
    .await);
    assert_eq!(r, Err(Error::State("not signed in with a subscription")));
}

/// A later login replaces the client's credentials: an API-key sign-in becomes the
/// subscription sign-in, and a second subscription login leaves only the new credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_login_replaces_the_credentials() {
    let lease = Lease::new("codex-again");
    let auth = lease.0.join(".codex/auth.json");
    std::fs::create_dir_all(lease.0.join(".codex")).unwrap();
    std::fs::write(&auth, r#"{"auth_mode":"apikey"}"#).unwrap();
    let mut ex = lease.exchange();
    let p = Provider::Codex;
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::Other)
    );
    for _ in 0..2 {
        let (r, text) =
            with_output!(|o| subscription::login(&mut ex, &TOKEN, None, p, &mut o).await);
        assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
        assert_eq!(
            subscription::status(&mut ex, &TOKEN, None, p).await,
            Ok(Auth::Subscription)
        );
        assert_eq!(
            std::fs::read_to_string(&auth).unwrap(),
            "{\"auth_mode\":\"chatgpt\"}\n"
        );
    }
    let (r, text) =
        with_output!(
            |o| subscription::run(&mut ex, &TOKEN, None, p, &["exec", "again"], &mut o).await
        );
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert_eq!(text, "chatgpt: again\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_browser_login_takes_the_return_code_on_another_connection() {
    let lease = Lease::new("claude");
    let p = Provider::Claude;
    let mut ex = lease.exchange();
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::LoggedOut)
    );
    // No login waits for a code: nothing is delivered.
    assert_eq!(
        subscription::code(&mut ex, &TOKEN, None, "good#test").await,
        Err(Error::State("no login waits for a code"))
    );
    assert_eq!(
        subscription::code(&mut ex, &TOKEN, None, "two\nlines").await,
        Err(Error::Invalid)
    );

    // The login streams the provider's URL; the customer opens it on their own device and
    // returns the code over a second verified connection while the login waits.
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let mut login_ex = lease.exchange();
    let login = tokio::spawn(async move {
        let tx2 = tx.clone();
        let mut stdout = move |c: &[u8]| {
            let _ = tx.send(c.to_vec());
        };
        let mut stderr = move |c: &[u8]| {
            let _ = tx2.send(c.to_vec());
        };
        let mut o = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        subscription::login(&mut login_ex, &TOKEN, None, p, &mut o).await
    });
    let shown = tokio::task::spawn_blocking(move || {
        let mut text = Vec::new();
        while !String::from_utf8_lossy(&text).contains("Paste code here") {
            text.extend(rx.recv().unwrap());
        }
        String::from_utf8(text).unwrap()
    })
    .await
    .unwrap();
    assert!(shown.contains("https://claude.ai/oauth/authorize?"));
    subscription::code(&mut ex, &TOKEN, None, "good#test")
        .await
        .unwrap();
    assert_eq!(exit_code(&login.await.unwrap().unwrap()), 0);
    assert!(!lease.0.join(".gosh-subscription/claude-code").exists());
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::Subscription)
    );

    let (r, text) =
        with_output!(
            |o| subscription::run(&mut ex, &TOKEN, None, p, &["-p", "hello"], &mut o).await
        );
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert_eq!(text, "subscription: hello\n");

    subscription::logout(&mut ex, &TOKEN, None, p)
        .await
        .unwrap();
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Ok(Auth::LoggedOut)
    );
    assert!(!lease.0.join(".claude/.credentials.json").exists());
    // The return code went only in the process environment, never in a command line.
    assert!(ex
        .started
        .iter()
        .all(|s| !s["process"]["args"].to_string().contains("good#test")));
    assert!(ex
        .started
        .iter()
        .any(|s| s["process"]["envs"].to_string().contains("good#test")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claude_rejected_code_ends_the_login() {
    let lease = Lease::new("claude-bad");
    let p = Provider::Claude;
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let mut login_ex = lease.exchange();
    let login = tokio::spawn(async move {
        let mut stdout = move |c: &[u8]| {
            let _ = tx.send(c.to_vec());
        };
        let mut stderr = |_: &[u8]| {};
        let mut o = Output {
            stdout: &mut stdout,
            stderr: &mut stderr,
        };
        subscription::login(&mut login_ex, &TOKEN, None, p, &mut o).await
    });
    tokio::task::spawn_blocking(move || {
        let mut text = Vec::new();
        while !String::from_utf8_lossy(&text).contains("Paste code here") {
            text.extend(rx.recv().unwrap());
        }
    })
    .await
    .unwrap();
    subscription::code(&mut lease.exchange(), &TOKEN, None, "bad#test")
        .await
        .unwrap();
    assert_eq!(exit_code(&login.await.unwrap().unwrap()), 1);
    assert!(!lease.0.join(".gosh-subscription/claude-code").exists());
    assert_eq!(
        subscription::status(&mut lease.exchange(), &TOKEN, None, p).await,
        Ok(Auth::LoggedOut)
    );
}

/// envd starts each process as the workload user the request names, with that user's home:
/// here each user's requests reach that user's own lease home.
struct Users(Vec<(&'static str, Process)>);

#[async_trait]
impl Exchange for Users {
    fn spki_sha256(&self) -> [u8; 32] {
        [0; 32]
    }

    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> Result<u16> {
        // A process names its user in the Basic authorization, a file call in its query.
        let named = path.split("&username=").nth(1).map(|u| match u {
            "user1" => "Basic dXNlcjE6",
            "user2" => "Basic dXNlcjI6",
            _ => panic!("unknown user {u}"),
        });
        let user = headers
            .iter()
            .find(|h| h.0 == "authorization")
            .map(|h| h.1.as_str())
            .or(named);
        let (_, process) = self
            .0
            .iter_mut()
            .find(|(basic, _)| Some(*basic) == user)
            .expect("a request names its workload user");
        process.request(method, path, headers, body, sink).await
    }
}

/// GOSH Sandbox §1 "Separate users": a subscription sign-in as one workload user keeps its
/// credentials in that user's home; another user of the same lease is not signed in, cannot
/// run the client with them, and a logout removes only the signed-in user's credentials.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_workload_user_signs_in_with_its_own_credentials() {
    let (one, two) = (Lease::new("per-user-1"), Lease::new("per-user-2"));
    let mut ex = Users(vec![
        ("Basic dXNlcjE6", one.exchange()),
        ("Basic dXNlcjI6", two.exchange()),
    ]);
    let p = Provider::Codex;
    let (r, text) =
        with_output!(|o| subscription::login(&mut ex, &TOKEN, Some("user1"), p, &mut o).await);
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, Some("user1"), p).await,
        Ok(Auth::Subscription)
    );
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, Some("user2"), p).await,
        Ok(Auth::LoggedOut)
    );
    assert!(one.0.join(".codex/auth.json").exists());
    assert!(!two.0.join(".codex/auth.json").exists());
    let (r, _) = with_output!(|o| subscription::run(
        &mut ex,
        &TOKEN,
        Some("user2"),
        p,
        &["exec", "x"],
        &mut o
    )
    .await);
    assert_eq!(r, Err(Error::State("not signed in with a subscription")));
    subscription::logout(&mut ex, &TOKEN, Some("user1"), p)
        .await
        .unwrap();
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, Some("user1"), p).await,
        Ok(Auth::LoggedOut)
    );
}

fn artifact(provider: Provider) -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    let name = match provider {
        Provider::Codex => "codex",
        Provider::Claude => "claude",
    };
    let bytes = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/subscription")
            .join(name),
    )
    .unwrap();
    let digest = sha2::Sha256::digest(&bytes).into();
    (bytes, digest)
}

/// GOSH Sandbox Extensions X5: an artifact that does not match its publisher-authenticated
/// commitment never reaches the lease; a matching one installs the client for its user only,
/// it runs after the subscription sign-in, and removal leaves nothing of it in the home.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_run_and_remove_the_official_client() {
    let lease = Lease::bare("install");
    let mut ex = lease.exchange();
    let p = Provider::Codex;
    let (bytes, digest) = artifact(p);

    let mut wrong = digest;
    wrong[0] ^= 1;
    assert_eq!(
        subscription::install(&mut ex, &TOKEN, None, p, bytes.clone(), &wrong).await,
        Err(Error::Unverified("artifact commitment"))
    );
    let mut altered = bytes.clone();
    altered.push(b'\n');
    assert_eq!(
        subscription::install(&mut ex, &TOKEN, None, p, altered, &digest).await,
        Err(Error::Unverified("artifact commitment"))
    );
    assert!(!lease.0.join(".local").exists());
    assert!(ex.started.is_empty());

    subscription::install(&mut ex, &TOKEN, None, p, bytes.clone(), &digest)
        .await
        .unwrap();
    let installed = lease.0.join(".local/bin/codex");
    assert_eq!(std::fs::read(&installed).unwrap(), bytes);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let (r, text) = with_output!(|o| subscription::login(&mut ex, &TOKEN, None, p, &mut o).await);
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    let (r, text) =
        with_output!(
            |o| subscription::run(&mut ex, &TOKEN, None, p, &["exec", "hi"], &mut o).await
        );
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert_eq!(text, "chatgpt: hi\n");

    subscription::remove(&mut ex, &TOKEN, None, p)
        .await
        .unwrap();
    assert!(!installed.exists());
    assert!(!lease.0.join(".codex").exists());
    assert_eq!(
        subscription::status(&mut ex, &TOKEN, None, p).await,
        Err(Error::Unverified("client status"))
    );
}

/// Claude Code removal takes its executable, configuration and sign-in state with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_leaves_no_claude_code_residue() {
    let lease = Lease::bare("remove-claude");
    let mut ex = lease.exchange();
    let p = Provider::Claude;
    let (bytes, digest) = artifact(p);
    subscription::install(&mut ex, &TOKEN, None, p, bytes, &digest)
        .await
        .unwrap();
    for dir in [".claude", ".local/share/claude", ".gosh-subscription"] {
        std::fs::create_dir_all(lease.0.join(dir)).unwrap();
        std::fs::write(lease.0.join(dir).join("state"), b"x").unwrap();
    }
    std::fs::write(lease.0.join(".claude.json"), b"{}").unwrap();
    subscription::remove(&mut ex, &TOKEN, None, p)
        .await
        .unwrap();
    for left in [
        ".local/bin/claude",
        ".local/share/claude",
        ".claude",
        ".claude.json",
        ".gosh-subscription",
    ] {
        assert!(!lease.0.join(left).exists(), "{left}");
    }
}

/// GOSH Sandbox §1 "Separate users": a client installed for one workload user is in that
/// user's home only; another user of the lease has no client to run, and removing it for the
/// other user does not touch the first user's installation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_user_cannot_run_an_installed_client() {
    let (one, two) = (Lease::bare("install-1"), Lease::bare("install-2"));
    let mut ex = Users(vec![
        ("Basic dXNlcjE6", one.exchange()),
        ("Basic dXNlcjI6", two.exchange()),
    ]);
    let p = Provider::Codex;
    let (bytes, digest) = artifact(p);
    subscription::install(&mut ex, &TOKEN, Some("user1"), p, bytes, &digest)
        .await
        .unwrap();
    assert!(one.0.join(".local/bin/codex").exists());
    assert!(!two.0.join(".local/bin/codex").exists());
    let (r, text) =
        with_output!(|o| subscription::login(&mut ex, &TOKEN, Some("user2"), p, &mut o).await);
    assert_ne!(exit_code(&r.unwrap()), 0, "{text}");
    let (r, _) = with_output!(|o| subscription::run(
        &mut ex,
        &TOKEN,
        Some("user2"),
        p,
        &["exec", "x"],
        &mut o
    )
    .await);
    assert_eq!(r, Err(Error::Unverified("client status")));
    subscription::remove(&mut ex, &TOKEN, Some("user2"), p)
        .await
        .unwrap();
    assert!(one.0.join(".local/bin/codex").exists());
}

/// A gzip-compressed tar archive of `entries`: (name, type, mode, link target or contents).
/// The names and link targets are written as they are, without the checks of `tar::Builder`.
fn tar_gz(entries: &[(&str, tar::EntryType, u32, &[u8])]) -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    let mut builder = tar::Builder::new(Vec::new());
    for (name, kind, mode, bytes) in entries {
        let mut header = tar::Header::new_ustar();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(*kind);
        header.set_mode(*mode);
        let data: &[u8] = if kind.is_file() {
            bytes
        } else {
            header.as_old_mut().linkname[..bytes.len()].copy_from_slice(bytes);
            &[]
        };
        header.set_size(data.len() as u64);
        header.set_cksum();
        builder.append(&header, data).unwrap();
    }
    let tar = builder.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &tar).unwrap();
    let archive = gz.finish().unwrap();
    let digest = sha2::Sha256::digest(&archive).into();
    (archive, digest)
}

/// The stand-in Codex packed the way the official release packs its client, with one more
/// file of its own tree.
fn codex_archive(extra: &[(&str, tar::EntryType, u32, &[u8])]) -> (Vec<u8>, [u8; 32]) {
    let (codex, _) = artifact(Provider::Codex);
    let mut entries = vec![
        ("./", tar::EntryType::Directory, 0o755, &[][..]),
        (
            "./codex-x86_64-unknown-linux-musl",
            tar::EntryType::Regular,
            0o755,
            &codex[..],
        ),
        ("./doc/README", tar::EntryType::Regular, 0o644, b"codex\n"),
    ];
    entries.extend_from_slice(extra);
    tar_gz(&entries)
}

/// Every regular file left under `dir`.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(files_under(&path));
            } else {
                found.push(path);
            }
        }
    }
    found
}

/// GOSH Sandbox Extensions X5: an official client shipped as a `.tar.gz` archive is checked
/// against its commitment over the exact archive bytes, unpacked into the user's own home, its
/// executable placed where the client runs from, and removal leaves nothing of the tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn install_run_and_remove_an_archived_client() {
    use std::os::unix::fs::PermissionsExt;
    let lease = Lease::bare("archive");
    let mut ex = lease.exchange();
    let p = Provider::Codex;
    let (codex, _) = artifact(p);
    let (archive, digest) = codex_archive(&[]);

    let mut wrong = digest;
    wrong[31] ^= 1;
    assert_eq!(
        subscription::install(&mut ex, &TOKEN, None, p, archive.clone(), &wrong).await,
        Err(Error::Unverified("artifact commitment"))
    );
    assert!(!lease.0.join(".local").exists());
    assert!(ex.started.is_empty());

    subscription::install(&mut ex, &TOKEN, None, p, archive, &digest)
        .await
        .unwrap();
    let installed = lease.0.join(".local/bin/codex");
    assert_eq!(std::fs::read(&installed).unwrap(), codex);
    assert_eq!(
        std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let tree = lease.0.join(".local/share/codex");
    assert_eq!(
        std::fs::read(tree.join("doc/README")).unwrap(),
        b"codex\n".to_vec()
    );
    for file in files_under(&tree) {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{}", file.display());
    }

    let (r, text) = with_output!(|o| subscription::login(&mut ex, &TOKEN, None, p, &mut o).await);
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    let (r, text) =
        with_output!(
            |o| subscription::run(&mut ex, &TOKEN, None, p, &["exec", "hi"], &mut o).await
        );
    assert_eq!(exit_code(&r.unwrap()), 0, "{text}");
    assert_eq!(text, "chatgpt: hi\n");

    subscription::remove(&mut ex, &TOKEN, None, p)
        .await
        .unwrap();
    assert_eq!(files_under(&lease.0.join(".local")), Vec::<PathBuf>::new());
    assert!(!tree.exists());
    assert!(!lease.0.join(".codex").exists());
}

/// An archive entry that could leave the client's tree, link outside it, create a device or
/// carry a set-user or set-group ID, or an archive that misstates its own size, is refused
/// before anything is written to the lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsafe_archive_writes_nothing() {
    use tar::EntryType::{Block, Char, Fifo, Link, Regular, Symlink};
    let p = Provider::Codex;
    let unsafe_entries: [(&str, tar::EntryType, u32, &[u8]); 12] = [
        ("/etc/evil", Regular, 0o644, b"x"),
        ("../evil", Regular, 0o644, b"x"),
        ("./doc/../../evil", Regular, 0o644, b"x"),
        ("./abs", Symlink, 0o777, b"/etc/passwd"),
        ("./up", Symlink, 0o777, b"../../.bashrc"),
        ("./hard", Link, 0o644, b"/etc/passwd"),
        ("./hardup", Link, 0o644, b"../../.bashrc"),
        ("./tty", Char, 0o600, b""),
        ("./disk", Block, 0o600, b""),
        ("./pipe", Fifo, 0o600, b""),
        ("./setuid", Regular, 0o4755, b"x"),
        ("./setgid", Regular, 0o2755, b"x"),
    ];
    let mut archives: Vec<(Vec<u8>, [u8; 32])> = unsafe_entries
        .iter()
        .map(|e| codex_archive(&[*e]))
        .collect();
    // The gzip trailer understates the size of the tar stream.
    let (mut short, _) = codex_archive(&[]);
    let at = short.len() - 4;
    let size = u32::from_le_bytes(short[at..].try_into().unwrap()) - 512;
    short[at..].copy_from_slice(&size.to_le_bytes());
    let digest = {
        use sha2::Digest;
        sha2::Sha256::digest(&short).into()
    };
    archives.push((short, digest));
    for (i, (archive, digest)) in archives.into_iter().enumerate() {
        let lease = Lease::bare(&format!("unsafe-{i}"));
        let mut ex = lease.exchange();
        assert_eq!(
            subscription::install(&mut ex, &TOKEN, None, p, archive, &digest).await,
            Err(Error::Unverified("artifact archive")),
            "archive {i}"
        );
        assert!(!lease.0.join(".local").exists(), "archive {i}");
        assert!(ex.started.is_empty(), "archive {i}");
    }
}

/// GOSH Sandbox §1 "Separate users": an archived client installed for one workload user is in
/// that user's home only, readable by that user alone; another user has no client to run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_user_cannot_run_an_archived_client() {
    use std::os::unix::fs::PermissionsExt;
    let (one, two) = (Lease::bare("archive-1"), Lease::bare("archive-2"));
    let mut ex = Users(vec![
        ("Basic dXNlcjE6", one.exchange()),
        ("Basic dXNlcjI6", two.exchange()),
    ]);
    let p = Provider::Codex;
    let (archive, digest) = codex_archive(&[]);
    subscription::install(&mut ex, &TOKEN, Some("user1"), p, archive, &digest)
        .await
        .unwrap();
    let installed = one.0.join(".local/bin/codex");
    assert_eq!(
        std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(files_under(&two.0.join(".local")), Vec::<PathBuf>::new());
    let (r, _) = with_output!(|o| subscription::run(
        &mut ex,
        &TOKEN,
        Some("user2"),
        p,
        &["exec", "x"],
        &mut o
    )
    .await);
    assert_eq!(r, Err(Error::Unverified("client status")));
    subscription::remove(&mut ex, &TOKEN, Some("user2"), p)
        .await
        .unwrap();
    assert!(installed.exists());
    assert!(one.0.join(".local/share/codex/doc/README").exists());
}

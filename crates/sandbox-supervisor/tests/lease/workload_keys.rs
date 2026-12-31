//! GOSH Sandbox §1 "Only the trusted-service user accesses the attestation device/socket and keys":
//! what the workload of a real lease can reach holds none of the daughter's private keys.

use super::*;
use sandbox_supervisor::launcher::{Egress, Launch, Runsc, WORKLOAD_USERS};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The private keys of one daughter: the known bytes, and the public keys whose private halves the
/// daughter never tells.
struct Keys {
    secrets: Vec<Vec<u8>>,
    publics: Vec<[u8; 32]>,
}

/// The bytes that `text` holds as hexadecimal digits, for each run of at least 64.
fn hexes(text: &str) -> Vec<Vec<u8>> {
    let runs = text.split(|c: char| !c.is_ascii_hexdigit());
    runs.filter(|run| run.len() >= 64)
        .flat_map(|run| {
            [
                &run[..run.len() / 2 * 2],
                &run[1..][..(run.len() - 1) / 2 * 2],
            ]
        })
        .map(unhex)
        .collect()
}

/// The bytes that `text` holds in base64, line breaks as in PEM ignored.
fn base64s(text: &str) -> Vec<Vec<u8>> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = text.replace("\\n", "").replace(['\n', '\r'], "");
    let runs = text.split(|c: char| !c.is_ascii() || !DIGITS.contains(&(c as u8)));
    let mut found = Vec::new();
    for run in runs.filter(|run| run.len() >= 43) {
        for skip in 0..4 {
            let digits = run.bytes().skip(skip);
            let bits: Vec<u32> = digits
                .map(|c| DIGITS.iter().position(|d| *d == c).unwrap() as u32)
                .collect();
            let bytes = bits.as_chunks::<4>().0.iter().flat_map(|c| {
                let word = c[0] << 18 | c[1] << 12 | c[2] << 6 | c[3];
                [(word >> 16) as u8, (word >> 8) as u8, word as u8]
            });
            found.push(bytes.collect());
        }
    }
    found
}

impl Keys {
    /// Whether `data` holds one of the keys, raw, in hexadecimal digits or in PEM.
    fn in_data(&self, data: &[u8]) -> bool {
        let text = String::from_utf8_lossy(data).into_owned();
        let mut all = vec![data.to_vec()];
        all.extend(hexes(&text));
        all.extend(base64s(&text));
        all.iter().any(|bytes| {
            let known = |secret: &Vec<u8>| bytes.windows(secret.len()).any(|w| w == secret);
            // A run of 32 ASCII characters is text and no random key.
            let mut windows = bytes.windows(32).filter(|w| !w.is_ascii());
            self.secrets.iter().any(known)
                || windows.any(|w| {
                    let key = SigningKey::from_bytes(w.try_into().unwrap());
                    self.publics.contains(&key.verifying_key().to_bytes())
                })
        })
    }
}

/// Every file under `dir`, and the names of its sockets and directories.
fn walk(dir: &Path) -> (Vec<Vec<u8>>, Vec<PathBuf>) {
    let (mut files, mut paths, mut open) = (Vec::new(), Vec::new(), vec![dir.to_owned()]);
    while let Some(dir) = open.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                open.push(entry.path());
            } else if kind.is_file() {
                files.push(std::fs::read(entry.path()).unwrap());
            }
            paths.push(entry.path());
        }
    }
    (files, paths)
}

/// GOSH Sandbox §1: over a whole lease with the real launcher, gateway and inference socket, the
/// OCI bundle, every file under a mounted directory, every request envd gets and every answer of
/// the inference socket hold none of the daughter's TLS, accounting and inference-wallet keys and
/// not the access token.
#[tokio::test]
async fn nothing_the_workload_reaches_holds_a_key_of_the_daughter() {
    use std::os::unix::fs::PermissionsExt;
    INFERENCE.with(|i| i.set(true));
    let dir = tempfile::tempdir().unwrap();
    let launch = || Launch {
        root: dir.path().join("state"),
        bundle: dir.path().join("bundle"),
        id: "lease".into(),
        envd_dir: dir.path().join("envd"),
    };
    let mut mounted = vec![launch().envd_dir, launch().inference_dir()];
    for (name, _) in WORKLOAD_USERS {
        mounted.push(launch().user_envd_dir(name));
    }
    for path in mounted.iter().chain([&launch().bundle]) {
        std::fs::create_dir_all(path).unwrap();
    }
    // The binary records its arguments, which the workload's processes could read.
    let (binary, log) = (dir.path().join("runsc"), dir.path().join("calls"));
    let script = format!("#!/bin/sh\necho \"$*\" >> {}\n", log.display());
    std::fs::write(&binary, script).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let absent = dir.path().join("absent");
    let egress = Egress {
        ip: absent.clone(),
        nft: absent.clone(),
        ip_forward: absent,
    };

    let mut s = setup();
    s.lease = Lease::new(
        boot(),
        profile(),
        artifacts(),
        collateral(),
        Arc::new(EchoAttestor),
        s.chain.clone(),
        Arc::new(Runsc::new(binary, launch(), egress)),
    )
    .unwrap();
    s.router = s.lease.clone().router();
    let assigned = assign(&s).await;
    let release = Arc::new(Notify::new());
    release.notify_one();
    {
        let mut facts = s.chain.0.lock().unwrap();
        facts.buyer_init = Some(Checkpoint {
            block_id: [0xb1; 32],
            transaction_id: [0xc1; 32],
            event_index: 3,
        });
        facts.real_start = Some(release);
    }
    let d = deliver(&s, &assigned, 1_000 + 3_600).await;
    let v = open(&s, &d, 5, [0x31; 32]).await;
    let access = Access::from_canonical(&serde_json::to_vec(&v["access"]).unwrap()).unwrap();
    let scope = Scope::from_canonical(&scope_body(&d.delivery)).unwrap();
    let body = access_submit(&scope, &access, &key(2));
    let (status, body) = post(&s.router, 5, "/v1/sandbox/session", body).await;
    assert_eq!(status, 200);
    let (token, capsule) = session::token(&body, true).unwrap();
    let capsule = capsule.unwrap();
    let seed = sandbox_client::capsule::open(&RECOVERY_SECRET, &NETWORK, &LEASE, &capsule).unwrap();

    // The 32-byte P-256 scalar of the PKCS#8 key follows its OCTET STRING header.
    let der = &tls_key().0;
    let scalar = der.windows(2).rposition(|w| w == [0x04, 0x20]).unwrap() + 2;
    let scalar = der[scalar..scalar + 32].to_vec();
    let keys = Keys {
        secrets: vec![scalar.clone(), seed.to_vec(), token.to_vec()],
        publics: vec![d.delivery.manifest.accounting_pubkey],
    };
    // The search finds a key in each form.
    let probe = Keys {
        publics: vec![key(0xe7).verifying_key().to_bytes()],
        secrets: vec![scalar],
    };
    let pem = KeyPair::try_from(der.as_slice()).unwrap().serialize_pem();
    let own = key(0xe7).to_bytes();
    for held in [
        pem.into_bytes(),
        der.clone(),
        hex(der).into_bytes(),
        [b"x", &own[..]].concat(),
        format!("key={}", hex(&own)).into_bytes(),
    ] {
        assert!(probe.in_data(&held));
    }

    // envd in its mounted directory, and the requests of the customer it gets.
    let socket = launch().envd_dir.join("envd.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let envd = Arc::new(Mutex::new(Vec::new()));
    let got = envd.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !String::from_utf8_lossy(&request).contains("the end}") {
                stream.read_buf(&mut request).await.unwrap();
            }
            got.lock().unwrap().push(request);
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
            stream.write_all(answer).await.unwrap();
        }
    });
    let files = std::array::from_fn(|_| socket.clone());
    let gateway = sandbox_supervisor::gateway::Gateway::new(socket, files, s.lease.clone());
    let mut request = Request::post("/files?path=a")
        .header("x-access-token", hex(&token[..]))
        .header("content-type", "application/octet-stream")
        .body(Body::from("a file and the end}"))
        .unwrap();
    request.extensions_mut().insert(ConnectionId(5));
    let response = gateway.router().oneshot(request).await.unwrap();
    assert_eq!(response.status().as_u16(), 200);

    // The answers of the inference socket: the seller's to the running buyer, a call without a deal,
    // a refusal and another path.
    tokio::time::timeout(Duration::from_secs(30), async {
        while s.lease.test_buyer().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let c0 = sandbox_supervisor::test_buyer::router(s.lease.clone());
    let later = Arc::new(Notify::new());
    later.notify_one();
    transfers::own_deal(&s.lease, later).await;
    let mut answers = vec![transfers::asks(&s.lease).await];
    let mut reached = Vec::new();
    for (path, body) in [
        (
            "/v1/chat/completions",
            serde_json::json!({"model": policy().models[0], "messages": []}),
        ),
        (
            "/v1/chat/completions",
            serde_json::json!({"model": "other"}),
        ),
        ("/keys", serde_json::json!({})),
    ] {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        answers.push(c0.clone().oneshot(request).await.unwrap());
    }
    for response in answers {
        for (name, value) in response.headers() {
            let header = [name.as_str().as_bytes(), b": ", value.as_bytes()].concat();
            reached.push(header);
        }
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        reached.push(body.to_vec());
    }

    let config = std::fs::read(launch().bundle.join("config.json")).unwrap();
    let config: Value = serde_json::from_slice(&config).unwrap();
    // Each directory the bundle mounts of the daughter's own is one that is searched here.
    let sources = config["mounts"].as_array().unwrap().iter();
    let sources: Vec<&str> = sources.filter_map(|m| m["source"].as_str()).collect();
    for path in &mounted {
        assert!(sources.contains(&path.to_str().unwrap()), "{path:?}");
    }
    s.lease.closed().await;
    let (held, paths) = walk(dir.path());
    assert!(held.len() >= 3, "{paths:?}");
    reached.extend(held);
    reached.extend(paths.iter().map(|p| p.display().to_string().into_bytes()));
    let envd = envd.lock().unwrap();
    assert_eq!(envd.len(), 1);
    reached.extend(envd.iter().cloned());
    for data in &reached {
        assert!(!keys.in_data(data), "{}", String::from_utf8_lossy(data));
    }
}

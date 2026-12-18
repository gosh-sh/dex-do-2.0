//! Requests fixed NSM attestation documents and sends them to the parent over vsock.
use aws_nitro_enclaves_nsm_api::api::{Request, Response};
use aws_nitro_enclaves_nsm_api::driver::{nsm_exit, nsm_init, nsm_process_request};
use serde_bytes::ByteBuf;
use std::io::Write;
use std::os::unix::io::FromRawFd;

const PARENT_CID: u32 = 3;
const PORT: u32 = 5005;

/// label, user_data, nonce, public_key (lowercase hex, None = absent)
type Row = (&'static str, Option<&'static str>, Option<&'static str>, Option<&'static str>);
const REQUESTS: &[Row] = &[
    ("prod-n1", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), Some("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("prod-n2", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), Some("a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("public-key-flipped", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), Some("a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f21")),
    ("public-key-der", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), Some("a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4"), Some("302a300506032b656e0321000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("user-data-64", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed0000000000000000000000000000000000000000000000000000000000000000"), Some("a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("no-user-data", None, Some("a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("no-public-key", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), Some("a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7"), None),
    ("no-nonce", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), None, Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("nonce-33", Some("098802327913fd21b8f79770eb46c8d9c6eb8889e698669141e34f12f9b896ed"), Some("a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9ff"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("manifest-v1", Some("885893e8c7aaac91b7e62cb0109d44e2cacaeb59d2316a3b30f2cd700d7dfb08"), Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
    ("manifest-noncanonical", Some("d27430478e6f263d7d194ca45896a0cf01180f645aa09c2021a81736a6c71cfb"), Some("abababababababababababababababababababababababababababababababab"), Some("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")),
];

fn bytes(value: Option<&str>) -> Option<ByteBuf> {
    value.map(|hex| {
        ByteBuf::from(
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>(),
        )
    })
}

fn connect() -> std::fs::File {
    for _ in 0..120 {
        unsafe {
            let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
            if fd >= 0 {
                let mut addr: libc::sockaddr_vm = std::mem::zeroed();
                addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
                addr.svm_cid = PARENT_CID;
                addr.svm_port = PORT;
                let size = std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t;
                if libc::connect(fd, &addr as *const libc::sockaddr_vm as *const libc::sockaddr, size) == 0 {
                    return std::fs::File::from_raw_fd(fd);
                }
                libc::close(fd);
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    panic!("vsock connect to the parent failed");
}

fn main() {
    let fd = nsm_init();
    assert!(fd >= 0, "nsm_init failed");
    let mut frames = Vec::new();
    for (label, user_data, nonce, public_key) in REQUESTS {
        let request = Request::Attestation {
            user_data: bytes(*user_data),
            nonce: bytes(*nonce),
            public_key: bytes(*public_key),
        };
        let (status, body) = match nsm_process_request(fd, request) {
            Response::Attestation { document } => (0u8, document),
            other => (1u8, format!("{other:?}").into_bytes()),
        };
        println!("request {label}: status {status}, {} bytes", body.len());
        frames.extend((label.len() as u32).to_be_bytes());
        frames.extend(label.as_bytes());
        frames.push(status);
        frames.extend((body.len() as u32).to_be_bytes());
        frames.extend(body);
    }
    nsm_exit(fd);
    connect().write_all(&frames).unwrap();
    println!("sent {} bytes to the parent", frames.len());
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

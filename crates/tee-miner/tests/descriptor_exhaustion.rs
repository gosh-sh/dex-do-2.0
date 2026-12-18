//! The TLS operator server survives `accept` failing for lack of a free
//! descriptor and serves again once descriptors are free.
//!
//! This binary holds only this test: it lowers the process descriptor limit,
//! which would disturb any other test running in the same process.

use async_trait::async_trait;
use std::{
    os::{fd::AsRawFd, unix::net::UnixDatagram},
    sync::Arc,
    time::Duration,
};
use tee_miner::{core::Core, Attestor};
use tokio::net::{TcpListener, TcpStream};

struct NoAttestor;

#[async_trait]
impl Attestor for NoAttestor {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        Err("no attestation in this test".to_owned())
    }
}

fn descriptor_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
        0
    );
    limit
}

fn set_descriptor_limit(limit: libc::rlimit) {
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
}

#[tokio::test]
async fn tls_server_survives_descriptor_exhaustion_and_serves_again() {
    let core = Core::with_tls(Arc::new(NoAttestor)).unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = axum::Router::new().route("/v1/status", axum::routing::get(|| async { "ready" }));
    let serving = tokio::spawn(async move { core.serve_tls(listener, router).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // The probe holds the lowest free descriptor, so a soft limit just above it
    // leaves exactly the probe's descriptor for the client connection below.
    let original = descriptor_limit();
    let probe = UnixDatagram::unbound().unwrap();
    set_descriptor_limit(libc::rlimit {
        rlim_cur: probe.as_raw_fd() as libc::rlim_t + 1,
        rlim_max: original.rlim_max,
    });
    drop(probe);
    // The server cannot accept this connection: `accept` fails with EMFILE.
    let pending = TcpStream::connect(address).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    if serving.is_finished() {
        panic!(
            "the server stopped on descriptor exhaustion: {:?}",
            serving.await
        );
    }
    assert_eq!(
        UnixDatagram::unbound().unwrap_err().raw_os_error(),
        Some(libc::EMFILE),
        "the process must stay out of descriptors while the server waits"
    );

    set_descriptor_limit(original);
    let response = client
        .get(format!("https://{address}/v1/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ready");
    assert!(!serving.is_finished());
    drop(pending);
}

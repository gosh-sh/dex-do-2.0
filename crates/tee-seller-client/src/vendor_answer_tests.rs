//! P2: no answer of AMD KDS says nothing about the chip. Each of its three requests can go without
//! one; the next collateral read then asks again.

use crate::{tests::milan, vendor::recorded, Failure, Vendor};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How one request goes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    Status(u16),
    /// The connection closes before the answer, or inside its body.
    Broken,
    Cut,
    /// The answer comes late.
    Slow,
    /// The connection stays open and nothing comes.
    Silent,
}

/// An origin whose request number `at` goes with `fault`.
async fn origin(at: usize, fault: Fault) -> String {
    let (_, _, answers) = milan();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let mut silent = Vec::new();
        for number in 0..usize::MAX {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            let request = String::from_utf8(request).unwrap();
            let path = request.split(' ').nth(1).unwrap();
            let body = &answers.iter().find(|answer| answer.0 == path).unwrap().2;
            let fault = (number == at).then_some(fault);
            let status = match fault {
                Some(Fault::Status(status)) => status,
                _ => 200,
            };
            if fault == Some(Fault::Broken) {
                continue;
            }
            if fault == Some(Fault::Silent) {
                silent.push(socket);
                continue;
            }
            if fault == Some(Fault::Slow) {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            let head = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let sent = match fault {
                Some(Fault::Cut) => &body[..body.len() / 2],
                _ => &body[..],
            };
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(sent).await.unwrap();
        }
    });
    base
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

#[tokio::test]
async fn a_request_to_amd_without_an_answer_is_transient_and_then_repeated() {
    let faults = [429, 500, 502, 503, 504].map(Fault::Status);
    let faults = faults.into_iter();
    let faults = faults.chain([Fault::Broken, Fault::Cut, Fault::Slow]);
    for (at, fault) in faults.flat_map(|fault| (0..3).map(move |at| (at, fault))) {
        let (call, ..) = milan();
        let evidence = call.submission.evidence;
        let expected = serde_json::to_value(&call.submission.collateral).unwrap();
        let vendor = recorded(client(), &origin(at, fault).await);
        let mut answer = vendor.collateral(&evidence).await;
        if fault != Fault::Slow {
            let failure = answer.err();
            let transient = matches!(failure, Some(Failure::Transient(_)));
            assert!(transient, "{at} {fault:?}: {failure:?}");
            answer = vendor.collateral(&evidence).await;
        }
        let collateral = serde_json::to_value(answer.unwrap()).unwrap();
        assert_eq!(collateral, expected, "{at} {fault:?}");
    }
}

/// AMD that takes a request and says nothing holds up that read alone: its answer counts whenever it
/// comes, so nothing ends it, and the next read is asked and answered beside it.
#[tokio::test]
async fn a_request_to_amd_without_any_answer_holds_up_no_other() {
    for at in 0..3 {
        let (call, ..) = milan();
        let evidence = call.submission.evidence;
        let vendor = recorded(client(), &origin(at, Fault::Silent).await);
        let silent = vendor.collateral(&evidence);
        tokio::pin!(silent);
        let wait = std::time::Duration::from_secs(1);
        let early = tokio::time::timeout(wait, silent.as_mut()).await;
        assert!(early.is_err(), "{at}");
        let answer = vendor.collateral(&evidence).await;
        assert_eq!(
            serde_json::to_value(answer.unwrap()).unwrap(),
            serde_json::to_value(&call.submission.collateral).unwrap(),
            "{at}"
        );
    }
}

/// An unknown name, a closed port, and a TLS handshake that fails, as one does while the clock of
/// the machine is wrong: no request leaves, and none of it says anything about the chip.
#[tokio::test]
async fn amd_that_cannot_be_reached_is_transient() {
    let (call, ..) = milan();
    let ends = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls = format!("https://{}", ends.local_addr().unwrap());
    tokio::spawn(async move { while ends.accept().await.is_ok() {} });
    let port = {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        closed.local_addr().unwrap()
    };
    for base in [
        "http://kds.invalid".to_owned(),
        format!("http://{port}"),
        tls,
    ] {
        let vendor = recorded(client(), &base);
        let answer = vendor.collateral(&call.submission.evidence).await;
        assert!(matches!(answer, Err(Failure::Transient(_))), "{base}");
    }
}

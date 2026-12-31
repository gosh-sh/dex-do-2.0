//! Technical section 22.1: a miner's answer above 64 KiB ends its certification.
use super::*;
use crate::tests::orders;
use tee_miner_provider_api::Machine;

/// A miner that answers a request with its valid attestation and `padding` KiB of white space
/// after it, which JSON permits, and then with the end of the answer. The task returns whether
/// the connection took all of it.
async fn miner(padding: usize) -> (u16, JoinHandle<bool>) {
    let fixture = SyntheticSnp::new();
    let evidence = fixture.evidence([0x55; 32], ManifestVersion::V2, ReportCase::Good);
    let evidence = serde_json::to_vec(&evidence).unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(fixture.server_config()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\"}") {
            assert!(stream.read_buf(&mut request).await.unwrap() > 0);
        }
        let length = evidence.len() + padding * 1024;
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {length}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&evidence).await.unwrap();
        for _ in 0..padding {
            if stream.write_all(&[b' '; 1024]).await.is_err() {
                return false;
            }
        }
        stream.flush().await.is_ok()
    });
    (port, task)
}

/// "A connected response ... with a body above 64 KiB ... returns 502 without certification; the
/// module reads no more of it": the answer is the one that is certified without its padding, and
/// its 64 MiB do not fit in what the connection holds unread.
#[tokio::test]
async fn an_oversized_answer_is_not_certified_and_not_read_to_its_end() {
    for (padding, certified) in [(0, true), (64 * 1024, false)] {
        let (port, task) = miner(padding).await;
        let mut module = orders::module(orders::state(vec![]));
        Arc::get_mut(&mut module).unwrap().transport =
            Arc::new(HttpsMinerTransport::new(None, None).unwrap());
        let machine = Machine {
            machine_id: "123".into(),
            address: "127.0.0.1".into(),
            running: true,
            image_id: Some("456".into()),
            launch_sha256: None,
        };
        let answer = module
            .certify("dummy", &unused_session(), machine, port, None)
            .await;
        assert_eq!(answer.is_ok(), certified, "{padding} KiB");
        if let Err(error) = answer {
            assert_eq!((error.status.as_u16(), error.code), (502, "provider_error"));
        }
        assert_eq!(task.await.unwrap(), certified, "{padding} KiB");
    }
}

/// Section 22.1: an answer of exactly 64 KiB is read, and one byte more is refused.
#[tokio::test]
async fn an_answer_body_of_exactly_64_kib_is_certified_and_one_byte_more_is_not() {
    for (size, certified) in [(65_536, true), (65_537, false)] {
        let fixture = Arc::new(SyntheticSnp::new());
        let source = fixture.clone();
        let peer = TlsPeer::start(fixture.server_config(), move |_| {
            let evidence = source.evidence([0x55; 32], ManifestVersion::V2, ReportCase::Good);
            let mut body = serde_json::to_vec(&evidence).unwrap();
            assert!(body.len() < size);
            body.resize(size, b' ');
            Reply {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body,
            }
        })
        .await;
        let mut module = orders::module(orders::state(vec![]));
        Arc::get_mut(&mut module).unwrap().transport =
            Arc::new(HttpsMinerTransport::new(None, None).unwrap());
        let machine = Machine {
            machine_id: "123".into(),
            address: "127.0.0.1".into(),
            running: true,
            image_id: Some("456".into()),
            launch_sha256: None,
        };
        let answer = module
            .certify(
                "dummy",
                &unused_session(),
                machine,
                peer.address.port(),
                None,
            )
            .await;
        let answer = answer.map(|_| ()).map_err(|error| error.code);
        let expected = if certified {
            Ok(())
        } else {
            Err("provider_error")
        };
        assert_eq!(answer, expected, "{size}");
        assert_eq!(peer.requests.lock().unwrap().len(), 1);
    }
}

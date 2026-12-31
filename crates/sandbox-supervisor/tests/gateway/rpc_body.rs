//! Security Protocol S5: the body of one workload RPC is checked whole before envd gets any of it.

use super::*;
use std::io::ErrorKind::WouldBlock;

/// An RPC body in two parts, of which only the second breaks the policy: envd is not even
/// connected before the last byte, and never when the call is refused.
#[tokio::test]
async fn envd_gets_nothing_of_a_command_before_its_last_byte_is_checked() {
    for (cwd, allowed) in [("/home/user", true), ("/etc", false)] {
        let s = setup().await;
        let socket = s.envd.socket.with_extension("late");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let access = TestAccess::default();
        let tokens = [((1, TOKEN), s.authority.clone())];
        access.tokens.lock().unwrap().extend(tokens);
        let files = std::array::from_fn(|_| socket.clone());
        let router = Gateway::new(socket, files, Arc::new(access)).router();

        let body = frame(0, &json!({"process": {"cmd": "ls", "cwd": cwd}}));
        let at = body.windows(cwd.len()).position(|w| w == cwd.as_bytes());
        let (first, second) = body.split_at(at.unwrap());
        let (parts, sent) = tokio::sync::mpsc::channel(1);
        let sent = futures_util::stream::unfold(sent, |mut sent| async {
            let part: Bytes = sent.recv().await?;
            Some((Ok::<_, std::io::Error>(part), sent))
        });
        let mut request = Request::builder()
            .method("POST")
            .uri("/process.Process/Start")
            .header("x-access-token", hex(&TOKEN))
            .header("content-type", "application/connect+json")
            .body(Body::from_stream(sent))
            .unwrap();
        request.extensions_mut().insert(ConnectionId(1));
        let call = tokio::spawn(router.oneshot(request));
        parts.send(Bytes::copy_from_slice(first)).await.unwrap();
        // The gateway took the first part.
        drop(parts.reserve().await.unwrap());
        assert_eq!(listener.accept().unwrap_err().kind(), WouldBlock);
        parts.send(Bytes::copy_from_slice(second)).await.unwrap();
        drop(parts);
        if allowed {
            let listener = UnixListener::from_std(listener).unwrap();
            drop(listener.accept().await.unwrap());
            let answered = call.await.unwrap().unwrap();
            assert_eq!(answered.status(), StatusCode::BAD_GATEWAY);
        } else {
            let refused = error_code(call.await.unwrap().unwrap()).await;
            assert_eq!(refused, (StatusCode::BAD_REQUEST, "malformed".to_owned()));
            assert_eq!(listener.accept().unwrap_err().kind(), WouldBlock);
        }
    }
}
